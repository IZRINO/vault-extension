import type { FillKind, FillPayload } from './autofill-messages';

export type Control = HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement;
export function controls(root: Document | ShadowRoot | Element = document): Control[] {
  const result = Array.from(root.querySelectorAll<Control>('input,textarea,select'));
  for (const element of Array.from(root.querySelectorAll('*')).slice(0, 5000)) {
    if (element.shadowRoot) result.push(...controls(element.shadowRoot));
  }
  return result.slice(0, 500);
}
export function visible(field: Control): boolean {
  if (!field.isConnected || field.disabled || ('readOnly' in field && field.readOnly) ||
    field instanceof HTMLInputElement && ['hidden', 'submit', 'button', 'checkbox', 'radio', 'file'].includes(field.type)) return false;
  if (!field.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true })) return false;
  const rect = field.getBoundingClientRect();
  const x = rect.left + rect.width / 2, y = rect.top + rect.height / 2;
  if (rect.width < 8 || rect.height < 8 || x < 0 || y < 0 || x >= innerWidth || y >= innerHeight) return false;
  const root = field.getRootNode() as Document | ShadowRoot;
  const hit = root.elementFromPoint(x, y);
  return hit === field || !!hit && field.contains(hit);
}
const identityKeys = new Set(['name', 'given-name', 'family-name', 'tel', 'email', 'address-line1', 'street-address',
  'address-level1', 'address-level2', 'postal-code', 'country', 'organization']);
const passwordChangeHint = /new|confirm|repeat|新密码|确认|重复/;
const fieldHint = (field: Control) => [field.id, field.name, field.getAttribute('aria-label'), field.getAttribute('placeholder'),
  ...(field.labels ? Array.from(field.labels).map(label => label.textContent) : [])].filter(Boolean).join(' ').toLowerCase();

export function fieldKey(field: Control): string | undefined {
  const autocomplete = field.autocomplete.toLowerCase().split(/\s+/).filter(Boolean);
  const auto = autocomplete.find(value => value !== 'webauthn' && !value.startsWith('section-') && !['shipping', 'billing'].includes(value));
  if (auto === 'new-password') return;
  if (auto === 'current-password') return 'password';
  if (auto === 'one-time-code') return 'otp';
  if (auto === 'username') return 'username';
  if (auto === 'email') return 'email';
  if (auto?.startsWith('cc-') || auto && identityKeys.has(auto) && auto !== 'email') return auto;
  const hint = fieldHint(field);
  if (field instanceof HTMLInputElement && field.type === 'password') {
    return passwordChangeHint.test(hint) ? undefined : 'password';
  }
  if (/otp|one.?time|verification.?code|验证码|动态码|安全代码/.test(hint)) return 'otp';
  if (field instanceof HTMLInputElement && field.maxLength === 1 && (field.inputMode === 'numeric' || field.type === 'tel')) return 'otp';
  if (/user.?name|e.?mail|account|login|用户名|账号|邮箱/.test(hint) || field instanceof HTMLInputElement && field.type === 'email') return 'username';
  if (/card.?number|卡号/.test(hint)) return 'cc-number';
  if (/cvv|cvc/.test(hint)) return 'cc-csc';
  return;
}
export function isCurrentPassword(field: HTMLInputElement): boolean {
  return field.type === 'password' && fieldKey(field) === 'password' && !passwordChangeHint.test(fieldHint(field));
}
export function fillKind(field: Control): FillKind | undefined {
  const key = fieldKey(field);
  if (!key) return;
  if (key === 'password') return 'login';
  if (key === 'username' || key === 'email') {
    if (key === 'email' && controls(field.form ?? field.getRootNode() as Document | ShadowRoot)
      .some(other => other !== field && identityKeys.has(other.autocomplete) && other.autocomplete !== 'email')) return 'identity';
    return 'username';
  }
  if (key === 'otp') return 'otp';
  if (key.startsWith('cc-')) return 'card';
  return 'identity';
}
// Named controls can shadow native properties of a form.
export function formValue(form: HTMLFormElement, property: 'action' | 'method'): string {
  return Object.getOwnPropertyDescriptor(HTMLFormElement.prototype, property)!.get!.call(form);
}
export function safeAction(target: Control): boolean {
  if (!target.form) return true;
  try { return new URL(formValue(target.form, 'action'), location.href).origin === location.origin; }
  catch { return false; }
}
function bindControl(field: Control) {
  const { form, type, id, name } = field;
  const action = form && formValue(form, 'action'), method = form && formValue(form, 'method');
  const root = field.getRootNode(), url = location.href, key = fieldKey(field);
  return () => field.isConnected && location.href === url && field.getRootNode() === root && field.form === form &&
    (!form || formValue(form, 'action') === action && formValue(form, 'method') === method) &&
    field.type === type && field.id === id && field.name === name && fieldKey(field) === key;
}
export function setValue(field: Control, value: string, stillValid?: () => boolean): boolean {
  const sameField = bindControl(field);
  const prototype = field instanceof HTMLInputElement ? HTMLInputElement.prototype
    : field instanceof HTMLTextAreaElement ? HTMLTextAreaElement.prototype : HTMLSelectElement.prototype;
  const setter = Object.getOwnPropertyDescriptor(prototype, 'value')!.set!;
  field.focus({ preventScroll: true });
  // Focus handlers can change the input or its form before the native setter runs.
  if (!visible(field) || field.matches(':disabled') || field.closest('[inert]') || !safeAction(field) ||
      !sameField() || stillValid && !stillValid()) return false;
  setter.call(field, value);
  field.dispatchEvent(new InputEvent('input', { bubbles: true, composed: true, inputType: 'insertReplacementText', data: null }));
  field.dispatchEvent(new Event('change', { bubbles: true }));
  field.blur();
  return true;
}
export function fillControls(target: Control, kind: FillKind, payload: FillPayload, stillValid?: () => boolean,
  onPasswordWritten?: () => void): boolean {
  if (!visible(target) || !safeAction(target) || fillKind(target) !== kind) return false;
  const candidates = controls(target.form ?? target.getRootNode() as Document | ShadowRoot)
    .filter(field => visible(field) && field.form === target.form && safeAction(field));
  // The preceding field's events can change another field before its own focus.
  const sameTarget = bindControl(target);
  const bindings = new Map(candidates.map(field => [field, field === target ? sameTarget : bindControl(field)]));
  const values = payload.values;
  const set = (field: Control, value: string) => {
    const sameField = bindings.get(field);
    const valid = () => sameTarget() && (field === target || sameField?.() === true) && (!stillValid || stillValid());
    return valid() && setValue(field, value, valid);
  };
  if (kind === 'otp') {
    const code = values.otp;
    if (!code || !/^[A-Z0-9]{5,8}$/.test(code)) return false;
    const parts = candidates.filter(field => fieldKey(field) === 'otp' && field instanceof HTMLInputElement && field.maxLength === 1);
    if (target instanceof HTMLInputElement && target.maxLength === 1) {
      if (parts.length !== code.length) return false;
      // Resolve every target before the first write.
      return parts.every((field, index) => set(field, code[index]!));
    }
    return set(target, code);
  }
  if (kind === 'username') return !!values.username && set(target, values.username);
  let count = 0;
  for (const field of candidates) {
    const key = fieldKey(field);
    if (!key) {
      const customKey = [field.name, field.id].find(name => payload.custom && Object.hasOwn(payload.custom, name));
      if (customKey && payload.custom?.[customKey] && visible(field) && set(field, payload.custom[customKey]!)) count++;
      continue;
    }
    if (kind === 'login' && !['username', 'password', 'email'].includes(key)) continue;
    if (kind === 'login' && key === 'password' && field !== target) continue;
    const value = kind === 'login' && key === 'email' ? values.username : values[key];
    if (value && visible(field) && set(field, value)) {
      count++;
      if (kind === 'login' && key === 'password') onPasswordWritten?.();
    }
  }
  return count > 0;
}
