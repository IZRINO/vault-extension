import { fieldKey, formValue, isCurrentPassword, safeAction, visible, type Control } from './autofill-dom';

export interface StagedForm {
  form: HTMLFormElement;
  root: Document | ShadowRoot;
  target: HTMLInputElement;
  action: string;
  method: string;
  url: string;
}

function inputs(form: HTMLFormElement) {
  const elements: HTMLFormControlsCollection = Object.getOwnPropertyDescriptor(HTMLFormElement.prototype, 'elements')!.get!.call(form);
  if (elements.length > 64) return;
  const fields = Array.from(elements).filter((field): field is HTMLInputElement => field instanceof HTMLInputElement);
  if (fields.some(field => field.form !== form || !Node.prototype.contains.call(form, field))) return;
  return fields;
}

const isAccount = (field: Control) => ['username', 'email'].includes(fieldKey(field) ?? '');
const editable = (field: HTMLInputElement) => !field.matches(':disabled') && !field.closest('[inert]') && visible(field);
const passwordCandidate = (field: HTMLInputElement) => field.type === 'password' || fieldKey(field) === 'password';

function supportedSubmission(form: HTMLFormElement, root: Document | ShadowRoot) {
  const target = Element.prototype.getAttribute.call(form, 'target') ?? document.querySelector('base[target]')?.getAttribute('target');
  if (target && target.toLowerCase() !== '_self') return false;
  const overrides = root.querySelectorAll<HTMLButtonElement | HTMLInputElement>(
    'button[formaction],button[formmethod],button[formtarget],input[formaction],input[formmethod],input[formtarget]');
  for (const submitter of overrides) {
    if (submitter.form === form && ['submit', 'image'].includes(submitter.type)) return false;
  }
  return true;
}

export function stagedForm(target: Control): StagedForm | undefined {
  if (!(target instanceof HTMLInputElement) || !target.form || !visible(target) || !safeAction(target)) return;
  const { form } = target;
  const root = Node.prototype.getRootNode.call(form);
  if (!(root instanceof Document || root instanceof ShadowRoot) || !Node.prototype.contains.call(form, target) ||
      !supportedSubmission(form, root)) return;
  const fields = inputs(form)?.filter(editable);
  if (!fields || fields.some(passwordCandidate)) return;
  const accounts = fields.filter(isAccount);
  if (accounts.length !== 1 || accounts[0] !== target) return;
  return { form, root, target, url: location.href, action: formValue(form, 'action'), method: formValue(form, 'method') };
}

export function sameStagedForm(original: StagedForm) {
  const { form } = original;
  return location.href === original.url && form.isConnected === true && Node.prototype.getRootNode.call(form) === original.root &&
    formValue(form, 'action') === original.action && formValue(form, 'method') === original.method && supportedSubmission(form, original.root);
}

export function originalAccountIsReady(original: StagedForm) {
  return sameStagedForm(original) && original.target.form === original.form && !!stagedForm(original.target);
}

export function stagedPassword(original: StagedForm, account: string): HTMLInputElement | 'blocked' | undefined {
  const fields = inputs(original.form)?.filter(editable);
  if (!fields || fields.filter(isAccount).some(field => field !== original.target || field.value !== account)) return 'blocked';
  const passwords = fields.filter(passwordCandidate);
  if (!passwords.length) return;
  if (passwords.length !== 1) return 'blocked';
  const [field] = passwords;
  if (field && field !== original.target && !field.value && isCurrentPassword(field) && safeAction(field)) return field;
  return 'blocked';
}
