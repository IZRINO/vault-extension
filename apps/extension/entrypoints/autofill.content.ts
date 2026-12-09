import { autofillRequest, STAGED_LOGIN_MS, type FillKind, type FillOpening, type FillPayload, type MenuKey } from '../src/autofill-messages';
import { isPasskeyConditionalActive, onPasskeyConditionalActive } from '../src/passkeys/conditional-ui-state';
import { controls, fieldKey, fillControls, fillKind, formValue, isCurrentPassword, safeAction, setValue, visible, type Control } from '../src/autofill-dom';
import { defaultFlags, type SiteFlags } from '../src/autofill-settings';
import type { FillDiagnosisProbe } from '../src/autofill-messages';
import { disputedForm, fillMarked, markedForm, markForTarget } from '../src/login-mark-dom';
import { openMarkPicker } from '../src/login-mark-picker';
import { emptyLoginMarkPolicy, loginFillKind, markKey, type LoginMark, type LoginMarkPolicy, type MarkDraft } from '../src/login-marks';
import { originalAccountIsReady, sameStagedForm, stagedForm, stagedPassword, type StagedForm } from '../src/staged-login-dom';

type OriginalForm = {
  url: string; target: Control; kind: FillKind; manual?: true; form: HTMLFormElement | null;
  root: Document | ShadowRoot; submission?: string; fields: Control[]; signatures: string[];
};
type PendingFill = OriginalForm & { token: string; expires: number; notice?: HTMLDivElement; timer?: ReturnType<typeof setTimeout> };
type StagedFill = { form: StagedForm; account: string; token: string; expires: number; manual: boolean; markSet?: string;
  finish: (ready: boolean) => void; observer?: MutationObserver; poll?: ReturnType<typeof setInterval>;
  timer?: ReturnType<typeof setTimeout>; notice?: HTMLDivElement; passwordField?: HTMLInputElement };
const relatedFields = (target: Control) => controls(target.form ?? target.getRootNode() as Document | ShadowRoot)
  .filter(field => field.form === target.form && visible(field) && safeAction(field));
const signature = (field: Control) => JSON.stringify([field.type, field.id, field.name, field.autocomplete, fieldKey(field),
  field instanceof HTMLInputElement ? field.maxLength : undefined]);
const attributes = (element: Element, names: string[]) => names.map(name => Element.prototype.getAttribute.call(element, name));
const submission = (form: HTMLFormElement) => {
  const elements: HTMLFormControlsCollection = Object.getOwnPropertyDescriptor(HTMLFormElement.prototype, 'elements')!.get!.call(form);
  return JSON.stringify([formValue(form, 'action'), formValue(form, 'method'), attributes(form, ['target', 'enctype']),
    document.querySelector('base[target]')?.getAttribute('target'),
    Array.from(elements).filter(element => (element instanceof HTMLButtonElement || element instanceof HTMLInputElement) &&
      ['submit', 'image'].includes(element.type)).map(element => attributes(element, ['formaction', 'formmethod', 'formtarget', 'formenctype']))]);
};

function hasVisibleEmbeddedPage(root: Document | ShadowRoot): boolean {
  if (Array.from(root.querySelectorAll('iframe, frame')).some(frame =>
    frame.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true }))) return true;
  return Array.from(root.querySelectorAll('*')).slice(0, 5000)
    .some(element => element.shadowRoot && hasVisibleEmbeddedPage(element.shadowRoot));
}

export default defineContentScript({
  matches: ['http://*/*', 'https://*/*'],
  allFrames: true,
  runAt: 'document_idle',
  main(ctx) {
    let flags: SiteFlags = defaultFlags();
    let active: Control | undefined;
    let host: HTMLDivElement | undefined;
    let token: string | undefined;
    let menuField: Control | undefined;
    let menuTarget: Control | undefined;
    let menuKeyboard = false;
    let menuExpanded = false;
    let dismissed: Control | undefined;
    let writing = false;
    let menuKind: FillKind | undefined;
    let menuMark: LoginMark | undefined;
    let menuMarkSet: string | undefined;
    let menuOrigin: OriginalForm | undefined;
    let menuStage: StagedForm | undefined;
    let locked: PendingFill | undefined;
    let staged: StagedFill | undefined;
    let manualMenu = false;
    let lastUrl = location.href;
    let restoring = false;
    let pendingSubmit = 0;
    let opening: { field: Control } | undefined;
    let recentUsername = '';
    let stopHandshake: (() => void) | undefined;
    let marks: LoginMark[] = [];
    let markPolicy: LoginMarkPolicy | undefined;
    let markFetch = 0;
    let flagFetch = 0;
    let picker: ReturnType<typeof openMarkPicker> | undefined;
    let openingMark: string | undefined;
    const extensionOrigin = 'chrome-extension://' + browser.runtime.id;
    const note = (message: string, error = false) => {
      const box = document.createElement('div');
      const root = box.attachShadow({ mode: 'closed' });
      const text = document.createElement('p');
      text.setAttribute('role', error ? 'alert' : 'status');
      text.textContent = message;
      text.style.cssText = 'font:14px/1.5 system-ui;margin:0;padding:12px 16px;color:#fff;background:#1f2428;border-radius:8px;max-width:320px';
      root.append(text);
      box.style.cssText = 'position:fixed;right:16px;bottom:16px;max-width:calc(100vw - 32px);z-index:2147483647;pointer-events:none';
      document.documentElement.append(box);
      setTimeout(() => box.remove(), 5000);
      return box;
    };
    const remove = () => {
      stopHandshake?.(); stopHandshake = undefined;
      host?.remove(); host = undefined; token = undefined; menuTarget = undefined; menuKind = undefined; manualMenu = false;
      menuMark = undefined; menuMarkSet = undefined; menuOrigin = undefined; menuStage = undefined;
      menuField = undefined; menuKeyboard = false; menuExpanded = false;
    };
    const cancelMenu = () => {
      if (token) void autofillRequest({ type: 'close', token }).catch(() => undefined);
      remove();
    };
    const clearLocked = (cancel: boolean) => {
      const current = locked;
      if (!current) return;
      locked = undefined;
      clearTimeout(current.timer);
      current.notice?.remove();
      if (cancel) void autofillRequest({ type: 'locked-cancel', token: current.token }).catch(() => undefined);
    };
    const clearStage = (feedback = false) => {
      const current = staged;
      if (!current) return;
      staged = undefined;
      current.observer?.disconnect();
      clearInterval(current.poll);
      clearTimeout(current.timer);
      current.notice?.remove();
      current.finish(false);
      if (feedback && document.visibilityState === 'visible' && location.href === current.form.url) {
        note('未能继续填入密码。请在密码框重新选择凭证。');
      }
    };
    const activeStage = (current: StagedFill) =>
      staged === current && !ctx.isInvalid && document.visibilityState === 'visible' && !picker &&
      Date.now() < current.expires && (current.manual || !flags.inlineDisabled) &&
      current.markSet === markPolicy?.stamp && loginPolicyReady(current.form.target) &&
      (current.form.marked || !markedForm(marks, current.form.target)) && sameStagedForm(current.form);
    const currentStagePassword = (current: StagedFill) => {
      const field = stagedPassword(current.form, current.account);
      if (current.passwordField && field !== current.passwordField) return 'blocked';
      if (field instanceof HTMLInputElement && (!loginPolicyReady(field) || !current.form.marked && markedForm(marks, field))) return 'blocked';
      return field;
    };
    const closePicker = () => { openingMark = undefined; picker?.close(); picker = undefined; };
    const setMarkPolicy = (next?: LoginMarkPolicy) => {
      markPolicy = next;
      marks = next?.enabled ?? [];
    };
    const getMarks = async () => {
      if (window !== window.top) return;
      const epoch = ++markFetch;
      const url = location.href;
      const current = await autofillRequest<LoginMarkPolicy>({ type: 'mark-policy' }).catch(() => undefined);
      if (epoch !== markFetch || url !== location.href) return;
      if (!markPolicy || !current || markPolicy.stamp !== current.stamp) setMarkPolicy(current);
      return markPolicy;
    };
    const conflictOn = (target: Control) => markPolicy && disputedForm(markPolicy.blocked, target);
    const loginPolicyReady = (target: Control) => window !== window.top || !!markPolicy && !conflictOn(target);
    const choiceFor = (target: Control): { kind: FillKind; mark?: LoginMark } | undefined => {
      const detected = fillKind(target);
      if ((!detected || loginFillKind(detected)) && !loginPolicyReady(target)) return;
      const marked = markForTarget(marks, target);
      if (marked) return marked;
      if (detected && !markedForm(marks, target)) return { kind: detected };
    };
    const anchoredChoice = (field: Control) => {
      const choice = choiceFor(field);
      if (choice?.kind === 'username' && field.form) {
        const passwords = relatedFields(field).filter((other): other is HTMLInputElement =>
          other instanceof HTMLInputElement && (choice.mark ? markForTarget(marks, other)?.kind === 'login' : isCurrentPassword(other)));
        if (passwords.length === 1) {
          const password = passwords[0]!, paired = choiceFor(password);
          if (paired?.kind === 'login' && paired.mark === choice.mark) return { ...paired, target: password };
        }
      }
      return choice && { ...choice, target: field };
    };
    const formStage = (target: Control, kind: FillKind, mark?: LoginMark) =>
      kind === 'username' ? stagedForm(target, mark ? { username: mark, marks } : undefined) : undefined;
    const menuPolicyMatches = () => {
      if (!menuKind || !loginFillKind(menuKind) || window !== window.top) return true;
      if (!menuTarget || !markPolicy || menuMarkSet !== markPolicy.stamp) return false;
      const choice = choiceFor(menuTarget);
      return choice?.kind === menuKind && choice.mark === menuMark;
    };
    const originalForm = (target: Control, kind: FillKind, manual?: true): OriginalForm => {
      const fields = relatedFields(target);
      const { form } = target;
      return { url: location.href, target, kind, manual, form, root: target.getRootNode() as Document | ShadowRoot,
        submission: form ? submission(form) : undefined,
        fields, signatures: fields.map(signature) };
    };
    const validForm = (original: OriginalForm, choice = choiceFor(original.target)): boolean => {
      const { form, target, root, kind } = original;
      if (ctx.isInvalid || original.url !== location.href || target.form !== form || target.getRootNode() !== root ||
          form && submission(form) !== original.submission ||
          !visible(target) || !safeAction(target) ||
          !choice || choice.kind !== kind || !original.manual && flags.inlineDisabled) return false;
      const fields = relatedFields(target);
      if (fields.length !== original.fields.length ||
          fields.some((field, index) => field !== original.fields[index] || signature(field) !== original.signatures[index])) return false;
      // The selected marked target is unique. Missing neighboring marked fields
      // remain excluded, even when the rest of the original form stays valid.
      if (choice.mark) return true;
      if (kind === 'login') {
        const passwords = fields.filter(field => fieldKey(field) === 'password');
        const accounts = fields.filter(field => ['username', 'email'].includes(fieldKey(field) ?? ''));
        return passwords.length === 1 && passwords[0] === target && target.type === 'password' && accounts.length <= 1;
      }
      if (kind === 'username') return fields.filter(field => ['username', 'email'].includes(fieldKey(field) ?? '')).length === 1;
      const targetKey = fieldKey(target);
      if (kind === 'otp') {
        const slots = fields.filter(field => fieldKey(field) === 'otp');
        return target instanceof HTMLInputElement && target.maxLength === 1
          ? slots.length >= 5 && slots.length <= 8 && slots.every(field => field instanceof HTMLInputElement && field.maxLength === 1)
          : slots.length === 1;
      }
      const keys = fields.map(fieldKey).filter((key): key is string => !!key && (kind !== 'card' || key.startsWith('cc-')));
      return !!targetKey && new Set(keys).size === keys.length;
    };
    const showLocked = (pending: PendingFill, panelOpened?: boolean) => {
      remove();
      const box = document.createElement('div');
      box.setAttribute('data-vault-unlock', '');
      const root = box.attachShadow({ mode: 'closed' });
      const body = document.createElement('div');
      body.style.cssText = 'display:grid;gap:8px;background:#1f2428;color:#fff;border-radius:8px;padding:12px 14px;font:14px/1.5 system-ui;box-shadow:0 8px 24px #0003';
      const text = document.createElement('p');
      text.setAttribute('role', 'status');
      text.style.margin = '0';
      const actions = document.createElement('div');
      actions.style.cssText = 'display:flex;gap:8px;flex-wrap:wrap';
      const button = (label: string, click: () => void) => {
        const element = document.createElement('button');
        element.type = 'button';
        element.textContent = label;
        element.style.cssText = 'font:inherit;min-height:34px;border:1px solid #879089;border-radius:8px;color:#1f2428;background:#fff;padding:4px 10px;cursor:pointer';
        element.addEventListener('click', event => { if (event.isTrusted && locked === pending) click(); });
        return element;
      };
      const fallback = () => { text.textContent = '请点击工具栏的 Vault 图标解锁，继续在原网页填充。'; open.remove(); };
      const openSidePanel = (explicit: boolean) => {
        void autofillRequest<boolean>({ type: 'locked-open', token: pending.token }).then(ok => {
          if (locked !== pending) return;
          if (ok) { text.textContent = '在 Vault 侧栏解锁后继续填充。'; open.remove(); }
          else if (explicit) fallback();
        }).catch(() => { if (explicit && locked === pending) fallback(); });
      };
      const open = button('在侧栏解锁', () => openSidePanel(true));
      text.textContent = panelOpened ? '在 Vault 侧栏解锁后继续填充。' : '密码库已锁定。可在 Vault 侧栏解锁，或点击工具栏的 Vault 图标。';
      if (!panelOpened) actions.append(open);
      actions.append(button('取消续填', () => clearLocked(true)));
      body.append(text, actions); root.append(body);
      box.style.cssText = 'all:initial;position:fixed;right:16px;bottom:16px;width:min(340px, calc(100vw - 32px));z-index:2147483647';
      locked = pending;
      pending.notice = box;
      pending.timer = setTimeout(() => { if (locked === pending) clearLocked(true); }, Math.max(0, pending.expires - Date.now()));
      document.documentElement.append(box);
      // A cold worker can only confirm the locked vault after reading its state.
      // Reuse the initiating click if Chromium still reports transient activation.
      if (panelOpened === undefined && navigator.userActivation.isActive) openSidePanel(false);
    };
    const position = (box: HTMLElement, target?: Control, menu = false) => {
      const rect = target?.getBoundingClientRect();
      const width = menu ? Math.min(340, innerWidth - 16) : 30;
      const narrow = !!rect && rect.width < 90;
      const left = rect ? menu || narrow ? rect.left : rect.right - 32 : innerWidth - width - 12;
      const below = rect ? innerHeight - rect.bottom - 12 : innerHeight - 24;
      const above = rect ? rect.top - 12 : 0;
      // Use a preset height so the page cannot infer the number or length of account labels.
      const limit = menuExpanded ? 270 : target ? 196 : 150;
      const upwards = menu && !!rect && below < limit && above > below;
      const height = menu ? Math.max(48, Math.min(limit, upwards ? above : below)) : 28;
      const top = rect ? menu ? upwards ? rect.top - height - 4 : rect.bottom + 4 : narrow ? rect.top - 30 : rect.top + (rect.height - 28) / 2 : 12;
      box.style.cssText = `all:initial;position:fixed;left:${Math.max(8, Math.min(left, innerWidth - width - 8))}px;top:${Math.max(8, top)}px;width:${width}px;height:${height}px;z-index:2147483647;display:block`;
    };
    const showMenu = (value: string, anchor?: Control, kind?: FillKind, manual = false, marked?: LoginMark,
      original?: OriginalForm, originalStage?: StagedForm) => {
      remove();
      token = value; menuField = anchor; menuTarget = original?.target ?? anchor; menuKind = kind; manualMenu = manual; menuMark = marked;
      menuMarkSet = markPolicy?.stamp;
      menuOrigin = original;
      menuStage = originalStage;
      host = document.createElement('div');
      host.setAttribute('data-vault-ui', '');
      position(host, anchor, true);
      const root = host.attachShadow({ mode: 'closed' });
      const iframe = document.createElement('iframe');
      iframe.src = browser.runtime.getURL('/inline-menu.html');
      iframe.title = 'Vault 安全填充';
      iframe.allow = 'publickey-credentials-get';
      iframe.style.cssText = 'width:100%;height:100%;border:0;display:block;border-radius:8px;box-shadow:0 8px 24px #0003';
      const ready = (event: MessageEvent) => {
        if (event.source !== iframe.contentWindow || event.origin !== extensionOrigin || event.data?.target !== 'vault-menu-ready') return;
        iframe.contentWindow?.postMessage({ target: 'vault-menu', token: value }, extensionOrigin);
        window.removeEventListener('message', ready);
      };
      window.addEventListener('message', ready);
      stopHandshake = () => window.removeEventListener('message', ready);
      root.append(iframe);
      document.documentElement.append(host);
    };
    const begin = async (manual?: true, automatic = false) => {
      if (token || picker || (!manual && flags.inlineDisabled)) return;
      const field = active, url = location.href;
      if (automatic && isPasskeyConditionalActive(field)) return;
      if (!field || opening?.field === field || !visible(field) || !safeAction(field)) {
        if (!automatic && !opening) note('请先选择可见的输入框。跨域提交的表单需要在原网站手动填写。');
        return;
      }
      const request = opening = { field };
      const current = () => opening === request && active === field && url === location.href && !ctx.isInvalid && !picker &&
        (!automatic || !isPasskeyConditionalActive(field));
      try {
        if (!markPolicy) await getMarks();
        if (!current()) return;
        if (conflictOn(field)) { if (!automatic) note('存在待裁决的登录框标记。请在 Vault 的填充诊断中处理。', true); return; }
        const choice = anchoredChoice(field);
        if (!choice) { if (!automatic && marks.length) note('已标记的输入框找不到或不唯一，请重新标记。', true); return; }
        const { kind, mark, target } = choice;
        if (automatic && !loginFillKind(kind)) { icon(field); return; }
        const original = originalForm(target, kind, manual);
        const originalStage = formStage(target, kind, mark);
        clearLocked(true);
        clearStage();
        const result = await autofillRequest<FillOpening | null>({ type: 'begin', kind, manual, inline: true, automatic: automatic ? true : undefined,
          ...(loginFillKind(kind) && { markId: mark && markKey(mark), markSet: markPolicy?.stamp,
            ...(!mark && { generic: true as const }) }),
          ...(originalStage && { staged: true as const }) });
        if (!result) return;
        if ('unlockToken' in result) {
          if (!ctx.isInvalid && active === field && !picker && validForm(original)) {
            const pending = { ...original, token: result.unlockToken, expires: result.expires };
            showLocked(pending, result.panelOpened);
            void autofillRequest<boolean>({ type: 'locked-ready', token: pending.token })
              .then(accepted => { if (!accepted && locked === pending) clearLocked(false); })
              .catch(() => { if (locked === pending) clearLocked(false); });
          } else void autofillRequest({ type: 'locked-cancel', token: result.unlockToken }).catch(() => undefined);
          return;
        }
        if (current() && (manual || !flags.inlineDisabled) && visible(field)) showMenu(result.token, field, kind, manual, mark, original, originalStage);
        else void autofillRequest({ type: 'close', token: result.token }).catch(() => undefined);
      } catch (error) {
        if (!automatic && current()) note(error instanceof Error ? error.message : '无法打开填充菜单。');
      }
      finally { if (opening === request) opening = undefined; }
    };
    const icon = (target: Control) => {
      if (token || picker || locked || isPasskeyConditionalActive(target)) return;
      remove();
      if (flags.inlineDisabled || !visible(target) || !choiceFor(target)) return;
      host = document.createElement('div');
      host.setAttribute('data-vault-ui', '');
      position(host, target);
      const root = host.attachShadow({ mode: 'closed' });
      const button = document.createElement('button');
      button.type = 'button';
      button.title = '使用 Vault 填充';
      button.setAttribute('aria-label', '使用 Vault 填充');
      button.textContent = 'Vault';
      button.style.cssText = 'width:30px;height:28px;border:1px solid #879089;border-radius:5px;background:#fff;color:#1f2428;font:600 9px system-ui;cursor:pointer;padding:0';
      button.addEventListener('pointerdown', event => { if (event.isTrusted) event.preventDefault(); });
      button.addEventListener('click', event => {
        if (!event.isTrusted || !target.isConnected) return;
        event.stopPropagation();
        active = target;
        void begin();
      });
      root.append(button);
      document.documentElement.append(host);
    };
    const openFocused = () => {
      if (!active || !active.matches(':focus') || !document.hasFocus() || picker || token || writing || isPasskeyConditionalActive(active)) return;
      if (staged && active.form === staged.form.form) return;
      if (active === dismissed) icon(active);
      else void begin(undefined, true);
    };
    const dismissMenu = (restoreFocus = false) => {
      const field = menuField ?? (opening ? active : undefined);
      opening = undefined;
      if (field) dismissed = field;
      cancelMenu();
      if (restoreFocus && field?.isConnected && document.hasFocus()) field.focus({ preventScroll: true });
      if (field && field === active && field.isConnected) icon(field);
    };
    const fromEvent = (event: Event): Control | undefined => {
      const field = event.composedPath()[0];
      return field instanceof HTMLInputElement || field instanceof HTMLTextAreaElement || field instanceof HTMLSelectElement ? field : undefined;
    };
    const refreshFlags = async () => {
      const request = ++flagFetch;
      try {
        const current = await autofillRequest<SiteFlags>({ type: 'flags' });
        if (request === flagFetch) flags = current;
      }
      catch (error) {
        if (request !== flagFetch) return;
        flags = { inlineDisabled: true, saveDisabled: true, passkeyDisabled: true };
        console.warn('[Vault] 无法确认网站设置：', error instanceof Error ? error.message : '消息失败');
      }
    };
    const refreshPageSettings = () => Promise.all([getMarks(), refreshFlags()]).then(() => {
      if (!ctx.isInvalid) openFocused();
    });
    const pending = async () => {
      if (restoring || picker || flags.saveDisabled) return;
      restoring = true;
      try {
        const response = await autofillRequest<{ token: string } | null>({ type: 'pending' });
        if (response && !ctx.isInvalid && !picker && !flags.saveDisabled && token !== response.token) showMenu(response.token);
      } catch { /* A page without an unlocked vault has no save prompt. */ }
      finally { restoring = false; }
    };
    const capture = (form: HTMLFormElement | null) => {
      if (picker || flags.saveDisabled || Date.now() > pendingSubmit) return;
      pendingSubmit = 0;
      const fields = controls(form ?? document).filter(field => field.form === form && visible(field) && safeAction(field));
      const passwords = fields.filter(field => field instanceof HTMLInputElement && field.type === 'password' && field.value);
      const password = passwords.find(field => field.autocomplete.split(/\s+/).includes('new-password') ||
        /new|新密码/.test([field.id, field.name, field.getAttribute('placeholder')].join(' ').toLowerCase())) ?? passwords[0];
      if (!password || password.value.length > 4096) return;
      const username = fields.find(field => ['username', 'email'].includes(fieldKey(field) ?? ''))?.value ?? recentUsername;
      void autofillRequest<{ token: string } | null>({ type: 'capture', username, password: password.value })
        .then(response => { if (response && !ctx.isInvalid && !flags.saveDisabled && token !== response.token) showMenu(response.token); }).catch(() => undefined);
    };
    const focusedAttributes = new MutationObserver(records => {
      const field = active;
      if (ctx.isInvalid || opening || !field || !document.hasFocus() ||
          !field.matches(':focus') || !records.some(record => record.target === field)) return;
      if (token && menuOrigin && !validForm(menuOrigin)) dismissMenu();
      else openFocused();
    });
    ctx.addEventListener(document, 'focusin', event => {
      if (!event.isTrusted || picker || writing) return;
      const target = fromEvent(event);
      if (!target) return;
      if (active !== target) {
        dismissed = undefined;
        opening = undefined;
        if (token && menuKind) cancelMenu();
        else if (host && !token) remove();
        if (staged && target.form !== staged.form.form) clearStage();
      }
      active = target;
      focusedAttributes.disconnect();
      focusedAttributes.observe(target, { attributes: true,
        attributeFilter: ['type', 'readonly', 'disabled', 'autocomplete', 'name', 'id', 'aria-label', 'placeholder', 'maxlength', 'inputmode'] });
      openFocused();
    }, true);
    ctx.addEventListener(document, 'contextmenu', event => {
      if (event.isTrusted) active = fromEvent(event) ?? active;
    }, true);
    ctx.addEventListener(document, 'keydown', event => {
      const key = event as KeyboardEvent;
      if (!key.isTrusted || picker) return;
      if (key.code === 'KeyL' && key.altKey && key.shiftKey && !key.ctrlKey && !key.metaKey) {
        key.preventDefault(); void begin(true); return;
      }
      if (key.key === 'Escape') {
        if (token || opening) { key.preventDefault(); dismissMenu(); }
        clearLocked(true);
        clearStage();
        return;
      }
      if (token && menuKeyboard && fromEvent(event) === menuField && !key.altKey && !key.ctrlKey && !key.metaKey &&
          !key.isComposing && ['ArrowUp', 'ArrowDown', 'Enter'].includes(key.key)) {
        key.preventDefault();
        key.stopPropagation();
        void autofillRequest({ type: 'menu-key', token, key: key.key as MenuKey }).catch(() => undefined);
        return;
      }
      if (key.key === 'Enter') {
        const field = fromEvent(event);
        if (field && ['username', 'email'].includes(fieldKey(field) ?? '')) recentUsername = field.value;
        if (field?.form) { pendingSubmit = Date.now() + 1500; capture(field.form); }
      }
    }, true);
    ctx.addEventListener(document, 'click', event => {
      if (!event.isTrusted || picker) return;
      const element = event.composedPath()[0];
      if (!(element instanceof Element)) return;
      if ((token && element !== host && element !== menuField) || (opening && element !== opening.field)) dismissMenu();
      if (locked && element !== locked.notice && element !== locked.target) clearLocked(true);
      const button = element.closest('button,input[type=submit]');
      const form = button instanceof HTMLButtonElement || button instanceof HTMLInputElement ? button.form : null;
      if (form) recentUsername = controls(form).find(field => ['username', 'email'].includes(fieldKey(field) ?? '') && visible(field))?.value ?? recentUsername;
      if (button instanceof HTMLButtonElement && button.type === 'submit' || button instanceof HTMLInputElement && button.type === 'submit') {
        pendingSubmit = Date.now() + 1500;
        capture(button.form);
      }
      else if (button instanceof HTMLButtonElement && /log.?in|sign.?in|save|submit|登录|登陆|注册|保存|修改密码|确认/.test(button.textContent?.toLowerCase() ?? '')) {
        pendingSubmit = Date.now() + 1500; capture(form);
      }
    }, true);
    ctx.addEventListener(document, 'submit', event => {
      if (event.isTrusted && event.target instanceof HTMLFormElement) capture(event.target);
    }, true);
    ctx.addEventListener(window, 'beforeunload', () => { if (pendingSubmit) capture(active?.form ?? null); });
    ctx.addEventListener(window, 'pagehide', () => {
      if (menuKind || opening) dismissMenu();
      else remove();
      clearLocked(true); clearStage();
    });
    ctx.addEventListener(document, 'visibilitychange', () => {
      if (document.visibilityState !== 'visible') { if (menuKind || opening) dismissMenu(); clearStage(); }
    });
    ctx.addEventListener(document, 'input', event => {
      if (event.isTrusted && staged && Node.prototype.contains.call(staged.form.form, event.composedPath()[0] as Node)) clearStage();
      if (event.isTrusted && (token && menuKind || opening) && fromEvent(event) === active) dismissMenu();
    }, true);
    const observer = new MutationObserver(() => {
      if (active && !active.isConnected) {
        active = undefined;
        focusedAttributes.disconnect();
        if (menuKind || opening) dismissMenu();
      }
    });
    observer.observe(document.documentElement, { childList: true, subtree: true });
    ctx.onInvalidated(() => {
      observer.disconnect();
      focusedAttributes.disconnect();
      remove();
      closePicker();
      clearLocked(false);
      clearStage();
    });
    ctx.setInterval(() => {
      if (location.href !== lastUrl) {
        lastUrl = location.href; dismissed = undefined; opening = undefined;
        if (menuKind) cancelMenu(); else remove();
        closePicker(); clearLocked(true); setMarkPolicy();
        clearStage();
        void refreshPageSettings().then(pending);
      }
      if (locked && !locked.notice?.isConnected) clearLocked(true);
      if (active && host && !token) position(host, active);
      if (host && token) position(host, menuField, true);
    }, 350);
    // A tool-popup closes when the user returns to the page. Keep only its bounded,
    // active document selection alive across the service worker's idle interval.
    ctx.setInterval(() => {
      const current = picker;
      if (current) void autofillRequest({ type: 'mark-ready', token: current.token }).catch(() => {
        if (picker === current) { closePicker(); note('标记会话已结束，请从 Vault 重新打开。'); }
      });
      const continuation = locked;
      if (continuation) void autofillRequest<boolean>({ type: 'locked-ping', token: continuation.token })
        .then(live => { if (!live && locked === continuation) clearLocked(false); })
        .catch(() => { if (locked === continuation) clearLocked(false); });
    }, 15_000);
    const onMessage = (message: Record<string, unknown>, sender: { id?: string }, respond: (value: unknown) => void) => {
      if (sender.id !== browser.runtime.id || message?.target !== 'vault-fill') return;
      if (message.type === 'diagnose' && window === window.top) {
        void getMarks().then(() => {
          if (!markPolicy) { respond(null); return; }
          let fields: FillDiagnosisProbe['fields'] = 'none';
          let conflict: string | undefined;
          for (const field of controls()) {
            if (!visible(field) || !safeAction(field)) continue;
            const detected = fillKind(field);
            if (!detected || loginFillKind(detected)) {
              const reference = conflictOn(field);
              if (reference && (!conflict || field === active)) conflict = reference;
            }
            const choice = choiceFor(field);
            if (choice?.kind === 'login' && field instanceof HTMLInputElement && (field.type === 'password' || choice.mark)) fields = 'password';
            if (choice?.kind === 'username' && fields === 'none') fields = 'username';
          }
          // Inspect only the embedding elements, not the documents inside them.
          respond({ fields, conflict, embedded: hasVisibleEmbeddedPage(document) } satisfies FillDiagnosisProbe);
        }).catch(() => respond(null));
        return true;
      }
      if (message.type === 'settings-changed') { cancelMenu(); closePicker(); clearStage(); setMarkPolicy(); void refreshPageSettings(); return; }
      if (message.type === 'vault-locked') {
        remove(); opening = undefined; closePicker(); clearLocked(false); clearStage(); ++markFetch;
        setMarkPolicy(emptyLoginMarkPolicy());
        return;
      }
      if (message.type === 'mark-changed') {
        const previous = markPolicy;
        const url = location.href;
        void getMarks().then(current => {
          if (url !== location.href || current !== markPolicy) return;
          if (menuKind && !menuPolicyMatches()) {
            if (token) void autofillRequest({ type: 'close', token }).catch(() => undefined);
            remove();
          }
          if (previous === markPolicy) return;
          if (locked && loginFillKind(locked.kind)) clearLocked(true);
          clearStage();
          openFocused();
        });
        return;
      }
      if (message.type === 'locked-end') { if (locked?.token === message.token) clearLocked(false); return; }
      if (message.type === 'locked-probe' || message.type === 'locked-menu' || message.type === 'locked-fill') {
        const current = locked;
        if (!current || current.token !== message.token || current.kind !== message.kind || Date.now() >= current.expires) {
          respond({ ready: false, filled: false }); return;
        }
        if (message.type === 'locked-probe') {
          void Promise.all([getMarks(), refreshFlags()]).then(() => {
            const choice = choiceFor(current.target);
            const ready = locked === current && !!current.notice?.isConnected && Date.now() < current.expires && validForm(current, choice);
            respond({ ready, url: location.href, markId: choice?.mark && markKey(choice.mark),
              markSet: loginFillKind(current.kind) ? markPolicy?.stamp : undefined,
              fields: [] });
          }, () => respond({ ready: false }));
          return true;
        }
        const choice = choiceFor(current.target);
        if (!current.notice?.isConnected || !validForm(current, choice)) {
          clearLocked(false); respond({ ready: false, filled: false }); return;
        }
        clearLocked(false);
        if (message.type === 'locked-menu' && typeof message.menuToken === 'string') {
          showMenu(message.menuToken, current.target, current.kind, current.manual, choice?.mark, current);
          respond({ ready: true }); return;
        }
        if (message.type === 'locked-fill' && message.url === current.url) {
          const payload = message.payload as FillPayload;
          const valid = () => Date.now() < current.expires && validForm(current);
          const result = choice?.mark ? fillMarked(marks, choice.mark, current.target, current.kind, payload, valid)
            : { filled: fillControls(current.target, current.kind, payload, valid) };
          if (result.filled) note('已在原网页填充。');
          respond(result); return;
        }
        respond({ ready: false, filled: false }); return;
      }
      if (message.type === 'mark-ended') {
        if (openingMark === message.token || picker?.token === message.token) closePicker();
        return;
      }
      if (message.type === 'mark-open' && typeof message.token === 'string' && window === window.top && message.url === location.href) {
        const secret = message.token, url = location.href;
        closePicker();
        openingMark = secret;
        void autofillRequest({ type: 'mark-ready', token: secret }).then(() => {
          if (openingMark !== secret || ctx.isInvalid || location.href !== url) { respond({ ready: false }); return; }
          openingMark = undefined;
          if (token) void autofillRequest({ type: 'close', token }).catch(() => undefined);
          remove(); clearStage(); pendingSubmit = 0;
          picker = openMarkPicker(secret, async (draft: MarkDraft) => {
            await autofillRequest({ type: 'mark-save', token: secret, draft });
            if (location.href === url && !ctx.isInvalid) {
              if (picker?.token === secret) closePicker();
              await getMarks();
              note('已保存登录框标记。');
            }
          }, () => {
            closePicker();
            void autofillRequest({ type: 'mark-cancel', token: secret }).catch(() => undefined);
          });
          respond({ ready: true });
        }).catch(() => {
          if (openingMark === secret) closePicker();
          respond({ ready: false });
        });
        return true;
      }
      if (message.type === 'site-settings-changed') {
        void refreshFlags().then(() => {
          if (ctx.isInvalid) return;
          if (token) {
            if (menuKind ? !manualMenu && flags.inlineDisabled : flags.saveDisabled) remove();
          } else if (flags.inlineDisabled) remove();
          else openFocused();
        });
        return;
      }
      if (message.type === 'notice' && typeof message.text === 'string') { note(message.text); return; }
      if (message.type === 'open') {
        let focused = document.activeElement;
        while (focused?.shadowRoot?.activeElement) focused = focused.shadowRoot.activeElement;
        if (document.hasFocus() && (focused === active || message.reason === 'context-menu')) void begin(true);
        return;
      }
      if (message.type === 'stage-end' || message.type === 'stage-probe' || message.type === 'stage-fill') {
        const current = staged;
        const matched = current && current.token === message.token;
        if (message.type === 'stage-end') {
          if (matched) clearStage(true);
          return;
        }
        const target = matched && message.url === current.form.url && activeStage(current) && currentStagePassword(current);
        const field = target instanceof HTMLInputElement ? target : undefined;
        if (message.type === 'stage-probe') {
          if (matched && target === 'blocked') clearStage(true);
          respond({ ready: !!field, url: location.href });
          return;
        }
        let filled = false;
        writing = true;
        try {
          filled = !!field && typeof message.password === 'string' && setValue(field, message.password,
            () => activeStage(current!) && currentStagePassword(current!) === field);
        } finally { writing = false; }
        if (matched) clearStage(!filled);
        respond({ filled });
        return;
      }
      if (!token || message.token !== token) { respond({ ready: false, filled: false }); return; }
      if (message.type === 'menu-ready') {
        menuKeyboard = message.keyboard === true;
        menuExpanded = message.expanded === true;
        if (host) position(host, menuField, true);
        respond(null);
        return;
      }
      if (message.type === 'inline-refresh') {
        const original = menuOrigin, field = menuField, current = token;
        void Promise.all([getMarks(), refreshFlags()]).then(() => {
          if (token !== current || !original || !field || !host?.isConnected) { respond({ ready: false }); return; }
          host.style.setProperty('visibility', 'hidden', 'important');
          try {
            const choice = anchoredChoice(field);
            const ready = choice?.target === original.target && validForm(original, choice);
            if (!ready && conflictOn(field)) note('此表单的登录框标记待裁决。请打开 Vault 的填充诊断。', true);
            if (ready) {
              menuMark = choice.mark; menuMarkSet = markPolicy?.stamp;
              menuStage = formStage(original.target, original.kind, choice.mark);
            }
            respond({ ready, url: location.href, markId: menuMark && markKey(menuMark),
              markSet: loginFillKind(original.kind) ? markPolicy?.stamp : undefined, staged: ready && menuStage !== undefined });
          } finally { host.style.removeProperty('visibility'); }
        }).catch(() => respond({ ready: false }));
        return true;
      }
      if (message.type === 'probe') {
        host?.style.setProperty('visibility', 'hidden', 'important');
        try {
          const ready = !!host?.isConnected && !!menuTarget && visible(menuTarget) && safeAction(menuTarget) &&
            menuPolicyMatches() && (!menuOrigin || validForm(menuOrigin));
          const fields = ready && !menuMark ? controls(menuTarget!.form ?? menuTarget!.getRootNode() as Document | ShadowRoot)
            .filter(field => field.form === menuTarget!.form && !fieldKey(field) && visible(field) && safeAction(field))
            .flatMap(field => [field.name, field.id]).filter(name => !!name && name.length <= 256).slice(0, 64) : [];
          const canStage = ready && !!menuStage && originalAccountIsReady(menuStage);
          respond({ ready, url: location.href, fields, markId: menuMark && markKey(menuMark), staged: canStage }); return;
        } finally { host?.style.removeProperty('visibility'); }
      }
      if (message.type === 'stage-account') {
        host?.style.setProperty('visibility', 'hidden', 'important');
        const form = menuStage;
        const expires = message.expires, account = message.account;
        if (!form || !menuPolicyMatches() || (menuOrigin && !validForm(menuOrigin)) || !originalAccountIsReady(form) ||
            message.url !== form.url || typeof account !== 'string' || !account ||
            typeof expires !== 'number' || !Number.isFinite(expires) || expires <= Date.now() || expires > Date.now() + STAGED_LOGIN_MS) {
          host?.style.removeProperty('visibility');
          respond({ ready: false }); return;
        }
        let replied = false;
        const current: StagedFill = { token, form, account, expires, manual: manualMenu, markSet: menuMarkSet, finish(ready) {
          if (replied) return;
          replied = true;
          respond({ ready, url: location.href });
        } };
        clearStage(); remove();
        staged = current;
        const valid = () => activeStage(current) && originalAccountIsReady(form);
        writing = true;
        try {
          if (!valid() || !setValue(form.target, account, valid)) { clearStage(); return true; }
        } finally { writing = false; }
        const poll = () => {
          if (!activeStage(current)) { if (staged === current) clearStage(true); return; }
          const field = currentStagePassword(current);
          if (field === 'blocked') { clearStage(true); return; }
          if (field) {
            current.passwordField = field;
            clearInterval(current.poll);
            current.finish(true);
          }
        };
        current.observer = new MutationObserver(poll);
        current.observer.observe(form.form, { childList: true, subtree: true, attributes: true,
          attributeFilter: ['id', 'name', 'readonly', 'disabled', 'type', 'autocomplete', 'style', 'class', 'hidden', 'form',
            'action', 'method', 'target', 'enctype', 'formaction', 'formmethod', 'formtarget', 'formenctype'] });
        current.poll = setInterval(poll, 200);
        current.timer = setTimeout(() => {
          if (staged === current) { clearStage(); openFocused(); }
        }, expires - Date.now());
        poll();
        return true;
      }
      if (message.type === 'fill') {
        host?.style.setProperty('visibility', 'hidden', 'important');
        const original = menuOrigin;
        const valid = original ? () => validForm(original) : undefined;
        let result: { filled: boolean; passwordFilled?: boolean; needsRemark?: boolean };
        writing = true;
        try {
          result = { filled: false };
          if (host?.isConnected && message.url === location.href && message.kind === menuKind && menuTarget &&
              menuPolicyMatches() && (!valid || valid())) {
            const payload = message.payload as FillPayload;
            if (menuMark) result = fillMarked(marks, menuMark, menuTarget, menuKind!, payload, valid);
            else result.filled = fillControls(menuTarget, menuKind!, payload, valid, () => { result.passwordFilled = true; });
          }
        } finally { writing = false; remove(); }
        if ('needsRemark' in result && result.needsRemark) note('有标记的输入框已变化或不唯一，已跳过这些框。请重新标记。', true);
        respond(result);
      }
      if (message.type === 'close') {
        dismissMenu(true);
        respond(null);
      }
    };
    const offPasskeyConditional = onPasskeyConditionalActive(input => {
      if (token && menuField === input) cancelMenu();
      else if (opening?.field === input) opening = undefined;
      if (host && !token && active === input) remove();
    });
    browser.runtime.onMessage.addListener(onMessage);
    ctx.onInvalidated(() => { offPasskeyConditional(); clearStage(); browser.runtime.onMessage.removeListener(onMessage); });
    let focused = document.activeElement;
    while (focused?.shadowRoot?.activeElement) focused = focused.shadowRoot.activeElement;
    if (focused && (focused instanceof HTMLInputElement || focused instanceof HTMLTextAreaElement || focused instanceof HTMLSelectElement)) active = focused;
    void refreshPageSettings().then(pending);
  },
});
