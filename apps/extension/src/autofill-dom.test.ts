import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { fillControls, setValue, type Control } from './autofill-dom';

const page = 'https://login.example.test/signin';

class FixtureForm {
  id = '';
  name = '';
  actionValue = page;
  methodValue = 'post';
  get action() { return this.actionValue; }
  get method() { return this.methodValue; }
  getAttribute(name: string) { return name === 'name' && this.name ? this.name : null; }
}

class FixtureInput extends EventTarget {
  form = new FixtureForm();
  type = 'password';
  autocomplete = 'current-password';
  name = 'password';
  id = 'password';
  disabled = false;
  readOnly = false;
  isConnected = true;
  focused = false;
  private text = '';
  get value() { return this.text; }
  set value(value: string) { this.text = value; }
  private root: object = { elementFromPoint: () => this };
  getRootNode() { return this.root; }
  setRoot(root: object) { this.root = root; }
  getBoundingClientRect() { return { left: 0, top: 0, right: 200, bottom: 24, width: 200, height: 24 }; }
  checkVisibility() { return true; }
  getAttribute(name: string) { return name === 'name' && this.name ? this.name : null; }
  matches(selector: string) { return selector === ':disabled' ? this.disabled : selector === ':focus' && this.focused; }
  closest() { return null; }
  focus = vi.fn();
  blur = vi.fn();
}

beforeEach(() => {
  vi.stubGlobal('HTMLFormElement', FixtureForm);
  vi.stubGlobal('HTMLInputElement', FixtureInput);
  vi.stubGlobal('InputEvent', Event);
  vi.stubGlobal('innerWidth', 800);
  vi.stubGlobal('innerHeight', 600);
  vi.stubGlobal('location', new URL(page));
});

afterEach(() => { vi.unstubAllGlobals(); });

it.each([
  { reason: 'readonly', change: (field: FixtureInput) => { field.readOnly = true; } },
  { reason: 'disabled', change: (field: FixtureInput) => { field.disabled = true; } },
  { reason: 'detached', change: (field: FixtureInput) => { field.isConnected = false; } },
  { reason: 'different type', change: (field: FixtureInput) => { field.type = 'text'; } },
  { reason: 'different form', change: (field: FixtureInput) => { field.form = new FixtureForm(); } },
  { reason: 'different submit location', change: (field: FixtureInput) => { field.form.actionValue = 'https://login.example.test/other'; } },
])('does not write or dispatch input when focus leaves the field $reason', ({ change }) => {
  const field = new FixtureInput();
  field.focus.mockImplementationOnce(() => { change(field); });
  const input = vi.fn();
  field.addEventListener('input', input);
  expect(setValue(field as unknown as Control, 'fixture-value')).toBe(false);
  expect(field.value).toBe('');
  expect(input).not.toHaveBeenCalled();
});

it('uses the native form submission metadata when a control has the same name', () => {
  const field = new FixtureInput();
  Object.defineProperty(field.form, 'action', { value: new FixtureInput() });
  Object.defineProperty(field.form, 'method', { value: new FixtureInput() });
  expect(setValue(field as unknown as Control, 'first-test-value')).toBe(true);

  field.focus.mockImplementationOnce(() => { field.form.methodValue = 'get'; });
  expect(setValue(field as unknown as Control, 'second-test-value')).toBe(false);
  expect(field.value).toBe('first-test-value');
});

it('does not fill a password moved to another form after writing the username', () => {
  const username = new FixtureInput(), password = new FixtureInput();
  username.type = 'text';
  username.autocomplete = 'username';
  const form = Object.assign(new FixtureForm(), { querySelectorAll: () => [username, password] });
  username.form = password.form = form;
  username.addEventListener('input', () => { password.form = new FixtureForm(); });
  fillControls(password as unknown as Control, 'login', { values: { username: 'test-account', password: 'test-password' } });
  expect(username.value).toBe('test-account');
  expect(password.value).toBe('');
});

async function focusedPage(blocked: unknown[] = [], enabled: unknown[] = [], forms: FixtureForm[] = []) {
  const overlays = new Set<Overlay>();
  class Overlay extends EventTarget {
    style = { cssText: '' };
    remove() { overlays.delete(this); }
    attachShadow() { return { append() {} }; }
    setAttribute() {}
  }
  const watch = new Set<Observer>();
  class Observer {
    constructor(private callback: (records: { target: FixtureInput }[]) => void) {}
    target?: object;
    options?: MutationObserverInit;
    observe(target: object, options: MutationObserverInit) { this.target = target; this.options = options; watch.add(this); }
    disconnect() { watch.delete(this); }
    attributeChanged(field: FixtureInput, attributeName: string) {
      if (this.target === field && this.options?.attributes &&
          (!this.options.attributeFilter || this.options.attributeFilter.includes(attributeName))) {
        this.callback([{ target: field }]);
      }
    }
  }
  const sendMessage = vi.fn(async ({ type }: { type: string }) => ({ ok: true, value: type === 'flags'
    ? { inlineDisabled: false, passkeyDisabled: false, saveDisabled: false }
    : type === 'mark-policy' ? { enabled, blocked, stamp: blocked.length || enabled.length ? 'fixture-stamp' : undefined }
      : type === 'mark-get' ? [] : null }));
  const events = new Map<string, (event: unknown) => void>();
  let activeField: FixtureInput | undefined;
  const document = { forms, hasFocus: () => true, elementFromPoint: () => activeField, createElement: () => new Overlay(),
    documentElement: { append: (value: Overlay) => { overlays.add(value); } } };
  for (const form of forms) {
    const fields = (form as FixtureForm & { elements: FixtureInput[] }).elements;
    Object.assign(form, { ownerDocument: document });
    for (const field of fields) field.setRoot(document);
  }
  const window: { top?: object } = {};
  window.top = window;
  vi.stubGlobal('document', document);
  vi.stubGlobal('window', window);
  vi.stubGlobal('MutationObserver', Observer);
  vi.stubGlobal('browser', { runtime: { id: 'fixture-extension', sendMessage, onMessage: { addListener() {} } } });
  vi.stubGlobal('defineContentScript', (script: unknown) => script);
  const { default: script } = await import('../entrypoints/autofill.content');
  const context = {
    isInvalid: false,
    addEventListener(_: unknown, name: string, callback: (event: unknown) => void) { events.set(name, callback); },
    onInvalidated() {},
    setInterval() {},
  };
  void (script as unknown as { main(ctx: typeof context): void }).main(context);
  await new Promise<void>(resolve => setImmediate(resolve));
  return {
    overlays,
    sendMessage,
    focus(field: FixtureInput) {
      if (activeField) activeField.focused = false;
      activeField = field;
      field.focused = true;
      events.get('focusin')!({ isTrusted: true, composedPath: () => [field] });
    },
    changed(field: FixtureInput, attribute: string) {
      for (const observer of [...watch]) observer.attributeChanged(field, attribute);
    },
  };
}

it('withholds ordinary login recognition on the disputed form and keeps it on a distinct form', async () => {
  const password = new FixtureInput();
  password.form.id = 'disputed-login';
  const fixture = await focusedPage([{
    conflict: 'fixture-conflict',
    form: { id: 'disputed-login' },
    fields: { password: { id: 'previous-password', type: 'password' } },
  }]);
  fixture.focus(password);
  expect(fixture.overlays.size).toBe(0);

  const unrelated = new FixtureInput();
  unrelated.form.id = 'another-login';
  fixture.focus(unrelated);
  expect(fixture.overlays.size).toBe(1);
});

it('does not fall back to ordinary recognition after a marked form changes its name', async () => {
  const password = new FixtureInput();
  password.form.id = 'known-login';
  password.form.name = 'redesigned';
  const fixture = await focusedPage([], [{
    form: { id: 'known-login', name: 'old-name' },
    fields: { password: { id: 'password', name: 'password', type: 'password' } },
  }]);
  fixture.focus(password);
  expect(fixture.overlays.size).toBe(0);
});

it('keeps a separate form with the same name usable when the other form has a complete matching locator', async () => {
  const disputed = new FixtureInput();
  disputed.form.id = 'first-login';
  disputed.form.name = 'reused-form-name';
  Object.assign(disputed.form, { elements: [disputed] });
  const other = new FixtureInput();
  other.id = 'other-password';
  other.form.id = 'other-login';
  other.form.name = disputed.form.name;
  Object.assign(other.form, { elements: [other] });
  const fixture = await focusedPage([{
    conflict: 'fixture-conflict',
    form: { id: disputed.form.id, name: disputed.form.name },
    fields: { password: { id: disputed.id, name: disputed.name, type: 'password' } },
  }], [], [disputed.form, other.form]);
  fixture.focus(disputed);
  expect(fixture.overlays.size).toBe(0);
  fixture.focus(other);
  expect(fixture.overlays.size).toBe(1);
});

it.each([
  { attribute: 'readonly', prepare: (field: FixtureInput) => { field.readOnly = true; }, allow: (field: FixtureInput) => { field.readOnly = false; } },
  { attribute: 'disabled', prepare: (field: FixtureInput) => { field.disabled = true; }, allow: (field: FixtureInput) => { field.disabled = false; } },
  { attribute: 'type', prepare: (field: FixtureInput) => { field.type = 'text'; field.autocomplete = ''; },
    allow: (field: FixtureInput) => { field.type = 'password'; } },
])('restores a focused field’s fill entry on a $attribute change without opening an account menu', async ({ attribute, prepare, allow }) => {
  const browser = await focusedPage();
  const field = new FixtureInput();
  prepare(field);
  browser.focus(field);
  expect(browser.overlays.size).toBe(0);
  browser.sendMessage.mockClear();
  allow(field);
  browser.changed(field, attribute);
  expect(browser.overlays.size).toBe(1);
  expect(browser.sendMessage).not.toHaveBeenCalled();
});

it('does not open a fill entry on an unfocused field or a field removed from the page', async () => {
  const browser = await focusedPage();
  const field = new FixtureInput();
  field.readOnly = true;
  browser.focus(field);
  field.focused = false;
  field.readOnly = false;
  browser.changed(field, 'readonly');
  field.focused = true;
  field.isConnected = false;
  browser.changed(field, 'type');
  expect(browser.overlays.size).toBe(0);
});
