import { fieldKey, formValue, isCurrentPassword, safeAction, visible, type Control } from './autofill-dom';
import { markForTarget, matchesMarkedField, stagedPasswordMark } from './login-mark-dom';
import type { FieldMark, LoginMark } from './login-marks';

type StagedMarkPolicy = { username: LoginMark; marks: LoginMark[] };
type StagedMarks = StagedMarkPolicy & { usernameField: FieldMark; password: LoginMark };

export interface StagedForm {
  form: HTMLFormElement;
  root: Document | ShadowRoot;
  target: HTMLInputElement;
  submission: string;
  url: string;
  marked?: StagedMarks;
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

function submission(form: HTMLFormElement, root: Document | ShadowRoot) {
  const attr = (name: string) => Element.prototype.getAttribute.call(form, name);
  const target = attr('target') ?? document.querySelector('base[target]')?.getAttribute('target');
  if (target && target.toLowerCase() !== '_self') return;
  const overrides = root.querySelectorAll<HTMLButtonElement | HTMLInputElement>(
    'button[formaction],button[formmethod],button[formtarget],button[formenctype],' +
    'input[formaction],input[formmethod],input[formtarget],input[formenctype]');
  for (const submitter of overrides) {
    if (submitter.form === form && ['submit', 'image'].includes(submitter.type)) return;
  }
  return JSON.stringify([form.id, attr('name'), formValue(form, 'action'), formValue(form, 'method'), target, attr('enctype')]);
}

export function stagedForm(target: Control, policy?: StagedMarkPolicy): StagedForm | undefined {
  if (!(target instanceof HTMLInputElement) || !target.form || !visible(target) || !safeAction(target)) return;
  const { form } = target;
  const root = Node.prototype.getRootNode.call(form);
  if (!(root instanceof Document || root instanceof ShadowRoot) || !Node.prototype.contains.call(form, target)) return;
  const submit = submission(form, root);
  if (!submit) return;
  let marked: StagedMarks | undefined;
  if (policy) {
    const usernameField = policy.username.fields.username;
    const password = stagedPasswordMark(policy.marks, policy.username, target);
    if (!usernameField || !password) return;
    marked = { ...policy, usernameField, password };
  }
  const stage = { form, root, target, url: location.href, submission: submit, marked };
  if (originalAccountIsReady(stage)) return stage;
}

export function sameStagedForm(original: StagedForm) {
  const { form } = original;
  return location.href === original.url && form.isConnected === true && Node.prototype.getRootNode.call(form) === original.root &&
    submission(form, original.root) === original.submission;
}

function otherAccount(fields: HTMLInputElement[], original: StagedForm) {
  const { target, marked } = original;
  return fields.some(field => field !== target && (marked && matchesMarkedField(field, marked.usernameField) ||
    editable(field) && isAccount(field)));
}

export function originalAccountIsReady(original: StagedForm) {
  const { form, marked, target } = original;
  if (!sameStagedForm(original) || target.form !== form || !editable(target) || !safeAction(target)) return false;
  const fields = inputs(form);
  if (!fields?.includes(target) || fields.some(field => editable(field) && passwordCandidate(field)) ||
      otherAccount(fields, original)) return false;
  return marked ? stagedPasswordMark(marked.marks, marked.username, target) === marked.password : isAccount(target);
}

export function stagedPassword(original: StagedForm, account: string): HTMLInputElement | 'blocked' | undefined {
  const { form, marked, target } = original;
  if (!sameStagedForm(original)) return 'blocked';
  const fields = inputs(form);
  if (!fields || otherAccount(fields, original)) return 'blocked';
  if (target.isConnected && (!fields.includes(target) || target.value !== account ||
      (marked ? !matchesMarkedField(target, marked.usernameField) : !isAccount(target)))) return 'blocked';
  const passwords = fields.filter(field => editable(field) && passwordCandidate(field));
  if (!passwords.length) return;
  if (passwords.length !== 1) return 'blocked';
  const [field] = passwords;
  if (!field || field === target || field.value || !safeAction(field)) return 'blocked';
  if (marked) {
    const match = markForTarget(marked.marks, field);
    if (match?.kind === 'login' && match.mark === marked.password) return field;
  } else if (isCurrentPassword(field)) return field;
  return 'blocked';
}
