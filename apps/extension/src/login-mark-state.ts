import { derive } from './bridge';
import { emptyLoginMarkPolicy, loginMarkContent, markKey, markScope, validLoginMark, validMarkDraft, type LoginMark, type LoginMarkPolicy,
  type LoginMarkRow, type LoginMarkState, type MarkChange, type PortableLoginMark } from './login-marks';
import type { ReplayOutput } from './sync/bootstrap';
import type { SessionState, VaultFiles } from './vault-storage';

type LocalChoice = { contentId: string; enabled: boolean };
export type LoginMarkChoices = Map<string, LocalChoice>;
export type Check = () => void;
const noMarks: LoginMarkState = { supported: false, rows: [], conflicts: [] };
const idPattern = /^[a-f0-9-]{36}$/;
const contentIdPattern = /^[a-f0-9]{64}$/;
const maxChoices = 1024; // MAX_LOGIN_MARK_ROWS in vault-core

async function digest(text: string) {
  const bytes = new TextEncoder().encode(text);
  try {
    const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
    return Array.from(hash, byte => byte.toString(16).padStart(2, '0')).join('');
  } finally { bytes.fill(0); }
}

export async function readLoginMarkState(session: SessionState, files: VaultFiles, check: Check): Promise<LoginMarkState> {
  const json = await derive<string>('sync:login-marks-read', [session.key, session.wrap, files.head, files.snap]);
  check();
  return JSON.parse(json) as LoginMarkState;
}

export function portableMark({ origin, route, form, fields }: PortableLoginMark): PortableLoginMark {
  return { origin, route, form, fields };
}

export async function loginMarkChoice(mark: PortableLoginMark, enabled: boolean): Promise<LocalChoice> {
  return { contentId: await digest(loginMarkContent(mark)), enabled };
}

export async function readLoginMarkChoices(session: SessionState, files: VaultFiles, check: Check): Promise<LoginMarkChoices> {
  if (!files.loginMarkChoices) return new Map();
  const json = await derive<string>('open-preferences', [session.key, session.wrap, files.loginMarkChoices]);
  check();
  const value: unknown = JSON.parse(json);
  if (!Array.isArray(value) || value.length !== 3 || value[0] !== 'login-mark-choices:1' ||
      value[1] !== files.vaultId || !Array.isArray(value[2]) || value[2].length > maxChoices) {
    throw new Error('无法读取本机登录框标记选项。');
  }
  const choices: LoginMarkChoices = new Map();
  for (const entry of value[2]) {
    if (!Array.isArray(entry) || entry.length !== 3 || typeof entry[0] !== 'string' || !idPattern.test(entry[0]) ||
        typeof entry[1] !== 'string' || !contentIdPattern.test(entry[1]) || typeof entry[2] !== 'boolean' || choices.has(entry[0])) {
      throw new Error('无法读取本机登录框标记选项。');
    }
    choices.set(entry[0], { contentId: entry[1], enabled: entry[2] });
  }
  return choices;
}

export async function sealLoginMarkChoices(session: SessionState, vaultId: string, choices: LoginMarkChoices, check: Check) {
  if (!choices.size) return undefined;
  if (choices.size > maxChoices) throw new Error('本机采用的登录框标记已达上限。');
  const json = JSON.stringify(['login-mark-choices:1', vaultId,
    Array.from(choices, ([id, { contentId, enabled }]) => [id, contentId, enabled])]);
  const bytes = await derive<number[]>('seal-preferences', [session.key, session.wrap, json]);
  check();
  return new Uint8Array(bytes);
}

export async function readOldLoginMarks(session: SessionState, files: VaultFiles, check: Check) {
  const { loginMarksSealed } = await browser.storage.local.get<{ loginMarksSealed?: { vaultId: string; bytes: number[] } }>('loginMarksSealed');
  if (loginMarksSealed?.vaultId !== files.vaultId) return null;
  const value: unknown = JSON.parse(await derive<string>('open-preferences',
    [session.key, session.wrap, new Uint8Array(loginMarksSealed.bytes)]));
  check();
  if (!Array.isArray(value) || value.length > 128 || !value.every(validLoginMark)) {
    throw new Error('无法读取旧版登录框标记。');
  }
  return { marks: value as LoginMark[], stamp: await digest(JSON.stringify(loginMarksSealed.bytes)) };
}

export function liveLoginMarks(state: LoginMarkState) {
  const disputed = new Set(state.conflicts.flatMap(group => group.ids));
  return state.rows.flatMap(row => {
    const mark = row.versions.length === 1 && row.versions[0];
    return mark && !disputed.has(row.id) ? [{ row, mark }] : [];
  });
}

export async function pruneLoginMarkChoices(state: LoginMarkState, choices: LoginMarkChoices) {
  const live = new Map(liveLoginMarks(state).map(({ row, mark }) => [row.id, mark]));
  const existing = new Set(state.rows.filter(row => row.versions.some(mark => mark !== null)).map(row => row.id));
  let changed = false;
  for (const [id, choice] of choices) {
    // A local pause follows the mark ID through remote edits and disputes.
    if (!choice.enabled && existing.has(id)) continue;
    const mark = live.get(id);
    if (mark && (await loginMarkChoice(mark, choice.enabled)).contentId === choice.contentId) continue;
    choices.delete(id);
    changed = true;
  }
  return changed;
}

export async function acceptSyncedLoginMarks(session: SessionState, files: VaultFiles, state: LoginMarkState, check: Check,
  { before = noMarks, authenticated, merged = false }: {
    before?: LoginMarkState; authenticated?: LoginMarkState; merged?: boolean;
  } = {}) {
  const choices = await readLoginMarkChoices(session, files, check);
  const previous = new Map(liveLoginMarks(before).map(({ row, mark }) => [row.id, mark]));
  const trusted = authenticated && new Map(liveLoginMarks(authenticated).map(({ row, mark }) => [row.id, loginMarkContent(mark)]));
  const pending = merged ? new Set([...previous.keys()].filter(id => !choices.has(id))) : undefined;
  let changed = await pruneLoginMarkChoices(state, choices);
  for (const { row, mark } of liveLoginMarks(state)) {
    const content = loginMarkContent(mark);
    if (trusted && trusted.get(row.id) !== content) continue;
    const old = previous.get(row.id);
    // A merged rule may retain unadopted fields from this device's restore.
    if (choices.has(row.id) || pending?.has(row.id) || old && loginMarkContent(old) === content) continue;
    choices.set(row.id, await loginMarkChoice(mark, true));
    changed = true;
  }
  return changed ? sealLoginMarkChoices(session, files.vaultId, choices, check) : files.loginMarkChoices;
}

export async function scopeLoginMarks(state: LoginMarkState, choices: LoginMarkChoices, url: URL, includeManagement = false) {
  const policy = emptyLoginMarkPolicy();
  const marks: LoginMark[] = [];
  if (!state.rows.length) return { marks, policy };
  const scope = await markScope(url);
  if (!scope) return { marks, policy };
  const matches = (mark: PortableLoginMark | null): mark is PortableLoginMark =>
    !!mark && mark.origin === scope.origin && mark.route === scope.route;
  const rows = new Map(state.rows.map(row => [row.id, row]));
  for (const { ids } of state.conflicts) {
    for (const id of ids) {
      for (const mark of rows.get(id)?.versions ?? []) {
        if (matches(mark)) policy.blocked.push({ conflict: ids[0]!, form: mark.form, fields: mark.fields });
      }
    }
  }
  const versions: unknown[] = [];
  for (const { row, mark } of liveLoginMarks(state)) {
    if (!matches(mark)) continue;
    const contentId = await digest(loginMarkContent(mark));
    const choice = choices.get(row.id);
    const enabled = choice?.enabled === true && choice.contentId === contentId;
    const pending = !enabled && choice?.enabled !== false;
    const view: LoginMark = { ...mark, id: row.id, revision: row.revision, version: 1, enabled,
      ...(pending && { pending: true }), contentId };
    versions.push([row.id, row.revision, contentId, view.enabled, view.pending ?? false]);
    if (view.enabled) policy.enabled.push(view);
    if (includeManagement) marks.push(view);
  }
  const conflicts = state.conflicts.filter(group => policy.blocked.some(blocked => blocked.conflict === group.ids[0]));
  if (versions.length || conflicts.length) policy.stamp = await digest(JSON.stringify([versions, conflicts.map(group => group.token)]));
  return { marks, policy };
}

// Credential-only edits generally leave the mark JSON unchanged. Reuse the authenticated view within the unlocked session.
export class LoginMarkView {
  private cached?: { json: string; state: LoginMarkState; sealed?: Uint8Array; choices: LoginMarkChoices };

  clear() { this.cached = undefined; }

  async read(session: SessionState, files: VaultFiles, json: string, check: Check) {
    const cached = this.cached;
    if (cached && cached.json === json && cached.sealed === files.loginMarkChoices) return cached;
    const state = json === 'null' ? noMarks : await readLoginMarkState(session, files, check);
    const choices = await readLoginMarkChoices(session, files, check);
    check();
    return this.cached = { json, state, sealed: files.loginMarkChoices, choices };
  }
}

export type LoginMarkEdit =
  | { op: 'migrate'; rows: { id: string; revision: number; mark: PortableLoginMark }[] }
  | { op: 'delete'; id: string; expected: LoginMarkRow }
  | { op: 'upsert'; id: string; expected: LoginMarkRow | null; mark: PortableLoginMark }
  | { op: 'resolve'; token: string; keep: { id: string; index: number } | null };

type ActiveMarks = { session: SessionState; files: VaultFiles; snapshot: () => string };
type Commit = (files: VaultFiles, check: Check, conflicts?: number) => Promise<void>;

export class LoginMarks {
  private readonly view = new LoginMarkView();
  private migrationChecked?: string;

  constructor(private readonly active: () => ActiveMarks, private readonly commit: Commit) {}

  clear() { this.view.clear(); }

  /** Build an authenticated migration in memory so previews never alter disk or queue a publication. */
  async previewMigration(check: Check): Promise<{ files: VaultFiles; stamp?: string; conflicts?: number }> {
    const { session, files } = this.active();
    if (files.loginMarksMigrated || this.migrationChecked === files.vaultId) return { files };
    const old = await readOldLoginMarks(session, files, check);
    if (!old?.marks.length) { this.migrationChecked = files.vaultId; return { files }; }
    const choices = await readLoginMarkChoices(session, files, check);
    const rows = [];
    for (const entry of old.marks) {
      const mark = portableMark(entry);
      if (!choices.has(entry.id)) choices.set(entry.id, await loginMarkChoice(mark, entry.enabled));
      rows.push({ id: entry.id, revision: entry.revision, mark });
    }
    const output = await derive<ReplayOutput | null>('sync:login-marks-change',
      [session.key, session.wrap, files.head, files.snap, JSON.stringify({ op: 'migrate', rows }), files.updatedAtMs]);
    check();
    const next: VaultFiles = { ...files, loginMarksMigrated: true,
      ...(output && { head: new Uint8Array(output.head), snap: new Uint8Array(output.snap), ...recordLoginMarkChange(files) }) };
    if (output) next.everHadRecords = files.everHadRecords ?? (output.count > 0 || next.loginMarkLastChangeCount! > 1);
    const state = await readLoginMarkState(session, next, check);
    await pruneLoginMarkChoices(state, choices);
    next.loginMarkChoices = await sealLoginMarkChoices(session, files.vaultId, choices, check);
    return { files: next, stamp: old.stamp, conflicts: output ? state.conflicts.length : undefined };
  }

  async dropMigratedBlob() {
    await browser.storage.local.remove('loginMarksSealed').catch(() => undefined);
  }

  async migrate(check: Check) {
    const { files, stamp, conflicts } = await this.previewMigration(check);
    if (stamp === undefined) return;
    await this.commit(files, check, conflicts);
    await this.dropMigratedBlob();
    check();
  }

  private async read(check: Check) {
    await this.migrate(check);
    const { session, files, snapshot } = this.active();
    return this.view.read(session, files, snapshot(), check);
  }

  async page(url: URL, check: Check, management = false) {
    const { state, choices } = await this.read(check);
    const view = await scopeLoginMarks(state, choices, url, management);
    check();
    return view;
  }

  async review(check: Check) {
    const { state } = await this.read(check);
    const ids = new Set(state.conflicts.flatMap(conflict => conflict.ids));
    return { conflicts: state.conflicts, rows: state.rows.filter(row => ids.has(row.id)) };
  }

  async edit(url: URL, change: MarkChange, check: Check, confirmSource: () => Promise<void>) {
    const scope = await markScope(url);
    if (!scope) throw new Error('此页面的地址不适合保存长期标记。');
    const { state, choices: previous } = await this.read(check);
    const { marks } = await scopeLoginMarks(state, previous, url, true);
    const current = marks.find(mark => markKey(mark) === change.key);
    if (!current && (change.key !== undefined || change.action !== 'replace')) {
      throw new Error('此标记已经变化，请重新打开网站设置。');
    }
    const row = current && state.rows.find(row => row.id === current.id);
    const choices = new Map(previous);
    if (change.action === 'enable' && typeof change.enabled === 'boolean' && current) {
      choices.set(current.id, await loginMarkChoice(current, change.enabled));
      const { files, session } = this.active();
      const loginMarkChoices = await sealLoginMarkChoices(session, files.vaultId, choices, check);
      await confirmSource();
      check();
      await this.commit({ ...files, loginMarkChoices }, check);
    } else if (change.action === 'delete' && row) {
      choices.delete(row.id);
      await this.apply({ op: 'delete', id: row.id, expected: row }, choices, check, { confirmSource });
    } else if (change.action === 'replace' && validMarkDraft(change.draft)) {
      const id = row?.id ?? crypto.randomUUID();
      const mark = { ...change.draft, ...scope };
      choices.set(id, await loginMarkChoice(mark, true));
      await this.apply({ op: 'upsert', id, expected: row ?? null, mark }, choices, check, { confirmSource });
    } else throw new Error('无效的标记操作。');
    return (await this.page(url, check, true)).marks;
  }

  async resolve(token: string, keep: { id: string; index: number } | null, adopt: boolean, check: Check) {
    const { state, choices: previous } = await this.read(check);
    const group = state.conflicts.find(conflict => conflict.token === token);
    if (!group) throw new Error('待裁决的登录框标记已变化，请重新预览。');
    let mark: PortableLoginMark | null | undefined;
    if (keep !== null) {
      if (!keep || !group.ids.includes(keep.id) || !Number.isInteger(keep.index)) throw new Error('请选择一版登录框标记。');
      mark = state.rows.find(row => row.id === keep.id)?.versions[keep.index];
      if (!mark) throw new Error('请选择一版登录框标记，或保留删除。');
    }
    const choices = new Map(previous);
    group.ids.forEach(id => {
      if (choices.get(id)?.enabled !== false) choices.delete(id);
    });
    if (adopt && keep && mark) choices.set(keep.id, await loginMarkChoice(mark, true));
    await this.apply({ op: 'resolve', token: group.token, keep }, choices, check);
  }

  async keepAdoption(files: VaultFiles, state: LoginMarkState, check: Check) {
    if (!files.loginMarkChoices) return undefined;
    const { session } = this.active();
    const choices = await readLoginMarkChoices(session, files, check);
    return await pruneLoginMarkChoices(state, choices) ?
      sealLoginMarkChoices(session, files.vaultId, choices, check) : files.loginMarkChoices;
  }

  private async apply(edit: LoginMarkEdit, choices: LoginMarkChoices, check: Check, { confirmSource }: {
    confirmSource?: () => Promise<void>;
  } = {}) {
    const { session, files } = this.active();
    const { key, wrap } = session;
    const now = Date.now();
    const output = await derive<ReplayOutput | null>('sync:login-marks-change',
      [key, wrap, files.head, files.snap, JSON.stringify(edit), now]);
    check();
    if (!output) return;
    const hasPriorItems = (files.backedUpChangeCount ?? 0) + files.changesSinceBackup > 0;
    const next: VaultFiles = { ...files, head: new Uint8Array(output.head), snap: new Uint8Array(output.snap),
      updatedAtMs: now, everHadRecords: files.everHadRecords ?? (output.count > 0 || hasPriorItems),
      ...recordLoginMarkChange(files) };
    const state = await readLoginMarkState(session, next, check);
    await pruneLoginMarkChoices(state, choices);
    next.loginMarkChoices = await sealLoginMarkChoices(session, next.vaultId, choices, check);
    await confirmSource?.();
    check();
    await this.commit(next, check, state.conflicts.length);
  }
}

export function recordLoginMarkChange(files: VaultFiles, otherChanges = 0) {
  const changesSinceBackup = files.changesSinceBackup + otherChanges + 1;
  return { changesSinceBackup, loginMarkLastChangeCount: (files.backedUpChangeCount ?? 0) + changesSinceBackup };
}
