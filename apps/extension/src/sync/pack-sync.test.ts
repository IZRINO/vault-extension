import { expect, it, vi } from 'vitest';
import type { RemoteAnchor, SessionState, VaultFiles } from '../vault-storage';
import { sealPackContent } from './pack-content';
import { combinePacks, loadPackContent, runWholeSync, type PackView } from './pack-sync';
import { PackIntegrityError, preparePackVersion, type PackListing, type PackVersion } from './pack-transport';

const bytes = new Uint8Array([1]);
const encode = (value: Record<string, string>) => new TextEncoder().encode(JSON.stringify(value));
const decode = (value: Uint8Array) => JSON.parse(new TextDecoder().decode(value)) as Record<string, string>;
const vaultId = '12121212-1212-4121-8121-121212121212';
const session: SessionState = { key: bytes, wrap: bytes, unlockedAtMs: 0, lastActivityMs: 0 };
const material = new Uint8Array(32).fill(7);
const { guard } = vi.hoisted(() => ({ guard: vi.fn(() => ({ before: 1, after: 1, removed: 0, stamp: '', blocked: false })) }));
const counts = (snapshot: Record<string, string>) => ({
  count: 1, conflictCount: 0, draftCount: 0,
  loginMarksSupported: snapshot.marks !== undefined, loginMarkConflicts: snapshot.marks === 'conflicted' ? 1 : 0,
});

vi.mock('../bridge', () => ({ derive: async (operation: string, args: Uint8Array[]) => {
  if (operation === 'open-preferences') return '{"sites":{},"equivalentDomains":[]}';
  if (operation === 'sync:authenticate-head') return { vaultId, keyEpoch: 1 };
  if (operation === 'sync:pack-inspect') return counts(decode(args[3]!));
  if (operation === 'sync:write-guard') return guard();
  if (operation !== 'sync:pack-merge') throw new Error(`Unexpected operation ${operation}`);
  const [base, local, remote] = [decode(args[3]!), decode(args[5]!), decode(args[7]!)];
  const result: Record<string, string> = {};
  for (const field of new Set([...Object.keys(base), ...Object.keys(local), ...Object.keys(remote)])) {
    if (local[field] !== base[field] && remote[field] !== base[field] && local[field] !== remote[field])
      throw new Error(`Unexpected fixture conflict for ${field}`);
    const value = local[field] === base[field] ? remote[field] : local[field];
    if (value !== undefined) result[field] = value;
  }
  return { head: Array.from(bytes), snap: Array.from(encode(result)), conflicts: [], ...counts(result) };
} }));

it('keeps an edit back to an old value after two devices independently merge the same branches', async () => {
  const version = (id: string, ...parents: PackVersion[]): PackVersion => ({
    id, vaultId: 'fixture', parents: parents.map(value => value.id), bytes: 1, createdAt: 1, keyEpoch: 1, sha256: '',
  });
  const root = version('root'), title = version('a', root), notes = version('b', root);
  const first = version('merge1', title, notes), second = version('merge2', title, notes);
  const view = (title: string, notes: string): PackView => ({
    head: bytes, snap: encode({ title, notes }), rules: bytes, conflicts: new Uint8Array(),
    count: 1, conflictCount: 0, draftCount: 0,
  });
  const content = new Map([
    [root.id, view('before', 'old')], [title.id, view('after', 'old')], [notes.id, view('before', 'new')],
    [first.id, view('after', 'new')], [second.id, view('after', 'new')],
  ]);
  const listing = { root, versions: [root, title, notes, first, second], tips: [first, second], offsetSeconds: null };
  const result = await combinePacks(listing, view('after', 'old'), first.id, listing.tips,
    async version => content.get(version.id)!, session, () => {});
  expect(decode(result.snap)).toEqual({ title: 'after', notes: 'old' });
});

async function prepared(letter: string, values: Record<string, string>, parents: PackVersion[], declaresMarks = false) {
  const identity = { id: letter.repeat(32), vaultId };
  const ciphertext = await sealPackContent(material, identity,
    { head: bytes, snap: encode(values), conflicts: new Uint8Array(), rules: bytes });
  const version = await preparePackVersion({ ...identity, parents: parents.map(parent => parent.id), head: parents.length ? undefined : bytes,
    keyEpoch: 1, createdAt: 1, requiredCapability: declaresMarks ? 'login-marks-v1' : undefined }, ciphertext);
  return { version, ciphertext };
}

async function pendingFixture({ alreadyPublished = false, active = true, queueContainsMarks = false, writable = true } = {}) {
  const start = { title: 'before', notes: 'old' };
  const root = await prepared('a', start, []);
  const parent = await prepared('b', { ...start, notes: 'new' }, [root.version]);
  const remote = await prepared('c', { ...start, marks: 'conflicted' }, [root.version], true);
  const outbox = await prepared('d', { title: 'staged', notes: 'new', ...(queueContainsMarks && { marks: 'undisclosed' }) }, [parent.version]);
  const stagedIds = [root.version, parent.version];
  const edits = { title: 'edited after staging', notes: 'old' };
  const files: VaultFiles = { vaultId, keyEpoch: 1, head: bytes, snap: encode(edits), packRules: bytes,
    updatedAtMs: 1, changesSinceBackup: 2, everHadRecords: true };
  const anchor: RemoteAnchor = { vaultId, endpoint: 'test', head: bytes, snap: new Uint8Array(), objects: [],
    appliedHead: bytes, appliedSnap: encode(start), hasRecords: true,
    pack: { base: root.version.id, known: stagedIds, dirty: true, siteRules: 'applied', baseRules: bytes,
      baseConflicts: new Uint8Array(), outbox } };
  const visible = [root, parent, ...(active ? [remote] : []), ...(alreadyPublished ? [outbox] : [])];
  const transport = {
    list: vi.fn(async () => {
      const versions = visible.map(row => row.version);
      const parents = new Set(versions.flatMap(row => row.parents));
      return { root: root.version, versions, tips: versions.filter(row => !parents.has(row.id)), offsetSeconds: null } satisfies PackListing;
    }),
    download: vi.fn(async (candidate: PackVersion) => visible.find(({ version }) => version.id === candidate.id)!.ciphertext),
    publish: vi.fn(async (_material: Uint8Array, version: PackVersion, ciphertext: Uint8Array<ArrayBuffer>) => {
      visible.push({ version, ciphertext });
      return version;
    }),
  };
  const commit = vi.fn(async (_anchor: RemoteAnchor, _files: VaultFiles) => {});
  const authorize = vi.fn(async (_stamp: string) => false);
  return { parent, remote, outbox, files, anchor, edits, transport, commit, authorize, options: {
    files, session, anchor, transport, material, writable, check: () => {}, commit, authorize,
  } };
}

it('restages an unpublished legacy outbox from current local edits and the verified tips', async () => {
  const fixture = await pendingFixture();
  const { transport, commit, parent, remote, outbox, edits } = fixture;
  await expect(runWholeSync(fixture.options)).resolves.toEqual({ kind: 'conflicts', count: 1, pending: true });
  const expected = { ...edits, marks: 'conflicted' };
  const [, replacement, ciphertext] = transport.publish.mock.calls[0]!;
  expect(transport.publish).toHaveBeenCalledTimes(1);
  expect(replacement.id).not.toBe(outbox.version.id);
  expect(replacement).toMatchObject({ parents: [parent.version.id, remote.version.id], requiredCapability: 'login-marks-v1' });
  expect(transport.list.mock.invocationCallOrder[0]).toBeLessThan(transport.publish.mock.invocationCallOrder[0]!);
  expect(transport.download.mock.calls.map(([version]) => version.id)).toEqual([remote.version.id]);
  const [ready, stagedFiles] = commit.mock.calls.at(-2)!;
  expect(ready.pack!.outbox).toEqual({ version: replacement, ciphertext });
  expect(decode(stagedFiles.snap)).toEqual(expected);
  expect(decode((await loadPackContent(transport, material, replacement, session, 1, bytes, () => {})).snap))
    .toEqual(expected);
  const [confirmed, confirmedFiles] = commit.mock.calls.at(-1)!;
  expect(confirmed.pack).toMatchObject({ base: replacement.id, outbox: undefined, loginMarkConflicts: 1 });
  expect(decode(confirmedFiles.snap)).toEqual(expected);

  transport.download.mockClear();
  transport.publish.mockClear();
  transport.list.mockClear();
  await expect(runWholeSync({ ...fixture.options, files: confirmedFiles, anchor: confirmed }))
    .resolves.toEqual({ kind: 'conflicts', count: 1, pending: true });
  expect(transport.list).toHaveBeenCalledTimes(1);
  expect(transport.download).not.toHaveBeenCalled();
  expect(transport.publish).not.toHaveBeenCalled();
});

it('retains an unpublished legacy queue and local edits when the replacement is read-only or needs deletion approval', async () => {
  const readOnly = await pendingFixture({ writable: false });
  await expect(runWholeSync(readOnly.options)).resolves.toEqual({ kind: 'read-only', pending: true });
  expect(readOnly.transport.publish).not.toHaveBeenCalled();
  expect(readOnly.commit.mock.calls.at(-1)?.[0].pack?.outbox).toEqual(readOnly.outbox);

  const held = await pendingFixture();
  guard.mockReturnValueOnce({ before: 25, after: 5, removed: 20, stamp: 'approval', blocked: false });
  await expect(runWholeSync(held.options)).resolves.toMatchObject({ kind: 'confirm-deletion', pending: true, stamp: 'approval' });
  expect(held.authorize).toHaveBeenCalledWith('approval');
  expect(held.transport.publish).not.toHaveBeenCalled();
  expect(held.commit.mock.calls.at(-1)?.[0].pack?.outbox).toEqual(held.outbox);
  expect(held.commit.mock.calls.at(-1)?.[1]).toBe(held.files);
});

it('acknowledges a previously published legacy outbox without uploading it again after activation', async () => {
  const fixture = await pendingFixture({ alreadyPublished: true });
  await expect(runWholeSync(fixture.options)).resolves.toEqual({ kind: 'deferred', pending: true });
  expect(fixture.transport.publish).not.toHaveBeenCalled();
  expect(fixture.transport.download).toHaveBeenCalledWith(fixture.outbox.version);
  const [confirmed, files] = fixture.commit.mock.calls.at(-1)!;
  expect(confirmed.pack).toMatchObject({ base: fixture.outbox.version.id, dirty: true, outbox: undefined });
  expect(decode(files.snap)).toEqual(fixture.edits);
});

it.each([false, true])('rejects mismatched marker declarations before applying a downloaded package (%s)', async declaresMarks => {
  const content = await prepared('d', declaresMarks ? { title: 'old' } : { title: 'new', marks: '' }, [], declaresMarks);
  const download = async () => content.ciphertext;
  await expect(loadPackContent({ download }, material, content.version, session, 1, bytes, () => {})).rejects
    .toBeInstanceOf(PackIntegrityError);
});

it('validates the payload of an old outbox before retrying any publication', async () => {
  const fixture = await pendingFixture({ active: false, queueContainsMarks: true });
  await expect(runWholeSync(fixture.options)).rejects.toThrow(/本机待发布/);
  expect(fixture.transport.publish).not.toHaveBeenCalled();
  expect(fixture.commit.mock.calls.at(-1)?.[0].pack?.outbox ?? fixture.anchor.pack?.outbox).toEqual(fixture.outbox);
});
