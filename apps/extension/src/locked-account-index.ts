import { equivalentMatchDomains, localHost, matchDomain, siteRulesFor, webUrl } from './autofill-policy';
import type { FillCandidate, FillKind } from './autofill-messages';
import type { AutofillSettings } from './autofill-settings';

export const LOCKED_ACCOUNT_INDEX_KEY = 'lockedAccountIndex';
export const LOCKED_ACCOUNT_LIMIT = 5000;
const maxKeys = 24_000;
const maxRowKeys = 512;
const maxPrefixLengths = 128;
const maxIndexBytes = 4 * 1024 * 1024;
const maxLabelLength = 1024;
const maxUrlLength = 8192;
const encoder = new TextEncoder();

export interface LockedAccountSource {
  itemId: string;
  title: string;
  username: string;
  hasOtp: boolean;
  requireReprompt: boolean;
  uris: readonly { uri: string; matchRule?: string }[];
}
type LockedAccount = Omit<LockedAccountSource, 'uris'> & { keys: string[] };
interface LockedAccountIndex {
  version: 1;
  state: string;
  blocked: string[];
  accounts: LockedAccount[];
  checksum: string;
}

export class LockedAutofillDisabled extends Error {
  constructor() {
    super('此网站已停用填充。');
  }
}

async function fingerprint(value: Uint8Array<ArrayBuffer> | string): Promise<string> {
  const bytes = typeof value === 'string' ? encoder.encode(value) : value;
  const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
  return Array.from(hash, byte => byte.toString(16).padStart(2, '0')).join('');
}

const digestPattern = /^[0-9a-f]{64}$/;
const rowKeyPattern = /^(?:[doex]|p[1-9][0-9]{0,3}):[0-9a-f]{64}$/;
const blockedKeyPattern = /^b:[0-9a-f]{64}$/;

export async function lockedAccountState(vaultId: string, keyEpoch: number, head: Uint8Array, snap: Uint8Array,
  policyKind: string, policy?: Uint8Array): Promise<string> {
  // Independently fingerprint committed ciphertext. A worker interruption
  // between the IndexedDB commit and the local index write invalidates the old index.
  const hashes = await Promise.all([head, snap, ...(policy ? [policy] : [])].map(bytes => fingerprint(
    bytes.buffer instanceof ArrayBuffer ? new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.byteLength) : new Uint8Array(bytes))));
  return fingerprint(JSON.stringify([vaultId, keyEpoch, policyKind, ...hashes]));
}

const domainInput = (url: URL, host: string) => `${url.protocol}\0${url.port}\0${host}`;
const pathInput = (url: URL) => `${url.origin}\0${url.pathname}`;
const prefixInput = (url: URL, href: string) => `${url.origin}\0${href}`;
const keyInput = (type: string, value: string) => `${type}\0${value}`;
const lengthOfPrefix = (key: string) => key[0] === 'p' ? Number(key.slice(1, key.indexOf(':'))) : 0;

function labelFields(value: LockedAccountSource): boolean {
  return typeof value.itemId === 'string' && value.itemId.length > 0 && value.itemId.length <= 128 &&
    typeof value.title === 'string' && value.title.length <= maxLabelLength &&
    typeof value.username === 'string' && value.username.length <= maxLabelLength &&
    typeof value.hasOtp === 'boolean' && typeof value.requireReprompt === 'boolean';
}

function indexBytes({ version, state, blocked, accounts }: Omit<LockedAccountIndex, 'checksum'>) {
  // Chromium may return storage.local object properties in a different order.
  return encoder.encode(JSON.stringify([version, state, blocked, accounts.map(row =>
    [row.itemId, row.title, row.username, row.hasOtp, row.requireReprompt, row.keys])]));
}

function matchInputs(uris: LockedAccountSource['uris'], groups: string[][]): Set<string> {
  const keys = new Set<string>();
  for (const rule of uris) {
    // Regex stays in the encrypted vault. Only another supported rule can authorize a locked preview.
    if (rule.matchRule === 'regex') continue;
    let url: URL;
    try { url = webUrl(rule.uri); } catch { continue; }
    switch (rule.matchRule) {
      case 'never': keys.add(keyInput('x', pathInput(url))); break;
      case 'exact': keys.add(keyInput('e', url.href)); break;
      case 'starts_with':
        if (url.href.length <= maxUrlLength) keys.add(keyInput(`p${url.href.length}`, prefixInput(url, url.href)));
        break;
      case 'host': keys.add(keyInput('o', url.origin)); break;
      case undefined:
      case 'base_domain':
        if (localHost(url.hostname)) keys.add(keyInput('o', url.origin));
        else for (const host of equivalentMatchDomains(url, groups)) keys.add(keyInput('d', domainInput(url, host)));
        break;
    }
  }
  return keys;
}

async function matchingKey(input: string): Promise<string> {
  const type = input.slice(0, input.indexOf('\0'));
  return `${type}:${await fingerprint(input)}`;
}

export async function buildLockedAccountIndex(state: string, sources: LockedAccountSource[],
  settings: AutofillSettings): Promise<LockedAccountIndex | null> {
  if (sources.length > LOCKED_ACCOUNT_LIMIT) return null;
  const uniqueKeys = new Map<string, Promise<string>>();
  const keyFor = (input: string) => {
    let hashed = uniqueKeys.get(input);
    if (!hashed) {
      hashed = matchingKey(input);
      uniqueKeys.set(input, hashed);
    }
    return hashed;
  };
  const blocked: string[] = [];
  for (const [rule, flags] of Object.entries(settings.sites)) {
    if (flags.inlineDisabled) blocked.push(await keyFor(keyInput('b', rule)));
  }
  const accounts: LockedAccount[] = [];
  const prefixLengths = new Set<number>();
  let count = blocked.length;
  for (const source of sources) {
    if (!labelFields(source) || source.uris.length > maxRowKeys) continue;
    const inputs = matchInputs(source.uris, settings.equivalentDomains);
    if (inputs.size > maxRowKeys || ![...inputs].some(input => !input.startsWith('x\0'))) continue;
    count += inputs.size;
    if (count > maxKeys) return null;
    const keys = await Promise.all([...inputs].map(keyFor));
    for (const key of keys) if (key[0] === 'p') prefixLengths.add(lengthOfPrefix(key));
    if (prefixLengths.size > maxPrefixLengths) return null;
    const { itemId, title, username, hasOtp, requireReprompt } = source;
    accounts.push({ itemId, title, username, hasOtp, requireReprompt, keys });
  }
  const payload = { version: 1 as const, state, blocked, accounts };
  const serialized = indexBytes(payload);
  if (serialized.length > maxIndexBytes) return null;
  return { ...payload, checksum: await fingerprint(serialized) };
}

function record(value: unknown, fields: string[]): value is Record<string, unknown> {
  return !!value && typeof value === 'object' && !Array.isArray(value) &&
    Object.keys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));
}

async function parseIndex(value: unknown, state: string): Promise<LockedAccountIndex | null> {
  if (!record(value, ['version', 'state', 'blocked', 'accounts', 'checksum']) || value.version !== 1 ||
    value.state !== state || typeof value.checksum !== 'string' || !digestPattern.test(value.checksum) ||
    !Array.isArray(value.accounts) || value.accounts.length > LOCKED_ACCOUNT_LIMIT ||
    !Array.isArray(value.blocked) || value.blocked.length > 1000 ||
    !value.blocked.every(key => typeof key === 'string' && blockedKeyPattern.test(key))) return null;
  const ids = new Set<string>();
  const lengths = new Set<number>();
  let count = value.blocked.length;
  for (const row of value.accounts) {
    if (!record(row, ['itemId', 'title', 'username', 'hasOtp', 'requireReprompt', 'keys']) ||
      !labelFields(row as unknown as LockedAccountSource) || !Array.isArray(row.keys) ||
      row.keys.length === 0 || row.keys.length > maxRowKeys || ids.has(row.itemId as string)) return null;
    ids.add(row.itemId as string);
    count += row.keys.length;
    if (count > maxKeys) return null;
    for (const key of row.keys) {
      if (typeof key !== 'string' || !rowKeyPattern.test(key)) return null;
      if (key[0] === 'p') {
        const length = lengthOfPrefix(key);
        if (length > maxUrlLength) return null;
        lengths.add(length);
        if (lengths.size > maxPrefixLengths) return null;
      }
    }
  }
  const { version, blocked, accounts, checksum } = value;
  const serialized = indexBytes({ version, state, blocked, accounts });
  if (serialized.length > maxIndexBytes || await fingerprint(serialized) !== checksum) return null;
  return value as unknown as LockedAccountIndex;
}

export async function lockedAccountIndexIsCurrent(value: unknown, state: string): Promise<boolean> {
  return !!await parseIndex(value, state);
}

export async function matchLockedAccounts(value: unknown, state: string, target: URL,
  kind: FillKind): Promise<FillCandidate[] | null> {
  const index = await parseIndex(value, state);
  if (!index) return null;
  const sites = [target.origin, ...siteRulesFor({}, target).wildcardRules.slice(0, -1).map(({ rule }) => rule)];
  const blocked = await Promise.all(sites.map(rule => matchingKey(keyInput('b', rule))));
  if (blocked.some(key => index.blocked.includes(key))) throw new LockedAutofillDisabled();
  if (kind === 'card' || kind === 'identity') return null;
  const match = [keyInput('o', target.origin), keyInput('e', target.href)];
  if (!localHost(target.hostname)) match.push(keyInput('d', domainInput(target, matchDomain(target))));
  const prefixLengths = new Set(index.accounts.flatMap(row => row.keys.filter(key => key[0] === 'p').map(lengthOfPrefix)));
  for (const length of prefixLengths) if (length <= target.href.length)
    match.push(keyInput(`p${length}`, prefixInput(target, target.href.slice(0, length))));
  const [excluded, allowed] = await Promise.all([
    matchingKey(keyInput('x', pathInput(target))), Promise.all(match.map(matchingKey)),
  ]);
  const candidates: FillCandidate[] = [];
  for (const row of index.accounts) {
    if (kind === 'otp' && !row.hasOtp || row.keys.includes(excluded) ||
      !row.keys.some(key => allowed.includes(key))) continue;
    candidates.push({ id: row.itemId, title: row.title, account: row.username, hasOtp: row.hasOtp, requireReprompt: row.requireReprompt });
    if (candidates.length === 30) break;
  }
  return candidates;
}
