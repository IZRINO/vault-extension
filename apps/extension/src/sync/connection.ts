import { derive } from '../bridge';
import type { SessionState } from '../vault-storage';
import { endpointFingerprint } from './bootstrap';
import { davPresets, probeWebDav, webDavConfig, WebDavStop, type DavContext, type DavProbe, type DavStopStatus, type WebDavConfig, type WebDavEditInput, type WebDavInput } from './webdav';

interface Seal { vaultId: string; bytes: number[]; targetId?: string }
const readOnlySeals = new WeakMap<WebDavConfig, Seal>();
const sessionFallbacks = new WeakMap<SessionState, { source: number[]; seal: Seal }>();
interface ClockSample { offset: number | null; observedAt: number; enabled: boolean }
interface LocalData { webDavSealed?: Seal; webDavPaused?: DavStopStatus | null; webDavClock?: ClockSample; webDavProgress?: DavProgress }
export interface DavConnectionStatus {
  saved: boolean; paused?: DavStopStatus; offsetSeconds: number | null; clockExpiresAt?: number; compensation: boolean;
  pauseRecovery?: 'credentials' | 'retest';
  linked?: boolean; writeVerified?: boolean; conflicts?: number; drafts?: number; localRestoreHeld?: boolean; format?: 'pack'; pending?: boolean;
  connection?: SavedDavSummary;
  indicator?: DavIndicator;
  siteRulesPending?: boolean; siteRulesApplied?: boolean; siteRuleConflicts?: number; loginMarkConflicts?: number; checkFailed?: boolean;
}
interface SavedDavSummary { provider: WebDavInput['provider']; directory: string; username: string }
type TestedProbe = DavProbe & { createPending?: true };
const keys: (keyof LocalData)[] = ['webDavSealed', 'webDavPaused', 'webDavClock', 'webDavProgress'];
const maxClockAge = 30 * 60 * 1000;
const read = () => browser.storage.local.get<LocalData>(keys);
const correctedSettingsNeeded = '网盘连接已暂停。请修正连接设置，再测试并保存连接。';
const koofrOrigin = new URL(davPresets.koofr).origin;

function clockOffset(sample: ClockSample | undefined, now = Date.now()): number | null {
  if (!sample || sample.offset === null || !Number.isInteger(sample.offset) ||
      Math.abs(sample.offset) < 15 || Math.abs(sample.offset) > 86400 ||
      !Number.isSafeInteger(sample.observedAt) || now < sample.observedAt || now - sample.observedAt > maxClockAge) return null;
  return sample.offset;
}

function pauseStatus(state: LocalData) {
  return state.webDavPaused && [401, 403, 429].includes(state.webDavPaused) ? state.webDavPaused : undefined;
}

export interface DavTarget { vaultId: string; targetId: string }
export type DavOutcome = 'failed' | 'empty' | 'confirm-deletion' | 'key-update' | 'waiting' | 'settled';
interface DavProgress extends DavTarget {
  linked: boolean; writable: boolean; conflicts: number; pending: boolean; outcome?: DavOutcome; itemConflicts?: number;
  loginMarkConflicts?: number;
  lastSuccessAt?: number; cloudCopyAt?: number; writableSyncAt?: number; writableSyncChangeCount?: number;
}
type DavState = 'off' | 'blocked' | 'conflicts' | 'running' | 'failed' | 'waiting' | 'synced';
export interface DavIndicator {
  kind: DavState;
  label: string;
  reason?: string;
  action?: 'sync' | 'retry' | 'merge' | 'verify-writes' | 'settings';
  conflicts?: number;
  itemConflicts?: number;
  loginMarkConflicts?: number;
  pending?: boolean;
  lastSuccessAt?: number;
  cloudCopyAt?: number;
  writableSyncAt?: number;
  writableSyncChangeCount?: number;
}

async function davTarget(seal?: Seal): Promise<DavTarget | undefined> {
  if (!seal) return;
  if (seal.targetId) return { vaultId: seal.vaultId, targetId: seal.targetId };
  // Old versions have no target ID. A different old seal must not inherit
  // the first account's evidence after a downgrade and another upgrade.
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', Uint8Array.from(seal.bytes)));
  const targetId = `legacy:${Array.from(digest, byte => byte.toString(16).padStart(2, '0')).join('')}`;
  return { vaultId: seal.vaultId, targetId };
}

function matchesTarget(a?: DavTarget, b?: DavTarget) {
  return !!a && !!b && a.vaultId === b.vaultId && a.targetId === b.targetId;
}

export async function savedDavTarget(vaultId: string) {
  const target = await davTarget((await read()).webDavSealed);
  return target?.vaultId === vaultId ? target : undefined;
}

export async function readDavProgress(target: DavTarget) {
  const { webDavProgress } = await read();
  return matchesTarget(target, webDavProgress) ? webDavProgress : undefined;
}

export type DavProgressUpdate = Partial<Omit<DavProgress, keyof DavTarget>>;
export async function saveDavProgress(target: DavTarget, update: DavProgressUpdate, check: () => void) {
  const state = await read();
  const current = await davTarget(state.webDavSealed);
  check();
  if (!matchesTarget(target, current)) return;
  const prior = matchesTarget(target, state.webDavProgress) ? state.webDavProgress : undefined;
  const next = { linked: false, writable: false, conflicts: 0, pending: false, ...prior, ...target, ...update };
  if (prior && Object.entries(update).every(([key, value]) => prior[key as keyof DavProgress] === value)) return false;
  await browser.storage.local.set({ webDavProgress: next });
  return true;
}

const labels: Record<DavState, string> = {
  off: '网盘同步未开启', blocked: '同步失败', conflicts: '需要合并', running: '同步中',
  failed: '同步失败', waiting: '等待同步', synced: '已同步',
};
const pauseReasons: Record<DavStopStatus, string> = {
  401: '网盘登录已失效，请修正连接设置。',
  403: '网盘拒绝访问，请检查目录权限。',
  429: '网盘请求过多，请稍后手动测试连接。',
};
export async function davIndicator(running?: DavTarget, unlocked?: boolean): Promise<DavIndicator> {
  const state = await read();
  const target = await davTarget(state.webDavSealed);
  if (!target) return { kind: 'off', label: labels.off };
  if (unlocked === undefined) {
    const { davSession } = await browser.storage.session.get<{ davSession?: { vaultId: string; expiresAt: number | null } }>('davSession');
    unlocked = davSession?.vaultId === target.vaultId && (davSession.expiresAt === null || davSession.expiresAt > Date.now());
  }
  const progress = matchesTarget(target, state.webDavProgress) ? state.webDavProgress : undefined;
  const { lastSuccessAt, cloudCopyAt, writableSyncAt, writableSyncChangeCount, pending } = progress ?? {};
  const result = (kind: DavState, action?: DavIndicator['action'], reason?: string): DavIndicator =>
    ({ kind, label: labels[kind], action, reason, lastSuccessAt, cloudCopyAt, writableSyncAt, writableSyncChangeCount, pending });
  const paused = pauseStatus(state);
  if (paused) return result('blocked', 'settings', pauseReasons[paused]);
  if (progress?.outcome === 'key-update') return result('blocked', 'settings', '请先验证网盘密码库的新主密码。');
  if (progress?.conflicts) return { ...result('conflicts', 'merge', `${progress.conflicts} 项变更等待合并。`),
    conflicts: progress.conflicts, itemConflicts: progress.itemConflicts, loginMarkConflicts: progress.loginMarkConflicts };
  if (unlocked && matchesTarget(target, running)) return result('running');
  if (progress?.outcome === 'failed') return result('failed', 'retry', '上次同步检查失败，本机修改已保留。');
  if (progress?.outcome === 'empty') return result('failed', 'settings', '本机没有有效凭证，未上传到网盘。');
  if (!unlocked) return result('waiting', undefined, '解锁后可继续同步。');
  if (!progress?.linked) return result('waiting', 'settings', '请在网盘设置中核对这份连接。');
  if (progress.outcome === 'confirm-deletion') return result('waiting', 'settings', '有一批删除等待确认。');
  if (!progress.writable) return result('waiting', 'verify-writes', '网盘当前只读。上传本机变更前需验证写入。');
  if (progress.pending) return result('waiting', 'sync', '本机有修改尚未上传。');
  if (progress.outcome === 'settled' && lastSuccessAt) return result('synced', 'sync');
  return result('waiting', 'sync', '等待首次同步。');
}

export function clearDavWriteProof(config: WebDavConfig) {
  config.writeVerified = false;
  delete config.packWriteMode;
}

function davDirectory(config: WebDavConfig) {
  const target = new URL(config.url);
  const parts = target.pathname.slice(1, -1).split('/');
  const folder = decodeURIComponent(parts.pop() ?? '');
  return { base: `${target.origin}/${parts.join('/')}`, folder, confirmHttp: target.protocol === 'http:' };
}

function davProvider(config: WebDavConfig): WebDavInput['provider'] {
  if (config.provider === 'custom') return 'custom';
  for (const provider of ['nutstore', 'koofr'] as const) {
    const prefix = davPresets[provider];
    if (config.url.startsWith(prefix) && /^[^/]+\/$/.test(config.url.slice(prefix.length))) return provider;
  }
  return 'custom';
}

export function summarizeSavedDav(config: WebDavConfig): SavedDavSummary {
  const [first, next] = config.username;
  return { provider: davProvider(config), directory: `${new URL(config.url).origin}/…`,
    username: next && first && /^[\p{L}\p{N}]$/u.test(first) ? `${first}•••` : '•••' };
}

function isKoofrDav(config: WebDavConfig) {
  return new URL(config.url).origin === koofrOrigin;
}

export function davPauseRecovery(status: DavStopStatus, saved: WebDavConfig): DavConnectionStatus['pauseRecovery'] {
  return status === 401 || isKoofrDav(saved) ? 'credentials' : 'retest';
}

async function pauseDav(status: DavStopStatus) {
  await browser.storage.local.set({ webDavPaused: status });
  await restoreDavBadge().catch(() => undefined);
}

// Share a stop immediately, before storage or badge updates yield. Replacing a
// connection retires its request contexts, including replies already in flight.
export class DavRequestGate {
  private readonly endpoints = new Map<string, { stopped?: WebDavStop; readOnly?: boolean }>();
  constructor(private readonly onPause: () => void) {}

  reset() { this.endpoints.clear(); }
  stopped(url: string) { return !!this.endpoints.get(url)?.stopped; }

  context(config: WebDavConfig, operation: DavContext, retry = false, persist = true) {
    const url = config.url;
    // A candidate connection must not stop or revoke the saved connection at
    // the same URL if it was tested with a different account.
    let shared = persist ? this.endpoints.get(url) : undefined;
    if (!shared || (retry && shared.stopped)) {
      shared = {};
      if (persist) this.endpoints.set(url, shared);
    }
    const endpoint = shared;
    const startedReadOnly = endpoint.readOnly;
    if (endpoint.readOnly) clearDavWriteProof(config);
    const current = () => {
      if (operation.signal?.aborted) throw new Error('密码库已锁定，已停止 WebDAV 请求。');
      if (persist && this.endpoints.get(url) !== endpoint) throw new Error('网盘连接已变更，请重新检查。');
      if (endpoint.stopped) throw endpoint.stopped;
    };
    return { ...operation, check: () => {
      current();
      if (startedReadOnly !== endpoint.readOnly) throw new Error('网盘已恢复只读，请重新检查。');
      operation.check?.();
    },
      revokeWriting: () => {
        current();
        const seal = readOnlySeals.get(config);
        if (!seal) throw new Error('无法恢复只读连接，请重新测试并保存网盘设置。');
        endpoint.readOnly = true;
        clearDavWriteProof(config);
        return browser.storage.local.set({ webDavSealed: seal });
      },
      stop: (status: DavStopStatus) => {
        current();
        endpoint.stopped = new WebDavStop(status);
        if (persist) {
          this.onPause();
          return pauseDav(status);
        }
      } };
  }
}

export async function requireDavHealthy() {
  const status = pauseStatus(await read());
  if (status) throw new Error(`网盘连接已暂停（HTTP ${status}）。请手动测试连接后再试。`);
}

const badgeColors: Record<Exclude<DavState, 'off'>, string> = {
  blocked: '#b3261e', failed: '#b3261e', conflicts: '#945800', running: '#364953', waiting: '#596368', synced: '#0e7f52',
};
const iconPaths = { 16: '/icon/16.png', 32: '/icon/32.png' } as const;
const icons = new Map<number, Promise<ImageBitmap>>();
function badgeImage(size: number, kind: Exclude<DavState, 'off'>) {
  let icon = icons.get(size);
  if (!icon) {
    icon = fetch(browser.runtime.getURL(iconPaths[size as keyof typeof iconPaths])).then(response => {
      if (!response.ok) throw new Error('无法加载工具栏图标。');
      return response.blob();
    }).then(createImageBitmap);
    icons.set(size, icon);
  }
  return icon.then(image => {
    const canvas = new OffscreenCanvas(size, size), ctx = canvas.getContext('2d')!;
    ctx.drawImage(image, 0, 0, size, size);
    ctx.scale(size / 16, size / 16);
    ctx.beginPath();
    // Chromium overlays the native conflict count at the lower right.
    ctx.arc(11.5, kind === 'conflicts' ? 4.6 : 11.5, 4.1, 0, 2 * Math.PI);
    ctx.fillStyle = badgeColors[kind];
    ctx.fill();
    ctx.strokeStyle = '#fff';
    ctx.lineWidth = 1;
    ctx.stroke();
    ctx.beginPath();
    ctx.lineWidth = 1.15;
    ctx.lineJoin = 'round';
    ctx.lineCap = 'round';
    if (kind === 'synced') { ctx.moveTo(9.2, 11.7); ctx.lineTo(10.8, 13.2); ctx.lineTo(13.9, 9.9); }
    else if (kind === 'blocked' || kind === 'failed') {
      ctx.moveTo(9.8, 9.8); ctx.lineTo(13.2, 13.2); ctx.moveTo(13.2, 9.8); ctx.lineTo(9.8, 13.2);
    } else if (kind === 'running') {
      ctx.arc(11.5, 11.5, 2.25, -1.55, 3.65);
      ctx.moveTo(9.55, 9.15); ctx.lineTo(9.55, 10.8); ctx.lineTo(8.35, 10.75);
    } else if (kind === 'conflicts') {
      ctx.moveTo(12, 2.4); ctx.lineTo(10.1, 4.8); ctx.lineTo(12.8, 4.8); ctx.lineTo(11, 6.8);
    } else { ctx.moveTo(11.3, 11.5); ctx.lineTo(11.7, 11.5); }
    ctx.stroke();
    return ctx.getImageData(0, 0, size, size);
  });
}

let badgeRequest = 0;
let badgeRender = Promise.resolve();
export function restoreDavBadge() { return refreshDavBadge(); }

export async function refreshDavBadge(running?: DavTarget, unlocked?: boolean) {
  if (!browser.action) return;
  const request = ++badgeRequest;
  const indicator = await davIndicator(running, unlocked);
  if (request !== badgeRequest) return;
  const rendered = badgeRender.then(async () => {
    if (request !== badgeRequest) return;
    const { kind, label, reason, lastSuccessAt, conflicts } = indicator;
    const detail = [label, reason, lastSuccessAt ? `上次同步成功：${new Date(lastSuccessAt).toLocaleString('zh-CN')}` : undefined]
      .filter(Boolean).join(' · ');
    const count = conflicts && (conflicts > 99 ? '99+' : String(conflicts));
    await Promise.all([
      browser.action.setTitle?.({ title: `Vault · ${detail}` }),
      browser.action.setBadgeText({ text: count || '' }),
      ...(count ? [browser.action.setBadgeBackgroundColor({ color: badgeColors.conflicts })] : []),
    ]);
    if (typeof OffscreenCanvas !== 'function' || !browser.action.setIcon) return;
    if (kind === 'off') await browser.action.setIcon({ path: iconPaths });
    else {
      const [small, large] = await Promise.all([badgeImage(16, kind), badgeImage(32, kind)]);
      if (request === badgeRequest) await browser.action.setIcon({ imageData: { 16: small, 32: large } });
    }
  });
  badgeRender = rendered.catch(() => undefined);
  await rendered;
}

async function sealDavSettings(config: WebDavConfig, session: SessionState, vaultId: string,
  offset: number | null | undefined, existing: LocalData, targetId: string) {
  // v0.2.0 reads only writeVerified and uses direct conditional PUT. A proof
  // of exclusive MOVE must therefore leave that older capability false.
  const { url, username, password, writeVerified, packWriteMode } = config;
  const sealed = { url, username, password, provider: davProvider(config), writeVerified: writeVerified === true && packWriteMode === undefined,
    ...(writeVerified === true && packWriteMode === 'move' ? { packWriteMode } : {}) };
  const bytes = await derive<number[]>('seal-webdav', [session.key, session.wrap, JSON.stringify(sealed)]);
  if (bytes.length > 9216) throw new Error('网盘连接设置过长，请缩短根地址后重试。');
  const sameVault = existing.webDavSealed?.vaultId === vaultId;
  const clock: ClockSample = offset === undefined && sameVault && existing.webDavClock ? existing.webDavClock :
    { offset: offset ?? null, observedAt: Date.now(), enabled: sameVault && existing.webDavClock?.enabled === true };
  return { webDavClock: clock, webDavSealed: { vaultId, bytes, targetId } };
}

export async function saveDavConnection(config: WebDavConfig, session: SessionState, vaultId: string, offset: number | null | undefined,
  check: () => void) {
  const existing = await read();
  check();
  let targetId: string = crypto.randomUUID();
  if (existing.webDavSealed?.vaultId === vaultId) {
    const saved = await decodeSavedDav(session, vaultId, existing.webDavSealed, 'pack');
    try { if (sameDavTarget(config, saved)) targetId = (await davTarget(existing.webDavSealed))!.targetId; }
    finally { saved.password = ''; saved.username = ''; }
  }
  const update = await sealDavSettings(config, session, vaultId, offset, existing, targetId);
  check();
  await browser.storage.local.set(update);
  check();
  return { vaultId, targetId };
}

export async function davStatus(vaultId?: string): Promise<DavConnectionStatus> {
  const state = await read();
  const saved = !!state.webDavSealed && state.webDavSealed.vaultId === vaultId;
  const paused = pauseStatus(state);
  const offsetSeconds = saved && !paused ? clockOffset(state.webDavClock) : null;
  return { saved, paused, offsetSeconds,
    ...(offsetSeconds !== null ? { clockExpiresAt: state.webDavClock!.observedAt + maxClockAge + 1 } : {}),
    compensation: saved && state.webDavClock?.enabled === true };
}

export async function observeDavClock(vaultId: string, offset: number | null, observedAt: number, check: () => void) {
  const state = await read();
  check();
  if (state.webDavSealed?.vaultId !== vaultId || pauseStatus(state) ||
      (offset === null && state.webDavClock?.offset == null)) return;
  await browser.storage.local.set({ webDavClock: { offset, observedAt, enabled: state.webDavClock?.enabled === true } });
}

async function decodeSavedDav(state: SessionState, vaultId: string, webDavSealed: Seal | undefined, protocol: 'pack' | 'legacy'): Promise<WebDavConfig> {
  if (!webDavSealed || webDavSealed.vaultId !== vaultId) throw new Error('尚未保存这个密码库的网盘设置。');
  if (!Array.isArray(webDavSealed.bytes) || webDavSealed.bytes.length > 9216 ||
      !webDavSealed.bytes.every(byte => Number.isInteger(byte) && byte >= 0 && byte <= 255)) throw new Error('加密的网盘配置已损坏。');
  const config = JSON.parse(await derive<string>('open-webdav', [state.key, state.wrap, new Uint8Array(webDavSealed.bytes)])) as WebDavConfig;
  const valid = webDavConfig({ provider: 'custom', ...davDirectory(config), username: config.username, password: config.password });
  if (valid.url !== config.url) throw new Error('加密的网盘地址无效。');
  const move = protocol === 'pack' && config.packWriteMode === 'move' && config.writeVerified === false;
  return { ...valid, provider: davProvider(config), writeVerified: move || config.packWriteMode === undefined && config.writeVerified === true,
    ...(move ? { packWriteMode: 'move' } : {}) };
}

export async function openSavedDav(state: SessionState, vaultId: string, protocol: 'pack' | 'legacy' = 'pack'): Promise<WebDavConfig> {
  const { webDavSealed } = await read();
  const saved = await decodeSavedDav(state, vaultId, webDavSealed, protocol);
  if (saved.writeVerified) {
    // Keep the sealed fallback ready before any network request. A lock may
    // erase the session key immediately after an integrity failure is observed.
    const source = webDavSealed!.bytes;
    let cached = sessionFallbacks.get(state);
    if (!cached || cached.seal.vaultId !== vaultId || cached.source.length !== source.length ||
        !cached.source.every((byte, index) => byte === source[index])) {
      const { packWriteMode: _, ...valid } = saved;
      const bytes = await derive<number[]>('seal-webdav', [state.key, state.wrap, JSON.stringify({ ...valid, writeVerified: false })]);
      cached = { source, seal: { vaultId, bytes, targetId: (await davTarget(webDavSealed))!.targetId } };
      sessionFallbacks.set(state, cached);
    }
    readOnlySeals.set(saved, cached.seal);
  }
  return saved;
}

export async function testDav(input: WebDavEditInput | undefined, remember: boolean, session: SessionState | undefined, vaultId: string | undefined,
  operation: DavContext, gate: DavRequestGate, linkedEndpoint?: string,
  inspect?: (config: WebDavConfig, probe: DavProbe, context: DavContext, changedTarget: boolean) => Promise<boolean>,
): Promise<{ probe: TestedProbe; resumed: boolean }> {
  if ((!input || remember) && (!session || !vaultId)) throw new Error('请先创建或解锁密码库，才能保存网盘设置。');
  const stored = await read();
  operation.check?.();
  const paused = pauseStatus(stored);
  const hasSaved = !!stored.webDavSealed && stored.webDavSealed.vaultId === vaultId;
  const correctSaved = !!paused && hasSaved;
  if (correctSaved && (!input || !remember)) throw new Error(correctedSettingsNeeded);
  const saved = session && vaultId && hasSaved ? await decodeSavedDav(session, vaultId, stored.webDavSealed, 'pack') : undefined;
  let config: WebDavConfig | undefined;
  try {
    if (input) {
      if ((input.retainDirectory || input.retainUsername) && (!saved || !remember)) throw new Error('请先保存网盘连接。');
      const useSavedPassword = input.password === '' && remember && !!saved;
      if (input.password === '' && !useSavedPassword) throw new Error('请填写应用专用密码。');
      config = webDavConfig({ ...input,
        ...(input.retainDirectory && saved ? { provider: 'custom' as const, ...davDirectory(saved) } : {}),
        ...(input.retainUsername && saved ? { username: saved.username } : {}),
        ...(useSavedPassword ? { password: saved!.password } : {}) });
      if (input.retainDirectory && saved) config.provider = saved.provider;
      if (useSavedPassword && !sameDavTarget(config, saved!)) throw new Error('同步目录或网盘账号已变化。请填写应用专用密码。');
    } else config = saved!;
    if (!config) throw new Error('尚未保存这个密码库的网盘设置。');
    if (paused && linkedEndpoint && await endpointFingerprint(config.url) !== linkedEndpoint)
      throw new Error('连接地址与已验证的库不同。请在原同步目录修正连接设置。');
    const sameTarget = !saved || sameDavTarget(config, saved);
    if (correctSaved && saved && config.password === saved.password) {
      if (isKoofrDav(config) && isKoofrDav(saved))
        throw new Error('Koofr 连接已暂停。请更换应用专用密码，再测试并保存连接。');
      // Outside Koofr, fixing permissions or waiting out a throttle need not change the login.
      if (paused === 401 && sameTarget) throw new Error(correctedSettingsNeeded);
    }
    operation.check?.();
    const context = gate.context(config, operation, !!paused || !sameTarget, sameTarget);
    const probe = await probeWebDav(config, context);
    context.check();
    const inspected = await inspect?.(config, probe, context, !sameTarget) ? { ...probe, createPending: true as const } : probe;
    context.check();
    // A 404 does not establish that the server accepted the application credentials.
    if (probe.kind !== 'empty' && probe.kind !== 'existing' && !(input && probe.kind === 'missing' && !paused))
      return { probe: inspected, resumed: false };
    if (remember) {
      clearDavWriteProof(config);
      const targetId = saved && sameTarget ? (await davTarget(stored.webDavSealed))!.targetId : crypto.randomUUID();
      const update = await sealDavSettings(config, session!, vaultId!, probe.offsetSeconds, stored, targetId);
      context.check();
      if (probe.kind === 'missing' && saved && gate.stopped(saved.url)) return { probe, resumed: false };
      gate.reset();
      // Make the corrected, read-only connection and clearing the pause visible together.
      const resetPause = !!paused || !sameTarget;
      const target = { vaultId: vaultId!, targetId };
      const progress = matchesTarget(target, stored.webDavProgress) ? stored.webDavProgress : undefined;
      await browser.storage.local.set({ ...update, ...(resetPause ? { webDavPaused: null } : {}),
        webDavProgress: { linked: false, conflicts: 0, pending: false, ...progress, ...target, writable: false } satisfies DavProgress });
    } else if (!input) {
      const clock: ClockSample = { offset: probe.offsetSeconds, observedAt: Date.now(), enabled: stored.webDavClock?.enabled === true };
      await browser.storage.local.set({ webDavClock: clock });
    } else if (paused && !stored.webDavSealed) {
      await browser.storage.local.remove('webDavPaused');
      await restoreDavBadge().catch(() => undefined);
    }
    return { probe: inspected, resumed: remember && !!paused };
  } finally {
    if (config) { config.password = ''; config.username = ''; }
    if (saved) { saved.password = ''; saved.username = ''; }
  }
}

function sameDavTarget(a: WebDavConfig, b: WebDavConfig) {
  return a.url === b.url && a.username === b.username && davProvider(a) === davProvider(b);
}

export async function setDavCompensation(vaultId: string, enabled: boolean, check: () => void) {
  const state = await read();
  if (state.webDavSealed?.vaultId !== vaultId || typeof enabled !== 'boolean') throw new Error('请先保存网盘连接。');
  if (enabled && (pauseStatus(state) || clockOffset(state.webDavClock) === null)) throw new Error('没有有效的时间偏差样本，请重新测试 HTTPS 连接。');
  check();
  await browser.storage.local.set({ webDavClock: { ...(state.webDavClock ?? { offset: null, observedAt: 0 }), enabled } satisfies ClockSample });
}

export async function readDavClock(vaultId: string): Promise<ClockSample | undefined> {
  const state = await read();
  if (state.webDavSealed?.vaultId === vaultId && !pauseStatus(state) && state.webDavClock?.enabled === true) return state.webDavClock;
}

export function davClockOffset(sample: ClockSample | undefined) { return clockOffset(sample) ?? 0; }
