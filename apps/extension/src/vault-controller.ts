import { loadVaultCore, randomBytes } from './vault-core';
import { derive, offscreen } from './bridge';
import { copyWithExpiry } from './clipboard';
import * as store from './vault-storage';
import { capacityErrorText, MAX_BROWSER_CSV_BYTES, MAX_ENTE_BYTES, MAX_OTP_SETUP_LENGTH, MAX_VAULTPACK_BYTES, type BackupExport, type BackupReceipt, type BrowserCsvPreview, type EntePreview, type HotpCode, type ItemDetailData, type ItemSummary, type OtpWorkerCode, type Proof, type TimedOtpCode, type VaultItem, type VaultMessage, type VaultOpening, type VaultPackPreview, type VaultStatus } from './vault-messages';
import { planEnteImport, type EnteBatch } from './ente-auth';
import { defaultFlags, loginUrisMatch, resolveSiteFlags, validateGroups, validateSiteRule, webUrl, type AutofillSettings } from './autofill-policy';
import { SITE_FLAG_KEYS, validSiteFlags } from './autofill-settings';
import { buildLockedAccountIndex, LOCKED_ACCOUNT_INDEX_KEY, LOCKED_ACCOUNT_LIMIT, lockedAccountIndexIsCurrent,
  lockedAccountState, LockedAutofillDisabled, matchLockedAccounts, type LockedAccountSource } from './locked-account-index';
import type { CaptureTarget, FillCandidate, FillKind, FillPayload } from './autofill-messages';
import { planMigration, type MigrationBatch } from './migration';
import { AUTH_BACKUP_FORMATS, MAX_AUTH_BACKUP_BYTES, MAX_MIGRATION_BYTES, PORTABLE_FORMATS, STALE_EDIT, type AuthBackupPreview, type MigrationExport, type MigrationPreview } from './vault-messages';
import type { QrScan, SyncRestoreResult } from './vault-messages';
import { clearDavWriteProof, DavRequestGate, davClockOffset, davIndicator, davPauseRecovery, davStatus, observeDavClock, openSavedDav, readDavClock, readDavProgress,
  refreshDavBadge, requireDavHealthy, saveDavConnection, saveDavProgress, savedDavTarget, setDavCompensation,
  summarizeSavedDav, testDav, type DavProgressUpdate, type DavTarget } from './sync/connection';
import { adoptDevice, nextJournalVersion, type JournalClock } from './sync/journal-device';
import { endpointFingerprint, HEAD_LIMIT, packSyncFrames, readRemoteVault, type RemoteHeadInfo, type ReplayOutput } from './sync/bootstrap';
import { proveLegacyWritesInVault, WebDavClient, webDavConfig, type DavContext, type DavProbe, type WebDavConfig } from './sync/webdav';
import { DavProbeFailure, type DavDiagnosticTrace } from './sync/dav-diagnostics';
import { requireRemoteHistory, runDavSync, type SyncResult } from './sync/run';
import { deviceProfile } from './sync/device-profile';
import { listHistory, prepareRestore, restoreHistory, restoreHistoryLocally } from './sync/history';
import { LOGIN_MARKS_CAPABILITY, newPackVersionId, PackIntegrityError, PackTransport, preparePackVersion, type PackVersion } from './sync/pack-transport';
import { openPackContent, openSetupRecovery, sealPackContent, sealSetupRecovery } from './sync/pack-content';
import { applyPackFiles, applyPackView, combinePacks, equalPackBytes, fromPackMerge, hasPendingPackWork, inspectPack, latestPackWrap, loadPackContent, newPackAnchor,
  packGraph, packMaterial, runWholeSync, type PackView, type SyncedMarkSource } from './sync/pack-sync';
import { emptySiteRules, openPackRules, preservePackRuleConflicts, resolvePackRuleConflict, sealPackRules, validatePackRules } from './sync/pack-settings';
import { wholeHistory } from './sync/pack-history';
import type { PasskeyCandidate, PasskeyPerformResult, PasskeyReply, PasskeyResolution, PasskeySelection, TrustedRequest } from './passkeys/protocol';
import { checkScanSource, type ScanSource, type ScanTicket } from './qr-scan';
import { emptyLoginMarkPolicy } from './login-marks';
import { acceptSyncedLoginMarks, LoginMarks, readLoginMarkState, recordLoginMarkChange } from './login-mark-state';

export const LOCK_ALARM = 'vault-lock';
export const DAV_LEGACY_ALARM = 'vault-webdav-legacy';
export const IDLE_DETECTION_SECONDS = 60;

function profileWake<T>(phase: string, start: () => Promise<T>): Promise<T> {
  const before = performance.now();
  const pending = start();
  void pending.then(() => { performance.measure(`vault:wake:${phase}`, { start: before }); }, () => undefined);
  return pending;
}

type Core = Awaited<ReturnType<typeof loadVaultCore>>;
type Engine = InstanceType<Core['WasmVaultEngine']>;
type LoginMatchUris = Parameters<typeof loginUrisMatch>[0];
type LoginFillData = { username: string; uris: LoginMatchUris; requireReprompt: boolean; otpKind?: 'totp' | 'hotp' };
type LockedAccountPolicy = { kind: string; pack: boolean; ciphertext?: Uint8Array };
type Created = { head: number[]; snap: number[]; wrap: number[]; vaultId: string; keyEpoch: number; recoveryCode: string };
type Rotation = { head: number[]; wrap: number[]; keyEpoch: number };
type Mutation = { head_bytes: Uint8Array; snap_bytes: Uint8Array; count: number; free(): void };
type DavSyncMessage = Extract<VaultMessage, { type: 'webdav-sync' | 'webdav-scheduled' }>;
const packChanged = new Error('本机密码库刚有变更，请在下一次检查继续同步。');
function provedPackConnection(config: WebDavConfig, transport: PackTransport): WebDavConfig {
  const mode = transport.verifiedWriteMode;
  if (mode !== 'move' && mode !== 'put') throw new Error('网盘写入方式尚未通过验证，密码库目录仍只读。');
  return { ...config, writeVerified: true, packWriteMode: mode === 'move' ? mode : undefined };
}
const notifyDavPending = () => { void browser.runtime.sendMessage({ target: 'vault-event', type: 'webdav-pending' }).catch(() => undefined); };

function davResultProgress(result: SyncResult,
  verified: { writable: boolean; observedData: boolean; writableSyncAt?: number } | undefined): DavProgressUpdate {
  if (result.kind === 'key-update' || result.kind === 'empty' || result.kind === 'confirm-deletion')
    return { outcome: result.kind };
  if (!result.pending && ['synced', 'unchanged', 'read-only'].includes(result.kind)) {
    if (!verified) return {};
    const now = Date.now();
    const writable = verified.writable && result.kind !== 'read-only';
    const confirmedData = verified.observedData;
    return { outcome: writable ? 'settled' : 'waiting', writable,
      ...(confirmedData && { lastSuccessAt: now, cloudCopyAt: now }),
      ...(writable && confirmedData && !result.pending && { writableSyncAt: verified.writableSyncAt ?? now }) };
  }
  return { outcome: 'waiting' };
}

function localChangeCount(files: store.VaultFiles): number {
  return (files.backedUpChangeCount ?? 0) + files.changesSinceBackup;
}

async function digestHex(bytes: Uint8Array<ArrayBuffer>) {
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
  return Array.from(digest, byte => byte.toString(16).padStart(2, '0')).join('');
}

const internalFields = new Set(['Bitwarden 保留字段', 'Bitwarden 未识别的验证码设置', 'CSV 未识别的验证码设置', 'CSV 源自定义字段', 'CSV 源归档状态', '厂商 JSON 源字段', 'Vault 迁移来源']);
type AuthorizationScope = 'vaultpack:receipt:v1' | 'otp:read:v1' | 'item:edit:v1';
async function authorize(key: Uint8Array, scope: AuthorizationScope, payload: Uint8Array) {
  try {
    const mac = await derive<number[]>('sign-authorization', [key, scope, payload]);
    return btoa(String.fromCharCode(...mac));
  } finally { payload.fill(0); }
}

function validAuthorization(value: unknown): value is string {
  return typeof value === 'string' && /^[A-Za-z0-9+/]{43}=$/.test(value);
}

async function verifyAuthorization(key: Uint8Array, scope: AuthorizationScope, authorization: string, payload: Uint8Array) {
  try {
    return await derive<boolean>('verify-authorization', [key, scope, payload, Uint8Array.from(atob(authorization), c => c.charCodeAt(0))]);
  } finally { payload.fill(0); }
}

function receiptPayload(vaultId: string, keyEpoch: number, changeCount: number) {
  return new TextEncoder().encode(JSON.stringify([vaultId, keyEpoch, changeCount]));
}

function otpSetup(item: VaultItem) {
  return item.data.kind === 'login' && typeof item.data.totpUri === 'string' ? item.data.totpUri.trim() : '';
}

function otpPayload(item: VaultItem, setup: string) {
  return new TextEncoder().encode(JSON.stringify([item.id, item.revision, item.updatedAtMs, item.requireReprompt, setup]));
}

async function editPayload(itemJson: string) {
  const bytes = new TextEncoder().encode(itemJson);
  try { return new Uint8Array(await crypto.subtle.digest('SHA-256', bytes)); }
  finally { bytes.fill(0); }
}

function sessionExpired(session: store.SessionState, settings: store.LocalSettings): boolean {
  const now = Date.now();
  return session.lastActivityMs > now ||
    settings.autoLockMinutes !== null && now - session.lastActivityMs >= settings.autoLockMinutes * 60000;
}

export class VaultController {
  private core?: Core;
  private engine?: Engine;
  private files?: store.VaultFiles;
  private session?: store.SessionState;
  private settings?: store.LocalSettings;
  private tail: Promise<unknown> = Promise.resolve();
  private locking?: Promise<void>;
  private sessionWrite?: Promise<void>;
  private generation = 0;
  private lastCaptureMs = -Infinity;
  private autofill?: AutofillSettings;
  private lockedAccountPolicyRevision = 0;
  private readonly loginMarks = new LoginMarks(
    () => ({ files: this.files!, session: this.session!, snapshot: () => this.engine!.login_marks_json() }),
    async (files, check, loginMarkConflicts) => {
      if (loginMarkConflicts === undefined) {
        await store.saveVaultFiles(files, undefined, undefined, true);
        this.files = files;
        this.packRevision++;
        check();
      } else {
        const saved = await this.persistMutation(files, check, { markOnly: true, loginMarkConflicts });
        this.engine!.restore_from_session(this.session!.key, this.session!.wrap, saved.head, saved.snap);
        await this.reflectDavProgress(check).catch(() => undefined);
      }
      this.loginMarks.clear();
      this.onLoginMarksChanged();
    },
  );
  private auditAbort = new AbortController();
  private davAbort = new AbortController();
  private readonly davRequests = new DavRequestGate(() => { this.davClock = undefined; });
  private davClock?: Promise<Awaited<ReturnType<typeof readDavClock>>>;
  private davTimer?: ReturnType<typeof setTimeout>;
  private davFlight?: Promise<SyncResult>;
  private davRunning?: DavTarget;
  private packRevision = 0;

  constructor(private readonly onSiteRulesChanged: () => void = () => {}, private readonly onLock: () => void = () => {},
    private readonly onLoginMarksChanged: () => void = () => {}) {}

  get lockedForContinuation(): boolean {
    return !!this.files && !this.files.remoteKeyUpdate && this.engine?.is_unlocked() === false;
  }

  lockedFillCandidates(url: URL, kind: FillKind): Promise<FillCandidate[] | null> {
    return this.enqueue(async check => {
      const files = this.files;
      if (!files || this.engine?.is_unlocked() || this.settings?.lockedAccountListEnabled === false) return null;
      try {
        if (await this.needsRemoteKey(files)) return null;
        const { [LOCKED_ACCOUNT_INDEX_KEY]: index } = await browser.storage.local.get(LOCKED_ACCOUNT_INDEX_KEY);
        check();
        if (!index) return null;
        const state = await this.lockedAccountBinding(files, check);
        return state ? await matchLockedAccounts(index, state, webUrl(url.href), kind) : null;
      } catch (error) {
        if (error instanceof LockedAutofillDisabled) throw error;
        return null;
      }
    });
  }

  async shouldCopyAutofillOtp(): Promise<boolean> {
    try { return (await store.loadSettings()).autofillCopyOtpEnabled !== false; }
    catch { return false; }
  }

  handle(message: VaultMessage, diagnostic?: DavDiagnosticTrace): Promise<unknown> {
    if (message.type === 'lock') return this.lock();
    if (message.type === 'webdav-indicator') return davIndicator(this.davRunning,
      this.locking ? false : this.session && this.settings ? !sessionExpired(this.session, this.settings) : undefined);
    if (message.type === 'webdav-sync' || message.type === 'webdav-scheduled') return this.handleDavSync(message);
    return this.enqueue(check => this.dispatch(message, check, undefined, diagnostic));
  }

  commitCapturedLogin(message: Extract<VaultMessage, { type: 'autofill-save' }>, confirmSource: () => Promise<void>) {
    return this.enqueue(check => this.dispatch(message, check, confirmSource));
  }

  changeLoginMark(message: Extract<VaultMessage, { type: 'login-mark' }>, confirmSource: () => Promise<void>) {
    return this.enqueue(check => this.dispatch(message, check, confirmSource));
  }

  unlockFromInline(message: Extract<VaultMessage, { type: 'unlock' | 'unlock-pin' | 'unlock-prf' }>,
    identity: { vaultId: string; keyEpoch: number }, confirm: () => Promise<unknown>): Promise<VaultStatus> {
    return this.enqueue(async check => {
      if (this.engine!.is_unlocked() || this.files?.vaultId !== identity.vaultId ||
          this.files.keyEpoch !== identity.keyEpoch) throw new Error('密码库状态已变化，请重新选择。');
      const confirmPage = async () => { await confirm(); check(); };
      await confirmPage();
      return await this.dispatch(message, check, confirmPage) as VaultStatus;
    });
  }

  deliverInlineFill<T>(message: Extract<VaultMessage, { type: 'autofill-read' }>, context: {
    vaultId: string; keyEpoch: number; frameId: number; manual: boolean; markSet?: string;
  }, confirm: () => Promise<void>, deliver: (payload: FillPayload) => Promise<T>) {
    return this.enqueue(async check => {
      if (!this.session || !this.engine?.is_unlocked() || this.files?.vaultId !== context.vaultId ||
          this.files.keyEpoch !== context.keyEpoch || this.files.remoteKeyUpdate) {
        throw new Error('密码库状态已变化，请重新选择。');
      }
      const url = webUrl(message.url), settings = await this.readAutofillSettings(check);
      if (!context.manual && resolveSiteFlags(settings.sites, url).inlineDisabled) throw new Error('此网站已停用填充。');
      if (context.frameId === 0 && ['login', 'username', 'otp'].includes(message.kind) &&
          (await this.loginMarks.page(url, check)).policy.stamp !== context.markSet) {
        throw new Error('登录框标记已变化，请重新选择。');
      }
      await confirm();
      check();
      const payload = await this.dispatch({ ...message, groups: settings.equivalentDomains }, check) as FillPayload;
      await confirm();
      check();
      return deliver(payload);
    });
  }

  deliverContinuedLogin(request: import('./autofill-messages').ContinuedLogin, confirmSource: () => Promise<void>,
    deliver: (payload: FillPayload) => Promise<void>) {
    return this.enqueue(async check => {
      const files = this.files;
      if (!this.session || !this.engine?.is_unlocked() || files?.vaultId !== request.vaultId || files.keyEpoch !== request.keyEpoch) {
        throw new Error('密码库会话已变化，请重新点击填充。');
      }
      const url = webUrl(request.url);
      const settings = await this.readAutofillSettings(check);
      if (!request.manual && resolveSiteFlags(settings.sites, url).inlineDisabled) throw new Error('此网站已停用填充。');
      if (request.frameId === 0) {
        const { policy } = await this.loginMarks.page(url, check);
        if (policy.stamp !== request.markSet) throw new Error('登录框标记已变化，请重新点击。');
      }
      const candidates = this.fillCandidates(url, request.kind, settings.equivalentDomains, 2);
      if (candidates.length !== 1 || candidates[0]!.id !== request.id || candidates[0]!.requireReprompt) {
        throw new Error('匹配凭证已变化，请重新点击填充。');
      }
      await confirmSource();
      check();
      const payload = await this.dispatch({ type: 'autofill-read', id: request.id, url: request.url,
        kind: request.kind, groups: settings.equivalentDomains }, check) as FillPayload;
      await confirmSource();
      check();
      await deliver(payload);
    });
  }

  deliverStagedPassword(request: import('./autofill-messages').StagedLogin, confirmSource: () => Promise<void>,
    deliver: (password: string) => Promise<void>) {
    return this.enqueue(async check => {
      const engine = this.engine, files = this.files;
      if (!this.session || !engine?.is_unlocked() || files?.vaultId !== request.vaultId ||
          files.keyEpoch !== request.keyEpoch || files.remoteKeyUpdate) throw new Error('密码库会话已变化。');
      const url = webUrl(request.url);
      const settings = await this.readAutofillSettings(check);
      if (!request.manual && resolveSiteFlags(settings.sites, url).inlineDisabled) throw new Error('此网站已停用填充。');
      if (request.frameId === 0) {
        const { policy } = await this.loginMarks.page(url, check);
        if (policy.stamp !== request.markSet) throw new Error('登录框标记已变化。');
      }
      const account = this.loginFillData(request.id, false);
      if (!account || account.username !== request.account ||
          !loginUrisMatch(account.uris, url, settings.equivalentDomains)) throw new Error('匹配凭证已变化。');
      await confirmSource();
      check();
      let password: string;
      if (account.requireReprompt) {
        const payload = await this.dispatch({ type: 'autofill-read', kind: 'login', id: request.id, url: request.url,
          groups: settings.equivalentDomains, proof: request.proof }, check) as FillPayload;
        password = payload.values.password ?? '';
      } else password = engine.staged_login_password(request.id);
      if (!password) throw new Error('匹配凭证已变化。');
      await confirmSource();
      check();
      await deliver(password);
    });
  }

  private enqueue<T>(operation: (check: () => void) => Promise<T>): Promise<T> {
    const generation = this.generation;
    const run = this.tail.then(async () => {
      const check = () => { if (generation !== this.generation) throw new Error('密码库已锁定，请重新解锁。'); };
      if (this.locking) await this.locking;
      check();
      await this.prepare();
      check();
      const previousFiles = this.files;
      const previousSession = this.session;
      const previousPolicy = this.lockedAccountPolicyRevision;
      const previousEnabled = this.settings?.lockedAccountListEnabled !== false;
      const value = await operation(check);
      check();
      const files = this.files;
      if (files && this.settings?.lockedAccountListEnabled !== false && this.session &&
          (previousSession !== this.session || previousFiles?.head !== files.head ||
            previousFiles?.snap !== files.snap || previousFiles?.packRules !== files.packRules ||
            previousFiles?.localPackRules !== files.localPackRules || previousPolicy !== this.lockedAccountPolicyRevision ||
            !previousEnabled)) {
        await this.refreshLockedAccounts(files, check).catch(() => undefined);
        check();
      }
      return value;
    });
    this.tail = run.catch(() => undefined);
    return run;
  }

  scanOtp(source: ScanSource, signal: AbortSignal): Promise<ScanTicket> {
    return this.enqueue(async check => {
      signal.throwIfAborted();
      if (!this.files || !this.session || !this.engine?.is_unlocked()) throw new Error('请先解锁密码库。');
      const session = this.session;
      const vaultId = this.files.vaultId;
      const checkSession = () => {
        check();
        if (this.session !== session || this.files?.vaultId !== vaultId) throw new Error('密码库会话已改变，请重新扫描。');
      };
      webUrl(source.url);
      await this.touch();
      const wait = 600 - (performance.now() - this.lastCaptureMs);
      if (wait > 0 && !signal.aborted) await new Promise<void>(resolve => {
        const finish = () => {
          clearTimeout(timer);
          signal.removeEventListener('abort', finish);
          resolve();
        };
        const timer = setTimeout(finish, wait);
        signal.addEventListener('abort', finish, { once: true });
      });
      signal.throwIfAborted();
      checkSession();
      let captureMs = 0;
      const scanned = await offscreen<Omit<QrScan, 'timings'> & { timings: Omit<QrScan['timings'], 'captureMs'> }>('scan-otp', async () => {
        await checkScanSource(source, signal);
        checkSession();
        this.lastCaptureMs = performance.now();
        let data: string;
        try {
          data = await browser.tabs.captureVisibleTab(source.windowId, { format: 'jpeg', quality: 95 });
        } catch (error) {
          if (/activeTab|all_urls|permission/i.test(error instanceof Error ? error.message : String(error))) {
            throw new Error('截图尚未授权。请先点击浏览器工具栏的 Vault 图标，再扫描当前网站的二维码。');
          }
          throw new Error('浏览器暂时无法截图，请稍后重试。');
        }
        captureMs = performance.now() - this.lastCaptureMs;
        signal.throwIfAborted();
        checkSession();
        return data;
      });
      await checkScanSource(source, signal);
      checkSession();
      if (!scanned.values.length) throw new Error('没有找到验证码二维码。请把完整二维码显示在当前页面，或手动粘贴密钥。');
      return { scan: { values: scanned.values, timings: { ...scanned.timings, captureMs } }, checkSession };
    });
  }

  passkeyAvailable(origin: string): Promise<boolean> {
    return this.enqueue(async check => !!this.session && !await this.passkeyDisabled(origin, check));
  }

  private async passkeyDisabled(origin: string, check: () => void) {
    const { sites } = await this.readAutofillSettings(check);
    return resolveSiteFlags(sites, webUrl(origin)).passkeyDisabled;
  }

  passkeyCandidates(request: TrustedRequest): Promise<PasskeyCandidate[]> {
    return this.enqueue(async check => {
      if (!this.session || await this.passkeyDisabled(request.origin, check)) throw new Error('Passkey 已停用或密码库已锁定。');
      const { key, wrap } = this.session;
      const { head, snap } = this.files!;
      const json = await derive<string>('passkey:candidates', [key, wrap, head, snap, JSON.stringify(request)]);
      check();
      return JSON.parse(json) as PasskeyCandidate[];
    });
  }

  passkeyAnswer(request: TrustedRequest, selection: PasskeySelection, current: () => void): Promise<PasskeyResolution> {
    return this.enqueue(async generationCheck => {
      const check = () => { generationCheck(); current(); };
      check();
      if (!this.session || await this.passkeyDisabled(request.origin, check)) throw new Error('Passkey 已停用或密码库已锁定。');
      if (selection.proof) await this.verify(selection.proof, check);
      check();
      const { key, wrap } = this.session;
      const active = this.files!;
      const anchor = await store.loadRemoteAnchor(active.vaultId);
      check();
      const result = await derive<PasskeyPerformResult>('passkey:perform', [
        key, wrap, active.head, active.snap, JSON.stringify(request), JSON.stringify({
          itemId: selection.itemId, credentialId: selection.credentialId, verified: !!selection.proof,
          increment: selection.increment === true && request.kind === 'register', now: Date.now(),
        }),
        anchor?.appliedHead ?? new Uint8Array(), anchor?.appliedSnap ?? new Uint8Array(),
      ]);
      check();
      if (result.type === 'already-registered') return result;
      if (result.snap.length) {
        const files = { ...active, head: new Uint8Array(result.head), snap: new Uint8Array(result.snap),
          updatedAtMs: Date.now(), everHadRecords: true, changesSinceBackup: active.changesSinceBackup + 1 };
        const saved = await this.persistMutation(files, check);
        this.engine!.restore_from_session(key, wrap, saved.head, saved.snap);
      }
      check();
      return { type: 'answer', value: JSON.parse(result.reply) as PasskeyReply };
    });
  }

  lock(invalidatePending = true): Promise<void> {
    if (invalidatePending) this.generation++;
    this.engine?.lock_and_zeroize();
    this.session?.key.fill(0);
    this.session?.wrap.fill(0);
    this.session = undefined;
    this.autofill = undefined;
    this.loginMarks.clear();
    this.auditAbort.abort(new Error('密码库已锁定，请重新解锁。'));
    this.auditAbort = new AbortController();
    this.davAbort.abort();
    this.davRequests.reset();
    this.davAbort = new AbortController();
    clearTimeout(this.davTimer);
    this.davTimer = undefined;
    this.davClock = undefined;
    this.davRunning = undefined;
    // Clearing after a pending session refresh prevents it from recreating a
    // recoverable session after the key has been revoked.
    const clear = this.sessionWrite
      ? this.sessionWrite.catch(() => undefined).then(() => store.clearSessionState()) : store.clearSessionState();
    const locking = clear.then(async () => {
      this.notifyDavIndicator();
      await browser.alarms.clear(LOCK_ALARM);
      await browser.alarms.clear(DAV_LEGACY_ALARM);
    });
    // Requests arriving after lock began must not read the session being erased.
    this.locking = locking;
    this.onLock();
    void browser.runtime.sendMessage({ target: 'vault-event', type: 'locked' }).catch(() => undefined);
    void locking.then(() => {
      if (this.locking === locking) this.locking = undefined;
    }, () => undefined);
    return locking;
  }

  async lockExpiredSession(): Promise<boolean> {
    const { session, settings } = this;
    if (!session || !settings) {
      return !(await this.handle({ type: 'status' }) as VaultStatus).unlocked;
    }
    // Don't queue an expired in-memory session behind a slow derivation.
    if (!sessionExpired(session, settings)) return false;
    await this.lock();
    return true;
  }

  private needsRemoteKey(files: store.VaultFiles) {
    return files.remoteKeyUpdate ?? store.loadRemoteAnchor(files.vaultId).then(anchor => !!anchor?.observedHead);
  }

  private async prepare() {
    const generation = this.generation;
    const cold = !this.core;
    const profile = import.meta.env.WXT_WAKE_PROFILE === '1' && cold;
    if (cold) performance.mark('vault:prepare');
    const memorySession = this.session;
    const readSession = memorySession ? undefined :
      profile ? profileWake('session-storage', store.loadSessionState) : store.loadSessionState();
    try {
      const [core, settings, files, saved, idle] = await Promise.all([
        this.core ?? loadVaultCore(),
        profile ? profileWake('local-storage', store.loadSettings) : store.loadSettings(),
        profile ? profileWake('indexeddb', store.loadVaultFiles) : store.loadVaultFiles(),
        memorySession ?? readSession,
        readSession
          ? (profile ? profileWake('idle', () => browser.idle.queryState(IDLE_DETECTION_SECONDS)) : browser.idle.queryState(IDLE_DETECTION_SECONDS))
          : undefined,
      ]);
      if (profile) performance.mark('vault:wake:prepare-joined');
      if (generation !== this.generation) return;
      this.core = core;
      this.engine ??= new core.WasmVaultEngine();
      this.settings = settings;
      this.files = files;
      if (!files) await this.clearLockedAccounts().catch(() => undefined);
      if (!saved) return;
      if (!files || idle === 'locked' || sessionExpired(saved, settings)) {
        await this.lock(false);
        return;
      }
      // An interrupted sync can persist a new remote wrap before clearing storage.session.
      let needsRemoteKey = files.remoteKeyUpdate;
      if (!memorySession && needsRemoteKey === undefined) {
        const started = profile ? performance.now() : 0;
        needsRemoteKey = await this.needsRemoteKey(files);
        if (profile) performance.measure('vault:wake:remote-anchor', { start: started });
        if (generation !== this.generation) return;
        this.files = { ...files, remoteKeyUpdate: needsRemoteKey };
      }
      if (needsRemoteKey) {
        await this.lock(false);
        return;
      }
      try {
        if (memorySession) return;
        performance.mark('vault:restore-compute-start');
        this.engine.restore_from_session(saved.key, saved.wrap, files.head, files.snap);
        this.session = saved;
        performance.mark('vault:session-restored');
        // Older session records do not have the non-sensitive toolbar projection.
        // Refresh it after session restoration without waiting on toolbar painting.
        this.notifyDavIndicator();
      } catch { await this.lock(false); }
    } finally {
      // A lock or failed parallel read can abandon a copy read from session storage.
      void readSession?.then(saved => {
        if (saved && saved !== this.session) {
          saved.key.fill(0);
          saved.wrap.fill(0);
        }
      }, () => undefined);
    }
  }

  private status(): VaultStatus {
    return { configured: !!this.files, unlocked: !!this.engine?.is_unlocked(), pinEnabled: !!this.settings?.pinWrap,
      ...(this.settings?.lockedAccountListEnabled !== undefined && { lockedAccountListEnabled: this.settings.lockedAccountListEnabled }),
      ...(this.settings?.autofillCopyOtpEnabled !== undefined && { autofillCopyOtpEnabled: this.settings.autofillCopyOtpEnabled }),
      prf: this.settings?.prf ? { credentialId: this.settings.prf.credentialId, salt: this.settings.prf.salt } : undefined,
      vaultId: this.files?.vaultId, keyEpoch: this.files?.keyEpoch,
      autoLockMinutes: this.settings!.autoLockMinutes, changesSinceBackup: this.files?.changesSinceBackup ?? 0,
      localChangeCount: this.files ? localChangeCount(this.files) : 0,
      ...(this.files?.backedUpChangeCount !== undefined && { localBackupConfirmed: true as const }),
      ...(this.files?.localBackupConfirmedAt !== undefined && { localBackupConfirmedAt: this.files.localBackupConfirmedAt }) };
  }

  private async activate(key: Uint8Array, wrap: number[], check: () => void) {
    check();
    this.engine!.restore_from_session(key, new Uint8Array(wrap), this.files!.head, this.files!.snap);
    this.session?.key.fill(0);
    this.session = { key: new Uint8Array(key), wrap: new Uint8Array(wrap), unlockedAtMs: Date.now(), lastActivityMs: Date.now() };
    try {
      await this.touch();
      check();
      this.notifyDavIndicator();
      this.scheduleDav(1200, 'unlock');
    } catch (error) { await this.lock(); throw error; }
  }

  private clearLockedAccounts() {
    return browser.storage.local.remove(LOCKED_ACCOUNT_INDEX_KEY);
  }

  private async lockedAccountPolicy(files: store.VaultFiles, check: () => void): Promise<LockedAccountPolicy | null> {
    if (files.packRules) {
      const pack = (await store.loadRemoteAnchor(files.vaultId))?.pack;
      check();
      if (!pack) return null;
      return { kind: `pack:${pack.siteRules}`, pack: true,
        ciphertext: pack.siteRules === 'applied' ? files.packRules : files.localPackRules };
    }
    const stored = await browser.storage.local.get<{ autofillSealed?: { vaultId: string; bytes: number[] }; autofill?: unknown }>(
      ['autofillSealed', 'autofill']);
    check();
    const sealed = stored.autofillSealed;
    if (!sealed) return stored.autofill ? null : { kind: 'local:none', pack: false };
    if (sealed.vaultId !== files.vaultId || !Array.isArray(sealed.bytes) || sealed.bytes.length > 256 * 1024 + 1024 ||
        !sealed.bytes.every(byte => Number.isInteger(byte) && byte >= 0 && byte <= 255)) return null;
    return { kind: 'local:sealed', pack: false, ciphertext: new Uint8Array(sealed.bytes) };
  }

  private async lockedAccountBinding(files: store.VaultFiles, check: () => void) {
    const policy = await this.lockedAccountPolicy(files, check);
    return policy ? lockedAccountState(files.vaultId, files.keyEpoch, files.head, files.snap, policy.kind, policy.ciphertext) : null;
  }

  private async refreshLockedAccounts(files: store.VaultFiles, check: () => void) {
    const session = this.session;
    if (!session || !this.engine?.is_unlocked()) return;
    try {
      if (await this.needsRemoteKey(files)) { check(); await this.clearLockedAccounts(); return; }
      const policy = await this.lockedAccountPolicy(files, check);
      if (!policy) { await this.clearLockedAccounts(); return; }
      const [state, stored] = await Promise.all([
        lockedAccountState(files.vaultId, files.keyEpoch, files.head, files.snap, policy.kind, policy.ciphertext),
        browser.storage.local.get(LOCKED_ACCOUNT_INDEX_KEY),
      ]);
      check();
      if (await lockedAccountIndexIsCurrent(stored[LOCKED_ACCOUNT_INDEX_KEY], state)) return;
      check();
      const settings = !policy.ciphertext ? { sites: {}, equivalentDomains: [] } : policy.pack
        ? await openPackRules(session, policy.ciphertext)
        : this.validateAutofillSettings(JSON.parse(await derive<string>('open-preferences',
          [session.key, session.wrap, policy.ciphertext])));
      check();
      const summaries = (JSON.parse(this.engine.list_summaries_json()) as ItemSummary[])
        .filter(summary => summary.kind === 'login' && !summary.trashed);
      if (summaries.length > LOCKED_ACCOUNT_LIMIT) { await this.clearLockedAccounts(); return; }
      const accounts: LockedAccountSource[] = [];
      for (const { id, title } of summaries) {
        const data = this.loginFillData(id, true);
        if (!data || !data.uris.length) continue;
        accounts.push({ itemId: id, title, username: data.username, uris: data.uris,
          requireReprompt: data.requireReprompt, hasOtp: !!data.otpKind });
      }
      const index = await buildLockedAccountIndex(state, accounts, settings);
      check();
      if (index) await browser.storage.local.set({ [LOCKED_ACCOUNT_INDEX_KEY]: index });
      else await this.clearLockedAccounts();
    } catch {
      check();
      await this.clearLockedAccounts();
    }
  }

  private async touch() {
    const session = this.session;
    if (!session) throw new Error('请先解锁密码库。');
    session.lastActivityMs = Date.now();
    const minutes = this.settings!.autoLockMinutes;
    const expiresAt = minutes === null ? null : session.lastActivityMs + minutes * 60_000;
    const refresh = store.saveSessionState(session, { vaultId: this.files!.vaultId, expiresAt });
    this.sessionWrite = refresh;
    try { await refresh; }
    finally { if (this.sessionWrite === refresh) this.sessionWrite = undefined; }
    if (this.session === session && expiresAt !== null) await browser.alarms.create(LOCK_ALARM, { when: expiresAt });
  }

  private async verify(proof: Proof | undefined, check: () => void) {
    if (!proof || !['master', 'pin'].includes(proof.method) || typeof proof.secret !== 'string') throw new Error('需要再次验证主密码或 PIN。');
    if (proof.method === 'pin') {
      await this.withPinAttempt(proof.secret, check, true);
    } else await this.verifyMaster(proof, check);
  }

  private async verifyMaster(proof: Proof | undefined, check: () => void) {
    if (proof?.method !== 'master' || typeof proof.secret !== 'string') throw new Error('需要再次验证主密码。');
    if (proof.secret.length > 1024) throw new Error('主密码验证失败。');
    const valid = await derive<boolean>('wasm_verify_master_password', [this.files!.head, proof.secret]);
    check();
    if (!valid) throw new Error('主密码验证失败。');
  }

  private async withPinAttempt(pin: string, check: () => void, verifyOnly = false,
    confirmPage?: () => Promise<void>): Promise<number[] | boolean> {
    const settings = this.settings!;
    if (!settings.pinWrap || settings.pinFailures >= 5) throw new Error('PIN 已禁用，请使用主密码解锁。');
    const wrap = new Uint8Array(settings.pinWrap);
    // Count before expensive work, so terminating the worker cannot reset the attempt budget.
    settings.pinFailures++;
    if (settings.pinFailures >= 5) delete settings.pinWrap;
    await store.saveSettings(settings);
    const key = randomBytes(32);
    try {
      const result = verifyOnly
        ? await derive<boolean>('wasm_verify_pin_wrap', [wrap, pin])
        : await derive<number[]>('wasm_unlock_with_pin_wrap', [this.files!.head, wrap, pin, key]);
      check();
      if (result === false) throw new Error('PIN 验证失败');
      settings.pinWrap = new Uint8Array(wrap);
      settings.pinFailures = 0;
      await store.saveSettings(settings);
      check();
      if (!verifyOnly) {
        await confirmPage?.();
        await this.activate(key, result as number[], check);
      }
      return result;
    } catch (error) {
      if (settings.pinFailures >= 5) throw new Error('PIN 连续验证失败，快捷解锁已移除，请使用主密码。');
      throw error;
    } finally { key.fill(0); wrap.fill(0); }
  }

  private async verifyItem(proof: import('./vault-messages').ItemProof | undefined, check: () => void) {
    if (proof?.method !== 'prf') return this.verify(proof, check);
    const prf = this.settings!.prf;
    if (!prf) throw new Error('未设置系统解锁。');
    if (!Array.isArray(proof.output) || proof.output.length !== 32 ||
      !proof.output.every(byte => Number.isInteger(byte) && byte >= 0 && byte <= 255)) {
      throw new Error('系统验证失败，请改用 PIN 或主密码。');
    }
    const output = new Uint8Array(proof.output);
    const key = randomBytes(32);
    let wrap: Uint8Array | undefined;
    try {
      wrap = this.core!.wasm_unlock_with_prf_wrap(this.files!.head, new Uint8Array(prf.wrap), output, key);
    } catch {
      throw new Error('系统验证失败，请改用 PIN 或主密码。');
    } finally { output.fill(0); key.fill(0); wrap?.fill(0); }
    check();
  }

  private async requireItemProof(id: string, proof: import('./vault-messages').ItemProof | undefined, check: () => void) {
    const summary = (JSON.parse(this.engine!.list_summaries_json()) as ItemSummary[]).find(item => item.id === id);
    if (!summary) throw new Error('条目不存在。');
    if (summary.requireReprompt) await this.verifyItem(proof, check);
  }

  private async generateOtp(setup: string, check: () => void) {
    this.davClock ??= readDavClock(this.files!.vaultId).catch(() => undefined);
    const offset = davClockOffset(await this.davClock);
    check();
    const code = JSON.parse(await derive<string>('generate-otp', [setup, Math.floor(Date.now() / 1000), offset])) as OtpWorkerCode;
    check();
    if (code.validTo !== null) code.validTo -= offset;
    return code;
  }

  private async persistMutation(files: store.VaultFiles, check: () => void,
    { resolvedAnchor, replacementClock, restoredConflicts, loginMarkConflicts, markOnly }: {
      resolvedAnchor?: store.RemoteAnchor; replacementClock?: JournalClock; restoredConflicts?: Uint8Array;
      loginMarkConflicts?: number; markOnly?: boolean;
    } = {}) {
    const current = this.files!;
    const { key, wrap } = this.session!;
    const anchor = resolvedAnchor ?? await store.loadRemoteAnchor(files.vaultId);
    check();
    if (markOnly && !anchor?.pack) {
      await store.saveVaultFiles(files, undefined, undefined, true);
      this.files = files;
      check();
      return files;
    }
    const { clock, legacy } = await store.loadJournal(current.vaultId);
    check();
    // Mark pending before a durable edit. If the worker stops between writes,
    // the next status can reconcile conservatively without showing a green check.
    if (anchor) await this.markDavPending(files.vaultId, check);
    if (anchor?.pack) {
      const identity = replacementClock ?? clock ?? nextJournalVersion(undefined, Date.now()).state;
      const protectedRows = resolvedAnchor ? undefined : anchor.conflicts;
      const marked = await derive<{ head: number[]; snap: number[] } | null>('sync:pack-edit', [key, wrap,
        current.head, current.snap, files.head, files.snap, identity.deviceId, protectedRows ?? new Uint8Array()]);
      const saved = marked ? { ...files, head: new Uint8Array(marked.head), snap: new Uint8Array(marked.snap) } : files;
      check();
      await store.saveRemoteAnchor({ ...anchor, conflicts: restoredConflicts ?? anchor.conflicts,
        pack: { ...anchor.pack, dirty: true, ...(loginMarkConflicts !== undefined && { loginMarkConflicts }) } }, saved, identity, false, false);
      this.packRevision++;
      this.files = saved;
      check();
      notifyDavPending();
      return saved;
    }
    const version = nextJournalVersion(replacementClock ?? clock, Date.now());
    check();
    if (!resolvedAnchor) {
      const staged = anchor?.conflicts;
      check();
      if (staged?.length) await derive<void>('sync:guard-staged', [key, wrap, current.head, current.snap, files.head, files.snap, staged]);
    }
    const bytes = await derive<number[]>('sync:local-wal', [key, wrap, version.id, version.state.deviceId,
      current.head, current.snap, files.head, files.snap, legacy]);
    check();
    await store.saveVaultFiles(files, { ...version, bytes: new Uint8Array(bytes), replaceLegacy: legacy }, resolvedAnchor);
    this.files = files;
    this.scheduleDav(2500);
    check();
    return files;
  }

  private async saveMutation(mutate: () => Mutation, check: () => void) {
    let result: Mutation | undefined;
    try {
      check();
      result = mutate();
      const snap = result.snap_bytes;
      if (!snap.length) return 0; // An explicit no-op has no new encrypted snapshot.
      const files = { ...this.files!, head: result.head_bytes, snap, updatedAtMs: Date.now(),
        changesSinceBackup: (this.files!.changesSinceBackup ?? 0) + result.count,
        everHadRecords: this.files!.everHadRecords || result.count > 0 };
      const saved = await this.persistMutation(files, check);
      if (saved !== files) this.engine!.restore_from_session(this.session!.key, this.session!.wrap, saved.head, saved.snap);
      return result.count;
    } catch (error) {
      // A rejected WASM mutation may have changed in-memory items before encoding failed.
      // Restore the committed snapshot before serving any further reads or writes.
      if (this.session) {
        try { this.engine!.restore_from_session(this.session.key, this.session.wrap, this.files!.head, this.files!.snap); }
        catch { await this.lock(); }
      }
      const text = capacityErrorText(error);
      if (text) throw new Error(text);
      throw error;
    } finally { result?.free(); }
  }

  private async createLinkedVault(message: Extract<VaultMessage, { type: 'webdav-create' }>, check: () => void, diagnostic?: DavDiagnosticTrace) {
    if (message.deviceName != null && (typeof message.deviceName !== 'string' || new TextEncoder().encode(message.deviceName).length > 240))
      throw new Error('请填写有效的设备名称。');
    if (this.files) {
      if (!this.session || !this.engine?.is_unlocked()) throw new Error('请先解锁本机密码库。');
      await this.verifyMaster({ method: 'master', secret: message.masterPassword }, check);
      if (await store.loadRemoteAnchor(this.files.vaultId)) throw new Error('此密码库已连接网盘。未创建新库。');
      await this.loginMarks.migrate(check);
    } else this.validatePassword(message.masterPassword);
    if (!message.input && !this.session) throw new Error('请填写网盘连接信息。');
    await requireDavHealthy();
    check();
    const key = this.session?.key ?? randomBytes(32);
    const existing = this.files;
    const config = message.input ? webDavConfig(message.input) : await openSavedDav(this.session!, existing!.vaultId);
    let session: store.SessionState | undefined;
    let material: Uint8Array<ArrayBuffer> | undefined;
    try {
      const transport = new PackTransport(config, this.davRequests.context(config, { check, signal: this.davAbort.signal, diagnostic }));
      const endpoint = await endpointFingerprint(config.url);
      const localRules = existing ? await this.readAutofillSettings(check) : emptySiteRules();
      const sourceStamp = existing && `${await digestHex(new Uint8Array(existing.head))}:${await digestHex(new Uint8Array(existing.snap))}`;
      const pending = await store.loadPackSetup(endpoint);
      check();
      if (pending && (existing ? pending.version.vaultId !== existing.vaultId : !!pending.source))
        throw new Error('此目录有另一密码库的未完成建库记录。未覆盖原库，请选择其他同步目录。');
      if (pending && (existing ? pending.version.vaultId === existing.vaultId : !pending.source)) {
        const { version, ciphertext, clock, source, recovery } = pending;
        if (existing) session = this.session!;
        else {
          const verified = await derive<RemoteHeadInfo>('sync:unlock-head', [version.head!, key, message.masterPassword, false]);
          session = { key, wrap: new Uint8Array(verified.wrap), unlockedAtMs: Date.now(), lastActivityMs: Date.now() };
          verified.wrap.fill(0);
        }
        const keyEpoch = existing?.keyEpoch ?? version.keyEpoch;
        material = await packMaterial(session);
        const initial = await openPackContent(material, version, ciphertext);
        if (version.keyEpoch !== keyEpoch) initial.head = new Uint8Array(await derive<number[]>('sync:rebase-wrap', [
          session.key, session.wrap, existing!.head, initial.head, initial.snap,
        ]));
        const view = await inspectPack(session, initial, version);
        const rulesUnchanged = JSON.stringify(await openPackRules(session, view.rules)) === JSON.stringify(validatePackRules(localRules));
        const recoveryCode = recovery && await openSetupRecovery(material, version, recovery);
        check();
        const initialized = await transport.create(material, version, ciphertext);
        const listing = await transport.list(material, version.vaultId, [version]);
        check();
        const anchor = newPackAnchor(endpoint, listing, version, view, version.head!, 'applied');
        const edited = !!existing && (source !== sourceStamp || !rulesUnchanged);
        if (edited) anchor.pack!.dirty = true;
        if (version.keyEpoch !== keyEpoch) anchor.rotationFrom = version.keyEpoch;
        const files = edited ? { ...existing!, packRules: rulesUnchanged ? view.rules : await sealPackRules(session, localRules) }
          : applyPackFiles({ ...existing, vaultId: version.vaultId, keyEpoch, head: view.head, snap: view.snap,
            updatedAtMs: Date.now(), changesSinceBackup: existing?.changesSinceBackup ?? 0 }, view);
        await saveDavConnection(provedPackConnection(config, transport), session, files.vaultId, initialized.offsetSeconds, check);
        await store.saveRemoteAnchor(anchor, files, clock, !existing);
        check();
        this.files = files;
        this.autofill = undefined;
        if (!existing) await this.activate(key, Array.from(session.wrap), check);
        else this.engine!.restore_from_session(key, session.wrap, files.head, files.snap);
        const now = Date.now();
        await this.reflectDavProgress(check, { linked: true, writable: true, cloudCopyAt: now,
          ...(!edited && listing.tips.length === 1 && { outcome: 'settled', lastSuccessAt: now, writableSyncAt: now }) });
        await store.clearPackSetup(endpoint);
        return recoveryCode ? { recoveryCode, vaultId: files.vaultId } : undefined;
      }
      const profile = await deviceProfile();
      check();
      const output = existing ? undefined : await derive<Created>('wasm_create_new_vault', [message.masterPassword, 65536, 3, 4, key, Date.now()]);
      check();
      session = this.session ?? { key, wrap: new Uint8Array(output!.wrap), unlockedAtMs: Date.now(), lastActivityMs: Date.now() };
      const { wrap } = session;
      const vaultId = existing?.vaultId ?? output!.vaultId;
      const keyEpoch = existing?.keyEpoch ?? output!.keyEpoch;
      const clock = (await store.loadJournal(vaultId)).clock;
      const journal = nextJournalVersion(clock, Date.now());
      check();
      const localHead = existing?.head ?? new Uint8Array(output!.head);
      const localSnap = existing?.snap ?? new Uint8Array(output!.snap);
      const tracked = await derive<ReplayOutput>('sync:device-change', [key, wrap, localHead, localSnap, JSON.stringify({
        action: 'track', id: journal.state.deviceId, tag: journal.state.tag, name: message.deviceName?.trim() || profile.suggestedName,
        system: profile.system, browser: profile.browserLabel, version: browser.runtime.getManifest().version, time: Date.now(),
      })]);
      if (tracked.count === 0 && existing && (existing.everHadRecords ?? localChangeCount(existing) > 0))
        throw new Error('曾包含凭证的库目前为空，未向网盘发布。请先恢复本地数据。');
      const rules = await sealPackRules(session, localRules);
      const initial = fromPackMerge(tracked, rules);
      const genesis = await derive<{ head: number[]; snap: number[] }>('sync:genesis',
        [key, wrap, initial.head, initial.snap, journal.id, journal.state.deviceId]);
      const head = new Uint8Array(genesis.head);
      check();
      const authenticated = await derive<RemoteHeadInfo>('sync:authenticate-head', [head, key, wrap]);
      const view = await inspectPack(session, { ...initial, head: new Uint8Array(authenticated.localHead), snap: new Uint8Array(genesis.snap) });
      material = await packMaterial(session);
      check();
      const identity = { id: newPackVersionId(), vaultId };
      const cipher = await sealPackContent(material, identity, view);
      const version = await preparePackVersion({ ...identity, packageEncoding: transport.newPackageEncoding,
        head, keyEpoch, parents: [], createdAt: Date.now(),
        requiredCapability: view.loginMarksSupported ? LOGIN_MARKS_CAPABILITY : undefined }, cipher);
      const recovery = output && await sealSetupRecovery(material, version, output.recoveryCode);
      check();
      await store.savePackSetup(endpoint, { version, ciphertext: cipher, source: sourceStamp, clock: journal.state, recovery });
      check();
      const initialized = await transport.create(material, version, cipher);
      const listing = await transport.list(material, vaultId, [version]);
      check();
      const files = applyPackFiles({ ...existing, vaultId, keyEpoch, head: view.head, snap: view.snap,
        updatedAtMs: Date.now(), changesSinceBackup: existing?.changesSinceBackup ?? 0 }, view);
      await saveDavConnection(provedPackConnection(config, transport), session, vaultId, initialized.offsetSeconds, check);
      await store.saveRemoteAnchor(newPackAnchor(endpoint, listing, version, view, head, 'applied'), files, journal.state, !existing);
      check();
      this.files = files;
      this.autofill = undefined;
      if (!existing) await this.activate(key, Array.from(wrap), check);
      else this.engine!.restore_from_session(key, wrap, files.head, files.snap);
      const now = Date.now();
      await this.reflectDavProgress(check, { linked: true, writable: true, cloudCopyAt: now,
        ...(listing.tips.length === 1 && { outcome: 'settled', lastSuccessAt: now, writableSyncAt: now }) });
      await store.clearPackSetup(endpoint);
      return output ? { recoveryCode: output.recoveryCode, vaultId: files.vaultId } : undefined;
    } finally {
      config.password = ''; config.username = '';
      material?.fill(0);
      if (!existing) { key.fill(0); session?.wrap.fill(0); }
    }
  }

  private async joinRemoteVault(message: Extract<VaultMessage, { type: 'webdav-join' | 'webdav-merge' }>, check: () => void) {
    const source = this.files;
    const sourceSession = this.session;
    if (message.type === 'webdav-merge') {
      if (!source || !sourceSession || !this.engine?.is_unlocked()) throw new Error('请先解锁本机源库。');
      if (await store.loadRemoteAnchor(source.vaultId)) throw new Error('此库已连接网盘。请使用加密备份迁移到另一密码库。');
      await this.verifyMaster(message.proof, check);
    } else if (source) throw new Error('本机已有密码库，请预览合并，不能直接覆盖。');
    if (!['master', 'recovery'].includes(message.method) || typeof message.secret !== 'string' || !message.secret || message.secret.length > 1024)
      throw new Error('请输入远端库自己的主密码或应急恢复码。');
    await requireDavHealthy();
    check();
    const config = message.input ? webDavConfig(message.input) : await openSavedDav(sourceSession!, source!.vaultId);
    clearDavWriteProof(config);
    const key = randomBytes(32);
    let wrap: Uint8Array | undefined;
    try {
      const context = this.davRequests.context(config, { check, signal: this.davAbort.signal });
      const transport = new PackTransport(config, context);
      const candidates = await transport.joinCandidates();
      check();
      if (candidates.length) return await this.joinWholeVault(message, config, transport, candidates, key, check);
      const client = new WebDavClient(config, context);
      const restored = await readRemoteVault(client, async head => {
        const result = await derive<RemoteHeadInfo>('sync:unlock-head', [head.bytes, key, message.secret, message.method === 'recovery']);
        check();
        wrap = new Uint8Array(result.wrap);
        result.wrap.fill(0);
        return result;
      }, async (head, snap, wal, history) => {
        const replay = await derive<ReplayOutput>('sync:replay', [key, wrap!, new Uint8Array(head.localHead), snap,
          packSyncFrames(wal), packSyncFrames(history)]);
        check();
        return replay;
      });
      const { authenticated, head, snap, objects, result } = restored;
      const files: store.VaultFiles = { vaultId: authenticated.vaultId, keyEpoch: authenticated.keyEpoch, head: new Uint8Array(result.head),
        snap: new Uint8Array(result.snap), updatedAtMs: Date.now(), changesSinceBackup: 0, remoteKeyUpdate: false };
      const anchor: store.RemoteAnchor = { vaultId: files.vaultId, endpoint: await endpointFingerprint(config.url), head: head.bytes, snap: snap.bytes,
        etag: head.etag, objects, appliedHead: files.head, appliedSnap: files.snap, hasRecords: result.count > 0, checkedAt: Date.now(),
        conflicts: new Uint8Array(result.conflicts), conflictCount: result.conflictCount, draftCount: result.draftCount };
      check();
      if (message.type === 'webdav-merge') {
        if (source!.vaultId === files.vaultId) throw new Error('两个库的身份相同。请使用新浏览器配置加入远端，或验证并导入 .vaultpack。');
        const stamp = [anchor.endpoint, ...(await Promise.all([source!.head, source!.snap, head.bytes, snap.bytes, packSyncFrames(objects)]
          .map(bytes => digestHex(new Uint8Array(bytes)))))].join(':');
        check();
        if (message.stamp !== undefined && message.stamp !== stamp) throw new Error('本机库或远端库已改动，请重新预览。');
        const sourceCount = await derive<number>('sync:verify-snapshot', [sourceSession!.key, sourceSession!.wrap, source!.head, source!.snap]);
        const merged = await derive<ReplayOutput>('sync:adopt', [sourceSession!.key, sourceSession!.wrap, source!.head, source!.snap,
          key, wrap!, files.head, files.snap, anchor.conflicts!]);
        check();
        if (message.stamp === undefined) {
          return { stamp, sourceCount, targetCount: result.count, mergedCount: merged.count,
            conflicts: merged.conflictCount } satisfies import('./vault-messages').DavJoinPreview;
        }
        if (source!.changesSinceBackup > 0) throw new Error('请先为本机源库下载最新的 .vaultpack 加密备份，再重新预览。');
        const next = { ...files, head: new Uint8Array(merged.head), snap: new Uint8Array(merged.snap),
          changesSinceBackup: sourceCount, everHadRecords: result.count > 0 || merged.count > 0 };
        const version = nextJournalVersion(undefined, Date.now(), Math.max(merged.hlc, result.hlc));
        const bytes = await derive<number[]>('sync:local-wal', [key, wrap!, version.id, version.state.deviceId,
          files.head, files.snap, next.head, next.snap, false]);
        check();
        const { autoLockMinutes, lockedAccountListEnabled, autofillCopyOtpEnabled } = this.settings!;
        const settings = { autoLockMinutes, lockedAccountListEnabled, autofillCopyOtpEnabled, pinFailures: 0 };
        await this.clearLockedAccounts();
        await store.saveSettings(settings);
        this.settings = settings;
        check();
        await store.adoptRemoteVault(source!, { ...anchor, conflicts: new Uint8Array(merged.conflicts),
          conflictCount: merged.conflictCount, draftCount: merged.draftCount }, next, { ...version, bytes: new Uint8Array(bytes), replaceLegacy: false });
        this.files = next;
        await this.lock(false);
        await this.activate(key, Array.from(wrap!), check);
        await saveDavConnection(config, this.session!, next.vaultId, restored.offsetSeconds, check);
        await this.reflectDavProgress(check, { linked: true, writable: false, cloudCopyAt: Date.now() });
        return this.status();
      }
      await store.saveRemoteAnchor(anchor, files, undefined, true);
      this.files = files;
      await this.activate(key, Array.from(wrap!), check);
      await saveDavConnection(config, this.session!, files.vaultId, restored.offsetSeconds, check);
      await this.reflectDavProgress(check, { linked: true, writable: false, cloudCopyAt: Date.now() });
      return this.status();
    } finally { key.fill(0); wrap?.fill(0); config.password = ''; config.username = ''; }
  }

  private async joinWholeVault(
    message: Extract<VaultMessage, { type: 'webdav-join' | 'webdav-merge' }>, config: WebDavConfig,
    transport: PackTransport, candidates: PackVersion[], key: Uint8Array, check: () => void,
  ) {
    const source = this.files, sourceSession = this.session;
    let session: store.SessionState | undefined;
    let material: Uint8Array<ArrayBuffer> | undefined;
    try {
      let unlocked: RemoteHeadInfo | undefined;
      for (const candidate of candidates) {
        try {
          unlocked = await derive<RemoteHeadInfo>('sync:unlock-head', [candidate.head!, key, message.secret, message.method === 'recovery']);
          break;
        } catch { check(); }
      }
      if (!unlocked) throw new Error('无法验证网盘密码库，请核对该库自己的主密码或恢复码。');
      const { vaultId, keyEpoch } = unlocked;
      session = { key, wrap: new Uint8Array(unlocked.wrap), unlockedAtMs: Date.now(), lastActivityMs: Date.now() };
      unlocked.wrap.fill(0);
      material = await packMaterial(session);
      check();
      const listing = await transport.list(material, vaultId);
      const wrap = await latestPackWrap(listing, session, vaultId);
      if (wrap.info.keyEpoch !== keyEpoch ||
          !await derive<boolean>('sync:same-wrap', [key, session.wrap, wrap.head, new Uint8Array(unlocked.localHead)]))
        throw new Error('网盘主密码已变化，请用该库当前主密码或恢复码重新加入。');
      check();
      const cached = new Map<string, Promise<PackView>>();
      const load = (version: PackVersion) => {
        const found = cached.get(version.id) ?? loadPackContent(transport, material!, version, session!, keyEpoch,
          new Uint8Array(unlocked!.localHead), check);
        cached.set(version.id, found);
        return found;
      };
      const first = [...listing.tips].sort((a, b) => a.id.localeCompare(b.id))[0]!;
      const firstView = await load(first);
      const endpoint = await endpointFingerprint(config.url);
      const anchor = newPackAnchor(endpoint, listing, first, firstView, wrap.head, 'pending');
      const view = listing.tips.length === 1 ? firstView : await combinePacks(listing, firstView, first.id, listing.tips, load, session, check);
      let nextAnchor = applyPackView(anchor, view);
      const joined = applyPackFiles({ vaultId, keyEpoch, head: view.head, snap: view.snap, updatedAtMs: Date.now(),
        changesSinceBackup: 0, remoteKeyUpdate: false }, view);
      let files = joined;
      const acceptTargetMarks = async () => {
        if (!view.loginMarksSupported) return;
        const authenticated = await readLoginMarkState(session!, joined, check);
        const state = files === joined ? authenticated : await readLoginMarkState(session!, files, check);
        files = { ...files, loginMarkChoices: await acceptSyncedLoginMarks(session!, files, state, check,
          files === joined ? undefined : { authenticated }) };
      };
      if (listing.tips.length > 1) nextAnchor = { ...nextAnchor, pack: { ...nextAnchor.pack!, integrated: listing.tips.map(tip => tip.id).sort() } };
      if (message.type === 'webdav-merge') {
        if (source!.vaultId === vaultId) throw new Error('两个库的身份相同。请使用新浏览器配置加入远端，或验证并导入 .vaultpack。');
        const stamp = [endpoint, await digestHex(new Uint8Array(source!.head)), await digestHex(new Uint8Array(source!.snap)),
          ...listing.tips.map(version => `${version.id}/${version.sha256}`).sort()].join(':');
        if (message.stamp !== undefined && message.stamp !== stamp) throw new Error('本机库或远端库已改动，请重新预览。');
        const sourceCount = await derive<number>('sync:verify-snapshot', [
          sourceSession!.key, sourceSession!.wrap, source!.head, source!.snap,
        ]);
        const output = await derive<ReplayOutput>('sync:pack-adopt', [sourceSession!.key, sourceSession!.wrap, source!.head, source!.snap,
          key, session.wrap, files.head, files.snap, view.conflicts]);
        check();
        if (message.stamp === undefined) return { stamp, sourceCount, targetCount: view.count, mergedCount: output.count,
          conflicts: output.conflictCount } satisfies import('./vault-messages').DavJoinPreview;
        if (source!.changesSinceBackup > 0) throw new Error('请先为本机源库下载最新的 .vaultpack 加密备份，再重新预览。');
        const merged = fromPackMerge(output, view.rules);
        files = { ...applyPackFiles(files, merged), changesSinceBackup: sourceCount };
        nextAnchor = applyPackView({ ...nextAnchor, pack: { ...nextAnchor.pack!, dirty: true } }, merged);
        await acceptTargetMarks();
        const clock = nextJournalVersion(undefined, Date.now(), output.hlc).state;
        const { autoLockMinutes, lockedAccountListEnabled, autofillCopyOtpEnabled } = this.settings!;
        const settings = { autoLockMinutes, lockedAccountListEnabled, autofillCopyOtpEnabled, pinFailures: 0 };
        await this.clearLockedAccounts();
        await store.saveSettings(settings);
        this.settings = settings;
        check();
        await store.adoptRemoteVault(source!, nextAnchor, files, clock);
        this.files = files;
        await this.lock(false);
      } else {
        await acceptTargetMarks();
        await store.saveRemoteAnchor(nextAnchor, files, undefined, true);
        this.files = files;
      }
      check();
      this.autofill = undefined;
      await this.activate(key, Array.from(session.wrap), check);
      await saveDavConnection(config, this.session!, vaultId, undefined, check);
      await this.reflectDavProgress(check, { linked: true, writable: false, cloudCopyAt: Date.now() });
      return this.status();
    } finally { material?.fill(0); session?.wrap.fill(0); }
  }

  private scheduleDav(wait = 1200, reason?: 'unlock') {
    if (!this.session || this.davTimer && wait < 2500) return;
    clearTimeout(this.davTimer);
    this.davTimer = setTimeout(() => {
      this.davTimer = undefined;
      void this.handle({ type: 'webdav-scheduled', reason }).catch(() => undefined);
    }, wait);
  }

  private notifyDavIndicator() {
    void refreshDavBadge(this.davRunning, !!this.session).catch(() => undefined);
    void browser.runtime.sendMessage?.({ target: 'vault-event', type: 'webdav-indicator' }).catch(() => undefined);
  }

  private async markDavPending(vaultId: string, check: () => void) {
    const target = await savedDavTarget(vaultId);
    if (target && await saveDavProgress(target, { pending: true }, check)) this.notifyDavIndicator();
  }

  private async reflectDavProgress(check: () => void, { target: activeTarget, ...update }: DavProgressUpdate & { target?: DavTarget } = {}) {
    const files = this.files;
    const target = activeTarget ?? (files && await savedDavTarget(files.vaultId));
    if (!files || !target || target.vaultId !== files.vaultId) return;
    const anchor = await store.loadRemoteAnchor(files.vaultId);
    const itemConflicts = anchor?.conflictCount ?? 0;
    const loginMarkConflicts = anchor?.pack?.loginMarkConflicts ?? 0;
    const siteConflicts = anchor?.pack?.ruleConflicts ?? 0;
    const pending = !!anchor && (anchor.pack ? hasPendingPackWork({ ...anchor, pack: { ...anchor.pack, checkFailed: false } }) :
      !!(anchor.draftCount || anchor.outbox || anchor.rotationFrom != null || anchor.localRestoreHeld || await store.hasPendingWal(files.vaultId)));
    check();
    // Only the verified, settled snapshot covers this local revision, not an earlier receipt or directory check.
    const localMarksNeedBackup = !anchor?.pack && (files.loginMarkLastChangeCount ?? 0) > (files.backedUpChangeCount ?? 0);
    const covered = anchor && !pending && !itemConflicts && !siteConflicts && !loginMarkConflicts && !localMarksNeedBackup &&
      update.writable && update.writableSyncAt !== undefined;
    const changed = await saveDavProgress(target, {
      conflicts: update.linked === false ? 0 : itemConflicts + siteConflicts + loginMarkConflicts,
      itemConflicts: update.linked === false ? 0 : itemConflicts,
      loginMarkConflicts: update.linked === false ? 0 : loginMarkConflicts,
      pending: update.linked === false ? false : pending, ...update,
      ...(covered && { writableSyncChangeCount: localChangeCount(files) }),
      ...(localMarksNeedBackup && { writableSyncChangeCount: undefined }),
    }, check);
    if (changed) this.notifyDavIndicator();
  }

  private async davConnectionStatus(check: () => void) {
    const { files, session } = this;
    const state = await davStatus(files?.vaultId);
    if (!files) return state;
    const anchor = await store.loadRemoteAnchor(files.vaultId);
    let linked = false;
    let writeVerified = false;
    if (session && state.saved) {
      check();
      const config = await openSavedDav(session, files.vaultId, anchor?.pack ? 'pack' : 'legacy');
      try {
        state.connection = summarizeSavedDav(config);
        if (state.paused) state.pauseRecovery = davPauseRecovery(state.paused, config);
        linked = !!anchor && anchor.endpoint === await endpointFingerprint(config.url);
        writeVerified = linked && !state.paused && !anchor?.localRestoreHeld && config.writeVerified === true;
      }
      finally { config.password = ''; config.username = ''; }
    }
    if (session) await this.reflectDavProgress(check, { linked, ...(state.paused ? {} : { writable: writeVerified }) });
    const indicator = await davIndicator(this.davRunning, !!session);
    if (!anchor || !linked) return { ...state, indicator, linked: false, writeVerified: false };
    return { ...state, indicator, linked: true, writeVerified, conflicts: anchor.conflictCount ?? 0, drafts: anchor.draftCount ?? 0,
      localRestoreHeld: !!anchor.localRestoreHeld, ...(anchor.pack && { format: 'pack' as const, siteRulesPending: anchor.pack.siteRules === 'pending',
        siteRulesApplied: anchor.pack.siteRules === 'applied', siteRuleConflicts: anchor.pack.ruleConflicts ?? 0,
        loginMarkConflicts: anchor.pack.loginMarkConflicts ?? 0,
        pending: hasPendingPackWork(anchor), checkFailed: anchor.pack.checkFailed === true }) };
  }

  private async remoteKeyUpdate(password: string, check: () => void) {
    const files = this.files;
    if (!files || typeof password !== 'string' || !password || password.length > 1024) throw new Error('请输入远端库的新主密码。');
    const anchor = await store.loadRemoteAnchor(files.vaultId);
    if (!anchor?.observedHead || !anchor.observedKeyEpoch) throw new Error('没有待验证的远端主密码更新。');
    check();
    const key = randomBytes(32);
    let wrap: Uint8Array | undefined;
    try {
      const remote = await derive<RemoteHeadInfo>('sync:unlock-head', [anchor.observedHead, key, password, false]);
      wrap = new Uint8Array(remote.wrap);
      remote.wrap.fill(0);
      if (remote.vaultId !== files.vaultId || remote.keyEpoch !== anchor.observedKeyEpoch || remote.keyEpoch < files.keyEpoch)
        throw new Error('不能使用旧版本的主密码包装。');
      check();
      const nextHead = new Uint8Array(await derive<number[]>('sync:rebase-wrap', [key, wrap, new Uint8Array(remote.localHead), files.head, files.snap]));
      check();
      const settings = this.settings!;
      delete settings.pinWrap; delete settings.prf; settings.pinFailures = 0;
      await store.saveSettings(settings);
      check();
      const nextFiles = { ...files, head: nextHead, keyEpoch: remote.keyEpoch, remoteKeyUpdate: false };
      await store.saveRemoteAnchor({ ...anchor, head: anchor.pack ? anchor.observedHead : anchor.head,
        observedHead: undefined, observedKeyEpoch: undefined, rotationFrom: undefined, checkedAt: undefined },
        nextFiles, undefined, false, false);
      this.files = nextFiles;
      await this.activate(key, Array.from(wrap), check);
      await this.reflectDavProgress(check, { outcome: 'waiting' });
      return this.status();
    } finally { key.fill(0); wrap?.fill(0); }
  }

  private handleDavSync(message: DavSyncMessage): Promise<SyncResult> {
    const active = this.davFlight;
    if (active) return message.type === 'webdav-scheduled' ? active :
      active.catch(() => undefined).then(() => this.handleDavSync(message));
    const flight = this.enqueue(check => this.prepareDavSync(message, check))
      .then(prepared => 'run' in prepared ? prepared.run() : prepared);
    this.davFlight = flight;
    return flight.finally(() => {
      if (this.davFlight !== flight) return;
      this.davFlight = undefined;
      this.davRunning = undefined;
      this.notifyDavIndicator();
    });
  }

  private async prepareDavSync(message: DavSyncMessage, check: () => void): Promise<SyncResult | { run(): Promise<SyncResult> }> {
    if (!this.session || !this.files || !this.engine?.is_unlocked()) return { kind: 'locked', pending: false };
    await this.loginMarks.migrate(check);
    const { files, session } = this;
    const anchor = await store.loadRemoteAnchor(files.vaultId);
    check();
    if (!anchor) return { kind: 'unlinked', pending: false };
    if (message.type === 'webdav-scheduled' &&
        (anchor.pack ? message.reason === 'legacy-interval' : ['startup', 'focus', 'interval'].includes(message.reason ?? ''))) {
      return { kind: 'unchanged', pending: !!anchor.pack && hasPendingPackWork(anchor) };
    }
    const state = await davStatus(files.vaultId);
    if (!state.saved) return { kind: 'unlinked', pending: false };
    if (state.paused) return { kind: 'paused', pending: anchor.pack ? hasPendingPackWork(anchor) :
      !!anchor.draftCount || await store.hasPendingWal(files.vaultId) };
    const target = await savedDavTarget(files.vaultId);
    check();
    if (!target) return { kind: 'unlinked', pending: false };
    const config = await openSavedDav(session, files.vaultId, anchor.pack ? 'pack' : 'legacy');
    let priorProgress: Awaited<ReturnType<typeof readDavProgress>>;
    try {
      const linked = anchor.endpoint === await endpointFingerprint(config.url);
      check();
      if (!linked) {
        config.password = ''; config.username = '';
        return { kind: 'unlinked', pending: false };
      }
      priorProgress = await readDavProgress(target);
      check();
    } catch (error) {
      config.password = ''; config.username = '';
      throw error;
    }
    this.davRunning = target;
    this.notifyDavIndicator();
    const signal = this.davAbort.signal;
    const connection = this.davRequests.context(config, { check, signal });
    const writable = config.writeVerified === true && !anchor.localRestoreHeld;
    if (anchor.pack) {
      let revision = this.packRevision;
      const current = () => {
        connection.check();
        signal.throwIfAborted();
        if (this.session !== session) throw new Error('请重新解锁密码库后同步。');
        if (revision !== this.packRevision) throw packChanged;
      };
      const recordCheck = async (failed: boolean) => {
        if ((anchor.pack!.checkFailed === true) === failed) return;
        await this.enqueue(async () => {
          check();
          if (this.session !== session || this.files?.vaultId !== files.vaultId || revision !== this.packRevision) return;
          const latest = await store.loadRemoteAnchor(files.vaultId);
          check();
          if (!latest?.pack || latest.endpoint !== anchor.endpoint || (latest.pack.checkFailed === true) === failed) return;
          await store.saveRemoteAnchor({ ...latest, pack: { ...latest.pack, checkFailed: failed } }, this.files, undefined, false, false);
          notifyDavPending();
        });
      };
      // Release the controller queue while WebDAV is in flight. Check the same
      // local revision again inside each serialized commit.
      return { run: async () => {
        let material: Uint8Array<ArrayBuffer> | undefined;
        try {
          current();
          material = await packMaterial(session);
          current();
          const transport = new PackTransport(config, {
            ...connection, check: current,
            observeClock: async (offset, receivedAt) => {
              await observeDavClock(files.vaultId, offset, receivedAt, current);
              this.davClock = undefined;
            },
          });
          const progress = (result: SyncResult, observedData: boolean) => ({ target, linked: true,
            ...davResultProgress(result, { writable, observedData, writableSyncAt: priorProgress?.writableSyncAt }) });
          let reported = false;
          const result = await runWholeSync({
            files, session, anchor, material, device: (await store.loadJournal(files.vaultId)).clock?.deviceId,
            transport,
            writable, verifyCurrentPackage: !priorProgress?.cloudCopyAt ||
              writable && priorProgress.writableSyncChangeCount !== localChangeCount(files),
            check: current,
            commit: (next, updated, verified, markSource) => this.enqueue(async () => {
              current();
              // Record coverage for the committed revision before a queued edit can change it.
              await this.commitWholePack(next, updated, current, { markSource, progress: verified && progress(verified, true) });
              reported ||= !!verified;
              if (next.observedHead) await this.reflectDavProgress(current, { target, outcome: 'key-update' });
              revision = ++this.packRevision;
            }),
            authorize: stamp => this.enqueue(async () => {
              current();
              if (message.type !== 'webdav-sync' || message.confirmation?.stamp !== stamp) return false;
              await this.verifyMaster(message.confirmation.proof, current);
              return true;
            }),
          });
          current();
          if (result.kind === 'key-update') {
            await this.lock(false);
            return result;
          }
          await recordCheck(false);
          current();
          if (!reported) await this.enqueue(() => this.reflectDavProgress(current, progress(result, false)));
          return result;
        } catch (error) {
          if (error === packChanged) return { kind: 'deferred', pending: true };
          const revoked = error instanceof PackIntegrityError && config.writeVerified === true;
          if (revoked) await connection.revokeWriting();
          await recordCheck(true).catch(() => undefined);
          await this.enqueue(async () => {
            // Revoking write proof deliberately invalidates the request gate. The
            // failure still belongs to this saved target as long as it did not change.
            check();
            if (this.session !== session || revision !== this.packRevision) return;
            await this.reflectDavProgress(check, { target, outcome: 'failed', ...(revoked && { writable: false }) });
          }).catch(() => undefined);
          throw error;
        } finally { material?.fill(0); config.password = ''; config.username = ''; }
      } };
    }
    try {
      check();
      await browser.alarms.create(DAV_LEGACY_ALARM, { periodInMinutes: 2 });
      check();
      let observedData = false;
      const context: DavContext = { ...connection,
        observeClock: async (offset: number | null, receivedAt: number) => {
          await observeDavClock(files.vaultId, offset, receivedAt, connection.check);
          this.davClock = undefined;
        } };
      const authorize = async (stamp: string) => {
        if (message.type !== 'webdav-sync' || !message.confirmation || message.confirmation.stamp !== stamp) return false;
        await this.verifyMaster(message.confirmation.proof, check);
        return true;
      };
      let strongVersion: boolean | undefined;
      const result = await runDavSync(config, {
        files, session, anchor, clock: (await store.loadJournal(files.vaultId)).clock,
        pending: await store.hasPendingWal(files.vaultId),
        compactWhenIdle: message.type === 'webdav-scheduled',
        forceHead: message.type === 'webdav-sync' || writable && priorProgress?.outcome === 'failed',
        verifyRemote: !priorProgress?.cloudCopyAt || writable && priorProgress.writableSyncChangeCount === undefined,
        context,
        observeVersion: strong => { strongVersion = strong; },
        observeData: () => { observedData = true; },
        commit: async (next, current, consume, clock) => {
          check();
          if (current !== files) current = await this.keepLegacyLoginMarks(this.files!, current, check);
          await store.saveRemoteAnchor(next, current, clock, false, consume);
          check();
          if (current !== files) {
            this.files = current;
            this.engine!.restore_from_session(session.key, session.wrap, current.head, current.snap);
            void browser.runtime.sendMessage({ target: 'vault-event', type: 'sync-changed' }).catch(() => undefined);
          }
          await this.reflectDavProgress(check, { target }).catch(() => undefined);
        },
        authorize,
      });
      await this.reflectDavProgress(check, { target, linked: true, ...davResultProgress(result, strongVersion === undefined ? undefined :
        { writable: writable && strongVersion, observedData, writableSyncAt: priorProgress?.writableSyncAt }) });
      if (result.kind === 'key-update') await this.lock(false);
      return result;
    } catch (error) {
      await this.reflectDavProgress(check, { target, outcome: 'failed' }).catch(() => undefined);
      throw error;
    } finally { config.password = ''; config.username = ''; }
  }

  private async commitWholePack(next: store.RemoteAnchor, files: store.VaultFiles, check: () => void,
    { progress, markSource }: { progress?: DavProgressUpdate & { target?: DavTarget }; markSource?: SyncedMarkSource } = {}) {
    check();
    const previous = this.files;
    const oldMarks = this.engine!.login_marks_json();
    const applyingMigration = files.loginMarksMigrated && !previous?.loginMarksMigrated;
    if (!applyingMigration && previous?.vaultId === files.vaultId &&
        (files.loginMarkChoices !== previous.loginMarkChoices || files.loginMarksMigrated !== previous.loginMarksMigrated)) {
      files = { ...files, loginMarkChoices: previous.loginMarkChoices, loginMarksMigrated: previous.loginMarksMigrated };
    }
    const incoming = markSource && previous?.vaultId === files.vaultId && next.vaultId === files.vaultId;
    if (previous?.snap !== files.snap && (files.loginMarkChoices || incoming) && !next.observedHead) {
      const session = this.session!;
      const state = await readLoginMarkState(session, files, check);
      const loginMarkChoices = incoming
        ? await acceptSyncedLoginMarks(session, files, state, check, {
          before: previous && oldMarks !== 'null' ? await readLoginMarkState(session, previous, check) : undefined,
          merged: markSource === 'merged',
        })
        : await this.loginMarks.keepAdoption(files, state, check);
      if (loginMarkChoices !== files.loginMarkChoices) files = { ...files, loginMarkChoices };
    }
    check();
    await store.saveRemoteAnchor(next, files, undefined, false, false);
    check();
    if (previous !== files) {
      this.files = files;
      this.engine!.restore_from_session(this.session!.key, this.session!.wrap, files.head, files.snap);
      if (oldMarks !== this.engine!.login_marks_json()) {
        this.loginMarks.clear();
        this.onLoginMarksChanged();
      }
      if (next.pack?.siteRules === 'applied' && files.packRules && (!previous?.packRules || !equalPackBytes(files.packRules, previous.packRules))) {
        this.autofill = undefined;
        this.onSiteRulesChanged();
      }
      void browser.runtime.sendMessage({ target: 'vault-event', type: 'sync-changed' }).catch(() => undefined);
    }
    await this.reflectDavProgress(check, progress).catch(() => undefined);
    this.notifyDavIndicator();
    notifyDavPending();
  }

  private async keepLegacyLoginMarks(before: store.VaultFiles, after: store.VaultFiles, check: () => void) {
    if (this.engine!.login_marks_json() === 'null') return after;
    const { key, wrap } = this.session!;
    const kept = await derive<ReplayOutput | null>('sync:keep-local-login-marks',
      [key, wrap, before.head, before.snap, after.head, after.snap]);
    check();
    return kept ? { ...after, head: new Uint8Array(kept.head), snap: new Uint8Array(kept.snap) } : after;
  }

  private async reviewConflicts(message: Extract<VaultMessage, { type: 'webdav-conflicts' | 'webdav-resolve-preview' | 'webdav-resolve' }>, check: () => void) {
    const files = this.files!, session = this.session!;
    const anchor = await store.loadRemoteAnchor(files.vaultId);
    check();
    const staged = anchor?.conflicts;
    const stamp = staged?.length ? await derive<string>('sync:conflict-stamp', [session.key, session.wrap, staged]) : '';
    check();
    if (message.type === 'webdav-conflicts') {
      if (message.reveal) await this.verifyMaster(message.reveal, check);
      const rows = staged?.length ? JSON.parse(await derive<string>('sync:conflicts', [session.key, session.wrap, staged, !!message.reveal])) : [];
      check();
      return { stamp, rows };
    }
    if (!anchor || !staged?.length || !stamp || stamp !== message.stamp) throw new Error('待裁决项已变更，请重新预览。');
    if (!Array.isArray(message.rules) || !message.rules.length || message.rules.length > (anchor.conflictCount ?? 0))
      throw new Error('请选择要处理的冲突。');
    const rules = JSON.stringify(message.rules);
    if (rules.length > 1024 * 1024) throw new Error('裁决内容过长。');
    if (message.type === 'webdav-resolve-preview') {
      if (message.reveal) await this.verifyMaster(message.reveal, check);
      const preview = await derive<string>('sync:resolve-preview', [session.key, session.wrap, staged, rules, !!message.reveal]);
      check();
      return JSON.parse(preview);
    }
    await this.verifyMaster(message.proof, check);
    const output = await derive<ReplayOutput>(anchor.pack ? 'sync:pack-resolve' : 'sync:resolve',
      [session.key, session.wrap, files.head, files.snap, staged, rules, Date.now()]);
    check();
    const updated = { ...files, head: new Uint8Array(output.head), snap: new Uint8Array(output.snap), updatedAtMs: Date.now(),
      changesSinceBackup: files.changesSinceBackup + message.rules.length, everHadRecords: files.everHadRecords || output.count > 0 };
    const pendingResolutions = new Uint8Array((anchor.pendingResolutions?.length ?? 0) + output.receipts.length);
    if (anchor.pendingResolutions) pendingResolutions.set(anchor.pendingResolutions);
    pendingResolutions.set(output.receipts, anchor.pendingResolutions?.length ?? 0);
    const saved = await this.persistMutation(updated, check, { resolvedAnchor: { ...anchor, conflicts: new Uint8Array(output.conflicts), conflictCount: output.conflictCount,
      draftCount: output.draftCount, pendingResolutions: anchor.pack ? undefined : pendingResolutions } });
    this.engine!.restore_from_session(session.key, session.wrap, saved.head, saved.snap);
    await this.reflectDavProgress(check).catch(() => undefined);
    void browser.runtime.sendMessage({ target: 'vault-event', type: 'sync-changed' }).catch(() => undefined);
    return output.conflictCount;
  }

  private async syncHistory(message: Extract<VaultMessage, { type: 'webdav-history' | 'webdav-history-preview' | 'webdav-history-restore' }>, check: () => void) {
    const files = this.files!, session = this.session!;
    const anchor = await store.loadRemoteAnchor(files.vaultId);
    if (!anchor) throw new Error('请先连接远端密码库。');
    await requireDavHealthy();
    check();
    const config = await openSavedDav(session, files.vaultId, anchor.pack ? 'pack' : 'legacy');
    try {
      if (anchor.endpoint !== await endpointFingerprint(config.url)) throw new Error('连接地址与已验证的库不同。');
      const context = this.davRequests.context(config, { check, signal: this.davAbort.signal });
      if (anchor.pack) {
        const check = context.check;
        const material = await packMaterial(session);
        let restoredLocally = false;
        try {
          const transport = new PackTransport(config, context);
          const migration = message.type === 'webdav-history' ? { files, stamp: undefined } : await this.loginMarks.previewMigration(check);
          const binding = migration.stamp === undefined ? undefined : { snap: files.snap, stamp: migration.stamp };
          const prepared = await wholeHistory(transport, material, anchor, session, migration.files, config.writeVerified === true, check,
            message.type === 'webdav-history' ? undefined : message.id,
            message.type !== 'webdav-history' && message.includeMarks === true, binding);
          if (message.type === 'webdav-history') return await prepared.list();
          const { view, guard, preview } = await prepared.preview();
          if (message.type === 'webdav-history-preview') return preview;
          if (message.destination !== (preview.readOnly ? 'local' : 'remote') || message.stamp !== preview.stamp)
            throw new Error('网盘或本机状态已变化，请重新预览。');
          await this.verifyMaster(message.proof, check);
          const readOnly = message.destination === 'local';
          if (!readOnly && guard.blocked) throw new Error('恢复结果为空库，已拦截向网盘发布。');
          const next = applyPackView({ ...anchor, localRestoreHeld: readOnly, pack: { ...anchor.pack, dirty: true } }, view);
          const restored = { ...applyPackFiles(migration.files, view),
            ...(message.includeMarks && preview.loginMarks?.present ? recordLoginMarkChange(migration.files) :
              { changesSinceBackup: migration.files.changesSinceBackup + 1 }) };
          this.packRevision++;
          await this.markDavPending(files.vaultId, check);
          await this.commitWholePack(next, restored, check);
          restoredLocally = true;
          if (binding) await this.loginMarks.dropMigratedBlob();
          if (!readOnly) {
            const target = await savedDavTarget(files.vaultId);
            const prior = target && await readDavProgress(target);
            const result = await runWholeSync({ files: restored, session, anchor: next, material, transport, writable: true,
              check, authorize: async stamp => stamp === guard.stamp,
              commit: (updated, current, verified, markSource) => this.commitWholePack(updated, current, check, { markSource,
                progress: verified && { target, linked: true,
                  ...davResultProgress(verified, { writable: true, observedData: true, writableSyncAt: prior?.writableSyncAt }) } }) });
            if (result.kind === 'confirm-deletion' || result.kind === 'deferred' || result.kind === 'key-update' || result.kind === 'empty')
              return { kind: 'local-saved-pending' } satisfies SyncRestoreResult;
          }
          return view.count;
        } catch (error) {
          if (error instanceof PackIntegrityError && config.writeVerified) {
            await context.revokeWriting();
            notifyDavPending();
          }
          if (restoredLocally) return { kind: 'local-saved-pending' } satisfies SyncRestoreResult;
          throw error;
        } finally { material.fill(0); }
      }
      const client = new WebDavClient(config, context);
      // Keep the connection credentials until the last request in the operation finishes.
      if (message.type === 'webdav-history') return await listHistory(client, anchor, session, files);
      if (message.includeMarks === true) throw new Error('增量同步的历史版本不含登录框标记。');
      if (await store.hasPendingWal(files.vaultId)) throw new Error('本机仍有待上传的编辑，请先同步再恢复历史。');
      const prepared = await prepareRestore(client, anchor, session, files, message.id);
      check();
      if (message.type === 'webdav-history-preview') return prepared.preview;
      if (message.destination !== (prepared.preview.readOnly ? 'local' : 'remote') || message.stamp !== prepared.preview.stamp)
        throw new Error('网盘或本机状态已变化。请重新预览。');
      await this.verifyMaster(message.proof, check);
      const reload = (committed: store.VaultFiles) => {
        this.files = committed;
        this.engine!.restore_from_session(session.key, session.wrap, committed.head, committed.snap);
        void browser.runtime.sendMessage({ target: 'vault-event', type: 'sync-changed' }).catch(() => undefined);
      };
      if (message.destination === 'local') {
        return await restoreHistoryLocally(client, anchor, files, prepared, message.stamp, check, async (next, committed) => {
          reload(await this.persistMutation(committed, check, { resolvedAnchor: next }));
        });
      }
      const { clock } = await store.loadJournal(files.vaultId);
      const target = await savedDavTarget(files.vaultId);
      const prior = target && await readDavProgress(target);
      const count = await restoreHistory(client, anchor, session, files, prepared, clock, message.stamp, check,
        (version, pendingCompaction) => store.saveRemoteAnchor({ ...anchor, pendingCompaction }, files, version, false, false), async (next, committed) => {
          check();
          const locallyKept = await this.keepLegacyLoginMarks(files, committed, check);
          await store.saveRemoteAnchor(next, locallyKept, undefined, false, false);
          check();
          reload(locallyKept);
        });
      await this.reflectDavProgress(check, { target, linked: true, ...davResultProgress({ kind: 'synced', pending: false },
        { writable: true, observedData: true, writableSyncAt: prior?.writableSyncAt }) });
      return count;
    } finally { config.password = ''; config.username = ''; }
  }

  private async syncDevices(message: Extract<VaultMessage, { type: 'webdav-devices' | 'webdav-device-change' }>, check: () => void): Promise<import('./vault-messages').SyncDevices> {
    const files = this.files!, session = this.session!;
    const anchor = await store.loadRemoteAnchor(files.vaultId);
    if (!anchor) throw new Error('请先连接远端密码库。');
    const { clock } = await store.loadJournal(files.vaultId);
    check();
    const profile = await deviceProfile();
    const args = [session.key, session.wrap, files.head, files.snap] as const;
    const rows = JSON.parse(await derive<string>('sync:devices', [...args])) as import('./vault-messages').SyncDevice[];
    check();
    const registered = rows.some(device => device.id === clock?.deviceId);
    if (message.type === 'webdav-devices') return { active: clock?.deviceId, rows, system: profile.system,
      browser: profile.browser, suggestedName: profile.suggestedName, registered };
    if (!['register', 'claim', 'rename', 'remove'].includes(message.action) ||
        (message.action !== 'remove' && (typeof message.name !== 'string' || !message.name.trim() || new TextEncoder().encode(message.name).length > 240)))
      throw new Error('请填写有效的设备名称。');
    if (message.action === 'remove' && (message.id === clock?.deviceId || !rows.some(device => device.id === message.id))) throw new Error('不能移除当前设备或已经不存在的记录。');
    if (message.action === 'claim' && (registered || !message.id || !rows.some(device => device.id === message.id))) throw new Error('请选择一条已有设备记录；本机已经登记时不能再次认领。');
    if (message.action === 'register' && registered) throw new Error('此设备已登记。');
    await this.verifyMaster(message.proof, check);
    const now = Date.now();
    const next = message.action === 'claim' ? adoptDevice(message.id!, clock, now) : clock ?? nextJournalVersion(undefined, now).state;
    const id = message.action === 'rename' || message.action === 'remove' ? message.id : next.deviceId;
    const action = message.action === 'register' ? 'track' : message.action;
    const output = await derive<ReplayOutput>('sync:device-change', [...args, JSON.stringify({ id, action, tag: next.tag,
      name: message.name?.trim(), time: now, system: profile.system, browser: profile.browserLabel, version: browser.runtime.getManifest().version })]);
    check();
    const updated = { ...files, head: new Uint8Array(output.head), snap: new Uint8Array(output.snap), updatedAtMs: now };
    const saved = await this.persistMutation(updated, check, { resolvedAnchor: anchor, replacementClock: next });
    this.engine!.restore_from_session(session.key, session.wrap, saved.head, saved.snap);
    return this.syncDevices({ type: 'webdav-devices' }, check);
  }

  private async enableDavWriting(message: Extract<VaultMessage, { type: 'webdav-enable-write' }>, check: () => void, diagnostic?: DavDiagnosticTrace) {
    const { session, files } = this;
    if (!files || !session || !this.engine?.is_unlocked()) throw new Error('请先解锁密码库。');
    const anchor = await store.loadRemoteAnchor(files.vaultId);
    if (!anchor) throw new Error('先验证并连接远端密码库。');
    diagnostic?.setProtocol(anchor.pack ? 'pack' : 'legacy');
    await this.verifyMaster({ method: 'master', secret: message.masterPassword }, check);
    await requireDavHealthy();
    check();
    const config = await openSavedDav(session, files.vaultId, anchor.pack ? 'pack' : 'legacy');
    try {
      if (anchor.endpoint !== await endpointFingerprint(config.url)) throw new Error('连接地址与已验证的库不同。');
      const context = this.davRequests.context(config, { check, signal: this.davAbort.signal, diagnostic });
      if (anchor.pack) this.packRevision++;
      clearDavWriteProof(config);
      await saveDavConnection(config, session, files.vaultId, undefined, check);
      await this.reflectDavProgress(check, { linked: true, writable: false });
      if (anchor.pack) {
        const material = await packMaterial(session);
        try {
          const transport = new PackTransport(config, context);
          const listing = await transport.list(material, files.vaultId, anchor.pack.known);
          const wrap = await latestPackWrap(listing, session, files.vaultId);
          if (wrap.info.keyEpoch !== files.keyEpoch) throw new Error('请先用新主密码验证远端库。');
          const version = listing.tips[0]!;
          check();
          await transport.verifyWrites(material, version);
          check();
          await saveDavConnection(provedPackConnection(config, transport), session, files.vaultId, undefined, context.check);
          this.davRequests.reset();
          if (anchor.localRestoreHeld)
            await store.saveRemoteAnchor({ ...anchor, localRestoreHeld: undefined }, files, undefined, false, false);
          await this.reflectDavProgress(check, { linked: true, writable: true });
          this.scheduleDav(2500);
          return;
        } finally { material.fill(0); }
      }
      const head = await new WebDavClient(config, context).withProbe('readback', 'put').get('head.bin', HEAD_LIMIT);
      if (!head || head === 'unchanged' || !head.etag) {
        const code = !head || head === 'unchanged' ? 'write_unverified' : head.etagKind === 'weak' ? 'etag_weak' : 'etag_missing';
        throw new DavProbeFailure(code, '网盘未提供可验证的版本。密码库仍只读。');
      }
      const checked = await derive<RemoteHeadInfo>('sync:authenticate-head', [head.bytes, session.key, session.wrap]);
      if (checked.keyEpoch !== files.keyEpoch) throw new Error('请先用新主密码验证远端库。');
      await proveLegacyWritesInVault(config, context);
      check();
      await saveDavConnection({ ...config, writeVerified: true }, session, files.vaultId, undefined, check);
      if (anchor.localRestoreHeld) {
        check();
        await store.saveRemoteAnchor({ ...anchor, localRestoreHeld: undefined }, files, undefined, false, false);
      }
      await this.reflectDavProgress(check, { linked: true, writable: true });
      this.scheduleDav(2500);
    } finally { config.password = ''; config.username = ''; }
  }

  private async dispatch(message: VaultMessage, check: () => void, confirmPageSource?: () => Promise<void>,
    diagnostic?: DavDiagnosticTrace): Promise<unknown> {
    const core = this.core!;
    const engine = this.engine!;
    const settings = this.settings!;
    if (message.type === 'status') {
      const status = this.status();
      if (!status.unlocked && this.files && await this.needsRemoteKey(this.files))
        return { ...status, remoteKeyUpdate: true };
      return status;
    }
    if (message.type === 'webdav-update-key') return this.remoteKeyUpdate(message.password, check);
    if (message.type === 'webdav-status') return this.davConnectionStatus(check);
    if (message.type === 'webdav-create') return this.createLinkedVault(message, check, diagnostic);
    if (message.type === 'webdav-join' || message.type === 'webdav-merge') return this.joinRemoteVault(message, check);
    if (message.type === 'webdav-site-rules' || message.type === 'webdav-site-rules-choice') {
      if (!this.session || !this.files || !engine.is_unlocked()) throw new Error('请先解锁密码库。');
      const files = this.files;
      const anchor = await store.loadRemoteAnchor(files.vaultId);
      check();
      if (!anchor?.pack || anchor.pack.siteRules !== 'pending' || !files.packRules) {
        if (message.type === 'webdav-site-rules') return null;
        throw new Error('没有待选用的网站规则。');
      }
      const stamp = await digestHex(new Uint8Array(files.packRules));
      if (message.type === 'webdav-site-rules') {
        const rules = await openPackRules(this.session, files.packRules);
        check();
        return { stamp, sites: Object.entries(rules.sites).map(([rule, flags]) => ({ rule, flags })), domainGroups: rules.equivalentDomains };
      }
      if (typeof message.use !== 'boolean' || message.stamp !== stamp) throw new Error('远端网站规则已变化，请重新预览。');
      await store.saveRemoteAnchor({ ...anchor, pack: { ...anchor.pack, siteRules: message.use ? 'applied' : 'skipped' } },
        files, undefined, false, false);
      this.packRevision++;
      check();
      this.autofill = undefined;
      this.lockedAccountPolicyRevision++;
      this.onSiteRulesChanged();
      return;
    }
    if (message.type === 'webdav-rule-conflicts' || message.type === 'webdav-rule-conflict-choice') {
      if (!this.session || !this.files || !engine.is_unlocked()) throw new Error('请先解锁密码库。');
      const files = this.files, session = this.session;
      const anchor = await store.loadRemoteAnchor(files.vaultId);
      check();
      if (!anchor?.pack || anchor.pack.siteRules !== 'applied' || !files.packRules?.length || !anchor.pack.ruleConflicts) {
        if (message.type === 'webdav-rule-conflicts') return null;
        throw new Error('没有待裁决的关联域名。');
      }
      const stamp = await digestHex(new Uint8Array(files.packRules));
      const rules = await openPackRules(session, files.packRules);
      check();
      if (message.type === 'webdav-rule-conflicts') return { stamp, alternatives: rules.domainConflicts ?? [] };
      if (stamp !== message.stamp) throw new Error('待裁决的关联域名已变化，请重新预览。');
      const updated = resolvePackRuleConflict(rules, message.index, message.choice);
      const packRules = await sealPackRules(session, updated);
      check();
      const next = { ...anchor, pack: { ...anchor.pack, dirty: true, ruleConflicts: updated.domainConflicts?.length ?? 0 } };
      const current = { ...files, packRules };
      await this.markDavPending(files.vaultId, check);
      await this.commitWholePack(next, current, check);
      this.packRevision++;
      return;
    }
    if (message.type === 'webdav-enable-write') return this.enableDavWriting(message, check, diagnostic);
    if (message.type === 'webdav-test') {
      if (this.files && (!engine.is_unlocked() || !this.session)) throw new Error('请先解锁密码库，再测试网盘连接。');
      const operation = this.davAbort.signal;
      try {
        const anchor = message.remember === true && this.files && await store.loadRemoteAnchor(this.files.vaultId);
        if (anchor && anchor.pack) this.packRevision++;
        check();
        let linked: boolean | undefined;
        const inspect = message.input ? async (config: WebDavConfig, probe: DavProbe, context: DavContext, changedTarget: boolean) => {
          if (anchor) {
            linked = anchor.endpoint === await endpointFingerprint(config.url);
            if (linked && changedTarget) {
              if (probe.kind !== 'existing' || probe.format !== (anchor.pack ? 'pack' : undefined))
                throw new Error('新网盘账号无法访问原同步目录中的密码库。请核对账号和目录权限，原连接已保留。');
              const session = this.session!;
              if (anchor.pack) {
                const material = await packMaterial(session);
                try {
                  // A server can assign the same ETag to files seen by different accounts.
                  const known = anchor.pack.known.map(({ recordAuth: _cached, ...version }) => version);
                  await new PackTransport(config, context).list(material, anchor.vaultId, known);
                } finally { material.fill(0); }
              } else {
                const head = await new WebDavClient(config, context).get('head.bin', HEAD_LIMIT);
                if (!head || head === 'unchanged') throw new Error('新网盘账号无法读取原密码库的版本。原连接已保留。');
                const args = [session.key, session.wrap];
                const known = await derive<RemoteHeadInfo>('sync:authenticate-head', [anchor.head, ...args]);
                context.check?.();
                const remote = equalPackBytes(head.bytes, anchor.head) ? known :
                  await derive<RemoteHeadInfo>('sync:authenticate-head', [head.bytes, ...args]);
                requireRemoteHistory(remote, known);
              }
              context.check?.();
            }
            return false;
          }
          const pending = await store.loadPackSetup(await endpointFingerprint(config.url));
          check();
          if (!pending || !(this.files ? pending.version.vaultId === this.files.vaultId : !pending.source)) return false;
          // If another device won the root claim, offer join/merge instead of resuming our own genesis.
          const canResume = probe.kind !== 'existing' || (probe.format === 'pack' &&
            await new PackTransport(config, context).matchesGenesis(pending.version));
          check();
          return canResume;
        } : undefined;
        const { probe, resumed } = await testDav(message.input, message.remember === true, this.session, this.files?.vaultId,
          { check, signal: operation, diagnostic }, this.davRequests, anchor ? anchor.endpoint : undefined, inspect);
        if (message.remember && (probe.kind === 'empty' || probe.kind === 'existing' || resumed)) {
          await this.reflectDavProgress(check, { ...(linked !== undefined && { linked }), writable: false });
          this.notifyDavIndicator();
        }
        if (resumed && anchor) this.scheduleDav();
        return probe;
      } finally {
        this.davClock = undefined;
        this.notifyDavIndicator();
      }
    }
    if (message.type === 'open') {
      const opening: VaultOpening = { status: this.status() };
      if (!opening.status.unlocked && this.files && await this.needsRemoteKey(this.files))
        opening.status.remoteKeyUpdate = true;
      if (opening.status.unlocked) {
        const touch = import.meta.env.WXT_WAKE_PROFILE === '1' ? profileWake('open-touch', () => this.touch()) : this.touch();
        try {
          const started = import.meta.env.WXT_WAKE_PROFILE === '1' ? performance.now() : 0;
          opening.items = JSON.parse(engine.list_summaries_json()) as ItemSummary[];
          if (import.meta.env.WXT_WAKE_PROFILE === '1') performance.measure('vault:wake:open-summaries', { start: started });
        } finally { await touch; }
        check();
        if (!this.files?.packRules) this.scheduleDav();
        performance.clearMarks('vault:open-response-ready');
        performance.mark('vault:open-response-ready');
      }
      return opening;
    }
    if (message.type === 'autofill-settings') {
      if (!engine.is_unlocked() || !this.session) return { sites: {}, equivalentDomains: [] };
      return this.readAutofillSettings(check);
    }
    if (message.type === 'set-locked-account-list' || message.type === 'set-autofill-copy-otp') {
      if (typeof message.enabled !== 'boolean') throw new Error('填充设置无效。');
      const lockedList = message.type === 'set-locked-account-list';
      const next = { ...settings, [lockedList ? 'lockedAccountListEnabled' : 'autofillCopyOtpEnabled']: message.enabled };
      if (lockedList && !message.enabled) await this.clearLockedAccounts();
      check();
      await store.saveSettings(next);
      this.settings = next;
      if (lockedList) this.onSiteRulesChanged();
      return this.status();
    }
    if (message.type === 'login-mark-policy') {
      if (!engine.is_unlocked() || !this.session || !this.files) return emptyLoginMarkPolicy();
      return (await this.loginMarks.page(webUrl(message.url), check)).policy;
    }
    if (message.type === 'strength') return JSON.parse(core.wasm_evaluate_password_strength(message.password, JSON.stringify(message.hints)));
    if (message.type === 'create') {
      if (this.files) throw new Error('本机已有密码库，不能覆盖。');
      this.validatePassword(message.masterPassword);
      let params = { mCostKib: 65536, tCost: 3, pCost: 4 };
      if (message.calibrate) params = JSON.parse(await derive<string>('wasm_calibrate_argon2id', []));
      check();
      const key = randomBytes(32);
      try {
        const output = await derive<Created>('wasm_create_new_vault', [message.masterPassword, params.mCostKib, params.tCost, params.pCost, key, Date.now()]);
        check();
        this.files = { head: new Uint8Array(output.head), snap: new Uint8Array(output.snap), vaultId: output.vaultId,
          keyEpoch: output.keyEpoch, updatedAtMs: Date.now(), changesSinceBackup: 0, remoteKeyUpdate: false, everHadRecords: false };
        await store.saveVaultFiles(this.files);
        await this.activate(key, output.wrap, check);
        return { recoveryCode: output.recoveryCode, vaultId: output.vaultId };
      } catch (error) { await this.lock(); throw error; } finally { key.fill(0); }
    }
    if (!this.files) throw new Error('请先创建密码库。');
    if (['unlock', 'unlock-pin', 'unlock-prf', 'recover', 'change-password'].includes(message.type) &&
        await this.needsRemoteKey(this.files)) throw new Error('请先用远端库的新主密码验证。');
    if (message.type === 'unlock-pin') {
      await this.withPinAttempt(message.pin, check, false, confirmPageSource);
      return this.status();
    }
    if (message.type === 'unlock' || message.type === 'unlock-prf') {
      const key = randomBytes(32);
      try {
        if (message.type === 'unlock-prf' && (!settings.prf || message.output.length !== 32)) throw new Error('未设置系统解锁。');
        const wrap = message.type === 'unlock'
          ? await derive<number[]>('wasm_unlock_head_with_password', [this.files.head, message.password, key])
          : Array.from(core.wasm_unlock_with_prf_wrap(this.files.head, new Uint8Array(settings.prf!.wrap), new Uint8Array(message.output), key));
        check();
        await confirmPageSource?.();
        await this.activate(key, wrap, check);
        return this.status();
      } finally { key.fill(0); }
    }
    if (message.type === 'recover' || message.type === 'change-password') {
      this.validatePassword(message.newPassword);
      const anchor = await store.loadRemoteAnchor(this.files.vaultId);
      if (anchor?.rotationFrom != null || anchor?.pack?.outbox) throw new Error('还有未完成的网盘发布，请先完成同步再修改主密码。');
      const key = randomBytes(32);
      try {
        const output = await derive<Rotation>(message.type === 'recover' ? 'wasm_recover_and_reset_master_password' : 'wasm_change_master_password',
          [this.files.head, message.type === 'recover' ? message.recoveryCode : message.currentPassword, message.newPassword, key, Date.now()]);
        check();
        const nextFiles = { ...this.files, head: new Uint8Array(output.head), keyEpoch: output.keyEpoch, updatedAtMs: Date.now() };
        if (message.type === 'recover') { await this.clearLockedAccounts(); check(); }
        if (anchor) await this.markDavPending(this.files.vaultId, check);
        if (anchor) await store.saveRemoteAnchor({ ...anchor, rotationFrom: this.files.keyEpoch,
          pack: anchor.pack && { ...anchor.pack, dirty: true } }, nextFiles, undefined, false, false);
        else await store.saveVaultFiles(nextFiles);
        this.files = nextFiles;
        if (anchor?.pack) notifyDavPending();
        delete settings.pinWrap; delete settings.prf; settings.pinFailures = 0;
        await store.saveSettings(settings);
        await this.activate(key, output.wrap, check);
        return this.status();
      } catch (error) { await this.lock(); throw error; } finally { key.fill(0); }
    }
    if (!engine.is_unlocked() || !this.session) throw new Error('请先解锁密码库。');
    // An open detail page may refresh codes without a user's active interaction.
    if (message.type === 'read-otp') {
      const invalid = () => new Error('验证码授权已失效，请重新打开凭证。');
      if (!validAuthorization(message.handle)) throw invalid();
      let item: VaultItem;
      try { item = JSON.parse(engine.get_item_json(message.id, true)) as VaultItem; }
      catch { throw invalid(); }
      const setup = otpSetup(item);
      if (!setup || item.trashed || setup.startsWith('otpauth://hotp/') ||
          !await verifyAuthorization(this.session.key, 'otp:read:v1', message.handle, otpPayload(item, setup))) throw invalid();
      check();
      const code = await this.generateOtp(setup, check);
      if (code.kind === 'hotp' || code.validTo === null) throw invalid();
      return { kind: code.kind, value: code.value, validTo: code.validTo, nextValue: code.nextValue } satisfies TimedOtpCode;
    }
    if (message.type !== 'autofill-has-login' && message.type !== 'login-mark-conflicts' &&
        (message.type !== 'login-mark' || message.change)) await this.touch();
    check();
    const session = this.session;
    switch (message.type) {
      case 'webdav-conflicts':
      case 'webdav-resolve-preview':
      case 'webdav-resolve':
        return this.reviewConflicts(message, check);
      case 'webdav-history':
      case 'webdav-history-preview':
      case 'webdav-history-restore':
        return this.syncHistory(message, check);
      case 'webdav-devices':
      case 'webdav-device-change':
        return this.syncDevices(message, check);
      case 'webdav-clock':
        await setDavCompensation(this.files.vaultId, message.enabled, check);
        this.davClock = undefined;
        return this.davConnectionStatus(check);
      case 'preview-auth-backup':
      case 'import-auth-backup': {
        const { format, images, bytes: raw, password } = message;
        if (!AUTH_BACKUP_FORMATS.includes(format) ||
            (password != null && (typeof password !== 'string' || password.length > 4096)) ||
            (images != null && (format !== 'google' || raw != null || !Array.isArray(images) || !images.length || images.length > 64 ||
              !images.every(image => typeof image === 'string' && /^data:image\/(?:png|jpeg|webp);base64,[A-Za-z0-9+/]+={0,2}$/.test(image)) ||
              images.reduce((total, image) => total + image.length, 0) > Math.ceil(MAX_AUTH_BACKUP_BYTES * 4 / 3) + 8192)) ||
            (images == null && (!Array.isArray(raw) || !raw.length || raw.length > MAX_AUTH_BACKUP_BYTES ||
              !raw.every(byte => Number.isInteger(byte) && byte >= 0 && byte <= 255)))) throw new Error('请选择支持的格式、最多 4 MiB 的备份。');
        const protection = new TextEncoder().encode(format);
        const source = images ? new TextEncoder().encode(JSON.stringify(images)) : new Uint8Array(raw!);
        let bytes = source;
        try {
          const stamp = (await Promise.all([digestHex(source), digestHex(new Uint8Array(this.files.snap)), digestHex(protection)])).join(':');
          check();
          if (message.type === 'import-auth-backup') {
            if (message.stamp !== stamp) throw new Error('备份或密码库已变更，请重新预览。');
            await this.verify(message.proof, check);
          }
          if (images) {
            const codes: string[] = [];
            for (const image of images) {
              const result = await offscreen<{ values: string[] }>('scan-migration-qr', image);
              check();
              if (!result.values.length) throw new Error('有图片没有可读的 Google Authenticator 迁移二维码。');
              codes.push(...result.values);
            }
            bytes = new TextEncoder().encode(codes.join('\n'));
            codes.fill('');
          }
          const result = await derive<string>('parse-authenticator-backup', [format, bytes, password ?? '']);
          check();
          const batch = JSON.parse(result) as MigrationBatch & Pick<AuthBackupPreview, 'missingParts' | 'repeatedParts'>;
          const existing = (JSON.parse(engine.list_summaries_json()) as ItemSummary[]).map(row => JSON.parse(engine.get_item_json(row.id, true)) as VaultItem);
          const plan = planMigration(batch, existing);
          if (message.type === 'preview-auth-backup') {
            return { ...plan.preview, stamp, missingParts: batch.missingParts, repeatedParts: batch.repeatedParts } satisfies AuthBackupPreview;
          }
          if (batch.missingParts) throw new Error(`这批二维码缺少 ${batch.missingParts} 张；未导入任何条目。`);
          if (format === 'google' && batch.invalid) throw new Error('这批二维码有损坏的条目，未导入任何条目。请从原验证器重新导出。');
          return this.saveMutation(() => engine.import_records_json(JSON.stringify({ prepared: true, rows: plan.items }), Date.now(), true), check);
        } finally { source.fill(0); bytes.fill(0); }
      }
      case 'csv-headers':
      case 'preview-migration':
      case 'import-migration': {
        const isCsv = message.type === 'csv-headers' || message.format === 'csv';
        const retained = message.type !== 'csv-headers' && message.format === 'bitwarden-retained';
        const limit = isCsv ? MAX_BROWSER_CSV_BYTES : MAX_MIGRATION_BYTES;
        if (!Array.isArray(message.bytes) || (retained ? !!message.bytes.length : !message.bytes.length) || message.bytes.length > limit ||
          !message.bytes.every(byte => Number.isInteger(byte) && byte >= 0 && byte <= 255)) throw new Error(isCsv ? '请选择不超过 2 MiB 的 UTF-8 CSV 文件。' : '请选择不超过 16 MiB 的迁移文件。');
        const bytes = new Uint8Array(message.bytes);
        try {
          if (message.type === 'csv-headers') return JSON.parse(await derive<string>('csv-headers', [bytes]));
          if (!isCsv && !(PORTABLE_FORMATS as readonly string[]).includes(message.format)) throw new Error('不支持的迁移格式。');
          if (message.password != null && (typeof message.password !== 'string' || message.password.length > 4096)) throw new Error('文件密码过长。');
          const mapping = JSON.stringify(message.mapping ?? {});
          const options = new TextEncoder().encode(message.format + ':' + mapping);
          const stamp = (await Promise.all([digestHex(bytes), digestHex(new Uint8Array(this.files.snap)), digestHex(options)])).join(':');
          check();
          if (message.type === 'import-migration') {
            if (message.stamp !== stamp) throw new Error('文件、字段映射或密码库已变更，请重新预览。');
            if (message.format === 'keepass') await this.verifyMaster(message.proof, check);
            else await this.verify(message.proof, check);
          }
          if (!isCsv) {
            const output = await derive<{ report: string; head: number[]; snap: number[]; count: number }>('portable-import', [
              message.format, session.key, session.wrap, this.files.head, this.files.snap, bytes, message.password ?? '',
              Date.now(), message.type === 'import-migration',
            ]);
            check();
            if (message.type === 'preview-migration') return { ...(JSON.parse(output.report) as Omit<MigrationPreview, 'stamp'>), stamp };
            if (!output.count) return 0;
            const head = new Uint8Array(output.head), snap = new Uint8Array(output.snap);
            const saved = await this.persistMutation({ ...this.files, head, snap, updatedAtMs: Date.now(),
              everHadRecords: true, changesSinceBackup: this.files.changesSinceBackup + output.count }, check);
            engine.restore_from_session(session.key, session.wrap, saved.head, saved.snap);
            return output.count;
          }
          const batch = JSON.parse(await derive<string>('parse-mapped-csv', [bytes, mapping])) as MigrationBatch;
          check();
          batch.rows = batch.rows.filter(item => {
            if (item.data.kind !== 'login') return true;
            try {
              if (!Array.isArray(item.data.uris)) throw new Error();
              for (const { uri } of item.data.uris) webUrl(uri);
              return true;
            } catch { batch.invalid++; return false; }
          });
          const existing = (JSON.parse(engine.list_summaries_json()) as ItemSummary[]).map(row => JSON.parse(engine.get_item_json(row.id, true)) as VaultItem);
          const plan = planMigration(batch, existing);
          if (message.type === 'preview-migration') return { ...plan.preview, stamp };
          return this.saveMutation(() => engine.import_records_json(JSON.stringify({ prepared: true, rows: plan.items }), Date.now(), true), check);
        } finally { bytes.fill(0); }
      }
      case 'export-migration': {
        if (!['csv', 'bitwarden', 'cxf'].includes(message.format)) throw new Error('不支持的迁移格式。');
        if (message.encrypted && message.format === 'csv') throw new Error('CSV 不支持加密，请选择 Bitwarden JSON 或 CXF。');
        if (!message.encrypted && message.confirmPlaintext !== true) throw new Error('请先确认明文文件的风险。');
        if (message.encrypted) this.validatePassword(message.password ?? '');
        await this.verifyMaster(message.proof, check);
        if (message.format === 'csv') {
          const items = (JSON.parse(engine.list_summaries_json()) as ItemSummary[]).map(row => JSON.parse(engine.get_item_json(row.id, true)) as VaultItem);
          const result = JSON.parse(await derive<string>('export-login-csv', [JSON.stringify(items)])) as MigrationExport;
          check();
          return result;
        }
        const result = await derive<string>('portable-export', [
          message.format, session.key, session.wrap, this.files.head, this.files.snap, message.encrypted ? message.password! : '', Date.now(),
        ]);
        check();
        return JSON.parse(result) as MigrationExport;
      }
      case 'set-equivalent-domains': {
        const groups = validateGroups(message.groups);
        const settings = await this.readAutofillSettings(check);
        await this.saveAutofillSettings({ ...settings, equivalentDomains: groups }, check);
        return null;
      }
      case 'set-autofill-site': {
        const rule = validateSiteRule(message.origin);
        if (!validSiteFlags(message.flags, true)) throw new Error('网站设置无效。');
        const settings = await this.readAutofillSettings(check);
        const flags = { ...defaultFlags(), ...settings.sites[rule], ...message.flags };
        if (SITE_FLAG_KEYS.some(key => flags[key])) settings.sites[rule] = flags;
        else delete settings.sites[rule];
        await this.saveAutofillSettings(settings, check);
        return flags;
      }
      case 'autofill-current': {
        const url = webUrl(message.url);
        return (JSON.parse(engine.list_summaries_json()) as ItemSummary[])
          .filter(item => item.kind === 'login' && !item.trashed).some(summary => {
            const item = JSON.parse(engine.get_item_json(summary.id, true)) as VaultItem;
            return item.data.username === message.username && item.data.password === message.password && this.autofillMatches(item, 'login', url, message.groups);
          });
      }
      case 'login-mark':
        if (!message.change) return (await this.loginMarks.page(webUrl(message.url), check, true)).marks;
        if (!confirmPageSource) throw new Error('仅可通过标记界面管理登录框规则。');
        return this.loginMarks.edit(webUrl(message.url), message.change, check, confirmPageSource);
      case 'login-mark-conflicts':
        return this.loginMarks.review(check);
      case 'login-mark-resolve':
        return this.loginMarks.resolve(message.token, message.keep, message.adopt === true, check);
      case 'autofill-save-target':
      case 'autofill-save': {
        const url = webUrl(message.url);
        const settings = await this.readAutofillSettings(check);
        if (resolveSiteFlags(settings.sites, url).saveDisabled) throw new Error('此网站已停用这项功能。');
        const { target, item } = this.captureTarget(url, message.username, settings.equivalentDomains);
        if (message.type === 'autofill-save-target') return target;
        if (!confirmPageSource) throw new Error('仅可通过网页保存提示确认改密。');
        if (target.kind === 'ambiguous') throw new Error('有多条同账号凭证，请在密码库中手动选择更新。');
        if (target.kind !== message.expected.kind || (target.kind === 'update' &&
            (message.expected.kind !== 'update' || target.id !== message.expected.id ||
              target.requireReprompt !== message.expected.requireReprompt))) throw new Error('保存目标已变化，请关闭提示后重新尝试。');
        if (target.kind === 'update') await this.requireItemProof(target.id, message.proof, check);
        await confirmPageSource();
        const login: VaultItem = item ?? { id: '', title: url.hostname,
          data: { kind: 'login', username: message.username, uris: [{ uri: url.origin, matchRule: 'host' }] },
          note: '', customFields: [], tags: [], pinned: false, trashed: false, requireReprompt: false };
        if (login.data.password === message.password) return 0;
        login.data.password = message.password;
        return this.saveMutation(() => engine.upsert_item_json(JSON.stringify(login), Date.now(), '本机'), check);
      }
      case 'autofill-has-login': {
        const url = webUrl(message.url);
        const { equivalentDomains } = await this.readAutofillSettings(check);
        const records = JSON.parse(engine.login_match_uris_json()) as LoginMatchUris[];
        return records.some(uris => loginUrisMatch(uris, url, equivalentDomains));
      }
      case 'autofill-candidates': {
        return this.fillCandidates(webUrl(message.url), message.kind, message.groups, 30);
      }
      case 'autofill-read': {
        await this.requireItemProof(message.id, message.proof, check);
        const url = webUrl(message.url);
        if (message.kind === 'username') {
          const account = this.loginFillData(message.id, false);
          if (!account || !loginUrisMatch(account.uris, url, message.groups)) throw new Error('凭证不匹配当前网页。');
          return { values: { username: account.username } } satisfies FillPayload;
        }
        const item = JSON.parse(engine.get_item_json(message.id, true)) as VaultItem;
        if (!this.autofillMatches(item, message.kind, url, message.groups)) throw new Error('凭证不匹配当前网页。');
        const text = (key: string) => typeof item.data[key] === 'string' ? item.data[key] as string : '';
        let values: Record<string, string>;
        if (message.kind === 'otp') {
          const code = await this.generateOtp(text('totpUri'), check);
          if (code.kind === 'hotp') {
            if (!code.nextSetupKey) throw new Error('计数验证码设置无效。');
            item.data.totpUri = code.nextSetupKey;
            await this.saveMutation(() => engine.upsert_item_json(JSON.stringify(item), Date.now(), '本机'), check);
          }
          values = { otp: code.validTo != null && code.validTo - Math.floor(Date.now() / 1000) < 2 && code.nextValue ? code.nextValue : code.value };
        } else if (message.kind === 'card') {
          values = { 'cc-name': text('cardholderName'), 'cc-number': text('cardNumber'), 'cc-csc': text('cvv'),
            'cc-exp-month': text('expMonth'), 'cc-exp-year': text('expYear'), 'cc-exp': `${text('expMonth')}/${text('expYear')}` };
        } else if (message.kind === 'identity') {
          values = { name: text('fullName'), 'given-name': text('fullName').split(' ')[0] ?? '', 'family-name': text('fullName').split(' ').slice(1).join(' '),
            tel: text('phone'), email: text('email'), 'address-line1': text('addressLine'), 'street-address': text('addressLine'),
            'address-level1': text('province'), 'address-level2': text('city'), 'postal-code': text('postalCode'), country: text('country'), organization: text('company') };
        } else {
          values = { username: text('username'), password: text('password') };
        }
        const requested = new Set(Array.isArray(message.fields) ? message.fields.filter(field => typeof field === 'string' && field.length <= 256).slice(0, 64) : []);
        const custom = Object.fromEntries(item.customFields.filter(field => message.kind !== 'otp' && requested.has(field.name) && !internalFields.has(field.name))
          .map(field => [field.name, field.value]));
        return { values, ...(Object.keys(custom).length ? { custom } : {}) } satisfies FillPayload;
      }
      case 'autofill-copy-otp': {
        if (settings.autofillCopyOtpEnabled === false) return null;
        await this.requireItemProof(message.id, message.proof, check);
        const item = JSON.parse(engine.get_item_json(message.id, true)) as VaultItem;
        if (!this.autofillMatches(item, 'otp', webUrl(message.url), message.groups)) throw new Error('验证码不匹配此网页。');
        const setup = otpSetup(item);
        if (setup.startsWith('otpauth://hotp/')) return null; // Login filling must never advance a HOTP counter.
        const code = await this.generateOtp(setup, check);
        if (code.kind === 'hotp') return null;
        const value = code.validTo != null && code.validTo - Math.floor(Date.now() / 1000) < 2 && code.nextValue ? code.nextValue : code.value;
        await copyWithExpiry(value, check);
        return true;
      }
      case 'list': return JSON.parse(engine.list_summaries_json());
      case 'get':
      case 'get-edit': {
        await this.requireItemProof(message.id, message.proof, check);
        const itemJson = engine.get_item_json(message.id, true);
        const item = JSON.parse(itemJson) as ItemDetailData;
        if (message.type === 'get-edit') {
          item.editStamp = await authorize(session.key, 'item:edit:v1', await editPayload(itemJson));
          return item;
        }
        const setup = otpSetup(item);
        if (setup) {
          item.otp = setup.startsWith('otpauth://hotp/') ? { kind: 'hotp' } :
            { kind: 'time', handle: item.trashed ? undefined : await authorize(session.key, 'otp:read:v1', otpPayload(item, setup)) };
        }
        delete item.data.totpUri;
        item.customFields = item.customFields.filter(field => !internalFields.has(field.name));
        return item;
      }
      case 'upsert': {
        const { editStamp, ...item } = JSON.parse(message.itemJson) as VaultItem;
        if (!item.title?.trim()) throw new Error('请输入名称。');
        let previousTotp: unknown;
        if (item.id) {
          await this.requireItemProof(item.id, message.proof, check);
          const existingJson = engine.get_item_json(item.id, true);
          const existing = JSON.parse(existingJson) as VaultItem;
          // Independently edited branches can have identical revision and time.
          if (existing.revision !== item.revision || !validAuthorization(editStamp) ||
              !await verifyAuthorization(session.key, 'item:edit:v1', editStamp, await editPayload(existingJson))) {
            throw new Error(STALE_EDIT);
          }
          previousTotp = existing.data.totpUri;
        }
        const setupKey = item.data.totpUri;
        if (item.data.kind === 'login' && setupKey != null && setupKey !== previousTotp) {
          if (typeof setupKey !== 'string' || setupKey.length > MAX_OTP_SETUP_LENGTH) throw new Error('验证码设置密钥无效。');
          await derive('validate-totp', [setupKey]);
        }
        return this.saveMutation(() => engine.upsert_item_json(JSON.stringify(item), Date.now(), '本机'), check);
      }
      case 'trash': return this.saveMutation(() => engine.set_trashed(message.id, message.trashed, Date.now()), check);
      case 'delete': {
        const item = (JSON.parse(engine.list_summaries_json()) as ItemSummary[]).find(i => i.id === message.id);
        if (!item?.trashed) throw new Error('请先将条目移入回收站。');
        return this.saveMutation(() => engine.delete_permanently(message.id, Date.now()), check);
      }
      case 'empty-trash': {
        const expected = new Set(message.expectedIds);
        const trashed = (JSON.parse(engine.list_summaries_json()) as ItemSummary[]).filter(item => item.trashed);
        if (!trashed.length || expected.size !== trashed.length || !trashed.every(item => expected.has(item.id))) {
          throw new Error('回收站内容已变化，请重新核对后再清空。');
        }
        return this.saveMutation(() => engine.empty_trash(Date.now()), check);
      }
      case 'audit': {
        const report = await derive<string>('audit-snapshot', [session.key, session.wrap, this.files.head, this.files.snap], this.auditAbort.signal);
        check();
        return JSON.parse(report);
      }
      case 'generate-password': return core.wasm_generate_password(message.optionsJson);
      case 'generate-passphrase': return core.wasm_generate_passphrase(message.optionsJson);
      case 'create-pin':
        if (!/^\d{6,12}$/.test(message.pin)) throw new Error('PIN 需要 6–12 位数字。');
        await this.verify(message.proof, check);
        settings.pinWrap = new Uint8Array(await derive<number[]>('wasm_create_pin_wrap', [session.key, session.wrap, message.pin]));
        check(); settings.pinFailures = 0;
        await store.saveSettings(settings); return this.status();
      case 'remove-pin': delete settings.pinWrap; settings.pinFailures = 0; await store.saveSettings(settings); return this.status();
      case 'remove-prf': delete settings.prf; await store.saveSettings(settings); return this.status();
      case 'register-prf': {
        await this.verify(message.proof, check);
        if (message.output.length !== 32 || message.salt.length !== 32 || !message.credentialId.length) throw new Error('系统未返回有效的 PRF 输出，请改用 PIN。');
        const wrap = core.wasm_create_prf_wrap(session.key, session.wrap, new Uint8Array(message.output), new Uint8Array(message.salt));
        // Persist only after an independent unwrap succeeds.
        core.wasm_unlock_with_prf_wrap(this.files.head, wrap, new Uint8Array(message.output), session.key);
        settings.prf = { credentialId: message.credentialId, salt: message.salt, wrap: Array.from(wrap) };
        await store.saveSettings(settings); return this.status();
      }
      case 'set-autolock':
        if (message.minutes !== null && (!Number.isInteger(message.minutes) || message.minutes < 1 || message.minutes > 240)) {
          throw new Error('锁定时间需为 1–240 分钟，也可选择仅关闭浏览器时锁定。');
        }
        settings.autoLockMinutes = message.minutes;
        await store.saveSettings(settings);
        if (message.minutes === null) await browser.alarms.clear(LOCK_ALARM);
        await this.touch();
        return this.status();
      case 'copy-sensitive': {
        await copyWithExpiry(message.value, check);
        return null;
      }
      case 'export': {
        await this.verifyMaster(message.proof, check);
        this.validatePassword(message.password);
        await this.loginMarks.migrate(check);
        const bytes = await derive<number[]>('wasm_export_vaultpack', [session.key, session.wrap, this.files.head, this.files.snap, message.password, Date.now()]);
        check();
        const { vaultId, keyEpoch } = this.files;
        const changeCount = localChangeCount(this.files);
        const authorization = await authorize(session.key, 'vaultpack:receipt:v1', receiptPayload(vaultId, keyEpoch, changeCount));
        check();
        const receipt: BackupReceipt = { vaultId, changeCount, authorization };
        return { bytes, receipt } satisfies BackupExport;
      }
      case 'backup-saved': {
        const { vaultId, changeCount, authorization } = message.receipt ?? {};
        const backedUp = this.files.backedUpChangeCount ?? 0;
        const total = localChangeCount(this.files);
        if (vaultId !== this.files.vaultId || !Number.isSafeInteger(changeCount) || changeCount < 0 || changeCount > total ||
            !validAuthorization(authorization) || !await verifyAuthorization(session.key, 'vaultpack:receipt:v1',
              authorization, receiptPayload(vaultId, this.files.keyEpoch, changeCount))) {
          throw new Error('无法确认这份备份，请重新导出。');
        }
        check();
        if (changeCount >= backedUp) {
          const files = { ...this.files, backedUpChangeCount: changeCount, changesSinceBackup: total - changeCount,
            localBackupConfirmedAt: Date.now() };
          await store.saveVaultFiles(files);
          if (files.packRules) this.packRevision++;
          this.files = files;
        }
        return null;
      }
      case 'preview-vaultpack':
      case 'import': {
        if (typeof message.password !== 'string' || !message.password || message.password.length > 1024 ||
            !Array.isArray(message.bytes) || !message.bytes.length || message.bytes.length > MAX_VAULTPACK_BYTES ||
            !message.bytes.every(byte => Number.isInteger(byte) && byte >= 0 && byte <= 255))
          throw new Error('请选择不超过 16 MiB 的备份，并输入文件密码。');
        const files = this.files!;
        const anchor = await store.loadRemoteAnchor(files.vaultId);
        check();
        if (message.proof?.method === 'recovery') {
          if (anchor?.vaultId !== files.vaultId) throw new Error('只有已验证的网盘目标库支持用恢复码合入备份。');
          const code = message.proof.secret;
          if (typeof code !== 'string' || !code || code.length > 1024 ||
              !await derive<boolean>('sync:verify-recovery', [files.head, session.key, session.wrap, code]))
            throw new Error('目标库恢复码验证失败。');
          check();
        } else await this.verifyMaster(message.proof, check);
        const bytes = new Uint8Array(message.bytes), now = Date.now();
        try {
          const includeMarks = message.includeMarks === true;
          const staged = anchor?.pack ? new Uint8Array(anchor.conflicts ?? []) : undefined;
          const migration = await this.loginMarks.previewMigration(check);
          const binding = (await Promise.all([digestHex(bytes), digestHex(new Uint8Array(files.head)), digestHex(new Uint8Array(files.snap)),
            ...(staged ? [digestHex(staged)] : []), ...(migration.stamp ? [migration.stamp] : [])])).join(':');
          const stamp = `${binding}:${includeMarks ? 'marks' : 'keep'}`;
          const confirm = message.type === 'import';
          if (confirm && message.stamp !== stamp) throw new Error('备份文件或目标库已变化，请重新预览。');
          check();
          const { added, updated, skipped, loginMarks, head: nextHead, snap: nextSnap, conflicts } =
            await derive<Omit<VaultPackPreview, 'stamp'> & { head: number[]; snap: number[]; conflicts: number[] }>('sync:import-pack',
              [session.key, session.wrap, migration.files.head, migration.files.snap, bytes, message.password, now, confirm, staged, includeMarks]);
          check();
          if (!confirm) return { added, updated, skipped, stamp,
            ...(loginMarks?.present && { loginMarks, ...(!loginMarks.unavailable && { marksStamp: `${binding}:marks` }) }) } satisfies VaultPackPreview;
          const count = added + updated;
          const markChanged = includeMarks && loginMarks?.changed === true;
          const reply = includeMarks && loginMarks ? { count, loginMarks } : count;
          if (!count && !markChanged) return reply;
          const head = new Uint8Array(nextHead), snap = new Uint8Array(nextSnap);
          const next = { ...migration.files, head, snap, updatedAtMs: now,
            ...(markChanged ? recordLoginMarkChange(migration.files, count) : { changesSinceBackup: migration.files.changesSinceBackup + count }),
            everHadRecords: added > 0 || (files.everHadRecords ?? localChangeCount(files) > 0) };
          const marks = markChanged ? await readLoginMarkState(session, next, check) : undefined;
          if (marks) next.loginMarkChoices = await this.loginMarks.keepAdoption(next, marks, check);
          const saved = await this.persistMutation(next, check, { restoredConflicts: staged && new Uint8Array(conflicts),
            loginMarkConflicts: marks?.conflicts.length ?? migration.conflicts, markOnly: !count });
          engine.restore_from_session(session.key, session.wrap, saved.head, saved.snap);
          if (migration.stamp) await this.loginMarks.dropMigratedBlob();
          if (marks || migration.stamp) {
            this.loginMarks.clear();
            this.onLoginMarksChanged();
            await this.reflectDavProgress(check).catch(() => undefined);
          }
          return reply;
        } finally { bytes.fill(0); }
      }
      case 'preview-browser-csv':
      case 'import-browser-csv': {
        if (!Array.isArray(message.bytes) || !message.bytes.length || message.bytes.length > MAX_BROWSER_CSV_BYTES) {
          throw new Error('请选择不超过 2 MiB 的 CSV 文件。');
        }
        const bytes = new Uint8Array(message.bytes);
        try {
          // Bind the preview to both the selected file and the vault version. Never persist the preview.
          const stamp = (await Promise.all([digestHex(bytes), digestHex(new Uint8Array(this.files.snap))])).join(':');
          check();
          if (message.type === 'import-browser-csv') {
            if (message.stamp !== stamp) throw new Error('文件或密码库已变更，请重新预览再导入。');
            await this.verify(message.proof, check);
          }
          const rows = await derive<string>('parse-browser-csv', [bytes]);
          check();
          if (message.type === 'preview-browser-csv') {
            const preview = engine.import_records_json(rows, Date.now(), false);
            try { return { ...JSON.parse(preview.item_json), stamp } as BrowserCsvPreview; }
            finally { preview.free(); }
          }
          return this.saveMutation(() => engine.import_records_json(rows, Date.now(), true), check);
        } finally { bytes.fill(0); }
      }
      case 'next-hotp': {
        await this.requireItemProof(message.id, message.proof, check);
        const item = JSON.parse(engine.get_item_json(message.id, true)) as VaultItem;
        if (item.trashed || item.data.kind !== 'login' || typeof item.data.totpUri !== 'string') throw new Error('这条凭证没有可用的计数验证码。');
        const code = JSON.parse(await derive<string>('generate-hotp', [item.data.totpUri])) as OtpWorkerCode;
        check();
        if (code.kind !== 'hotp' || !code.nextSetupKey || code.counter == null) throw new Error('这条凭证使用时间验证码，无需推进计数器。');
        item.data.totpUri = code.nextSetupKey;
        // The queue serializes callers; never expose a code before its counter is durable.
        await this.saveMutation(() => engine.upsert_item_json(JSON.stringify(item), Date.now(), '本机'), check);
        return { kind: 'hotp', value: code.value, counter: code.counter } satisfies HotpCode;
      }
      case 'preview-ente':
      case 'import-ente': {
        if (!Array.isArray(message.bytes) || !message.bytes.length || message.bytes.length > MAX_ENTE_BYTES ||
            !message.bytes.every(byte => Number.isInteger(byte) && byte >= 0 && byte <= 255)) {
          throw new Error('Ente Auth 文本不能超过 2 MiB，加密 JSON 不能超过 3 MiB。');
        }
        if (message.password !== undefined && (typeof message.password !== 'string' || message.password.length > 4096)) {
          throw new Error('Ente Auth 文件密码格式无效。');
        }
        const bytes = new Uint8Array(message.bytes);
        try {
          const stamp = (await Promise.all([digestHex(bytes), digestHex(new Uint8Array(this.files.snap))])).join(':');
          check();
          if (message.type === 'import-ente') {
            if (message.stamp !== stamp) throw new Error('文件或密码库已变更，请重新预览再导入。');
            await this.verify(message.proof, check);
          }
          const existing = (JSON.parse(engine.list_summaries_json()) as ItemSummary[])
            .filter(item => item.kind === 'login').map(item => JSON.parse(engine.get_item_json(item.id, true)) as VaultItem);
          const setups = existing.filter(item => typeof item.data.totpUri === 'string')
            .map(item => ({ setupKey: item.data.totpUri, title: item.title, account: item.data.username }));
          const batch = JSON.parse(await derive<string>('parse-ente', [bytes, JSON.stringify(setups), message.password])) as EnteBatch;
          check();
          const plan = planEnteImport(batch, existing, message.type === 'import-ente' ? message.merges : []);
          if (message.type === 'preview-ente') return { ...plan.preview, stamp } satisfies EntePreview;
          return this.saveMutation(() => engine.import_records_json(JSON.stringify({ prepared: true, rows: plan.items }), Date.now(), true), check);
        } finally { bytes.fill(0); }
      }
      case 'export-ente': {
        if (message.confirmPlaintext !== true) throw new Error('导出未加密验证码需要确认风险。');
        await this.verifyMaster(message.proof, check);
        const items = (JSON.parse(engine.list_summaries_json()) as ItemSummary[])
          .filter(item => item.kind === 'login' && item.hasTotp)
          .map(summary => {
            const item = JSON.parse(engine.get_item_json(summary.id, true)) as VaultItem;
            return { title: item.title, data: { username: item.data.username, totpUri: item.data.totpUri },
              note: item.note, tags: item.tags, pinned: item.pinned, trashed: item.trashed };
          });
        if (!items.length) throw new Error('密码库里还没有两步验证码。');
        const text = await derive<string>('export-ente', [JSON.stringify(items)]);
        check();
        return text;
      }
      case 'hibp': {
        if (message.confirmOnline !== true) throw new Error('请先同意本次联网查询。');
        await this.requireItemProof(message.id, message.proof, check);
        if (!await browser.permissions.contains({ origins: ['https://api.pwnedpasswords.com/*'] })) throw new Error('请先授权泄露检查。');
        const item = JSON.parse(engine.get_item_json(message.id, true)) as VaultItem;
        if (item.data.kind !== 'login' || typeof item.data.password !== 'string') throw new Error('仅登录密码可检查。');
        const prefix = core.wasm_hibp_prefix(item.data.password);
        const response = await fetch('https://api.pwnedpasswords.com/range/' + prefix, {
          headers: { 'Add-Padding': 'true' }, credentials: 'omit', cache: 'no-store', referrerPolicy: 'no-referrer', signal: AbortSignal.timeout(15000),
        });
        if (!response.ok) throw new Error('泄露查询服务暂不可用。');
        const range = await response.text();
        check();
        return Number(core.wasm_hibp_match_range(item.data.password, range));
      }
      default: throw new Error('不支持的操作。');
    }
  }
  private validateAutofillSettings(value: unknown): AutofillSettings {
    if (!value || typeof value !== 'object') throw new Error('网站偏好格式无效。');
    const settings = value as AutofillSettings;
    if (!settings.sites || typeof settings.sites !== 'object' || Array.isArray(settings.sites) ||
      Object.keys(settings.sites).length > 1000) throw new Error('网站偏好最多保存 1,000 个网站。');
    for (const [rule, flags] of Object.entries(settings.sites)) {
      validateSiteRule(rule);
      if (!validSiteFlags(flags)) throw new Error('网站偏好格式无效。');
    }
    return { sites: structuredClone(settings.sites), equivalentDomains: validateGroups(settings.equivalentDomains) };
  }
  private async readAutofillSettings(check: () => void): Promise<AutofillSettings> {
    if (this.autofill) return structuredClone(this.autofill);
    const files = this.files!;
    if (files.packRules) {
      const anchor = await store.loadRemoteAnchor(files.vaultId);
      check();
      if (!anchor?.pack) throw new Error('无法验证本机网站规则。');
      const rules = anchor.pack.siteRules === 'applied' ? files.packRules : files.localPackRules;
      const active = rules ? await openPackRules(this.session!, rules) : emptySiteRules();
      check();
      this.autofill = active;
      return structuredClone(active);
    }
    const stored = await browser.storage.local.get<{
      autofillSealed?: { vaultId: string; bytes: number[] }; autofill?: AutofillSettings;
    }>(['autofillSealed', 'autofill']);
    check();
    if (stored.autofillSealed) {
      const { vaultId, bytes } = stored.autofillSealed;
      if (vaultId !== this.files!.vaultId || !Array.isArray(bytes) || bytes.length > 256 * 1024 + 1024 ||
        !bytes.every(byte => Number.isInteger(byte) && byte >= 0 && byte <= 255)) throw new Error('网站偏好与当前密码库不一致或已损坏。');
      const json = await derive<string>('open-preferences', [this.session!.key, this.session!.wrap, new Uint8Array(bytes)]);
      check();
      this.autofill = this.validateAutofillSettings(JSON.parse(json));
      if (stored.autofill) {
        await browser.storage.local.remove('autofill');
        check();
      }
    } else if (stored.autofill) {
      // Migrate preferences from development builds only after a successful encrypted write.
      await this.saveAutofillSettings(this.validateAutofillSettings(stored.autofill), check);
    } else {
      this.autofill = { sites: {}, equivalentDomains: [] };
    }
    return structuredClone(this.autofill!);
  }
  private async saveAutofillSettings(settings: AutofillSettings, check: () => void) {
    const valid = this.validateAutofillSettings(settings);
    const current = this.files!;
    if (current.packRules) {
      const anchor = await store.loadRemoteAnchor(current.vaultId);
      check();
      if (!anchor?.pack) throw new Error('无法验证本机网站规则。');
      const active = anchor.pack.siteRules === 'applied';
      const rules = active ? preservePackRuleConflicts(await openPackRules(this.session!, current.packRules), valid) : valid;
      const bytes = await sealPackRules(this.session!, rules);
      check();
      const files = active ? { ...current, packRules: bytes } : { ...current, localPackRules: bytes };
      if (active) await this.markDavPending(current.vaultId, check);
      await store.saveRemoteAnchor({ ...anchor, pack: { ...anchor.pack, dirty: anchor.pack.dirty || active } }, files, undefined, false, false);
      this.packRevision++;
      this.files = files;
      check();
      this.autofill = valid;
      if (active) notifyDavPending();
      return;
    }
    const json = JSON.stringify(valid);
    if (new TextEncoder().encode(json).length > 256 * 1024) throw new Error('网站偏好超过 256 KiB。');
    const bytes = await derive<number[]>('seal-preferences', [this.session!.key, this.session!.wrap, json]);
    check();
    await browser.storage.local.set({ autofillSealed: { vaultId: this.files!.vaultId, bytes } });
    this.lockedAccountPolicyRevision++;
    check();
    this.autofill = valid;
    await browser.storage.local.remove('autofill');
    check();
  }
  private autofillKind(kind: string, fill: FillKind) {
    return kind === (fill === 'card' ? 'payment_card' : fill === 'identity' ? 'identity' : 'login');
  }
  private loginFillData(id: string, includeOtpKind: boolean): LoginFillData | null {
    return JSON.parse(this.engine!.login_fill_data_json(id, includeOtpKind)) as LoginFillData | null;
  }
  private fillCandidates(url: URL, kind: FillKind, groups: string[][], limit: number): FillCandidate[] {
    const engine = this.engine!;
    const results: FillCandidate[] = [];
    for (const summary of JSON.parse(engine.list_summaries_json()) as ItemSummary[]) {
      if (summary.trashed || !this.autofillKind(summary.kind, kind)) continue;
      const data = summary.kind === 'login' ? this.loginFillData(summary.id, kind !== 'username') : undefined;
      if (summary.kind === 'login' && (!data || !loginUrisMatch(data.uris, url, groups) || kind === 'otp' && !data.otpKind)) continue;
      results.push({
        id: summary.id, title: summary.title, account: data?.username ?? summary.subtitle,
        requireReprompt: summary.requireReprompt, otpKind: data?.otpKind,
      });
      if (results.length >= limit) break;
    }
    return results;
  }
  private captureTarget(url: URL, username: string, groups: string[][]): { target: CaptureTarget; item?: VaultItem } {
    let match: VaultItem | undefined;
    const engine = this.engine!;
    for (const summary of JSON.parse(engine.list_summaries_json()) as ItemSummary[]) {
      if (summary.kind !== 'login' || summary.trashed) continue;
      const item = JSON.parse(engine.get_item_json(summary.id, true)) as VaultItem;
      if ((item.data.username ?? '') !== username || !this.autofillMatches(item, 'login', url, groups)) continue;
      if (match) return { target: { kind: 'ambiguous' } };
      match = item;
    }
    return match ? { target: { kind: 'update', id: match.id, requireReprompt: match.requireReprompt }, item: match }
      : { target: { kind: 'new' } };
  }
  private autofillMatches(item: VaultItem, fill: FillKind, url: URL, groups: string[][]): boolean {
    if (item.trashed || !this.autofillKind(item.data.kind, fill)) return false;
    if (fill === 'card' || fill === 'identity') return true;
    const uris = item.data.uris as { uri: string; matchRule?: string }[] | undefined;
    return !!uris && loginUrisMatch(uris, url, groups) && (fill !== 'otp' || !!item.data.totpUri);
  }
  private validatePassword(password: string) {
    if (typeof password !== 'string' || password.length < 12 || password.length > 1024) throw new Error('密码需要 12–1024 个字符。');
  }
}
