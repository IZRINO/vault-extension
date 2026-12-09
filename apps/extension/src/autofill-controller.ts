import type { VaultController } from './vault-controller';
import { STAGED_LOGIN_MS, type AutofillMessage, type CaptureTarget, type FillKind, type FillOpening, type FillPayload, type FillSource, type InlineAction, type LockedFillPrompt, type MarkingMessage, type MenuState } from './autofill-messages';
import { clearItemProof, type ItemProof, type VaultStatus } from './vault-messages';
import { defaultFlags, insecureAutofill, resolveSiteFlags, siteRuleMatches, siteRulesFor, validateSiteRule, webUrl, type AutofillSettings, type SiteFlags } from './autofill-policy';
import { diagnoseCurrentPage } from './autofill-diagnostics';
import { isVaultPage } from './sender-policy';
import { LoginMarkingController, type WebSender } from './login-marking-controller';
import { loginFillKind, markKey } from './login-marks';

interface Grant {
  source: FillSource; kind: FillKind; expires: number; menuDocument?: string;
  performing?: boolean;
  manual: boolean;
  markId?: string;
  markSet?: string;
  continuedWindow?: number;
  stagedWindow?: number;
  inlineWindow?: number;
  inlinePort?: InlinePort;
  lockedMenu?: { vaultId: string; keyEpoch: number; selection?: { id?: string; confirmed: boolean } };
  selectedId?: string;
  identity?: { vaultId: string; keyEpoch: number };
  staging?: true;
  capture?: { username: string; password: string; submittedUrl: string; target?: CaptureTarget };
}
type Sender = WebSender & { documentLifecycle?: string; tab?: WebSender['tab'] & { active?: boolean; windowId?: number } };
type InlinePort = Parameters<Parameters<typeof browser.runtime.onConnect.addListener>[0]>[0];
interface LockedFill extends LockedFillPrompt {
  source: FillSource;
  windowId: number;
  vaultId: string;
  keyEpoch: number;
  kind: FillKind;
  manual: boolean;
  resuming?: true;
  ready?: true;
  panelOpened?: boolean;
  timer?: ReturnType<typeof setTimeout>;
}
const LOCKED_FILL_MS = 90_000;
const kinds = new Set(['login', 'username', 'otp', 'card', 'identity']);
export class AutofillController {
  private grants = new Map<string, Grant>();
  private actions = new Map<number, { url: URL; capture: boolean; manual: boolean; windowId?: number }>();
  private capturing = new Map<number, Promise<void>>();
  private locked = new Map<number, LockedFill>();
  private inspecting = new Map<number, object>();
  private loginMarkRevision = 0;
  readonly marking: LoginMarkingController;
  constructor(private vault: VaultController) { this.marking = new LoginMarkingController(vault, sender => this.source(sender)); }
  clear(tabId?: number) {
    this.clearGrants(tabId);
    for (const request of this.locked.values()) {
      if (tabId == null || request.source.tabId === tabId) this.endLocked(request);
    }
  }
  clearGrants(tabId?: number) {
    this.marking.clear(tabId);
    if (tabId == null) this.inspecting.clear(); else this.inspecting.delete(tabId);
    if (tabId == null) this.capturing.clear(); else this.capturing.delete(tabId);
    if (tabId == null) this.actions.clear(); else this.actions.delete(tabId);
    for (const [token, grant] of this.grants) {
      if (tabId == null || grant.source.tabId === tabId) {
        this.consume(token);
      }
    }
  }
  loginMarksChanged() {
    this.loginMarkRevision++;
  }
  private async checkLoginMarkGrant(grant: Pick<Grant, 'source' | 'kind' | 'markSet'>) {
    if (grant.source.frameId !== 0 || !loginFillKind(grant.kind)) return;
    const revision = this.loginMarkRevision;
    const policy = await this.marking.policy(grant.source.url);
    if (revision !== this.loginMarkRevision || policy.stamp !== grant.markSet) {
      throw new Error('登录框标记已变化，请重新点击。');
    }
  }
  navigated(tabId: number, url: string) {
    this.cancelLockedTab(tabId);
    let origin: string | undefined;
    try { origin = webUrl(url).origin; } catch { /* A non-web page cannot resume a capture. */ }
    const action = this.actions.get(tabId);
    if (action?.capture && action.url.origin !== origin) this.actions.delete(tabId);
    for (const [token, grant] of this.grants) {
      if (grant.capture && grant.source.tabId === tabId && webUrl(grant.source.topUrl).origin !== origin) this.consume(token);
    }
  }
  siteChanged(rule: string, flags: Partial<SiteFlags>) {
    if (!flags.inlineDisabled && !flags.saveDisabled) return;
    const disables = (url: URL, capture: boolean, manual: boolean) =>
      (capture ? flags.saveDisabled : !manual && flags.inlineDisabled) === true && siteRuleMatches(rule, url);
    for (const [tabId, action] of this.actions) {
      if (disables(action.url, action.capture, action.manual)) this.actions.delete(tabId);
    }
    for (const [token, grant] of this.grants) {
      if (disables(webUrl(grant.source.url), !!grant.capture, grant.manual)) this.consume(token);
    }
    for (const request of this.locked.values()) {
      if (disables(webUrl(request.source.url), false, request.manual)) this.endLocked(request);
    }
  }
  cancelLockedTab(tabId: number) {
    this.inspecting.delete(tabId);
    if (this.actions.get(tabId)?.capture === false) this.actions.delete(tabId);
    const pending = this.locked.get(tabId);
    if (pending) this.endLocked(pending);
    for (const [token, grant] of this.grants) {
      if ((grant.continuedWindow !== undefined || grant.inlineWindow !== undefined) && grant.source.tabId === tabId) this.retireContinuedMenu(token, grant);
      else if (grant.stagedWindow !== undefined && grant.source.tabId === tabId) this.consume(token);
    }
  }
  selected(tabId: number, windowId: number) {
    for (const [id, action] of this.actions) {
      if (!action.capture && action.windowId === windowId && id !== tabId) this.actions.delete(id);
    }
    for (const request of this.locked.values()) {
      if (request.windowId === windowId && request.source.tabId !== tabId) this.endLocked(request);
    }
    for (const [token, grant] of this.grants) {
      if ((grant.continuedWindow === windowId || grant.inlineWindow === windowId) && grant.source.tabId !== tabId) this.retireContinuedMenu(token, grant);
      else if (grant.stagedWindow === windowId && grant.source.tabId !== tabId) this.consume(token);
    }
  }
  cancelWindow(windowId: number, otherWindows = false) {
    const affected = (id: number | undefined) => id !== undefined && (id === windowId) !== otherWindows;
    for (const [id, action] of this.actions) {
      if (!action.capture && affected(action.windowId)) this.actions.delete(id);
    }
    for (const request of this.locked.values()) {
      if (affected(request.windowId)) this.endLocked(request);
    }
    for (const [token, grant] of this.grants) {
      if (affected(grant.continuedWindow) || affected(grant.inlineWindow)) this.retireContinuedMenu(token, grant);
      else if (affected(grant.stagedWindow)) this.consume(token);
    }
  }
  panelClosed(windowId: number) {
    for (const request of this.locked.values()) {
      if (request.windowId === windowId && request.panelOpened) this.endLocked(request);
    }
  }
  private retireContinuedMenu(token: string, grant: Grant) {
    this.consume(token);
    void browser.tabs.sendMessage(grant.source.tabId, { target: 'vault-fill', type: 'close', token },
      { documentId: grant.source.documentId }).catch(() => undefined);
  }
  watchLocked(token: string, windowId: number, sender: Sender, port: { onDisconnect: { addListener(fn: () => void): void } }) {
    let watched: LockedFill | undefined;
    let disconnected = false;
    port.onDisconnect.addListener(() => {
      disconnected = true;
      if (watched) this.endLocked(watched);
    });
    void this.currentLocked(sender, windowId, token).then(request => {
      if (request?.token !== token) return;
      watched = request;
      if (disconnected) this.endLocked(request);
    }).catch(() => undefined);
  }
  private lockedEvent() {
    void browser.runtime.sendMessage({ target: 'vault-event', type: 'locked-fill-changed' }).catch(() => undefined);
  }
  private endLocked(request: LockedFill) {
    if (this.locked.get(request.source.tabId) !== request) return;
    clearTimeout(request.timer);
    this.locked.delete(request.source.tabId);
    void this.sendLocked(request, { type: 'locked-end', token: request.token }).catch(() => undefined);
    this.lockedEvent();
  }
  private sendLocked(request: LockedFill, message: Record<string, unknown>) {
    return browser.tabs.sendMessage(request.source.tabId, { target: 'vault-fill', ...message }, { documentId: request.source.documentId });
  }
  private available(request: LockedFill): boolean {
    return this.locked.get(request.source.tabId) === request && request.expires > Date.now();
  }
  private sameLockedSender(request: LockedFill, sender: Sender): boolean {
    const source = request.source;
    return sender.id === browser.runtime.id && sender.tab?.id === source.tabId && sender.tab.windowId === request.windowId &&
      sender.tab.active === true && sender.frameId === source.frameId && sender.documentId === source.documentId &&
      (!sender.documentLifecycle || sender.documentLifecycle === 'active') &&
      sender.origin === new URL(source.url).origin && sender.url === source.url && sender.tab.url === source.topUrl;
  }
  // Keep the API invocation inside the original user gesture. This route opens UI only.
  openLocked(token: unknown, sender: Sender): Promise<boolean> {
    const request = sender.tab?.id === undefined ? undefined : this.locked.get(sender.tab.id);
    if (!request || request.token !== token || request.resuming || !this.available(request) ||
        !this.sameLockedSender(request, sender) || !browser.sidePanel?.open) return Promise.resolve(false);
    return browser.sidePanel.open({ windowId: request.windowId }).then(() => {
      if (this.available(request)) request.panelOpened = true;
      return true;
    }, () => false);
  }
  private openOnLockedGesture(kind: FillKind, sender: Sender): Promise<boolean> | undefined {
    if (!kinds.has(kind) || !this.vault.lockedForContinuation || !browser.sidePanel?.open ||
        sender.id !== browser.runtime.id || !sender.documentId || !Number.isInteger(sender.frameId) ||
        sender.documentLifecycle && sender.documentLifecycle !== 'active' ||
        sender.tab?.windowId == null || sender.tab.id == null || !sender.tab.active) return;
    try {
      const url = webUrl(sender.url), top = webUrl(sender.tab.url);
      if (url.origin !== sender.origin || sender.frameId === 0 && url.href !== top.href) return;
      return browser.sidePanel.open({ windowId: sender.tab.windowId }).then(() => true, () => false);
    } catch { return; }
  }
  private async trustedWindow(sender: Sender, windowHint?: number): Promise<number | undefined> {
    if (!isVaultPage(sender, browser.runtime.id) || sender.tab || !browser.runtime.getContexts) return;
    const url = new URL(sender.url!);
    if (url.search || url.hash) return;
    const contextType = url.pathname === '/sidepanel.html' ? 'SIDE_PANEL' : 'POPUP';
    const contexts = await browser.runtime.getContexts({
      contextTypes: [contextType], documentUrls: [url.href],
      ...(sender.documentId ? { documentIds: [sender.documentId] } : {}),
    });
    if (contexts.length === 1 && contexts[0]!.windowId >= 0) {
      const windowId = contexts[0]!.windowId;
      return windowHint === undefined || windowHint === windowId ? windowId : undefined;
    }
    // Edge can omit sender.documentId and report windowId -1 for native UI.
    // The trusted UI obtains its window from windows.getCurrent, and the worker
    // independently requires a matching active normal browser window.
    if (contexts.length !== 1 || !Number.isInteger(windowHint)) return;
    const window = await browser.windows.getLastFocused({ windowTypes: ['normal'] });
    // Browser chrome may temporarily take OS focus from its window while opening
    // the side panel or toolbar popup. The originating normal window is unchanged.
    if (window.id === windowHint) return window.id;
  }
  private async currentLocked(sender: Sender, windowHint?: number, cancelToken?: string): Promise<LockedFill | undefined> {
    const windowId = await this.trustedWindow(sender, windowHint);
    if (windowId === undefined) return;
    for (const request of this.locked.values()) {
      if (request.ready && request.windowId === windowId && this.available(request) &&
          (cancelToken === undefined ? !request.resuming : request.token === cancelToken)) return request;
    }
  }
  private async verifyLocked(request: LockedFill) {
    const tab = await browser.tabs.get(request.source.tabId);
    if (!this.available(request) || tab.windowId !== request.windowId || !tab.active ||
        webUrl(tab.url).href !== request.source.topUrl) throw new Error('已取消本次填充。请在原网页重试。');
  }
  async resumeAfterUnlock(token: string, sender: Sender, status: VaultStatus, windowId?: number): Promise<void> {
    const request = await this.currentLocked(sender, windowId);
    if (!request || request.token !== token || request.resuming || !this.available(request)) return;
    request.resuming = true;
    try {
      const { source, kind, manual } = request;
      if (!status.unlocked || status.vaultId !== request.vaultId || status.keyEpoch !== request.keyEpoch) return;
      await this.verifyLocked(request);
      const settings = await this.settings();
      const url = webUrl(source.url), top = webUrl(source.topUrl);
      if (!manual && resolveSiteFlags(settings.sites, url).inlineDisabled) return;
      const markSet = source.frameId === 0 && loginFillKind(kind) ? (await this.marking.policy(source.url)).stamp : undefined;
      const probe = await this.sendLocked(request, { type: 'locked-probe', token, kind });
      if (!probe?.ready || probe.url !== source.url || probe.markSet !== markSet) return;
      await this.verifyLocked(request);
      const candidates = await this.vault.handle({ type: 'autofill-candidates', url: source.url, kind,
        groups: settings.equivalentDomains }) as MenuState['candidates'];
      await this.verifyLocked(request);
      const candidate = candidates.length === 1 ? candidates[0] : undefined;
      if (!candidate || candidate.requireReprompt || url.origin !== top.origin || url.protocol !== 'https:' ||
          (kind !== 'login' && kind !== 'username')) {
        const grant = { source, kind, manual, expires: request.expires, continuedWindow: request.windowId,
          markId: probe.markId, markSet } satisfies Grant;
        const menuToken = crypto.randomUUID() + crypto.randomUUID();
        this.grants.set(menuToken, grant);
        setTimeout(() => {
          if (this.grants.get(menuToken) === grant) this.retireContinuedMenu(menuToken, grant);
        }, Math.max(0, grant.expires - Date.now()));
        try {
          const ready = await this.sendLocked(request, { type: 'locked-menu', token, menuToken, kind });
          if (!ready?.ready || !this.available(request)) this.consume(menuToken);
        } catch { this.consume(menuToken); }
        return;
      }
      await this.vault.deliverContinuedLogin({ id: candidate.id, url: source.url, kind, manual,
        vaultId: request.vaultId, keyEpoch: request.keyEpoch, frameId: source.frameId, markSet },
      () => this.verifyLocked(request), async payload => {
        await this.sendLocked(request, { type: 'locked-fill', token, url: source.url, kind, payload });
      });
    } catch { /* A lost document, changed authorization, or newer lock cancels the intent. */ }
    finally { this.endLocked(request); }
  }
  private consume(token: string) {
    const grant = this.grants.get(token);
    if (grant?.capture) grant.capture.password = '';
    this.grants.delete(token);
    if (grant?.staging) void this.sendStage(grant, token, 'stage-end').catch(() => undefined);
  }
  connectInline(token: string, port: InlinePort, ready: Promise<unknown>) {
    const sender = port.sender;
    if (!sender || !/^[a-f0-9-]{72}$/.test(token) || !sender.frameId ||
        sender.documentLifecycle && sender.documentLifecycle !== 'active') { port.disconnect(); return; }
    let bound: Grant | undefined, disconnected = false;
    port.onDisconnect.addListener(() => {
      disconnected = true;
      if (!bound) return;
      if (bound.inlinePort === port) bound.inlinePort = undefined;
      if (!bound.staging && !bound.capture && this.grants.get(token) === bound) this.consume(token);
    });
    const connection = ready.then(async () => {
      const grant = await this.grant(token, sender);
      if (disconnected || grant.inlinePort || sender.frameId === grant.source.frameId) throw new Error('填充窗口已失效。');
      grant.inlinePort = port;
      bound = grant;
      return grant;
    });
    void connection.then(() => {
      if (!disconnected) port.postMessage({ type: 'connected' });
    }).catch(() => { if (!disconnected) port.disconnect(); });
    port.onMessage.addListener((message: InlineAction & { request: number }) => {
      if (!message || !Number.isSafeInteger(message.request) || !['select', 'unlock'].includes(message.type)) return;
      const reply = (value: object) => { if (!disconnected) port.postMessage({ request: message.request, ...value }); };
      void connection.then(async grant => {
        if (disconnected || grant.inlinePort !== port) throw new Error('填充窗口已失效。');
        return this.inlineAction(token, sender, message);
      }).then(value => reply({ ok: true, value }), error => reply({
        ok: false, error: error instanceof Error ? error.message : '操作失败，请重试。',
      })).finally(() => {
        if (message.type === 'unlock') {
          const proof = message.proof;
          if (proof?.method === 'prf' && Array.isArray(proof.output)) proof.output.fill(0);
          else if (proof && 'secret' in proof) proof.secret = '';
        }
      }).catch(() => undefined);
    });
  }
  private async inlineAction(token: string, sender: Sender, action: InlineAction) {
    const grant = await this.grant(token, sender);
    const locked = grant.lockedMenu;
    if (!locked || grant.performing) throw new Error('解锁请求已失效。');
    const source = webUrl(grant.source.url), top = webUrl(grant.source.topUrl);
    const verifyForm = async (type: 'probe' | 'inline-refresh') => {
      await this.grant(token, sender);
      const result = await this.sendStage(grant, token, type);
      if (!result?.ready || result.url !== source.href) throw new Error('登录框已变化，请重新选择。');
      await this.grant(token, sender);
      return result;
    };
    grant.performing = true;
    try {
      if (action.type === 'select') {
        if ((source.origin !== top.origin || insecureAutofill(source) || insecureAutofill(top)) && action.confirmCrossOrigin !== true)
          throw new Error('请确认网页来源风险。');
        const status = await this.vault.handle({ type: 'status' }) as VaultStatus;
        if (status.unlocked || status.remoteKeyUpdate || status.vaultId !== locked.vaultId || status.keyEpoch !== locked.keyEpoch)
          throw new Error('密码库状态已变化，请重新选择。');
        if (action.id !== undefined) {
          if (typeof action.id !== 'string' || !(await this.vault.lockedFillCandidates(source, grant.kind))
            ?.some(candidate => candidate.id === action.id)) throw new Error('账号已变化，请重新选择。');
        }
        await verifyForm('probe');
        locked.selection = { id: action.id, confirmed: action.confirmCrossOrigin === true };
        return null;
      }
      const selection = locked.selection;
      if (!selection) throw new Error('请先选择账号或解锁入口。');
      const proof = action.proof;
      if (!proof || !['master', 'pin', 'prf'].includes(proof.method) ||
          (proof.method === 'prf' ? !Array.isArray(proof.output) || proof.output.length !== 32 ||
            !proof.output.every(byte => Number.isInteger(byte) && byte >= 0 && byte <= 255)
            : typeof proof.secret !== 'string' || proof.secret.length < 1 || proof.secret.length > 1024)) {
        throw new Error('解锁凭据格式无效。');
      }
      const message = proof.method === 'prf' ? { type: 'unlock-prf', output: proof.output } as const
        : proof.method === 'pin' ? { type: 'unlock-pin', pin: proof.secret } as const
          : { type: 'unlock', password: proof.secret } as const;
      const status = await this.vault.unlockFromInline(message, locked, () => verifyForm('probe'));
      if (!status.unlocked || status.keyEpoch !== locked.keyEpoch || status.vaultId !== locked.vaultId)
        throw new Error('密码库状态已变化，请重新选择。');
      try {
        const refreshed = await verifyForm('inline-refresh');
        grant.markId = refreshed.markId;
        grant.markSet = refreshed.markSet;
        grant.lockedMenu = undefined;
        grant.selectedId = selection.id;
        grant.identity = { vaultId: locked.vaultId, keyEpoch: locked.keyEpoch };
        grant.stagedWindow = grant.kind === 'username' && refreshed.staged === true ? grant.inlineWindow : undefined;
        const state = await this.dispatch({ type: 'menu', token }, sender) as MenuState;
        if (!selection.id) return state;
        const candidate = state.candidates.find(item => item.id === selection.id);
        if (!candidate) throw new Error('所选账号不再匹配，请重新选择。');
        if (candidate.requireReprompt) return { ...state, candidates: [candidate] };
        grant.performing = false;
        await this.dispatch({ type: 'fill', token, id: candidate.id, confirmCrossOrigin: selection.confirmed }, sender);
        return null;
      } catch (error) {
        this.retireContinuedMenu(token, grant);
        throw error;
      }
    } finally { grant.performing = false; }
  }
  private sendStage(grant: Grant, token: string, type: string, data?: Record<string, unknown>) {
    return browser.tabs.sendMessage(grant.source.tabId, { target: 'vault-fill', type, token, ...data },
      { documentId: grant.source.documentId });
  }
  private async stageLogin(token: string, grant: Grant, sender: Sender, id: string, settings: AutofillSettings, deadline: number,
    proof?: ItemProof) {
    const url = grant.source.url;
    const expires = Math.min(grant.expires, deadline);
    const check = async () => {
      await this.grant(token, sender);
      if (Date.now() >= expires) throw new Error('本次填充已过期。');
    };
    await check();
    const status = await this.vault.handle({ type: 'status' }) as VaultStatus;
    if (!status.unlocked || !status.vaultId || status.keyEpoch === undefined || status.remoteKeyUpdate) {
      throw new Error('请先解锁密码库，再重新选择。');
    }
    const candidates = await this.vault.handle({ type: 'autofill-candidates', url, kind: 'username',
      groups: settings.equivalentDomains }) as MenuState['candidates'];
    if (!candidates.some(candidate => candidate.id === id && (!candidate.requireReprompt || proof !== undefined) && !!candidate.account)) {
      throw new Error('此凭证不能分步填充，请在密码框重新选择。');
    }
    await check();
    const target = await this.sendStage(grant, token, 'probe');
    if (!target?.ready || target.url !== url || target.staged !== true) throw new Error('登录框已变化，请重新选择。');
    await check();
    const read = { type: 'autofill-read', id, url, kind: 'username', groups: settings.equivalentDomains, proof } as const;
    const payload = grant.identity ? await this.vault.deliverInlineFill(read, {
      ...grant.identity, frameId: grant.source.frameId, manual: grant.manual, markSet: grant.markSet,
    }, check, async value => value) : await this.vault.handle(read) as FillPayload;
    const account = payload.values.username;
    if (!account) throw new Error('凭证没有可填写的账号。');
    await check();
    await this.checkLoginMarkGrant(grant);
    if (this.grants.get(token) !== grant) throw new Error('填充请求已失效，请重新点击。');
    grant.staging = true;
    const ready = await this.sendStage(grant, token, 'stage-account', { url, account, expires });
    if (ready?.ready !== true || ready.url !== url) return false;
    await check();
    await this.vault.deliverStagedPassword({
      id, url, account, manual: grant.manual, vaultId: status.vaultId, keyEpoch: status.keyEpoch,
      frameId: grant.source.frameId, markSet: grant.markSet, proof,
    }, async () => {
      await check();
      const current = await this.sendStage(grant, token, 'stage-probe', { url });
      if (current?.ready !== true || current.url !== url || this.grants.get(token) !== grant || Date.now() >= expires) {
        throw new Error('密码框已变化，请重新选择。');
      }
    }, async password => {
      const result = await this.sendStage(grant, token, 'stage-fill', { url, password });
      if (result?.filled !== true) throw new Error('密码框已变化，请重新选择。');
    });
    return true;
  }
  private async copyTimeCode(id: string, url: string, settings: AutofillSettings, proof?: ItemProof) {
    if (await this.vault.shouldCopyAutofillOtp().catch(() => false)) {
      await this.vault.handle({ type: 'autofill-copy-otp', id, url, groups: settings.equivalentDomains, proof }).catch(() => undefined);
    }
  }
  private async settings(): Promise<AutofillSettings> {
    return await this.vault.handle({ type: 'autofill-settings' }) as AutofillSettings;
  }
  private async diagnose(message: Extract<AutofillMessage, { type: 'diagnose' }>, sender: Sender) {
    if (!isVaultPage(sender, browser.runtime.id)) throw new Error('仅密码库界面可以检查当前网页。');
    const tabId = message.page?.tabId;
    if (!Number.isInteger(tabId)) return { state: 'stale' };
    const request = {};
    this.inspecting.set(tabId, request);
    const current = () => this.inspecting.get(tabId) === request;
    try { return await diagnoseCurrentPage(this.vault, message.page, sender, current); }
    finally { if (current()) this.inspecting.delete(tabId); }
  }
  private async source(sender: Sender, allowSameOriginCapture = false): Promise<FillSource> {
    if (sender.id !== browser.runtime.id || !Number.isInteger(sender.tab?.id) || !Number.isInteger(sender.frameId) || !sender.documentId) {
      throw new Error('无法确认网页来源。');
    }
    const url = webUrl(sender.url);
    if (sender.origin !== url.origin || !sender.tab?.url) throw new Error('网页来源不一致。');
    const senderTop = webUrl(sender.tab.url);
    const tab = await browser.tabs.get(sender.tab.id!);
    const top = webUrl(tab.url);
    if (allowSameOriginCapture && sender.frameId === 0) {
      if (senderTop.origin !== url.origin || top.origin !== url.origin) {
        throw new Error('网页已导航，已取消保存提示。');
      }
      return { tabId: tab.id!, frameId: 0, documentId: sender.documentId, url: url.href, topUrl: url.href };
    }
    if (top.href !== senderTop.href || (sender.frameId === 0 && top.href !== url.href)) throw new Error('网页已导航，请重新点击填充。');
    return { tabId: tab.id!, frameId: sender.frameId!, documentId: sender.documentId, url: url.href, topUrl: top.href };
  }
  private sameSource(a: FillSource, b: FillSource) {
    return a.tabId === b.tabId && a.frameId === b.frameId && a.documentId === b.documentId &&
      a.url === b.url && a.topUrl === b.topUrl;
  }
  private async grant(token: string, sender: Sender) {
    for (const [key, grant] of this.grants) {
      if (grant.expires <= Date.now()) { if (grant.capture) grant.capture.password = ''; this.grants.delete(key); }
    }
    const grant = this.grants.get(token);
    if (!grant || sender.id !== browser.runtime.id || sender.tab?.id !== grant.source.tabId || !sender.documentId ||
      sender.origin !== 'chrome-extension://' + browser.runtime.id ||
      sender.url !== browser.runtime.getURL('/inline-menu.html') ||
      grant.inlineWindow !== undefined && (!sender.frameId || sender.frameId === grant.source.frameId ||
        sender.documentLifecycle && sender.documentLifecycle !== 'active') ||
      (grant.menuDocument && grant.menuDocument !== sender.documentId)) throw new Error('填充窗口已失效，请重新点击网页中的锁图标。');
    const source = grant.source;
    const tab = await browser.tabs.get(source.tabId);
    if (this.grants.get(token) !== grant || grant.source !== source || grant.expires <= Date.now() ||
        (grant.menuDocument && grant.menuDocument !== sender.documentId)) throw new Error('填充窗口已失效，请重新点击网页中的锁图标。');
    const windowId = grant.inlineWindow ?? grant.continuedWindow ?? grant.stagedWindow;
    const currentTop = webUrl(tab.url);
    if (currentTop.href !== grant.source.topUrl || windowId !== undefined && (tab.windowId !== windowId || !tab.active)) {
      if (!grant.capture || currentTop.origin !== webUrl(grant.source.topUrl).origin) this.consume(token);
      throw new Error('网页已导航或切换，已取消填充。');
    }
    grant.menuDocument = sender.documentId;
    return grant;
  }
  async handle(message: AutofillMessage, sender: Sender, ready: Promise<unknown> = Promise.resolve()): Promise<unknown> {
    if (message.type === 'locked-open') return this.openLocked(message.token, sender);
    const opening = message.type === 'begin' && !message.inline ? this.openOnLockedGesture(message.kind, sender) : undefined;
    await ready;
    if (message.type !== 'capture') return this.dispatch(message, sender, opening);
    if (sender.id !== browser.runtime.id || sender.frameId !== 0 || sender.tab?.id == null) {
      try { return await this.dispatch(message, sender); } finally { message.password = ''; }
    }
    const tabId = sender.tab.id;
    const result = this.dispatch(message, sender);
    // The destination document may ask for the prompt while the original submission is still being checked.
    const done = result.then(() => {}, () => {});
    this.capturing.set(tabId, done);
    try { return await result; }
    finally { message.password = ''; if (this.capturing.get(tabId) === done) this.capturing.delete(tabId); }
  }
  private async dispatch(message: AutofillMessage, sender: Sender, opening?: Promise<boolean>): Promise<unknown> {
    const stageDeadline = Date.now() + STAGED_LOGIN_MS;
    if (message.type === 'diagnose') return this.diagnose(message, sender);
    if (message.type.startsWith('mark-')) return this.marking.handle(message as MarkingMessage, sender);
    if (message.type === 'locked-current') {
      const pending = await this.currentLocked(sender, message.windowId);
      return pending ? { token: pending.token, expires: pending.expires } satisfies LockedFillPrompt : null;
    }
    if (message.type === 'locked-cancel' || message.type === 'locked-ping' || message.type === 'locked-ready') {
      const pending = sender.tab?.id === undefined
        ? await this.currentLocked(sender, message.type === 'locked-cancel' ? message.windowId : undefined,
          message.type === 'locked-cancel' ? message.token : undefined)
        : this.locked.get(sender.tab.id);
      if (!pending || pending.token !== message.token || !this.available(pending) ||
          sender.tab && !this.sameLockedSender(pending, sender)) return false;
      if (message.type === 'locked-cancel') this.endLocked(pending);
      if (message.type === 'locked-ready' && !pending.ready) {
        pending.ready = true;
        this.lockedEvent();
      }
      return true;
    }
    if (message.type === 'site' || message.type === 'site-rules') {
      if (!isVaultPage(sender, browser.runtime.id)) throw new Error('仅密码库界面可以修改网站设置。');
      if (message.type === 'site' && message.flags !== undefined) {
        return await this.vault.handle({ type: 'set-autofill-site', origin: message.origin, flags: message.flags });
      }
      const { sites } = await this.settings();
      return message.type === 'site-rules'
        ? siteRulesFor(sites, webUrl(message.origin))
        : sites[validateSiteRule(message.origin)] ?? defaultFlags();
    }
    if (['begin', 'flags', 'capture', 'pending'].includes(message.type)) {
      const expires = Date.now() + 120_000;
      const manual = message.type === 'begin' && message.manual === true;
      const action = (message.type === 'begin' || message.type === 'capture') &&
        sender.id === browser.runtime.id && Number.isInteger(sender.tab?.id)
        ? { url: webUrl(sender.url), capture: message.type === 'capture', manual, windowId: sender.tab!.windowId } : undefined;
      if (action) this.actions.set(sender.tab!.id!, action);
      const source = await this.source(sender, message.type === 'capture');
      const settings = await this.settings();
      const flags = resolveSiteFlags(settings.sites, webUrl(source.url));
      if (message.type === 'flags') return flags;
      if (message.type === 'pending') {
        const checking = source.frameId === 0 && this.capturing.get(source.tabId);
        if (checking) { await checking; await this.source(sender); }
        for (const [token, grant] of this.grants) {
          if (grant.capture && grant.expires > Date.now() && grant.source.tabId === source.tabId &&
            (grant.source.documentId === source.documentId && grant.source.frameId === source.frameId ||
              grant.source.frameId === 0 && source.frameId === 0) &&
            webUrl(grant.source.url).origin === webUrl(source.url).origin &&
            webUrl(grant.source.topUrl).origin === webUrl(source.topUrl).origin && !flags.saveDisabled) {
            const previousPort = grant.inlinePort;
            grant.inlinePort = undefined;
            grant.source = source; grant.menuDocument = undefined; grant.capture.target = undefined;
            try { previousPort?.disconnect(); } catch { /* Previous document may already be unloading. */ }
            return { token };
          }
        }
        return null;
      }
      if (message.type !== 'begin' && message.type !== 'capture') throw new Error('无效操作。');
      const capturing = message.type === 'capture';
      if (capturing ? flags.saveDisabled : !manual && flags.inlineDisabled) throw new Error('此网站已停用这项功能。');
      if (capturing && (typeof message.username !== 'string' || message.username.length > 1024 ||
        typeof message.password !== 'string' || !message.password || message.password.length > 4096)) throw new Error('捕获的凭证无效。');
      if (!capturing && !kinds.has(message.kind)) throw new Error('不支持的填充类型。');
      const status = await this.vault.handle({ type: 'status' }) as VaultStatus;
      const inline = message.type === 'begin' && message.inline === true;
      if (!status.unlocked && !inline) {
        if (capturing || !status.configured || !status.vaultId || status.keyEpoch === undefined || status.remoteKeyUpdate ||
            sender.tab?.windowId == null) throw new Error('请先打开 Vault 解锁密码库，然后重新点击。');
        const tab = await browser.tabs.get(source.tabId);
        if (!tab.active || tab.windowId !== sender.tab.windowId || webUrl(tab.url).href !== source.topUrl ||
            this.actions.get(source.tabId) !== action || sender.documentLifecycle && sender.documentLifecycle !== 'active') {
          throw new Error('网页已变化，请重新点击填充。');
        }
        this.clear(source.tabId);
        const request: LockedFill = { source, kind: message.kind, manual, windowId: tab.windowId, vaultId: status.vaultId,
          keyEpoch: status.keyEpoch, token: crypto.randomUUID(), expires: Date.now() + LOCKED_FILL_MS };
        this.locked.set(source.tabId, request);
        request.timer = setTimeout(() => this.endLocked(request), LOCKED_FILL_MS);
        const panelOpened = await opening;
        if (!this.available(request)) throw new Error('本次填充已取消。请在原网页重试。');
        request.panelOpened = panelOpened;
        return { unlockToken: request.token, expires: request.expires, panelOpened } satisfies FillOpening;
      }
      let inlineWindow: number | undefined, lockedMenu: Grant['lockedMenu'];
      if (inline) {
        const tab = await browser.tabs.get(source.tabId);
        if (!tab.active || tab.windowId == null || tab.windowId !== sender.tab?.windowId ||
            webUrl(tab.url).href !== source.topUrl || sender.documentLifecycle && sender.documentLifecycle !== 'active') {
          throw new Error('网页已变化，请重新选择。');
        }
        inlineWindow = tab.windowId;
        if (!status.unlocked) {
          if (!status.configured || !status.vaultId || status.keyEpoch === undefined) return null;
          if (!status.remoteKeyUpdate && loginFillKind(message.kind)) {
            const entries = await this.vault.lockedFillCandidates(webUrl(source.url), message.kind);
            if (entries === null && message.automatic) return null;
          }
          lockedMenu = { vaultId: status.vaultId, keyEpoch: status.keyEpoch };
        }
      }
      let markId: string | undefined, markSet: string | undefined, markRevision: number | undefined;
      if (!capturing && source.frameId === 0 && loginFillKind(message.kind)) {
        markRevision = this.loginMarkRevision;
        const { enabled, blocked, stamp } = await this.marking.policy(source.url);
        markSet = stamp;
        markId = message.markId;
        const badTarget = markId === undefined ? (enabled.length > 0 || blocked.length > 0) && message.generic !== true :
          !enabled.some(mark => markKey(mark) === markId);
        if (message.markSet !== markSet || badTarget) {
          throw new Error('登录框标记已变化，请重新选择或标记。');
        }
      }
      if (capturing && await this.vault.handle({ type: 'autofill-current', url: source.url,
        username: message.username, password: message.password, groups: settings.equivalentDomains })) return null;
      if (capturing && source.frameId === 0) {
        // The original top-level document passed exact validation above. A form submission can now
        // have navigated; only the same origin can pick up the prompt, never the password.
        const current = webUrl((await browser.tabs.get(source.tabId)).url);
        if (current.origin !== webUrl(source.topUrl).origin) throw new Error('网页已导航，已取消保存提示。');
      } else await this.source(sender);
      if (markRevision !== undefined && markRevision !== this.loginMarkRevision) throw new Error('登录框标记已变化，请重新点击。');
      if (this.actions.get(source.tabId) !== action) throw new Error('已有新的网页操作，请重新点击填充。');
      if (Date.now() >= expires) throw new Error('本次网页操作已过期。');
      this.clear(source.tabId);
      if (this.grants.size >= 20) this.clear();
      const token = crypto.randomUUID() + crypto.randomUUID();
      const stagedWindow = !capturing && message.kind === 'username' && message.staged === true
        ? inlineWindow ?? (sender.tab?.active === true ? sender.tab.windowId : undefined) : undefined;
      const deadline = lockedMenu ? Math.min(expires, Date.now() + LOCKED_FILL_MS) : expires;
      this.grants.set(token, { source, kind: capturing ? 'login' : message.kind, expires: deadline, manual, markId, markSet,
        stagedWindow, inlineWindow, lockedMenu,
        capture: capturing ? { username: message.username, password: message.password, submittedUrl: source.url } : undefined });
      setTimeout(() => {
        const grant = this.grants.get(token);
        if (!grant || grant.expires > Date.now()) return;
        this.retireContinuedMenu(token, grant);
      }, Math.max(0, deadline - Date.now()) + 1);
      return { token };
    }
    if (!('token' in message) || typeof message.token !== 'string') throw new Error('无效操作。');
    if (message.type === 'menu-key') {
      const source = await this.source(sender);
      const grant = this.grants.get(message.token);
      if (grant?.inlinePort && this.sameSource(grant.source, source) && grant.expires > Date.now() &&
          webUrl(source.url).origin === webUrl(source.topUrl).origin && !insecureAutofill(webUrl(source.url)) &&
          ['ArrowUp', 'ArrowDown', 'Enter'].includes(message.key)) grant.inlinePort.postMessage({ type: 'key', key: message.key });
      return null;
    }
    if (message.type === 'close' && sender.origin !== 'chrome-extension://' + browser.runtime.id) {
      const source = await this.source(sender);
      const grant = this.grants.get(message.token);
      if (grant && grant.source.tabId === source.tabId && grant.source.documentId === source.documentId) this.consume(message.token);
      return null;
    }
    const grant = await this.grant(message.token, sender);
    if (message.type === 'close') {
      this.consume(message.token);
      await browser.tabs.sendMessage(grant.source.tabId, { target: 'vault-fill', type: 'close', token: message.token }, { documentId: grant.source.documentId }).catch(() => undefined);
      return null;
    }
    if (message.type === 'menu-ready') {
      const source = webUrl(grant.source.url), top = webUrl(grant.source.topUrl);
      const keyboard = message.keyboard === true && !grant.capture && source.origin === top.origin && !insecureAutofill(source);
      if (grant.inlinePort) {
        await this.sendStage(grant, message.token, 'menu-ready', { keyboard, expanded: message.expanded === true });
      }
      return null;
    }
    const settings = await this.settings();
    const source = webUrl(grant.capture?.submittedUrl ?? grant.source.url), top = webUrl(grant.source.topUrl);
    const crossOrigin = source.origin !== top.origin;
    const insecure = insecureAutofill(source) || insecureAutofill(top);
    const flags = resolveSiteFlags(settings.sites, source);
    if (grant.capture ? flags.saveDisabled : !grant.manual && flags.inlineDisabled) {
      this.consume(message.token);
      throw new Error('此网站已停用这项功能。');
    }
    if (message.type === 'menu') {
      const status = await this.vault.handle({ type: 'status' }) as VaultStatus;
      const candidates = grant.capture ? [] : grant.lockedMenu
        ? status.unlocked || status.remoteKeyUpdate ? [] : await this.vault.lockedFillCandidates(source, grant.kind) ?? []
        : await this.vault.handle({ type: 'autofill-candidates', url: source.href, kind: grant.kind, groups: settings.equivalentDomains }) as MenuState['candidates'];
      let capture: MenuState['capture'];
      if (grant.capture) {
        const { username } = grant.capture;
        const target = await this.vault.handle({ type: 'autofill-save-target', url: source.href, username }) as CaptureTarget;
        await this.grant(message.token, sender);
        grant.capture.target = target;
        capture = { account: username, updating: target.kind === 'update', ambiguous: target.kind === 'ambiguous',
          requireReprompt: target.kind === 'update' && target.requireReprompt };
      }
      await this.grant(message.token, sender);
      return { site: source.host, topSite: top.host, crossOrigin, insecure,
        pinEnabled: status.pinEnabled && !status.remoteKeyUpdate, systemUnlock: status.prf,
        kind: grant.kind, candidates, capture, ...(grant.lockedMenu && { locked: true as const }),
        ...(status.remoteKeyUpdate && { remoteKeyUpdate: true as const }),
        ...(grant.stagedWindow !== undefined && { staged: true as const }) } satisfies MenuState;
    }
    if (message.type !== 'fill' && message.type !== 'save') throw new Error('无效操作。');
    if (grant.performing) throw new Error('正在处理本次请求，请稍候。');
    if ((crossOrigin || insecure) && message.confirmCrossOrigin !== true) throw new Error('请确认网页来源风险。');
    grant.performing = true;
    try {
    if (message.type === 'fill') {
      if (grant.capture) throw new Error('此填充请求已失效。');
      if (grant.lockedMenu) throw new Error('请先解锁密码库。');
      if (grant.selectedId !== undefined && grant.selectedId !== message.id) throw new Error('所选账号已变化，请重新选择。');
      await this.checkLoginMarkGrant(grant);
      if (this.grants.get(message.token) !== grant) throw new Error('填充请求已失效，请重新点击。');
      // Ask the original document to revalidate its live target before decrypting.
      const valid = await browser.tabs.sendMessage(grant.source.tabId, { target: 'vault-fill', type: 'probe', token: message.token }, { documentId: grant.source.documentId });
      if (!valid?.ready || valid.url !== grant.source.url || valid.markId !== grant.markId) {
        throw new Error(grant.markId ? '已标记的输入框找不到或不唯一，请重新标记。' : '输入框或网页已改变，请重新点击。');
      }
      if (valid.staged === true && grant.stagedWindow !== undefined) {
        let filled: boolean;
        try { filled = await this.stageLogin(message.token, grant, sender, message.id, settings, stageDeadline, message.proof); }
        finally { if (grant.staging) this.consume(message.token); }
        if (filled) await this.copyTimeCode(message.id, source.href, settings, message.proof);
        return null;
      }
      const read = { type: 'autofill-read', id: message.id, url: source.href,
        kind: grant.kind, groups: settings.equivalentDomains, fields: valid.fields, proof: message.proof } as const;
      const confirm = async () => {
        await this.grant(message.token, sender);
        const current = await this.sendStage(grant, message.token, 'probe');
        if (!current?.ready || current.url !== source.href || current.markId !== grant.markId ||
            this.grants.get(message.token) !== grant) throw new Error('登录框已变化，请重新选择。');
      };
      const deliver = (payload: unknown) => browser.tabs.sendMessage(grant.source.tabId, { target: 'vault-fill', type: 'fill',
        token: message.token, url: source.href, kind: grant.kind, payload }, { documentId: grant.source.documentId });
      const result = grant.identity ? await this.vault.deliverInlineFill(read, {
        ...grant.identity, frameId: grant.source.frameId, manual: grant.manual, markSet: grant.markSet,
      }, confirm, deliver) : await (async () => {
        const payload = await this.vault.handle(read);
        await this.checkLoginMarkGrant(grant);
        await confirm();
        return deliver(payload);
      })();
      this.consume(message.token);
      if (!result?.filled) throw new Error(grant.markId ? '已标记的输入框不再可用，请重新标记。' : '没有可安全填写的输入框。');
      if (grant.kind === 'login' && result.passwordFilled && !result.needsRemark)
        await this.copyTimeCode(message.id, source.href, settings, message.proof);
      return null;
    }
    if (!grant.capture?.target || flags.saveDisabled) throw new Error('保存请求已失效。');
    const { username, password, target } = grant.capture;
    if (target.kind === 'ambiguous') throw new Error('有多条同账号凭证，请在密码库中手动选择更新。');
    await this.vault.commitCapturedLogin({ type: 'autofill-save', url: source.href, username, password, expected: target, proof: message.proof }, async () => {
      await this.grant(message.token, sender);
      if (grant.capture?.target !== target) throw new Error('保存请求已变化，请重新确认。');
    });
    this.retireContinuedMenu(message.token, grant);
    return null;
    } finally { grant.performing = false; clearItemProof(message.proof); }
  }
}
