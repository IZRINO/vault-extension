import { beforeEach, describe, expect, it, vi } from 'vitest';
import { AutofillController } from './autofill-controller';
import type { AutofillSettings } from './autofill-settings';
import type { ContinuedLogin, FillPayload, InlineAction } from './autofill-messages';
import type { VaultController } from './vault-controller';

const extensionId = 'fixture-extension';
const url = 'https://login.example.com/form', top = 'https://top.evil.test/';
const source = { id: extensionId, url, origin: 'https://login.example.com', documentId: 'document-a', frameId: 3, tab: { id: 1, url: top } };
const menu = { id: extensionId, url: `chrome-extension://${extensionId}/inline-menu.html`, origin: `chrome-extension://${extensionId}`, documentId: 'menu-a', frameId: 4, tab: { id: 1, url: top } };
let controller: AutofillController;
let tabUrl: string;
let unlocked: boolean;
let initializedLocked: boolean;
let settings: AutofillSettings;
let tabWait: Promise<void> | undefined;
let handle: ReturnType<typeof vi.fn<(message: { type: string }) => Promise<unknown>>>;
let sendMessage: ReturnType<typeof vi.fn>;
let deliverStagedPassword: ReturnType<typeof vi.fn>;
let lockedFillCandidates: ReturnType<typeof vi.fn>;
let unlockFromInline: ReturnType<typeof vi.fn>;
const keyEpoch = 2;
const unlockedStatus = { unlocked: true, configured: true, vaultId: 'fixture-vault', keyEpoch, pinEnabled: false,
  autoLockMinutes: 15, changesSinceBackup: 0 };
const firstCandidate = { id: 'credential-a', title: 'Fixture account', account: 'test', requireReprompt: false };
const ordinaryPanel = { id: extensionId, url: `chrome-extension://${extensionId}/sidepanel.html`, documentId: 'native-panel' };
beforeEach(() => {
  tabUrl = top; unlocked = true;
  initializedLocked = false;
  settings = { sites: {}, equivalentDomains: [] };
  tabWait = undefined;
  handle = vi.fn(async (message: { type: string }) => {
    if (message.type === 'status') return { unlocked };
    if (message.type === 'autofill-settings') return settings;
    if (!unlocked) throw new Error('请先解锁密码库。');
    if (message.type === 'autofill-candidates') return [{ id: 'credential-a', title: 'Fixture account', account: 'user' }];
    if (message.type === 'autofill-save-target') return { kind: 'new' };
    if (message.type === 'login-mark-policy') return { enabled: [], blocked: [] };
    if (message.type === 'autofill-read') return { values: { username: 'user', password: 'fixture-secret' } };
  });
  sendMessage = vi.fn(async (_tab, message, options) => {
    expect(options.documentId).toBe('document-a');
    if (message.type === 'probe') return { ready: true, url };
    return { filled: true };
  });
  vi.stubGlobal('browser', {
    runtime: { id: extensionId, getURL: (path: string) => `chrome-extension://${extensionId}${path}` },
    tabs: { get: async () => { await tabWait; return { id: 1, url: tabUrl }; }, sendMessage },
    storage: { local: { get: async () => ({}) } },
  });
  deliverStagedPassword = vi.fn(async (_request, confirm, deliver) => {
    await confirm();
    await deliver('fixture-secret');
  });
  lockedFillCandidates = vi.fn(async () => [firstCandidate]);
  unlockFromInline = vi.fn(async (_credential, _identity, confirm) => {
    await confirm();
    unlocked = true;
    return unlockedStatus;
  });
  controller = new AutofillController({ handle, deliverStagedPassword, lockedFillCandidates, unlockFromInline,
    shouldCopyAutofillOtp: async () => true,
    async deliverInlineFill(request: { type: string }, _identity: unknown, confirm: () => Promise<void>,
      deliver: (payload: FillPayload) => Promise<void>) {
      await confirm();
      const payload = await handle(request) as FillPayload;
      await confirm();
      return deliver(payload);
    },
    get lockedForContinuation() { return initializedLocked; },
    async deliverContinuedLogin(request: ContinuedLogin, confirm: () => Promise<void>,
    deliver: (payload: FillPayload) => Promise<void>) {
    await confirm();
    const payload = await handle({ ...request, type: 'autofill-read' }) as FillPayload;
    await confirm();
    await deliver(payload);
  } } as unknown as VaultController);
});

async function openStagedForm(options: { crossOrigin?: boolean; reprompt?: boolean; ready?: boolean; selected?: boolean; staged?: boolean } = {}) {
  const tab = { id: 1, url: options.crossOrigin ? top : url, active: true, windowId: 5 };
  const original = { ...source, frameId: options.crossOrigin ? 3 : 0, tab };
  Object.assign(browser.tabs, { get: async () => ({ ...tab }) });
  handle.mockImplementation(async message => {
    if (message.type === 'status') return unlockedStatus;
    if (message.type === 'autofill-settings') return settings;
    if (message.type === 'login-mark-policy') return { enabled: [], blocked: [] };
    if (message.type === 'autofill-candidates') return [{ ...firstCandidate, requireReprompt: options.reprompt === true }];
    if (message.type === 'autofill-read') return { values: { username: 'test' } };
  });
  sendMessage.mockImplementation(async (_tab, message, target) => {
    expect(target.documentId).toBe(original.documentId);
    if (message.type === 'probe') return { ready: true, url, fields: [], staged: options.staged !== false };
    if (message.type === 'stage-account') {
      expect(deliverStagedPassword).not.toHaveBeenCalled();
      if (options.selected === false) controller.selected(2, 5);
      return { ready: options.ready !== false, url };
    }
    if (message.type === 'stage-probe') return { ready: true, url };
    return { filled: true };
  });
  const { token } = await controller.handle({ type: 'begin', kind: 'username', staged: true }, original) as { token: string };
  return { token, inline: { ...menu, tab }, select: { type: 'fill' as const, token, id: firstCandidate.id, confirmCrossOrigin: true } };
}

describe('same-form staged login authorization', () => {
  it('only reads the username until the explicitly authorized document proves the password field is ready', async () => {
    const { inline, select } = await openStagedForm();
    await expect(controller.handle({ type: 'menu', token: select.token }, inline)).resolves.toMatchObject({ staged: true });
    await controller.handle(select, inline);
    expect(handle.mock.calls.filter(([message]) => message.type === 'autofill-read').map(([message]) => message))
      .toEqual([expect.objectContaining({ kind: 'username' })]);
    expect(deliverStagedPassword).toHaveBeenCalledTimes(1);
    expect(sendMessage.mock.calls.filter(([, message]) => message.type === 'stage-fill')).toHaveLength(1);
    expect(handle).toHaveBeenCalledWith(expect.objectContaining({ type: 'autofill-copy-otp', id: firstCandidate.id }));
    await expect(controller.handle(select, inline)).rejects.toThrow('已失效');
  });

  it('fills just the username when the original form cannot be staged', async () => {
    const { inline, select } = await openStagedForm({ staged: false });
    await controller.handle(select, inline);
    expect(handle).toHaveBeenCalledWith(expect.objectContaining({ type: 'autofill-read', kind: 'username' }));
    expect(deliverStagedPassword).not.toHaveBeenCalled();
    expect(sendMessage.mock.calls.filter(([, message]) => message.type.startsWith('stage-'))).toHaveLength(0);
  });

  it('keeps a staged authorization when a change leaves the current page mark policy unchanged', async () => {
    const { inline, select } = await openStagedForm();
    controller.loginMarksChanged();
    await controller.handle(select, inline);
    expect(deliverStagedPassword).toHaveBeenCalledOnce();
  });

  it('requires explicit risk confirmation before staging in the original cross-origin iframe', async () => {
    const { inline, select } = await openStagedForm({ crossOrigin: true });
    await expect(controller.handle({ ...select, confirmCrossOrigin: false }, inline)).rejects.toThrow('请确认网页来源风险');
    expect(sendMessage).not.toHaveBeenCalled();
    expect(deliverStagedPassword).not.toHaveBeenCalled();
    await expect(controller.handle({ type: 'menu', token: select.token }, inline)).resolves.toMatchObject({ crossOrigin: true, staged: true });
    await controller.handle(select, inline);
    expect(deliverStagedPassword).toHaveBeenCalledOnce();
    expect(sendMessage).toHaveBeenCalledWith(1, expect.objectContaining({ type: 'stage-fill' }), { documentId: 'document-a' });
  });

  it.each([{ ready: false }, { selected: false }, { reprompt: true }, { crossOrigin: true, selected: false }])(
    'does not release passwords without a valid same-form authorization (%j)', async options => {
      const { inline, select } = await openStagedForm(options);
      await controller.handle(select, inline).catch(() => undefined);
      expect(deliverStagedPassword).not.toHaveBeenCalled();
      expect(sendMessage.mock.calls.filter(([, message]) => message.type === 'stage-fill')).toHaveLength(0);
    });
});

async function requestLocked(options: { crossOrigin?: boolean; candidates?: typeof firstCandidate[]; initialized?: boolean } = {}) {
  const topUrl = options.crossOrigin ? 'https://container.example.com/login' : url;
  const frameId = options.crossOrigin ? 3 : 0;
  const tab = { id: 1, url: topUrl, active: true, windowId: 5 };
  const original = { ...source, frameId, tab };
  const originalPanel = { contextType: 'SIDE_PANEL', documentId: ordinaryPanel.documentId, windowId: tab.windowId };
  unlocked = false;
  initializedLocked = options.initialized === true;
  const nativeOpen = vi.fn(async () => undefined);
  Object.assign(browser, { sidePanel: { open: nativeOpen } });
  Object.assign(browser.tabs, { get: async () => ({ ...tab }) });
  Object.assign(browser.runtime, { sendMessage: async () => undefined,
    getContexts: async (filter: { documentIds?: string[] }) =>
      filter.documentIds?.includes(ordinaryPanel.documentId) ? [originalPanel] : [] });
  handle.mockImplementation(async message => {
    if (message.type === 'status') return { ...unlockedStatus, unlocked };
    if (message.type === 'autofill-settings') return settings;
    if (message.type === 'login-mark-policy') return { enabled: [], blocked: [] };
    if (!unlocked) throw new Error('请先解锁密码库。');
    if (message.type === 'autofill-candidates') return options.candidates ?? [firstCandidate];
    if (message.type === 'autofill-read') return { values: { password: 'fixture-secret' } };
  });
  sendMessage.mockImplementation(async (_tab, message, target) => {
    expect(target.documentId).toBe(original.documentId);
    if (message.type === 'locked-probe' || message.type === 'probe' || message.type === 'inline-refresh') return { ready: true, url, fields: [] };
    return { ready: true, filled: true };
  });
  const reply = await controller.handle({ type: 'begin', kind: 'login' }, original) as { unlockToken: string; panelOpened?: boolean };
  await controller.handle({ type: 'locked-ready', token: reply.unlockToken }, original);
  return { token: reply.unlockToken, panelOpened: reply.panelOpened, original, nativeOpen, topUrl, tab };
}

describe('inline locked account menu', () => {
  it('lists matches inside the bound extension frame before authentication without opening the sidebar', async () => {
    const { original, nativeOpen } = await requestLocked({ initialized: true });
    nativeOpen.mockClear();
    const opening = await controller.handle({ type: 'begin', kind: 'login', inline: true }, original) as { token: string };
    expect(opening.token).toEqual(expect.any(String));
    expect(nativeOpen).not.toHaveBeenCalled();
    await expect(controller.handle({ type: 'menu', token: opening.token }, original)).rejects.toThrow('失效');
    await expect(controller.handle({ type: 'menu', token: opening.token }, { ...menu, tab: original.tab }))
      .resolves.toMatchObject({ locked: true, candidates: [firstCandidate] });
    expect(handle).not.toHaveBeenCalledWith(expect.objectContaining({ type: 'autofill-read' }));
    controller.clear();
  });

  function connect(token: string, sender: typeof menu) {
    let listener: ((message: unknown) => void) | undefined;
    const accepted = Promise.withResolvers<boolean>();
    let sequence = 0;
    const waiting = new Map<number, (reply: unknown) => void>();
    const port = {
      sender,
      disconnect: () => accepted.resolve(false),
      onDisconnect: { addListener: vi.fn() },
      onMessage: { addListener: (callback: (message: unknown) => void) => { listener = callback; } },
      postMessage: (response: { type?: string; request: number }) => {
        if (response.type === 'connected') accepted.resolve(true);
        else waiting.get(response.request)?.(response);
      },
    };
    controller.connectInline(token, port as unknown as Parameters<typeof controller.connectInline>[1], Promise.resolve());
    return {
      accepted: accepted.promise,
      request: (action: InlineAction) => new Promise(resolve => {
        waiting.set(++sequence, resolve);
        listener?.({ request: sequence, ...action });
      }),
    };
  }

  it('binds the unlock to a selected account and the exact extension document', async () => {
    const other = { ...firstCandidate, id: 'credential-b', account: 'another-fixture' };
    const { original } = await requestLocked({ candidates: [firstCandidate, other] });
    lockedFillCandidates.mockResolvedValue([firstCandidate, other]);
    const { token } = await controller.handle({ type: 'begin', kind: 'login', inline: true }, original) as { token: string };
    expect(await connect(token, { ...menu, origin: original.origin, tab: original.tab }).accepted).toBe(false);
    const bound = connect(token, { ...menu, tab: original.tab });
    expect(await bound.accepted).toBe(true);
    expect(await connect(token, { ...menu, documentId: 'different-frame', tab: original.tab }).accepted).toBe(false);
    await expect(bound.request({ type: 'unlock', proof: { method: 'pin', secret: '000000' } }))
      .resolves.toMatchObject({ ok: false, error: expect.stringContaining('选择') });
    expect(unlockFromInline).not.toHaveBeenCalled();
    await expect(bound.request({ type: 'select', id: other.id, confirmCrossOrigin: true })).resolves.toMatchObject({ ok: true });
    expect(handle).not.toHaveBeenCalledWith(expect.objectContaining({ type: 'autofill-read' }));
    await expect(bound.request({ type: 'unlock', proof: { method: 'pin', secret: '000000' } })).resolves.toMatchObject({ ok: true });
    expect(handle).toHaveBeenCalledWith(expect.objectContaining({ type: 'autofill-read', id: other.id }));
    expect(sendMessage.mock.calls.filter(([, message]) => message.type === 'fill')).toHaveLength(1);
    await expect(bound.request({ type: 'unlock', proof: { method: 'pin', secret: '000000' } })).resolves.toMatchObject({ ok: false });
    expect(unlockFromInline).toHaveBeenCalledOnce();
    controller.clear();
  });
});

describe('autofill authorization', () => {
  it('lets the original document request the native panel after a cold worker confirms the lock', async () => {
    const { token, panelOpened, original, nativeOpen } = await requestLocked();
    try {
      expect(panelOpened).toBeUndefined();
      expect(nativeOpen).not.toHaveBeenCalled();
      const open = { type: 'locked-open', token } as const;
      await expect(controller.handle(open, { ...original, documentId: 'replaced-document' })).resolves.toBe(false);
      await expect(controller.handle(open, { ...original, tab: { ...original.tab, windowId: 6 } })).resolves.toBe(false);
      expect(nativeOpen).not.toHaveBeenCalled();
      nativeOpen.mockRejectedValueOnce(new Error('This method requires a user action'));
      await expect(controller.handle(open, original)).resolves.toBe(false);
      await expect(controller.handle(open, original)).resolves.toBe(true);
      expect(nativeOpen.mock.calls).toEqual([[{ windowId: 5 }], [{ windowId: 5 }]]);
      expect(handle).not.toHaveBeenCalledWith(expect.objectContaining({ type: 'autofill-read' }));
    } finally { controller.clear(); }
  });

  it('opens the original window on the first event when the worker already knows the vault is locked', async () => {
    const { panelOpened, nativeOpen } = await requestLocked({ initialized: true });
    try {
      expect(panelOpened).toBe(true);
      expect(nativeOpen.mock.calls).toEqual([[{ windowId: 5 }]]);
    } finally { controller.clear(); }
  });

  it('resumes the only eligible account once after unlock in the original browser window', async () => {
    const { token: unlockToken, original, nativeOpen } = await requestLocked();
    expect(unlockToken).toEqual(expect.any(String));
    const opened = controller.openLocked(unlockToken, original);
    expect(nativeOpen).toHaveBeenCalledWith({ windowId: 5 });
    await expect(opened).resolves.toBe(true);
    await expect(controller.handle({ type: 'locked-current' }, ordinaryPanel)).resolves.toMatchObject({ token: unlockToken });
    expect(sendMessage.mock.calls.filter(([, message]) => message.type === 'locked-fill')).toHaveLength(0);
    expect(handle).not.toHaveBeenCalledWith(expect.objectContaining({ type: 'autofill-read' }));

    unlocked = true;
    await Promise.all([controller.resumeAfterUnlock(unlockToken, ordinaryPanel, unlockedStatus),
      controller.resumeAfterUnlock(unlockToken, ordinaryPanel, unlockedStatus)]);
    expect(sendMessage.mock.calls.filter(([, message]) => message.type === 'locked-fill')).toEqual([
      [1, { target: 'vault-fill', type: 'locked-fill', token: unlockToken, url,
        kind: 'login', payload: { values: { password: 'fixture-secret' } } }, { documentId: 'document-a' }],
    ]);
    await expect(controller.handle({ type: 'locked-current' }, ordinaryPanel)).resolves.toBeNull();
  });

  it.each(['cancelled', 'expired', 'system lock', 'another tab', 'same URL reload', 'other page', 'different vault',
    'new key epoch', 'replaced form', 'disabled site', 'different window', 'extension tab', 'web document'])(
    'does not access credentials when the original locked request is %s', async outcome => {
      const { token } = await requestLocked();
      if (outcome === 'cancelled') await controller.handle({ type: 'locked-cancel', token }, ordinaryPanel);
      if (outcome === 'expired') vi.spyOn(Date, 'now').mockReturnValue(Date.now() + 91_000);
      if (outcome === 'system lock') controller.clear();
      if (outcome === 'another tab') controller.selected(2, 5);
      if (outcome === 'same URL reload') controller.cancelLockedTab(1);
      if (outcome === 'other page') controller.navigated(1, 'https://login.example.com/other');
      if (outcome === 'replaced form') sendMessage.mockImplementation(async () => ({ ready: false }));
      if (outcome === 'disabled site') settings.sites['https://login.example.com'] = { inlineDisabled: true, passkeyDisabled: false, saveDisabled: false };
      const sender = outcome === 'extension tab' ? { ...ordinaryPanel, tab: { url: ordinaryPanel.url } }
        : outcome === 'web document' ? source : ordinaryPanel;
      const current = outcome === 'different vault' ? { ...unlockedStatus, vaultId: 'other-vault' }
        : outcome === 'new key epoch' ? { ...unlockedStatus, keyEpoch: keyEpoch + 1 } : unlockedStatus;
      unlocked = true;
      try {
        await controller.resumeAfterUnlock(token, sender, current, outcome === 'different window' ? 6 : 5);
        expect(handle).not.toHaveBeenCalledWith(expect.objectContaining({ type: 'autofill-read' }));
        expect(sendMessage.mock.calls.some(([, message]) => message.type === 'locked-fill' || message.type === 'locked-menu')).toBe(false);
      } finally {
        controller.clear();
        vi.restoreAllMocks();
      }
    });

  it.each(['multiple accounts', 'required proof', 'cross-origin'])(
    'continues through the ordinary confirmation menu instead of reading secrets: %s', async outcome => {
      const { token, topUrl } = await requestLocked({
        crossOrigin: outcome === 'cross-origin',
        candidates: outcome === 'multiple accounts' ? [firstCandidate, { ...firstCandidate, id: 'credential-b' }]
          : [{ ...firstCandidate, requireReprompt: outcome === 'required proof' }],
      });
      unlocked = true;
      await controller.resumeAfterUnlock(token, ordinaryPanel, unlockedStatus, 5);
      expect(handle).not.toHaveBeenCalledWith(expect.objectContaining({ type: 'autofill-read' }));
      const menuToken = sendMessage.mock.calls.find(([, message]) => message.type === 'locked-menu')?.[1].menuToken;
      expect(menuToken).toEqual(expect.any(String));
      const sender = { ...menu, tab: { id: 1, url: topUrl } };
      const choices = await controller.handle({ type: 'menu', token: menuToken }, sender);
      if (outcome === 'cross-origin') {
        expect(choices).toMatchObject({ crossOrigin: true });
        await expect(controller.handle({ type: 'fill', token: menuToken, id: 'credential-a', confirmCrossOrigin: false }, sender))
          .rejects.toThrow('来源风险');
      } else if (outcome === 'required proof') {
        expect(choices).toMatchObject({ candidates: [{ requireReprompt: true }] });
      } else expect(choices).toMatchObject({ candidates: [{ id: 'credential-a' }, { id: 'credential-b' }] });
      await expect(controller.handle({ type: 'locked-current' }, ordinaryPanel)).resolves.toBeNull();
    });

  it('drops an automatic credential read when a fresh lock arrives before delivery', async () => {
    const { token } = await requestLocked();
    const entered = Promise.withResolvers<void>(), release = Promise.withResolvers<void>();
    const run = handle.getMockImplementation()!;
    handle.mockImplementation(async message => {
      if (message.type === 'autofill-read') { entered.resolve(); await release.promise; }
      return run(message);
    });
    unlocked = true;
    const resume = controller.resumeAfterUnlock(token, ordinaryPanel, unlockedStatus, 5);
    await entered.promise;
    controller.clear(); // The synchronous vault lock callback fires before any subsequent delivery.
    release.resolve();
    await resume;
    expect(sendMessage.mock.calls.some(([, message]) => message.type === 'locked-fill')).toBe(false);
  });

  it('cancels from the native panel even while an unlock continuation is being checked', async () => {
    const { token } = await requestLocked();
    const entered = Promise.withResolvers<void>(), release = Promise.withResolvers<void>();
    sendMessage.mockImplementation(async (_tab, message, target) => {
      expect(target.documentId).toBe('document-a');
      if (message.type === 'locked-probe') {
        entered.resolve();
        await release.promise;
        return { ready: true, url, fields: [] };
      }
      return { ready: true, filled: true };
    });
    unlocked = true;
    const resume = controller.resumeAfterUnlock(token, ordinaryPanel, unlockedStatus, 5);
    await entered.promise;
    try {
      await expect(controller.handle({ type: 'locked-cancel', token, windowId: 5 }, ordinaryPanel)).resolves.toBe(true);
    } finally { release.resolve(); }
    await resume;
    expect(handle).not.toHaveBeenCalledWith(expect.objectContaining({ type: 'autofill-read' }));
    expect(sendMessage.mock.calls.some(([, message]) => message.type === 'locked-fill')).toBe(false);
  });

  it('cannot reuse a grant removed while its tab is being checked', async () => {
    const { token } = await controller.handle({ type: 'begin', kind: 'login' }, source) as { token: string };
    const wait = Promise.withResolvers<void>();
    tabWait = wait.promise;
    const pending = controller.handle({ type: 'menu', token }, menu);
    controller.clear(source.tab.id);
    wait.resolve();
    await expect(pending).rejects.toThrow('失效');
    expect(handle).not.toHaveBeenCalledWith(expect.objectContaining({ type: 'autofill-candidates' }));
  });

  it('keeps a save grant when another site or an independent preference changes', async () => {
    const { token } = await controller.handle({ type: 'capture', username: 'user', password: 'synthetic' }, source) as { token: string };
    controller.siteChanged('https://*.other.test', { saveDisabled: true });
    controller.siteChanged('https://*.example.com', { passkeyDisabled: true, inlineDisabled: true });
    await expect(controller.handle({ type: 'menu', token }, menu)).resolves.toMatchObject({ capture: { account: 'user' } });
    controller.siteChanged('https://*.example.com', { saveDisabled: true });
    await expect(controller.handle({ type: 'menu', token }, menu)).rejects.toThrow('失效');
  });

  it.each(['same origin', 'other origin', 'left and returned', 'expired', 'locked'])(
    'checks the original capture and the destination across a fast form submission: %s', async outcome => {
      tabUrl = url;
      const old = { ...source, frameId: 0, tab: { id: 1, url } };
      const checked = Promise.withResolvers<void>(), resume = Promise.withResolvers<void>();
      const normal = handle.getMockImplementation() as (message: { type: string }) => Promise<unknown>;
      handle.mockImplementation(async message => {
        if (message.type === 'autofill-current') { checked.resolve(); await resume.promise; return false; }
        return normal(message);
      });
      const capture = controller.handle({ type: 'capture', username: 'account', password: 'typed fixture' }, old);
      await checked.promise;
      const outside = 'https://other.example/success';
      if (outcome === 'left and returned') controller.navigated(1, outside);
      tabUrl = outcome === 'other origin' ? outside : new URL('/success', url).href;
      controller.navigated(1, tabUrl);
      const landed = { ...old, url: tabUrl, origin: new URL(tabUrl).origin, tab: { id: 1, url: tabUrl }, documentId: 'success-document' };
      if (outcome === 'locked') { unlocked = false; controller.clear(); }
      if (outcome === 'expired') vi.spyOn(Date, 'now').mockReturnValue(Date.now() + 120_010);
      try {
        const pending = controller.handle({ type: 'pending' }, landed);
        const done = Promise.allSettled([capture, pending]);
        resume.resolve();
        const [first, second] = await done;
        if (outcome === 'same origin') {
          expect(first.status).toBe('fulfilled');
          expect(second).toEqual(first);
          await expect(controller.handle({ type: 'pending' }, { ...landed, frameId: 2, documentId: 'iframe-document' })).resolves.toBeNull();
        } else {
          expect(first.status).toBe('rejected');
          expect(second).toEqual({ status: 'fulfilled', value: null });
        }
      } finally { vi.restoreAllMocks(); }
    });

  it('retains a top-level capture when same-origin navigation commits before source checks tabs.get and blocks cross-origin or iframe capture', async () => {
    const submittedUrl = 'https://login.example.com/plain';
    const oldTop = { id: extensionId, url: submittedUrl, origin: 'https://login.example.com', documentId: 'plain-document', frameId: 0,
      tab: { id: 1, url: submittedUrl } };
    const landedUrl = 'https://login.example.com/success';
    tabUrl = landedUrl;
    const captured = await controller.handle({ type: 'capture', username: 'account', password: 'typed fixture' }, oldTop) as { token: string };
    expect(captured.token).toBeTruthy();

    const landed = { ...oldTop, url: landedUrl, tab: { id: 1, url: landedUrl }, documentId: 'success-document' };
    await expect(controller.handle({ type: 'pending' }, landed)).resolves.toEqual(captured);
    await expect(controller.handle({ type: 'menu', token: captured.token }, { ...menu, tab: { id: 1, url: landedUrl } }))
      .resolves.toMatchObject({ capture: { account: 'account' } });

    tabUrl = 'https://other.example/success';
    await expect(controller.handle({ type: 'capture', username: 'account', password: 'typed fixture' }, oldTop)).rejects.toThrow('已导航');
    const crossOriginLanded = { ...oldTop, url: tabUrl, origin: 'https://other.example', tab: { id: 1, url: tabUrl }, documentId: 'other-document' };
    await expect(controller.handle({ type: 'pending' }, crossOriginLanded)).resolves.toBeNull();

    tabUrl = 'https://top.evil.test/navigated';
    await expect(controller.handle({ type: 'capture', username: 'account', password: 'typed fixture' }, source)).rejects.toThrow('已导航');
  });

  it('keeps a capture grant transferable across same-origin navigation when the original inline menu connected, disconnected, or checked mid-navigation', async () => {
    const connectPort = (token: string, sender: typeof menu) => {
      let onDisconnect: (() => void) | undefined;
      const accepted = Promise.withResolvers<boolean>();
      const disconnect = vi.fn(() => { accepted.resolve(false); });
      const port = {
        sender,
        disconnect,
        onDisconnect: { addListener: (callback: () => void) => { onDisconnect = callback; } },
        onMessage: { addListener: vi.fn() },
        postMessage: (response: { type?: string }) => {
          if (response.type === 'connected') accepted.resolve(true);
        },
      };
      controller.connectInline(token, port as unknown as Parameters<typeof controller.connectInline>[1], Promise.resolve());
      return { accepted: accepted.promise, disconnect, fireDisconnect: () => onDisconnect?.() };
    };

    const submittedUrl = 'https://login.example.com/plain';
    const landedUrl = 'https://login.example.com/success';
    const oldTop = { id: extensionId, url: submittedUrl, origin: 'https://login.example.com', documentId: 'plain-doc', frameId: 0,
      tab: { id: 1, url: submittedUrl } };
    const landed = { ...oldTop, url: landedUrl, tab: { id: 1, url: landedUrl }, documentId: 'success-doc' };

    // Variant 1: old inline menu connects on /plain, checks menu after URL flips to /success (rejected without consuming), and disconnects before /success calls pending.
    tabUrl = submittedUrl;
    const captured = await controller.handle({ type: 'capture', username: 'account', password: 'typed fixture' }, oldTop) as { token: string };
    const plainMenuSender = { ...menu, documentId: 'plain-menu', frameId: 4, tab: { id: 1, url: submittedUrl } };
    const oldPort = connectPort(captured.token, plainMenuSender);
    await expect(oldPort.accepted).resolves.toBe(true);

    tabUrl = landedUrl;
    await expect(controller.handle({ type: 'menu', token: captured.token }, { ...plainMenuSender, tab: { id: 1, url: landedUrl } }))
      .rejects.toThrow('导航');
    oldPort.fireDisconnect();

    await expect(controller.handle({ type: 'pending' }, landed)).resolves.toEqual(captured);
    const successMenuSender = { ...menu, documentId: 'success-menu', frameId: 5, tab: { id: 1, url: landedUrl } };
    const newPort = connectPort(captured.token, successMenuSender);
    await expect(newPort.accepted).resolves.toBe(true);
    await expect(controller.handle({ type: 'menu', token: captured.token }, successMenuSender))
      .resolves.toMatchObject({ capture: { account: 'account' } });

    // Variant 2: pending runs while oldPort is still connected -> pending disconnects oldPort, newPort connects, and late oldPort disconnect leaves newPort intact.
    const lateOldPort = connectPort(captured.token, { ...menu, documentId: 'plain-menu-late', frameId: 6, tab: { id: 1, url: landedUrl } });
    // Connect fails because grant.inlinePort is already bound to newPort; test directly on a fresh capture:
    await expect(lateOldPort.accepted).resolves.toBe(false);

    tabUrl = submittedUrl;
    const captured2 = await controller.handle({ type: 'capture', username: 'account', password: 'typed fixture' }, oldTop) as { token: string };
    const activeOldPort = connectPort(captured2.token, plainMenuSender);
    await expect(activeOldPort.accepted).resolves.toBe(true);

    tabUrl = landedUrl;
    await expect(controller.handle({ type: 'pending' }, landed)).resolves.toEqual(captured2);
    expect(activeOldPort.disconnect).toHaveBeenCalledTimes(1);
    const activeNewPort = connectPort(captured2.token, successMenuSender);
    await expect(activeNewPort.accepted).resolves.toBe(true);
    activeOldPort.fireDisconnect();
    await expect(controller.handle({ type: 'menu', token: captured2.token }, successMenuSender))
      .resolves.toMatchObject({ capture: { account: 'account' } });

    // Cross-origin navigation during menu MUST reject and consume the capture grant.
    tabUrl = 'https://other.example/success';
    await expect(controller.handle({ type: 'menu', token: captured2.token }, { ...successMenuSender, tab: { id: 1, url: tabUrl } }))
      .rejects.toThrow('导航');
    const crossOriginLanded = { ...oldTop, url: tabUrl, origin: 'https://other.example', tab: { id: 1, url: tabUrl }, documentId: 'other-doc' };
    await expect(controller.handle({ type: 'pending' }, crossOriginLanded)).resolves.toBeNull();
  });

  it('still consumes a non-capture inline grant when its menu port disconnects', async () => {
    let onDisconnect: (() => void) | undefined;
    const accepted = Promise.withResolvers<boolean>();
    const port = {
      sender: menu,
      disconnect: () => accepted.resolve(false),
      onDisconnect: { addListener: (callback: () => void) => { onDisconnect = callback; } },
      onMessage: { addListener: vi.fn() },
      postMessage: (response: { type?: string }) => {
        if (response.type === 'connected') accepted.resolve(true);
      },
    };
    const { token } = await controller.handle({ type: 'begin', kind: 'login' }, source) as { token: string };
    controller.connectInline(token, port as unknown as Parameters<typeof controller.connectInline>[1], Promise.resolve());
    await expect(accepted.promise).resolves.toBe(true);
    onDisconnect?.();
    await expect(controller.handle({ type: 'menu', token }, menu)).rejects.toThrow('失效');
  });

  it('rejects website rule management and applies new restrictions to pending fill and capture grants', async () => {
    const { sites } = settings;
    await expect(controller.handle({ type: 'site-rules', origin: source.origin }, source)).rejects.toThrow('仅密码库');
    await expect(controller.handle({ type: 'site', origin: 'https://*.example.com', flags: { inlineDisabled: true } }, source)).rejects.toThrow('仅密码库');
    const { token } = await controller.handle({ type: 'begin', kind: 'login' }, source) as { token: string };
    sites['https://*.example.com'] = { inlineDisabled: true, saveDisabled: false, passkeyDisabled: true };
    await expect(controller.handle({ type: 'menu', token }, menu)).rejects.toThrow('已停用');
    await expect(controller.handle({ type: 'begin', kind: 'login' }, source)).rejects.toThrow('已停用');
    const capture = await controller.handle({ type: 'capture', username: 'user', password: 'synthetic' }, source) as { token: string };
    sites['https://*.example.com'].saveDisabled = true;
    await expect(controller.handle({ type: 'pending' }, source)).resolves.toBeNull();
    await expect(controller.handle({ type: 'save', token: capture.token, confirmCrossOrigin: true }, menu)).rejects.toThrow('已停用');
    expect(handle).not.toHaveBeenCalledWith(expect.objectContaining({ type: 'upsert' }));
  });

  it('keeps deliberate fill available when the website only disables the inline icon', async () => {
    settings.sites['https://*.example.com'] = { inlineDisabled: true, saveDisabled: true, passkeyDisabled: false };
    await expect(controller.handle({ type: 'begin', kind: 'login' }, source)).rejects.toThrow('已停用');
    const { token } = await controller.handle({ type: 'begin', kind: 'login', manual: true }, source) as { token: string };
    controller.siteChanged('https://*.example.com', { inlineDisabled: true });
    await expect(controller.handle({ type: 'fill', token, id: 'credential-a', confirmCrossOrigin: false }, menu)).rejects.toThrow('来源风险');
    await controller.handle({ type: 'fill', token, id: 'credential-a', confirmCrossOrigin: true }, menu);
    expect(sendMessage.mock.calls.filter(([, message]) => message.type === 'fill')).toHaveLength(1);
  });

  it('rejects source spoofing and returns only an opaque grant to a real content document', async () => {
    for (const sender of [{ ...source, id: 'other-extension' }, { ...source, origin: 'https://evil.test' },
      { ...source, documentId: undefined }, { ...source, tab: { id: 1, url: 'https://other.test' } }]) {
      await expect(controller.handle({ type: 'begin', kind: 'login' }, sender)).rejects.toThrow();
    }
    const result = await controller.handle({ type: 'begin', kind: 'login' }, source) as { token: string };
    expect(Object.keys(result)).toEqual(['token']); expect(result.token.length).toBe(72);
    expect(handle).not.toHaveBeenCalledWith(expect.objectContaining({ type: 'autofill-candidates' }));
    await expect(controller.handle({ type: 'menu', token: result.token }, source)).rejects.toThrow('失效');
    await expect(controller.handle({ type: 'menu', token: result.token }, { ...menu, tab: { id: 2 } })).rejects.toThrow('失效');
    const choices = await controller.handle({ type: 'menu', token: result.token }, menu);
    expect(choices).toMatchObject({ crossOrigin: true, site: 'login.example.com', topSite: 'top.evil.test' });
    expect(JSON.stringify(choices)).not.toContain('fixture-secret');
    await expect(controller.handle({ type: 'menu', token: result.token }, { ...menu, documentId: 'different-menu' })).rejects.toThrow('失效');
  });
  it('requires cross-site confirmation, binds the exact original document and consumes success once', async () => {
    const { token } = await controller.handle({ type: 'begin', kind: 'login' }, source) as { token: string };
    await expect(controller.handle({ type: 'fill', token, id: 'credential-a', confirmCrossOrigin: false }, menu)).rejects.toThrow('来源风险');
    expect(sendMessage).not.toHaveBeenCalled();
    await controller.handle({ type: 'fill', token, id: 'credential-a', confirmCrossOrigin: true }, menu);
    expect(sendMessage.mock.calls.find(([, message]) => message.type === 'fill')?.[1])
      .toMatchObject({ target: 'vault-fill', type: 'fill', url, token });
    await expect(controller.handle({ type: 'fill', token, id: 'credential-a', confirmCrossOrigin: true }, menu)).rejects.toThrow('失效');
  });

  it.each([false, true])('ties automatic time-code copying to a written password (%s)', async passwordFilled => {
    sendMessage.mockImplementation(async (_tab, message) => message.type === 'probe'
      ? { ready: true, url } : { filled: true, passwordFilled });
    const { token } = await controller.handle({ type: 'begin', kind: 'login' }, source) as { token: string };
    await controller.handle({ type: 'fill', token, id: firstCandidate.id, confirmCrossOrigin: true }, menu);
    expect(handle.mock.calls.filter(([message]) => message.type === 'autofill-copy-otp')).toHaveLength(passwordFilled ? 1 : 0);
  });
  it('rejects navigation, expired and lock-cleared capabilities before secret access', async () => {
    let result = await controller.handle({ type: 'begin', kind: 'login' }, source) as { token: string };
    tabUrl = 'https://different.test/';
    await expect(controller.handle({ type: 'menu', token: result.token }, menu)).rejects.toThrow('导航');
    tabUrl = top;
    result = await controller.handle({ type: 'begin', kind: 'login' }, source) as { token: string };
    controller.clear();
    await expect(controller.handle({ type: 'menu', token: result.token }, menu)).rejects.toThrow('失效');
    result = await controller.handle({ type: 'begin', kind: 'login' }, source) as { token: string };
    vi.spyOn(Date, 'now').mockReturnValue(Date.now() + 120001);
    try { await expect(controller.handle({ type: 'menu', token: result.token }, menu)).rejects.toThrow('失效'); }
    finally { vi.restoreAllMocks(); }
    expect(handle).not.toHaveBeenCalledWith(expect.objectContaining({ type: 'autofill-read' }));
  });
  it('does not let a delayed capture replace a newer menu or a completed old fill delete it', async () => {
    let releaseCapture!: (value: boolean) => void;
    const checking = new Promise<boolean>(resolve => { releaseCapture = resolve; });
    let captureStarted!: () => void;
    const started = new Promise<void>(resolve => { captureStarted = resolve; });
    handle.mockImplementation(async (message: { type: string }) => {
      if (message.type === 'status') return { unlocked: true };
      if (message.type === 'autofill-settings') return { sites: {}, equivalentDomains: [] };
      if (message.type === 'autofill-current') { captureStarted(); return checking; }
      if (message.type === 'autofill-candidates') return [];
      if (message.type === 'autofill-read') return { values: { password: 'fixture' } };
    });
    const old = controller.handle({ type: 'capture', username: 'user', password: 'typed fixture' }, source);
    const rejectedOld = expect(old).rejects.toThrow('新的网页操作');
    await started;
    const latest = await controller.handle({ type: 'begin', kind: 'login' }, source) as { token: string };
    releaseCapture(false);
    await rejectedOld;
    await expect(controller.handle({ type: 'menu', token: latest.token }, menu)).resolves.toBeDefined();
    let finishFill!: () => void;
    const filling = new Promise<void>(resolve => { finishFill = resolve; });
    let fillStarted!: () => void;
    const submitted = new Promise<void>(resolve => { fillStarted = resolve; });
    sendMessage.mockImplementation(async (_tab, message) => {
      if (message.type === 'probe') return { ready: true, url };
      if (message.type === 'fill') { fillStarted(); await filling; }
      return { filled: true };
    });
    const oldFill = controller.handle({ type: 'fill', token: latest.token, id: 'credential-a', confirmCrossOrigin: true }, menu);
    await submitted;
    const newest = await controller.handle({ type: 'begin', kind: 'login' }, source) as { token: string };
    finishFill(); await oldFill;
    await expect(controller.handle({ type: 'menu', token: newest.token }, menu)).resolves.toBeDefined();
  });
});
