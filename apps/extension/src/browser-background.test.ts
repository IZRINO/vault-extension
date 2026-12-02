import { afterEach, expect, it, vi } from 'vitest';
import { LOCKED_FILL_PORT } from './autofill-messages';
import type { MessageSender } from './sender-policy';
import type { VaultMessage } from './vault-messages';

const vault = vi.hoisted(() => ({ handle: vi.fn(async (message: VaultMessage): Promise<unknown> => message.type === 'login-mark' ? [] : undefined),
  lock: vi.fn(async (): Promise<void> => undefined) }));
vi.mock('./vault-controller', () => ({
  VaultController: class {
    handle(message: VaultMessage) { return vault.handle(message); }
    lock() { return vault.lock(); }
  },
  DAV_LEGACY_ALARM: 'vault-webdav-legacy',
  LOCK_ALARM: 'vault-autolock',
  IDLE_DETECTION_SECONDS: 30,
}));

function event<T extends unknown[]>() {
  const listeners: ((...args: T) => void)[] = [];
  return {
    addListener: (listener: (...args: T) => void) => { listeners.push(listener); },
    emit: (...args: T) => { for (const listener of listeners) listener(...args); },
  };
}

type Menu = { id: string; title: string; contexts: string[]; documentUrlPatterns?: string[] };
type MenuClick = { menuItemId: string; frameId?: number; editable: boolean; pageUrl?: string; frameUrl?: string };
type RuntimePort = {
  name: string; sender?: MessageSender; disconnect(): void; onDisconnect: { addListener(listener: () => void): void };
};
const extensionId = 'a'.repeat(32);
const siteTab = { id: 7, active: true, windowId: 1, url: 'https://mail.example.test/signin' };
const vaultPage = { id: extensionId, url: `chrome-extension://${extensionId}/popup.html` };
const diagnosePage = { tabId: siteTab.id, windowId: siteTab.windowId, origin: 'https://mail.example.test' };

async function browserLifecycle(initiallyFocused = false) {
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
  vi.stubGlobal('defineBackground', (start: () => void) => start);
  const onFocusChanged = event<[number]>(), onStartup = event<[]>(), onAlarm = event<[{ name: string }]>();
  const onInstalled = event<[{ reason: string }]>();
  const onConnect = event<[RuntimePort]>();
  const onMessage = event<[unknown, MessageSender, (value: unknown) => void]>();
  const onMenuClick = event<[MenuClick, typeof siteTab]>();
  const onTabSelected = event<[{ tabId: number; windowId: number }]>();
  const onTabUpdate = event<[number, { status: string }]>();
  const unused = { addListener() {} };
  const alarms = new Map<string, { periodInMinutes?: number }>();
  const menus = new Map<string, Menu>();
  const pageMessages: { tabId: number; message: unknown; target: unknown }[] = [];
  let focused = initiallyFocused;
  let tab = siteTab;
  let probe: unknown = { fields: 'password', embedded: false };
  const storage = { setAccessLevel: async () => undefined, get: async () => ({}) };
  vi.stubGlobal('browser', {
    storage: { local: storage, session: storage },
    idle: { setDetectionInterval() {}, onStateChanged: unused },
    runtime: { id: extensionId, onConnect, onMessage, onInstalled, onStartup },
    tabs: {
      onRemoved: unused, onUpdated: onTabUpdate, onActivated: onTabSelected, get: async () => tab,
      query: async () => [tab],
      sendMessage: async (tabId: number, message: { type?: string }, target: unknown) => {
        pageMessages.push({ tabId, message, target });
        return message.type === 'diagnose' ? probe : { ready: true };
      },
    },
    windows: { onRemoved: unused, onFocusChanged, getAll: async () => [{ focused }] },
    commands: { onCommand: unused },
    contextMenus: {
      onClicked: onMenuClick,
      removeAll: async () => { menus.clear(); },
      create(menu: Menu) { menus.set(menu.id, menu); },
    },
    alarms: {
      onAlarm,
      get: async (name: string) => alarms.get(name),
      create: async (name: string, info: { periodInMinutes?: number }) => { alarms.set(name, info); },
      clear: async (name: string) => alarms.delete(name),
    },
  });
  const { default: start } = await import('../entrypoints/background');
  (start as unknown as () => void)();
  await vi.advanceTimersByTimeAsync(0);
  return {
    connect: (port: RuntimePort) => onConnect.emit(port),
    diagnose: (page = diagnosePage, sender: MessageSender = vaultPage) =>
      new Promise(resolve => onMessage.emit({ target: 'vault-autofill', type: 'diagnose', page }, sender, resolve)),
    respondToDiagnosis: (response: unknown) => { probe = response; },
    install: () => onInstalled.emit({ reason: 'update' }),
    menus: () => [...menus.values()],
    selectMenu(title: string, overrides: Partial<MenuClick> = {}) {
      const menu = [...menus.values()].find(menu => menu.title === title)!;
      onMenuClick.emit({ menuItemId: menu.id, frameId: 0, editable: true, pageUrl: siteTab.url, ...overrides }, siteTab);
    },
    activeTab: (overrides: Partial<typeof siteTab>) => { tab = { ...siteTab, ...overrides }; },
    selectTab: (tabId: number, windowId = siteTab.windowId) => onTabSelected.emit({ tabId, windowId }),
    reloadTab: () => onTabUpdate.emit(siteTab.id, { status: 'loading' }),
    pageMessages,
    focus(id: number) { focused = id !== -1; onFocusChanged.emit(id); },
    startup: () => onStartup.emit(),
    alarm: (name = 'vault-webdav') => onAlarm.emit({ name }),
    interval: () => alarms.get('vault-webdav')?.periodInMinutes,
    settle: () => vi.advanceTimersByTimeAsync(1_000),
  };
}

afterEach(() => {
  vi.clearAllMocks();
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

it.each([
  { context: 'a website', sender: { id: extensionId, url: siteTab.url, tab: siteTab } },
  { context: 'an unspecified sender', sender: undefined },
])('disconnects an unlock continuation port from $context', async ({ sender }) => {
  const browser = await browserLifecycle();
  const disconnect = vi.fn(), addListener = vi.fn();
  browser.connect({ name: `${LOCKED_FILL_PORT}:${siteTab.windowId}:unused-token`, sender, disconnect, onDisconnect: { addListener } });
  expect(disconnect).toHaveBeenCalledOnce();
  expect(addListener).not.toHaveBeenCalled();
});

it('adds the login-box marking action to the browser menu for editable HTTP(S) documents', async () => {
  const browser = await browserLifecycle();
  browser.install();
  await browser.settle();
  expect(browser.menus()).toEqual([
    expect.objectContaining({ title: '使用 Vault 填充', contexts: ['editable'] }),
    expect.objectContaining({ title: '标记此登录框', contexts: ['editable'], documentUrlPatterns: ['http://*/*', 'https://*/*'] }),
  ]);
});

it('starts a single point-and-select flow on the clicked top-level document without requesting credentials', async () => {
  const browser = await browserLifecycle();
  browser.install();
  await browser.settle();
  browser.selectMenu('标记此登录框');
  await vi.waitFor(() => expect(browser.pageMessages).toEqual([{
    tabId: siteTab.id, target: { frameId: 0 },
    message: { target: 'vault-fill', type: 'mark-open', token: expect.any(String), url: siteTab.url },
  }]));
  expect(vault.handle.mock.calls).toEqual([[{ type: 'login-mark', url: siteTab.url }]]);
});

it.each([
  'https://mail.example.test/frame',
  'https://another.example.test/frame',
])('explains why right-click marking is unavailable in the clicked frame %s without accessing the vault', async frameUrl => {
  const browser = await browserLifecycle();
  browser.install();
  await browser.settle();
  browser.selectMenu('标记此登录框', { frameId: 3, frameUrl });
  await browser.settle();
  expect(browser.pageMessages).toEqual([{
    tabId: siteTab.id, target: { frameId: 3 },
    message: { target: 'vault-fill', type: 'notice',
      text: '内嵌页面暂不支持标记登录框。请打开 Vault，在「当前网站」查看「填充诊断」。' },
  }]);
  expect(vault.handle).not.toHaveBeenCalled();
});

it('keeps the right-click marking action out of changed pages and inactive tabs', async () => {
  const browser = await browserLifecycle();
  browser.install();
  await browser.settle();
  browser.selectMenu('标记此登录框', { pageUrl: 'https://other.example.test' });
  browser.selectMenu('标记此登录框', { editable: false });
  browser.activeTab({ active: false });
  const readMark = Promise.withResolvers<[]>();
  vault.handle.mockImplementationOnce(() => readMark.promise);
  browser.selectMenu('标记此登录框');
  await vi.waitFor(() => expect(vault.handle).toHaveBeenCalledTimes(1));
  readMark.resolve([]);
  await browser.settle();
  expect(browser.pageMessages).toEqual([]);
});

it('diagnoses a top-level page with a recognizable password box but no matching login without exposing page or account details', async () => {
  const browser = await browserLifecycle();
  browser.respondToDiagnosis({ fields: 'password', embedded: false, value: 'discarded fixture data' });
  vault.handle.mockResolvedValueOnce({ unlocked: true }).mockResolvedValueOnce({ sites: {}, equivalentDomains: [] }).mockResolvedValueOnce(false);
  expect(await browser.diagnose()).toEqual({ ok: true, value: { state: 'no-match' } });
  expect(browser.pageMessages).toEqual([{
    tabId: siteTab.id, target: { frameId: 0 }, message: { target: 'vault-fill', type: 'diagnose' },
  }]);
  expect(vault.handle.mock.calls).toEqual([
    [{ type: 'status' }], [{ type: 'autofill-settings' }], [{ type: 'autofill-has-login', url: siteTab.url }],
  ]);
});

it.each(['navigation', 'reload'])('drops an inspection after %s before the diagnosis returns', async change => {
  const browser = await browserLifecycle();
  const probe = Promise.withResolvers<unknown>();
  browser.respondToDiagnosis(probe.promise);
  vault.handle.mockResolvedValueOnce({ unlocked: true }).mockResolvedValueOnce({ sites: {}, equivalentDomains: [] });
  const diagnostic = browser.diagnose();
  await vi.waitFor(() => expect(browser.pageMessages).toHaveLength(1));
  if (change === 'navigation') browser.activeTab({ url: 'https://mail.example.test/next-step' });
  else browser.reloadTab();
  probe.resolve({ fields: 'password', embedded: false });
  expect(await diagnostic).toEqual({ ok: true, value: { state: 'stale' } });
  expect(vault.handle.mock.calls).toEqual([[{ type: 'status' }], [{ type: 'autofill-settings' }]]);
});

it('denies webpage senders access to the diagnostic without querying the vault or any frame', async () => {
  const browser = await browserLifecycle();
  expect(await browser.diagnose(diagnosePage, { id: extensionId, url: siteTab.url, tab: siteTab }))
    .toEqual({ ok: false, error: '仅密码库界面可以检查当前网页。' });
  expect(vault.handle).not.toHaveBeenCalled();
  expect(browser.pageMessages).toEqual([]);
});

it.each([
  { rule: 'https://mail.example.test', inherited: false },
  { rule: 'https://*.example.test', inherited: true },
])('identifies a disabled fill icon from $rule without scanning the webpage', async ({ rule, inherited }) => {
  const browser = await browserLifecycle();
  vault.handle.mockResolvedValueOnce({ unlocked: true }).mockResolvedValueOnce({
    sites: { [rule]: { inlineDisabled: true, saveDisabled: false, passkeyDisabled: false } }, equivalentDomains: [],
  }).mockResolvedValueOnce({ enabled: [], blocked: [] });
  expect(await browser.diagnose()).toEqual({ ok: true, value: { state: 'disabled', inherited } });
  expect(browser.pageMessages).toEqual([]);
  expect(vault.handle.mock.calls).toEqual([
    [{ type: 'status' }], [{ type: 'autofill-settings' }], [{ type: 'login-mark-policy', url: siteTab.url }],
  ]);
});

it('reports the scoped dispute even when the site preference hides the fill icon', async () => {
  const browser = await browserLifecycle();
  const conflict = '15523831-a2ac-419d-ae94-63db421ce5e7';
  const policy = { enabled: [], blocked: [{ conflict }] };
  browser.respondToDiagnosis({ fields: 'password', embedded: false, conflict });
  vault.handle.mockResolvedValueOnce({ unlocked: true }).mockResolvedValueOnce({
    sites: { [diagnosePage.origin]: { inlineDisabled: true, saveDisabled: false, passkeyDisabled: false } }, equivalentDomains: [],
  }).mockResolvedValueOnce(policy).mockResolvedValueOnce(policy);
  expect(await browser.diagnose()).toEqual({ ok: true, value: { state: 'mark-conflict', conflict } });
  expect(browser.pageMessages).toHaveLength(1);
});

it('does not inspect the website or match credentials when the vault is locked', async () => {
  const browser = await browserLifecycle();
  vault.handle.mockResolvedValueOnce({ unlocked: false });
  expect(await browser.diagnose()).toEqual({ ok: true, value: { state: 'locked' } });
  expect(browser.pageMessages).toEqual([]);
  expect(vault.handle.mock.calls).toEqual([[{ type: 'status' }]]);
});

it('reports that an embedded page was not checked instead of asserting no credential matches', async () => {
  const browser = await browserLifecycle();
  browser.respondToDiagnosis({ fields: 'none', embedded: true });
  vault.handle.mockResolvedValueOnce({ unlocked: true }).mockResolvedValueOnce({ sites: {}, equivalentDomains: [] });
  expect(await browser.diagnose()).toEqual({ ok: true, value: { state: 'embedded' } });
  expect(browser.pageMessages).toHaveLength(1);
  expect(browser.pageMessages[0]?.target).toEqual({ frameId: 0 });
  expect(vault.handle.mock.calls).toEqual([[{ type: 'status' }], [{ type: 'autofill-settings' }]]);
});

it.each([
  { probe: { fields: 'username', embedded: false }, state: 'username-only' },
  { probe: { fields: 'none', embedded: false }, state: 'no-form' },
  { probe: { fields: 'password', embedded: false }, state: 'undetermined' },
  { probe: undefined, state: 'unavailable' },
])('reports $state without guessing why a credential was not filled', async ({ probe, state }) => {
  const browser = await browserLifecycle();
  browser.respondToDiagnosis(probe);
  vault.handle.mockResolvedValueOnce({ unlocked: true }).mockResolvedValueOnce({ sites: {}, equivalentDomains: [] });
  if (probe) vault.handle.mockResolvedValueOnce(true);
  expect(await browser.diagnose()).toEqual({ ok: true, value: { state } });
});

it.each(['switch tabs', 'reload the same URL'])('cancels a pending browser marking request when users %s', async departure => {
  const browser = await browserLifecycle();
  browser.install();
  await browser.settle();
  const readMark = Promise.withResolvers<[]>();
  vault.handle.mockImplementationOnce(() => readMark.promise);
  browser.selectMenu('标记此登录框');
  await vi.waitFor(() => expect(vault.handle).toHaveBeenCalledTimes(1));
  if (departure === 'switch tabs') browser.selectTab(8);
  else browser.reloadTab();
  readMark.resolve([]);
  await browser.settle();
  expect(browser.pageMessages).toEqual([]);
});

it('coalesces a burst of focus notifications and only polls every five minutes in the foreground', async () => {
  const browser = await browserLifecycle();
  expect(browser.interval()).toBeUndefined();
  browser.focus(1);
  browser.focus(-1);
  browser.focus(2);
  await browser.settle();
  expect(browser.interval()).toBe(5);
  expect(vault.handle.mock.calls).toEqual([[{ type: 'webdav-scheduled', reason: 'focus' }]]);

  browser.alarm();
  await browser.settle();
  expect(vault.handle.mock.calls).toEqual([
    [{ type: 'webdav-scheduled', reason: 'focus' }],
    [{ type: 'webdav-scheduled', reason: 'interval' }],
  ]);

  browser.focus(-1);
  browser.alarm(); // An already queued alarm may arrive before the focus callback settles.
  await browser.settle();
  expect(browser.interval()).toBeUndefined();
  expect(vault.handle).toHaveBeenCalledTimes(2);
});

it('finishes locking at browser startup before requesting a check', async () => {
  const browser = await browserLifecycle(true);
  const locking = Promise.withResolvers<void>();
  vault.lock.mockImplementationOnce(() => locking.promise);
  browser.startup();
  await browser.settle();
  expect(vault.lock).toHaveBeenCalledOnce();
  expect(vault.handle).not.toHaveBeenCalled();
  locking.resolve();
  await browser.settle();
  expect(vault.handle.mock.calls).toEqual([[{ type: 'webdav-scheduled', reason: 'startup' }]]);
  expect(browser.interval()).toBe(5);
});

it('forwards the separate legacy alarm while browser windows are unfocused', async () => {
  const browser = await browserLifecycle();
  browser.alarm('vault-webdav-legacy');
  await browser.settle();
  expect(browser.interval()).toBeUndefined();
  expect(vault.handle.mock.calls).toEqual([[{ type: 'webdav-scheduled', reason: 'legacy-interval' }]]);
});
