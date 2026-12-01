import { afterEach, expect, it, vi } from 'vitest';
import type { VaultMessage } from './vault-messages';

const vault = vi.hoisted(() => ({ handle: vi.fn(async (message: VaultMessage) => message.type === 'login-mark' ? [] : undefined),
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
const siteTab = { id: 7, active: true, windowId: 1, url: 'https://mail.example.test/signin' };

async function browserLifecycle(initiallyFocused = false) {
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
  vi.stubGlobal('defineBackground', (start: () => void) => start);
  const onFocusChanged = event<[number]>(), onStartup = event<[]>(), onAlarm = event<[{ name: string }]>();
  const onInstalled = event<[{ reason: string }]>();
  const onMenuClick = event<[MenuClick, typeof siteTab]>();
  const onTabSelected = event<[{ tabId: number; windowId: number }]>();
  const onTabUpdate = event<[number, { status: string }]>();
  const unused = { addListener() {} };
  const alarms = new Map<string, { periodInMinutes?: number }>();
  const menus = new Map<string, Menu>();
  const pageMessages: { tabId: number; message: unknown; target: unknown }[] = [];
  let focused = initiallyFocused;
  let tab = siteTab;
  const storage = { setAccessLevel: async () => undefined, get: async () => ({}) };
  vi.stubGlobal('browser', {
    storage: { local: storage, session: storage },
    idle: { setDetectionInterval() {}, onStateChanged: unused },
    runtime: { onConnect: unused, onMessage: unused, onInstalled, onStartup },
    tabs: {
      onRemoved: unused, onUpdated: onTabUpdate, onActivated: onTabSelected, get: async () => tab,
      sendMessage: async (tabId: number, message: unknown, target: unknown) => {
        pageMessages.push({ tabId, message, target });
        return { ready: true };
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

it('keeps the right-click marking action out of frames, changed pages and inactive tabs', async () => {
  const browser = await browserLifecycle();
  browser.install();
  await browser.settle();
  browser.selectMenu('标记此登录框', { frameId: 3, frameUrl: 'https://frame.example.test' });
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
