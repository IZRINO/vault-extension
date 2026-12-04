const { chromium, expect } = require('@playwright/test');
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const { setTimeout: delay } = require('node:timers/promises');
const { extensionBuildHash, waitForBuiltInFilters, waitForSetupTab } = require('./browser-fixtures.cjs');

const root = path.resolve(__dirname, '..');
const extension = path.resolve(root, process.env.VAULT_EXTENSION_PATH || 'apps/extension/.output/chrome-mv3');
const executables = {
  edge: 'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe',
  helium: 'C:/Program Files/imput/Helium/Application/chrome.exe',
};
const origin = 'https://login.vault-locked-fill.test';
const master = 'Locked-Fill-Fixture-Master#2026';
const pin = '160623';
const accounts = [
  { title: 'Locked Fill Personal', username: 'synthetic-personal', password: 'Locked-Fill-Synthetic#4072' },
  { title: 'Locked Fill Work', username: 'synthetic-work', password: 'Locked-Fill-Synthetic#7619' },
];
const form = `<!doctype html><meta charset="utf-8"><title>Vault locked fill fixture</title>
  <style>body{font:16px system-ui;margin:28px}label{display:block;margin-bottom:14px}input{display:block;font:inherit;padding:8px;width:240px}</style>
  <form><label>用户名<input autocomplete="username" name="username"></label>
    <label>密码<input autocomplete="current-password" name="password" type="password"></label></form>
  <button type="button" style="position:absolute;top:28px;right:28px">表单外</button>`;

function evaluateNativeControls(cdp, targetId) {
  const session = cdp.send('Target.attachToTarget', { targetId, flatten: false });
  let sequence = 0;
  return {
    async evaluate(fn, ...args) {
      const { sessionId } = await session;
      const id = ++sequence;
      let listener, timer;
      try {
        const response = new Promise((resolve, reject) => {
          listener = event => {
            if (event.sessionId !== sessionId) return;
            const message = JSON.parse(event.message);
            if (message.id !== id) return;
            const error = message.error?.message ?? message.result?.exceptionDetails?.text;
            if (error) reject(new Error(error));
            else resolve(message.result.result.value);
          };
          cdp.on('Target.receivedMessageFromTarget', listener);
          timer = setTimeout(() => reject(new Error('Native browser controls did not respond')), 5000);
        });
        const expression = `(${fn.toString()})(...${JSON.stringify(args)})`;
        const [, value] = await Promise.all([cdp.send('Target.sendMessageToTarget', { sessionId,
          message: JSON.stringify({ id, method: 'Runtime.evaluate', params: { expression, returnByValue: true, awaitPromise: true } }),
        }), response]);
        return value;
      } finally {
        clearTimeout(timer);
        if (listener) cdp.off('Target.receivedMessageFromTarget', listener);
      }
    },
    async detach() {
      try {
        const { sessionId } = await session;
        await cdp.send('Target.detachFromTarget', { sessionId });
      } catch { /* The toolbar popup may have closed after unlocking. */ }
    },
  };
}

async function testBrowser(browserName, buildSha256) {
  const executablePath = process.env.VAULT_BROWSER_PATH ?? executables[browserName];
  await fs.access(executablePath);
  const temp = path.resolve(os.tmpdir());
  const profile = await fs.mkdtemp(path.join(temp, 'vault-locked-fill-'));
  let context, cdp;
  const attachments = new Map();
  const launch = () => chromium.launchPersistentContext(profile, {
    executablePath, headless: false, viewport: null,
    args: ['--enable-unsafe-extension-debugging', '--disable-extensions-except=' + extension, '--load-extension=' + extension],
  });
  try {
    context = await launch();
    const worker = context.serviceWorkers()[0] || await context.waitForEvent('serviceworker', { timeout: 20000 });
    assert.notEqual(await worker.evaluate(() => chrome.idle.queryState(60)), 'locked',
      'Unlock the Windows desktop before running the native locked-fill test.');
    await waitForBuiltInFilters(context, browserName);
    const extensionId = new URL(worker.url()).host;
    const base = `chrome-extension://${extensionId}`;
    const extensionPage = await waitForSetupTab(context, worker.url());
    const request = (page, message) => page.evaluate(async message => {
      const reply = await chrome.runtime.sendMessage({ target: 'vault', ...message });
      if (!reply?.ok) throw new Error(reply?.error ?? 'Vault did not reply');
      return reply.value;
    }, message);
    await request(extensionPage, { type: 'create', masterPassword: master });
    await request(extensionPage, { type: 'set-autolock', minutes: null });
    const createPin = () => request(extensionPage, { type: 'create-pin', pin, proof: { method: 'master', secret: master } });
    await createPin();
    for (const { title, username, password } of accounts) {
      await request(extensionPage, { type: 'upsert', itemJson: JSON.stringify({
        id: '', title, data: { kind: 'login', username, password, uris: [{ uri: origin, matchRule: 'host' }] },
        note: '', customFields: [], tags: [], pinned: false, requireReprompt: false, trashed: false,
      }) });
    }
    cdp = await context.browser().newBrowserCDPSession();
    const result = { browser: browserName, version: context.browser().version(), buildSha256 };
    const panelUrl = base + '/sidepanel.html';
    const popupUrl = base + '/popup.html';
    const targets = async type => (await cdp.send('Target.getTargets', { filter: [{ type, exclude: false }] })).targetInfos;
    const target = async (url, type = 'page') => (await targets(type)).find(target => target.url === url);
    const native = target => {
      if (!attachments.has(target.targetId)) attachments.set(target.targetId, evaluateNativeControls(cdp, target.targetId));
      return attachments.get(target.targetId);
    };
    const evaluate = (target, fn, ...args) => native(target).evaluate(fn, ...args);
    const nativePanel = () => extensionPage.evaluate(url => chrome.runtime.getContexts({ contextTypes: ['SIDE_PANEL'], documentUrls: [url] }), panelUrl);
    const click = (view, label) => evaluate(view, label => {
      const button = [...document.querySelectorAll('button')].find(button => !button.disabled && button.textContent.trim() === label);
      if (!button) throw new Error(`Native unlock control unavailable: ${label}`);
      button.click();
    }, label);
    const secret = (view, value) => evaluate(view, value => {
      const input = document.querySelector('form input[type=password]');
      const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
      setter.call(input, value);
      input.dispatchEvent(new Event('input', { bubbles: true }));
    }, value);
    const monitorPage = context.pages().find(tab => tab.url() === 'about:blank') ?? await context.newPage();
    await monitorPage.goto('about:blank#vault-locked-fill-monitor');
    const page = await context.newPage();
    await page.route(`${origin}/**`, route => route.fulfill({ status: 200, contentType: 'text/html;charset=utf-8', body: form }));
    const field = page.getByLabel('密码');
    const account = page.getByLabel('用户名');
    const status = () => request(extensionPage, { type: 'status' });
    const menuFrame = () => page.frames().find(frame => frame.url() === base + '/inline-menu.html');
    const hasMenu = () => Boolean(menuFrame());
    const pinField = menu => menu.getByLabel('本机 PIN', { exact: true });
    const masterField = menu => menu.getByLabel('主密码', { exact: true });
    const choice = (menu, member) => menu.getByRole('button').filter({ hasText: member.title });
    const visit = async pathname => {
      await page.bringToFront();
      await page.goto(origin + pathname, { waitUntil: 'domcontentloaded' });
      await page.evaluate(() => {
        document.body.dataset.passwordWrites = '0';
        document.body.dataset.submissions = '0';
        document.querySelector('input[type=password]').addEventListener('input', () => {
          document.body.dataset.passwordWrites = String(Number(document.body.dataset.passwordWrites) + 1);
        });
        document.querySelector('form').addEventListener('submit', event => {
          event.preventDefault();
          document.body.dataset.submissions = String(Number(document.body.dataset.submissions) + 1);
        });
      });
    };
    const lockAndVisit = async pathname => {
      await request(extensionPage, { type: 'lock' });
      await visit(pathname);
    };
    const readMenu = async () => {
      await expect.poll(hasMenu).toBe(true);
      return menuFrame();
    };
    const open = async (control = field) => {
      await control.click();
      return readMenu();
    };
    const reopen = async () => {
      const icon = page.locator('[data-vault-ui]');
      await expect(icon).toBeVisible();
      assert.equal(hasMenu(), false);
      const box = await icon.boundingBox();
      assert(box);
      await page.mouse.click(box.x + box.width / 2, box.y + box.height / 2);
      return readMenu();
    };
    const blankForm = async () => {
      await expect(field).toHaveValue('');
      await expect(account).toHaveValue('');
      await expect(page.locator('body')).toHaveAttribute('data-password-writes', '0');
      await expect(page.locator('body')).toHaveAttribute('data-submissions', '0');
    };
    const selectAccount = async (menu, member = accounts[0]) => {
      await expect(choice(menu, member)).toContainText(member.username);
      await choice(menu, member).click();
      await expect(pinField(menu)).toBeFocused();
      await blankForm();
    };
    const enter = async (input, value) => {
      await input.fill(value);
      await input.press('Enter');
    };

    const afterStoppingWorker = async wake => {
      // Observe the worker from a quiet tab while the gesture stays in the original document.
      const monitor = await context.newCDPSession(monitorPage);
      const transitions = [];
      try {
        let version;
        monitor.on('ServiceWorker.workerVersionUpdated', ({ versions }) => {
          const next = versions.find(entry => entry.scriptURL === worker.url());
          if (!next) return;
          if (version?.runningStatus !== next.runningStatus) transitions.push(next.runningStatus);
          version = next;
        });
        await monitor.send('ServiceWorker.enable');
        await expect.poll(() => version?.runningStatus).toBe('running');
        // Tab updates, document-idle messages and panel closure can wake the worker.
        await page.waitForLoadState('load');
        await delay(350);
        await monitor.send('ServiceWorker.stopWorker', { versionId: version.versionId });
        await expect.poll(() => version?.runningStatus).toBe('stopped');
        assert.equal(version.runningStatus, 'stopped', 'The worker must still be stopped at the gesture');
        const value = await wake();
        await expect.poll(() => version?.runningStatus).toBe('running');
        return value;
      } catch (error) {
        console.error(`${browserName} worker transitions: ${transitions.join(' → ')}`);
        throw error;
      } finally { await monitor.detach(); }
    };
    assert.equal((await afterStoppingWorker(() => request(extensionPage, { type: 'status' }))).unlocked, true);
    result.workerResume = true;
    await lockAndVisit('/cold');
    assert(await page.evaluate(() => window.isSecureContext));
    const initialPages = context.pages().length;
    const firstMenu = await afterStoppingWorker(() => open(account));
    for (const member of accounts) await expect(choice(firstMenu, member)).toContainText(member.username);
    await expect(firstMenu.getByRole('button', { name: '解锁查看账号', exact: true })).toHaveCount(0);
    await expect(account).toBeFocused();
    await blankForm();
    assert.equal((await status()).unlocked, false);
    assert.equal((await nativePanel()).length, 0);
    assert.equal(context.pages().length, initialPages);
    await expect(page.locator('[data-vault-unlock]')).toHaveCount(0);

    const local = await extensionPage.evaluate(() => chrome.storage.local.get('lockedAccountIndex'));
    assert.equal(local.lockedAccountIndex.accounts.length, 2);
    for (const row of local.lockedAccountIndex.accounts) {
      assert.deepEqual(Object.keys(row).sort(), ['hasOtp', 'itemId', 'keys', 'requireReprompt', 'title', 'username']);
    }
    assert.equal(await page.evaluate(() => Boolean(globalThis.chrome?.storage?.local?.get)), false);
    assert(await page.evaluate(() => document.querySelector('[data-vault-ui]').shadowRoot === null));
    const webpage = await page.locator('html').innerText();
    const summary = await firstMenu.locator('body').innerText();
    for (const member of accounts) {
      assert(!webpage.includes(member.title) && !webpage.includes(member.username));
      assert(!summary.includes(member.password) && !JSON.stringify(local).includes(member.password));
    }
    result.lockedSummaryIsolation = true;

    const choices = firstMenu.locator('.inline-choice');
    const secondTitle = await choices.nth(1).locator('strong').innerText();
    const selected = accounts.find(member => member.title === secondTitle);
    assert(selected);
    await account.press('ArrowDown');
    await expect(choices.nth(1)).toHaveAttribute('data-active', 'true');
    await account.press('ArrowUp');
    await expect(choices.nth(0)).toHaveAttribute('data-active', 'true');
    await account.press('ArrowDown');
    await expect(choices.nth(1)).toHaveAttribute('data-active', 'true');
    await account.press('Enter');
    await expect(pinField(firstMenu)).toBeFocused();
    await expect(firstMenu.getByText(selected.title, { exact: true })).toBeVisible();
    await blankForm();
    assert.equal((await status()).unlocked, false);
    await enter(pinField(firstMenu), pin);
    await expect(field).toHaveValue(selected.password);
    await expect(account).toHaveValue(selected.username);
    await expect.poll(hasMenu).toBe(false);
    await expect(page.locator('body')).toHaveAttribute('data-password-writes', '1');
    await expect(page.locator('body')).toHaveAttribute('data-submissions', '0');
    assert.equal((await nativePanel()).length, 0);
    assert.equal(context.pages().length, initialPages);
    result.coldLockedInline = { workerStoppedBeforeFocus: true, keyboardSelection: true, fillCount: 1 };

    await lockAndVisit('/dismiss');
    await open();
    await field.press('Escape');
    await expect.poll(hasMenu).toBe(false);
    await expect(field).toBeFocused();
    await reopen();
    await page.getByRole('button', { name: '表单外', exact: true }).click();
    await expect.poll(hasMenu).toBe(false);
    const dismissedMenu = await reopen();
    await selectAccount(dismissedMenu);
    await pinField(dismissedMenu).press('Escape');
    await expect.poll(hasMenu).toBe(false);
    await blankForm();
    assert.equal((await status()).unlocked, false);
    result.escapeOutsideAndCancel = true;

    await lockAndVisit('/changed-form');
    const changed = await open();
    await selectAccount(changed);
    await page.evaluate(() => {
      const original = document.querySelector('input[type=password]');
      original.after(original.cloneNode(true));
    });
    await enter(pinField(changed), pin);
    await expect(changed.getByRole('alert')).toContainText('登录框已变化');
    assert.deepEqual(await page.locator('input[type=password]').evaluateAll(inputs => inputs.map(input => input.value)), ['', '']);
    assert.equal((await status()).unlocked, false);
    result.ambiguousFormNeverFilled = true;

    await lockAndVisit('/document-before');
    await selectAccount(await open());
    await visit('/document-after');
    await expect.poll(hasMenu).toBe(false);
    await request(extensionPage, { type: 'unlock-pin', pin });
    await blankForm();
    result.navigationCancels = true;

    await lockAndVisit('/tab-switch');
    await selectAccount(await open());
    await monitorPage.bringToFront();
    await expect.poll(hasMenu).toBe(false);
    await page.bringToFront();
    await request(extensionPage, { type: 'unlock-pin', pin });
    await expect.poll(hasMenu).toBe(false);
    await blankForm();
    result.tabSwitchCancels = true;

    await lockAndVisit('/pin-limit');
    const limitMenu = await open();
    await selectAccount(limitMenu, accounts[1]);
    for (let attempt = 1; attempt <= 5; attempt++) {
      await enter(pinField(limitMenu), '111111');
      await expect(limitMenu.getByRole('alert')).toContainText(attempt < 5 ? /验证失败|authentication/i : '快捷解锁已移除');
      if (attempt < 5) await expect(pinField(limitMenu)).toHaveValue('');
      await blankForm();
    }
    await expect(masterField(limitMenu)).toBeFocused();
    assert.equal((await status()).pinEnabled, false);
    await enter(masterField(limitMenu), master);
    await expect(field).toHaveValue(accounts[1].password);
    await expect.poll(hasMenu).toBe(false);
    result.pinAttemptLimit = 5;

    await extensionPage.bringToFront();
    await extensionPage.reload();
    await extensionPage.getByRole('navigation', { name: '主导航' }).getByRole('button', { name: '设置', exact: true }).click();
    await extensionPage.getByRole('button', { name: /^解锁与自动锁定/ }).click();
    const toggle = extensionPage.getByRole('switch', { name: '锁库时显示账号列表（快速回填）', exact: true });
    await expect(toggle).toBeChecked();
    await toggle.click();
    await expect(toggle).not.toBeChecked();
    await expect.poll(() => extensionPage.evaluate(async () => (await chrome.storage.local.get('lockedAccountIndex')).lockedAccountIndex)).toBeUndefined();
    assert.equal((await status()).lockedAccountListEnabled, false);
    await lockAndVisit('/index-disabled');
    await field.click();
    await expect(page.locator('[data-vault-ui]')).toHaveCount(0);
    await field.press('Alt+Shift+L');
    const disabledMenu = await readMenu();
    const unlockToList = disabledMenu.getByRole('button', { name: '解锁查看账号', exact: true });
    await expect(unlockToList).toBeVisible();
    for (const member of accounts) await expect(choice(disabledMenu, member)).toHaveCount(0);
    await unlockToList.click();
    await expect(masterField(disabledMenu)).toBeFocused();
    await enter(masterField(disabledMenu), master);
    for (const member of accounts) await expect(choice(disabledMenu, member)).toBeVisible();
    await blankForm();
    await choice(disabledMenu, accounts[0]).click();
    await expect(field).toHaveValue(accounts[0].password);
    await expect.poll(hasMenu).toBe(false);
    result.indexDisabledAndCleared = true;

    await request(extensionPage, { type: 'set-locked-account-list', enabled: true });
    await createPin();
    const protectedEntry = { title: 'Locked Fill Protected', username: 'synthetic-protected', password: 'Locked-Fill-Synthetic#9548' };
    await request(extensionPage, { type: 'upsert', itemJson: JSON.stringify({
      id: '', title: protectedEntry.title, requireReprompt: true, data: {
        kind: 'login', username: protectedEntry.username, password: protectedEntry.password,
        uris: [{ uri: origin + '/protected', matchRule: 'exact' }],
      },
    }) });
    await lockAndVisit('/protected');
    const protectedMenu = await open();
    await selectAccount(protectedMenu, protectedEntry);
    await enter(pinField(protectedMenu), pin);
    await expect(protectedMenu.getByRole('heading', { name: '再次验证', exact: true })).toBeVisible();
    await expect(pinField(protectedMenu)).toBeFocused();
    assert.equal((await status()).unlocked, true);
    await blankForm();
    await enter(pinField(protectedMenu), pin);
    await expect(account).toHaveValue(protectedEntry.username);
    await expect(field).toHaveValue(protectedEntry.password);
    await expect.poll(hasMenu).toBe(false);
    await expect(page.locator('body')).toHaveAttribute('data-password-writes', '1');
    result.protectedEntryReprompt = true;

    await lockAndVisit('/manual-popup');
    const beforePopup = await open();
    await selectAccount(beforePopup);
    await pinField(beforePopup).press('Escape');
    await expect.poll(hasMenu).toBe(false);
    let popup;
    const toolbar = await target(page.url(), 'tab');
    assert(toolbar, 'The fixture should be an active browser tab');
    assert.equal(await page.evaluate(() => document.visibilityState), 'visible');
    let popupTriggerDeadline = 0;
    let popupState, presses = 0;
    try {
      await expect.poll(async () => {
        popup = await target(popupUrl);
        if (!popup && Date.now() >= popupTriggerDeadline) {
          await cdp.send('Extensions.triggerAction', { id: extensionId, targetId: toolbar.targetId });
          popupTriggerDeadline = Date.now() + 1500;
          presses++;
        }
        if (!popup) return '';
        try {
          popupState = await evaluate(popup, () => ({
            heading: document.querySelector('h1')?.textContent,
            pinFocused: document.activeElement?.labels?.[0]?.textContent === '本机 PIN',
          }));
          return popupState.pinFocused ? popupState.heading : '';
        } catch (error) {
          if (/Target.*(?:closed|not found)|No target with given id/.test(String(error))) return '';
          throw error;
        }
      }, { timeout: 12000, message: 'The native Vault toolbar popup supports manual PIN unlock' }).toBe('解锁密码库');
      await secret(popup, pin);
      await click(popup, '解锁');
      await expect.poll(async () => (await status()).unlocked).toBe(true);
      await blankForm();
    } catch (error) {
      console.error(JSON.stringify({
        browser: browserName, toolbarPresses: presses, popupState, popupOpen: !!await target(popupUrl),
        inlineMenuOpen: hasMenu(),
        unlockSucceeded: (await status()).unlocked,
      }));
      throw error;
    }
    result.nativeToolbarManualPinUnlock = true;
    await native(popup).detach();
    attachments.delete(popup.targetId);
    if (await target(popupUrl)) await cdp.send('Target.closeTarget', { targetId: popup.targetId }).catch(() => undefined);

    await Promise.all([...attachments.values()].map(native => native.detach()));
    attachments.clear();
    await cdp.detach();
    cdp = undefined;
    await context.close();
    context = await launch();
    const nextWorker = context.serviceWorkers()[0] || await context.waitForEvent('serviceworker', { timeout: 20000 });
    await waitForBuiltInFilters(context, browserName);
    const reopened = await context.newPage();
    await reopened.goto(new URL('/sidepanel.html', nextWorker.url()).href);
    const reopenedStatus = await request(reopened, { type: 'status' });
    assert.equal(reopenedStatus.autoLockMinutes, null);
    assert.equal(reopenedStatus.unlocked, false);
    result.browserExitLocks = true;
    console.log(JSON.stringify(result));
    return result;
  } finally {
    await Promise.all([...attachments.values()].map(native => native.detach()));
    await cdp?.detach().catch(() => undefined);
    await context?.close();
    assert(path.dirname(profile) === temp && path.basename(profile).startsWith('vault-locked-fill-'));
    await fs.rm(profile, { recursive: true, maxRetries: 3, retryDelay: 200 });
  }
}

(async () => {
  const names = process.argv.slice(2);
  for (const name of names) assert(Object.hasOwn(executables, name), `Unknown browser ${name}`);
  const buildSha256 = await extensionBuildHash(extension);
  const results = [];
  for (const name of names.length ? names : ['edge', 'helium']) results.push(await testBrowser(name, buildSha256));
  assert.equal(await extensionBuildHash(extension), buildSha256, 'The extension changed during locked-fill verification');
  const output = path.resolve(root, process.env.VAULT_TEST_OUTPUT || 'test-results');
  await fs.mkdir(output, { recursive: true });
  await fs.writeFile(path.join(output, 'locked-fill.json'), JSON.stringify(results, null, 2) + '\n');
})().catch(error => { console.error(error); process.exitCode = 1; });
