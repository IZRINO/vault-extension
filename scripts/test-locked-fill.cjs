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
const title = 'Locked Fill Fixture';
const password = 'Locked-Fill-Synthetic#4072';
const form = `<!doctype html><meta charset="utf-8"><title>Vault locked fill fixture</title>
  <style>body{font:16px system-ui;margin:28px}label{display:block;margin-bottom:14px}input{display:block;font:inherit;padding:8px;width:240px}</style>
  <form><label>用户名<input autocomplete="username" name="username"></label>
    <label>密码<input autocomplete="current-password" name="password" type="password"></label></form>`;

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
    await request(extensionPage, { type: 'create-pin', pin, proof: { method: 'master', secret: master } });
    await request(extensionPage, { type: 'upsert', itemJson: JSON.stringify({
      id: '', title, data: { kind: 'login', username: 'synthetic-user', password, uris: [{ uri: origin, matchRule: 'host' }] },
      note: '', customFields: [], tags: [], pinned: false, requireReprompt: false, trashed: false,
    }) });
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
    const text = (view, selector) => evaluate(view, selector => document.querySelector(selector)?.textContent ?? '', selector);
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
    await page.goto(origin + '/form', { waitUntil: 'domcontentloaded' });
    assert(await page.evaluate(() => window.isSecureContext));
    const field = page.getByLabel('密码');
    const trigger = async (onGesture = clickIcon => clickIcon()) => {
      await page.bringToFront();
      await field.click();
      const icon = page.locator('[data-vault-ui]');
      await expect(icon).toHaveCount(1);
      const box = await icon.boundingBox();
      assert(box, 'The original document must have a visible Vault button');
      await onGesture(() => page.mouse.click(box.x + box.width / 2, box.y + box.height / 2));
      await expect(page.locator('[data-vault-unlock]')).toHaveCount(1);
    };
    const clickPageButton = async label => {
      const session = await context.newCDPSession(page);
      try {
        // The page can see the notice host but the extension owns its closed shadow root.
        const { nodes } = await session.send('Accessibility.getFullAXTree');
        const buttons = nodes.filter(node => !node.ignored && node.role?.value === 'button' && node.name?.value === label);
        assert.equal(buttons.length, 1, `Expected a single webpage button named ${label}`);
        const { model: { border } } = await session.send('DOM.getBoxModel', { backendNodeId: buttons[0].backendDOMNodeId });
        await page.mouse.click((border[0] + border[4]) / 2, (border[1] + border[5]) / 2);
      } finally { await session.detach(); }
    };
    const unlock = async (view, mode, value) => {
      if (mode === 'pin') {
        await click(view, '使用 PIN');
        await expect.poll(() => evaluate(view, () => document.querySelector('form input[type=password]')?.inputMode)).toBe('numeric');
      }
      await secret(view, value);
      await click(view, '解锁');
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
    await request(extensionPage, { type: 'lock' });
    assert.equal((await request(extensionPage, { type: 'status' })).unlocked, false);
    await trigger();
    let panel;
    await expect.poll(async () => {
      const contexts = await nativePanel();
      assert(contexts.length <= 1);
      panel = contexts.length ? await target(panelUrl) : undefined;
      return !!panel;
    }, { message: 'The original webpage gesture opens a native side panel' }).toBe(true);
    const panelWindow = await evaluate(panel, async () => (await chrome.windows.getCurrent()).id);
    assert.equal(panelWindow, await extensionPage.evaluate(async () => (await chrome.windows.getCurrent()).id));
    await expect.poll(() => text(panel, '.door-panel [role=status]'), {
      message: 'The original side panel shows the pending autofill prompt',
    }).toContain('解锁后继续在原网页填充');
    await expect(field).toHaveValue('');
    await unlock(panel, 'master', master);
    await expect(field).toHaveValue(password);
    await expect(page.getByLabel('用户名')).toHaveValue('synthetic-user');
    await expect(page.locator('[data-vault-unlock]')).toHaveCount(0);
    result.nativePanelMasterAndSingleResume = true;

    await request(extensionPage, { type: 'lock' });
    await page.reload({ waitUntil: 'domcontentloaded' });
    await trigger();
    await expect.poll(() => text(panel, '.door-panel [role=status]')).toContain('解锁后继续在原网页填充');
    await click(panel, '取消续填');
    await expect(page.locator('[data-vault-unlock]')).toHaveCount(0);
    await unlock(panel, 'master', master);
    await expect.poll(async () => (await request(extensionPage, { type: 'status' })).unlocked).toBe(true);
    await expect(field).toHaveValue('');
    result.cancel = true;

    const closeSidePanel = async () => {
      await attachments.get(panel.targetId)?.detach();
      attachments.delete(panel.targetId);
      assert.equal(await extensionPage.evaluate(async () => {
        const [panel] = await chrome.runtime.getContexts({ contextTypes: ['SIDE_PANEL'] });
        if (!panel) return true;
        if (!chrome.sidePanel.close) return false;
        await chrome.sidePanel.close({ windowId: (await chrome.windows.getCurrent()).id });
        return true;
      }), true, 'The test browser must support closing its native side panel');
      await expect.poll(async () => (await nativePanel()).length).toBe(0);
      await expect.poll(() => target(panelUrl)).toBeUndefined();
    };
    await closeSidePanel();
    await request(extensionPage, { type: 'lock' });
    await page.reload({ waitUntil: 'domcontentloaded' });
    await page.evaluate(() => {
      document.body.dataset.passwordInputCount = '0';
      document.querySelector('input[type=password]').addEventListener('input', () => {
        document.body.dataset.passwordInputCount = String(Number(document.body.dataset.passwordInputCount) + 1);
      });
    });
    // Stop the locked worker after the webpage button is ready and before clicking it.
    await trigger(afterStoppingWorker);
    const findPanel = async () => (await nativePanel()).length ? await target(panelUrl) : undefined;
    let coldGesture = 'first-page-click';
    try {
      await expect.poll(async () => !!(panel = await findPanel()), { timeout: 2000 }).toBe(true);
    } catch (error) {
      // The browser may require a fresh gesture after the worker has confirmed the vault is locked.
      if (panel) throw error;
      await clickPageButton('在侧栏解锁');
      coldGesture = 'second-page-click';
      await expect.poll(async () => !!(panel = await findPanel())).toBe(true);
    }
    assert.equal(await evaluate(panel, async () => (await chrome.windows.getCurrent()).id), panelWindow);
    await expect.poll(() => text(panel, '.door-panel [role=status]')).toContain('解锁后继续在原网页填充');
    await expect(field).toHaveValue('');
    await unlock(panel, 'master', master);
    await expect(field).toHaveValue(password);
    await expect(page.getByLabel('用户名')).toHaveValue('synthetic-user');
    await expect(page.locator('[data-vault-unlock]')).toHaveCount(0);
    await expect(page.locator('body')).toHaveAttribute('data-password-input-count', '1');
    result.coldLockedSidePanel = { workerStoppedBeforeClick: true, gesture: coldGesture, originalWindow: true, fillCount: 1 };

    await closeSidePanel();
    // Temporarily disable the browser-side API in this isolated profile to exercise the user fallback.
    await extensionPage.evaluate(() => chrome.sidePanel.setOptions({ enabled: false }));
    await request(extensionPage, { type: 'lock' });
    await page.reload({ waitUntil: 'domcontentloaded' });
    await trigger();
    await expect.poll(async () => (await nativePanel()).length).toBe(0);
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
            prompt: document.querySelector('.door-panel [role=status]')?.textContent,
            visible: document.visibilityState,
          }));
          return popupState.prompt ?? '';
        } catch (error) {
          if (/Target.*(?:closed|not found)|No target with given id/.test(String(error))) return '';
          throw error;
        }
      }, { timeout: 12000, message: 'The native Vault toolbar popup owns the original continuation' }).toContain('解锁后继续在原网页填充');
      await unlock(popup, 'pin', pin);
      await expect(field).toHaveValue(password);
    } catch (error) {
      console.error(JSON.stringify({
        browser: browserName, toolbarPresses: presses, popupState, popupOpen: !!await target(popupUrl),
        pendingPageNotice: await page.locator('[data-vault-unlock]').count(),
        unlockSucceeded: (await request(extensionPage, { type: 'status' })).unlocked,
      }));
      throw error;
    }
    result.nativeToolbarPinFallback = true;
    await native(popup).detach();
    attachments.delete(popup.targetId);
    if (await target(popupUrl)) await cdp.send('Target.closeTarget', { targetId: popup.targetId }).catch(() => undefined);
    await extensionPage.evaluate(() => chrome.sidePanel.setOptions({ enabled: true }));

    await request(extensionPage, { type: 'lock' });
    await page.reload({ waitUntil: 'domcontentloaded' });
    await trigger();
    await expect.poll(async () => {
      panel = (await nativePanel()).length ? await target(panelUrl) : undefined;
      return !!panel;
    }).toBe(true);
    await expect.poll(() => text(panel, '.door-panel [role=status]')).toContain('解锁后继续在原网页填充');
    await page.evaluate(() => {
      const original = document.querySelector('input[type=password]');
      original.after(original.cloneNode(true));
    });
    await unlock(panel, 'master', master);
    await expect(page.locator('[data-vault-unlock]')).toHaveCount(0);
    assert.deepEqual(await page.locator('input[type=password]').evaluateAll(inputs => inputs.map(input => input.value)), ['', '']);
    result.ambiguousFormNeverFilled = true;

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
    const status = await request(reopened, { type: 'status' });
    assert.equal(status.autoLockMinutes, null);
    assert.equal(status.unlocked, false);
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
