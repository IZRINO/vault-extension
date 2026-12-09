const { chromium, expect } = require('@playwright/test');
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const { promisify } = require('node:util');
const { execFile } = require('node:child_process');
const { evaluateNativePopup, extensionBuildHash, waitForBuiltInFilters, waitForSetupTab } = require('./browser-fixtures.cjs');

const root = path.resolve(__dirname, '..');
const extension = path.resolve(root, process.env.VAULT_EXTENSION_PATH || 'apps/extension/.output/chrome-mv3');
const output = path.resolve(root, process.env.VAULT_TEST_OUTPUT || 'test-results');
const browsers = {
  edge: 'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe',
  helium: 'C:/Program Files/imput/Helium/Application/chrome.exe',
};
const master = 'Synthetic-Marking-Master#217';
const pin = '640215';
const username = 'fixture-operator';
const password = 'Synthetic-Website-Password#880';
const markHost = '[data-vault-mark-picker]';
const fillHost = '[data-vault-ui]';
const nativeMenu = process.env.VAULT_NATIVE_MENU === '1';
const label = '标记登录框';
const nativeMarkLabel = '标记此登录框';
const nativeField = 'Vault 标记测试输入框';
const embeddedField = 'Vault 内嵌标记测试输入框';
const embeddedNotice = '内嵌页面暂不支持标记登录框。请打开 Vault，在「当前网站」查看「填充诊断」。';
const stagedAuthorizationMs = 5000;

async function fixture(embeddedOrigin) {
  const server = http.createServer((request, response) => {
    const { pathname, searchParams } = new URL(request.url, 'http://localhost');
    const scenario = searchParams.get('scenario');
    const pass = `<input id="new-pin" name="new-pin" type="password" autocomplete="new-password"${scenario === 'hidden' ? ' hidden' : ''}>`;
    response.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
    if (pathname === '/embedded-mark' && embeddedOrigin) {
      response.end(`<!doctype html><html lang="zh-CN"><meta charset="utf-8"><title>内嵌登录框标记测试</title>
        <style>body{margin:24px;font:16px system-ui}iframe{display:block;width:min(100%,540px);height:410px;margin-top:12px}</style>
        <label>顶层对照编号<input id="outer-badge" autocomplete="off"></label>
        <iframe title="内嵌登录夹具" src="${embeddedOrigin}/embedded-input"></iframe></html>`);
      return;
    }
    if (pathname === '/steps') {
      response.end(`<!doctype html><html lang="zh-CN"><meta charset="utf-8"><title>同址分步登录</title>
        <style>body{margin:32px;font:16px system-ui}form{margin:16px 0}input{padding:6px}</style>
        <form id="shared"><label>第一步<input id="step-one" autocomplete="${scenario === 'locked' ? 'username' : 'off'}"></label></form>
        <button id="next" type="button">下一步</button>
        <template id="second"><label>第二步<input id="step-two" type="password" autocomplete="new-password"></label></template>
        <form id="other"><label>另一张表单<input id="other-badge" autocomplete="off"></label></form>
        <script>
          const scenario = new URL(location.href).searchParams.get('scenario');
          const form = document.querySelector('#shared');
          const next = () => {
            const step = document.querySelector('#second').content.cloneNode(true);
            if (scenario === 'other-form') {
              document.querySelector('#other').append(step);
            } else {
              if (scenario === 'changed-action') form.action = '/changed-submit';
              if (scenario === 'duplicate') step.append(step.firstElementChild.cloneNode(true));
              form.replaceChildren(step);
            }
          };
          document.querySelector('#next').onclick = next;
          if (scenario === 'locked') form.addEventListener('input', event => {
            if (event.target.id === 'step-one' && event.target.value) next();
          });
          document.addEventListener('submit', event => {
            event.preventDefault();
            document.body.dataset.submitCount = (Number(document.body.dataset.submitCount) || 0) + 1;
          });
        </script></html>`);
      return;
    }
    const fieldName = pathname === '/embedded-input' ? embeddedField : nativeField;
    response.end(`<!doctype html><html lang="zh-CN"><meta charset="utf-8"><title>登录框标记测试</title>
      <style>body{margin:32px;max-width:540px;color:#222;background:#fff;font:16px system-ui}
      label{display:grid;gap:3px;margin-block:10px}input{box-sizing:border-box;width:285px;padding:5px 8px;font:inherit}
      input[hidden]{display:none}</style><h1>合成登录表单</h1><form id="gate">
      <label>通行编号<input id="badge" aria-label="${fieldName}" name="badge" autocomplete="off"${scenario === 'hidden-user' ? ' hidden' : ''}></label>
      <label>暂存口令${pass}</label>
      ${scenario === 'duplicate' ? `<label>另一个口令${pass}</label>` : ''}
      <label>当班记录<input id="stamp" name="stamp" maxlength="8" autocomplete="off"></label>
      <hr><label>未标记用户名<input id="spare-user" autocomplete="username"></label>
      <label>未标记密码<input id="spare-pass" type="password" autocomplete="current-password"></label>
      </form></html>`);
  });
  await new Promise((resolve, reject) => server.once('error', reject).listen(0, '127.0.0.1', resolve));
  return { server, origin: `http://127.0.0.1:${server.address().port}` };
}

async function withCurrentSite(context, page, id, action, expand = false) {
  await page.bringToFront();
  const cdp = await context.browser().newBrowserCDPSession();
  let popup, fixtureTab;
  const list = async type => (await cdp.send('Target.getTargets', { filter: [{ type, exclude: false }] })).targetInfos;
  try {
    fixtureTab = (await list('tab')).find(target => target.url === page.url());
    assert(fixtureTab, 'The fixture must be the active toolbar tab');
    const evaluate = (fn, ...args) => popup && evaluateNativePopup(cdp, popup.targetId, `(${fn})(...${JSON.stringify(args)})`);
    const host = new URL(page.url()).host;
    await expect.poll(async () => {
      popup = (await list('page')).find(target => target.url === `chrome-extension://${id}/popup.html`);
      if (!popup) {
        await cdp.send('Extensions.triggerAction', { id, targetId: fixtureTab.targetId });
        return false;
      }
      try {
        return await evaluate(host => [...document.querySelectorAll('main h2')].some(node =>
          node.textContent === '当前网站' && node.parentElement.textContent.includes(host)), host);
      } catch (error) {
        if (/No target with given id found|Session with given id not found|Target closed/.test(String(error))) return false;
        throw error;
      }
    }, { timeout: 8000, message: 'The real toolbar Popup shows the current-site header' }).toBe(true);
    if (expand) await expect.poll(() => evaluate(() => {
      const settings = [...document.querySelectorAll('summary')].find(node => node.textContent === '网站设置');
      if (!settings) return false;
      if (!settings.parentElement.open) settings.click();
      return true;
    })).toBe(true);
    await action(evaluate);
  } finally {
    if (popup) await cdp.send('Target.closeTarget', { targetId: popup.targetId }).catch(() => undefined);
    await cdp.detach();
  }
}

async function openNativeMenu(context, worker, page, profile, documentTarget = page, fieldName = nativeField) {
  await page.bringToFront();
  await documentTarget.locator('#badge').click();
  await documentTarget.evaluate(() => {
    document.addEventListener('contextmenu', event => {
      document.documentElement.dataset.fixtureContextMenu = `${event.isTrusted}:${event.target.id}`;
    }, { once: true });
  });
  await worker.evaluate(({ tabUrl, fieldUrl }) => {
    const events = [];
    const listen = (info, tab) => {
      if (info.menuItemId !== 'vault-mark') return;
      events.push({
        menuItemId: info.menuItemId, frameId: info.frameId ?? 0, editable: info.editable,
        activeTab: tab?.active, tabMatches: tab?.url === tabUrl, pageMatches: info.pageUrl === tabUrl,
        frameMatches: info.frameUrl == null ? undefined : info.frameUrl === fieldUrl,
      });
    };
    globalThis.vaultFixtureNativeMark = { events, listen };
    chrome.contextMenus.onClicked.addListener(listen);
  }, { tabUrl: page.url(), fieldUrl: documentTarget.url() });
  const cdp = await context.browser().newBrowserCDPSession();
  try {
    const { processInfo } = await cdp.send('SystemInfo.getProcessInfo');
    const pid = processInfo.find(process => process.type === 'browser')?.id;
    assert(Number.isInteger(pid), 'The native menu must be restricted to the fixture browser');
    const options = ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', path.join(__dirname, 'test-native-mark-menu.ps1'),
      '-BrowserPid', String(pid), '-FieldName', fieldName,
      '-ExtensionName', 'Vault · 本地密码库', '-ItemName', nativeMarkLabel, '-Profile', profile];
    let stdout;
    try {
      ({ stdout } = await promisify(execFile)('powershell.exe', options, { windowsHide: true, encoding: 'utf8', timeout: 12000 }));
    } catch (error) {
      const observed = await documentTarget.evaluate(() => document.documentElement.dataset.fixtureContextMenu).catch(() => undefined);
      throw new Error(`Native menu failed (page right-click: ${observed ?? 'not observed'}):\n${error.stderr || error.message}`);
    }
    const result = JSON.parse(stdout);
    assert.equal(result.item, nativeMarkLabel);
    assert.equal(await documentTarget.evaluate(() => document.documentElement.dataset.fixtureContextMenu), 'true:badge');
    const observed = () => worker.evaluate(() => globalThis.vaultFixtureNativeMark?.events ?? []);
    await expect.poll(observed, { message: `Browser received the native menu action (${result.activation})` }).toHaveLength(1);
    const [event] = await observed();
    console.log(`native marking action (${result.activation}): ${JSON.stringify(event)}`);
    assert(documentTarget === page ? event.frameId === 0 : event.frameId > 0);
    assert.equal(event.editable && event.activeTab && event.tabMatches && event.pageMatches, true);
    assert.notEqual(event.frameMatches, false);
  } finally {
    await cdp.detach();
    await worker.evaluate(() => {
      const observer = globalThis.vaultFixtureNativeMark;
      if (observer) chrome.contextMenus.onClicked.removeListener(observer.listen);
      delete globalThis.vaultFixtureNativeMark;
    }).catch(() => undefined);
  }
}

async function checkEmbeddedNativeMenu(context, worker, page, cdp, vault, profile, primary, secondary) {
  const childUrl = `${secondary.origin}/embedded-input`;
  await page.goto(`${primary.origin}/embedded-mark`);
  await expect.poll(() => Boolean(page.frame({ url: childUrl }))).toBe(true);
  const child = page.frame({ url: childUrl });
  const hasStoredMark = () => vault.evaluate(async () => {
    const legacy = await chrome.storage.local.get('loginMarksSealed');
    if (Object.hasOwn(legacy, 'loginMarksSealed')) return true;
    return await new Promise((resolve, reject) => {
      const opening = indexedDB.open('vault-extension');
      opening.onerror = () => reject(opening.error);
      opening.onsuccess = () => {
        const db = opening.result;
        const transaction = db.transaction('vault', 'readonly');
        const active = transaction.objectStore('vault').get('active');
        active.onsuccess = () => resolve(!!active.result?.loginMarkChoices);
        active.onerror = () => reject(active.error);
        transaction.oncomplete = () => db.close();
      };
    });
  });
  assert.equal(await hasStoredMark(), false);
  for (const target of [page, child]) {
    await target.evaluate(() => {
      const root = document.documentElement;
      const noteWrite = () => { root.dataset.fixtureWrite = 'true'; };
      for (const type of ['input', 'change', 'submit']) document.addEventListener(type, noteWrite, true);
      new MutationObserver(records => {
        for (const { addedNodes } of records) {
          if ([...addedNodes].some(node => node instanceof Element && node.hasAttribute('data-vault-mark-picker'))) {
            root.dataset.fixturePicker = 'true';
          }
        }
      }).observe(root, { childList: true });
    });
  }
  await openNativeMenu(context, worker, page, profile, child, embeddedField);
  // The actual notice lives in a closed shadow root. Read the browser's AX tree for the clicked document.
  const { frameTree } = await cdp.send('Page.getFrameTree');
  const local = frameTree.childFrames?.find(({ frame }) => frame.url === childUrl);
  const childSession = local ? undefined : await context.newCDPSession(child);
  try {
    await expect.poll(async () => {
      const { nodes } = await (childSession ?? cdp).send('Accessibility.getFullAXTree', local ? { frameId: local.frame.id } : {});
      return nodes.some(node => !node.ignored && node.name?.value === embeddedNotice);
    }, { timeout: 4000, message: 'The native child-frame menu shows the Chinese diagnostic guidance' }).toBe(true);
  } finally { await childSession?.detach(); }
  for (const target of [page, child]) {
    await expect(target.locator(markHost)).toHaveCount(0);
    const observed = await target.evaluate(() => {
      const { fixtureWrite, fixturePicker } = document.documentElement.dataset;
      return {
        write: !!fixtureWrite,
        picker: !!fixturePicker,
        populated: [...document.querySelectorAll('input')].some(input => input.value !== ''),
      };
    });
    assert.deepEqual(observed, { write: false, picker: false, populated: false });
  }
  assert.equal(await hasStoredMark(), false);
}

async function checkSidePanel(context, page, vault, worker, id) {
  const panelUrl = `chrome-extension://${id}/sidepanel.html`;
  // The tracked extension tab supplies the trusted user gesture that opens the native panel.
  await vault.bringToFront();
  await vault.reload();
  await vault.getByRole('button', { name: '打开浏览器侧栏', exact: true }).click();
  await expect.poll(() => worker.evaluate(url => chrome.runtime.getContexts({ contextTypes: ['SIDE_PANEL'], documentUrls: [url] }), panelUrl))
    .toHaveLength(1);
  await page.bringToFront();
  const cdp = await context.browser().newBrowserCDPSession();
  try {
    let target;
    await expect.poll(async () => {
      const { targetInfos } = await cdp.send('Target.getTargets', { filter: [{ type: 'page' }] });
      target = targetInfos.find(target => target.url === panelUrl);
      return !!target;
    }).toBe(true);
    const evaluate = (fn, ...args) => evaluateNativePopup(cdp, target.targetId, `(${fn})(...${JSON.stringify(args)})`);
    await expect.poll(() => evaluate(label => {
      const button = [...document.querySelectorAll('main button')].find(button => button.textContent === label);
      return !!button && button.getBoundingClientRect().width > 0 && !button.closest('details');
    }, label), { timeout: 8000 }).toBe(true);
    await popupButton(evaluate, label, true);
    await expect(page.locator(markHost)).toBeVisible();
  } finally { await cdp.detach(); }
}

function popupButton(evaluate, text, activate = false) {
  return expect.poll(() => evaluate((text, activate) => {
    const button = [...document.querySelectorAll('main button')].find(node =>
      node.textContent === text && node.getClientRects().length > 0);
    if (!button || button.disabled) return false;
    if (activate) button.click();
    return true;
  }, text, activate), { timeout: 8000 }).toBe(true);
}

async function pickerButton(page, cdp, label, click = true) {
  await expect(page.locator(markHost)).toBeVisible();
  const get = async () => {
    const { nodes } = await cdp.send('Accessibility.getFullAXTree');
    return nodes.find(node => !node.ignored && node.role?.value === 'button' && node.name?.value === label);
  };
  await expect.poll(async () => Boolean(await get()), { timeout: 5000, message: `Picker control: ${label}` }).toBe(true);
  const node = await get();
  if (click) {
    assert(!node.properties?.some(prop => prop.name === 'disabled' && prop.value.value));
    const { quads } = await cdp.send('DOM.getContentQuads', { backendNodeId: node.backendDOMNodeId });
    assert(quads[0], 'The actual picker button must be visible in the viewport');
    const [x1, y1, , , x3, y3] = quads[0];
    await page.mouse.click((x1 + x3) / 2, (y1 + y3) / 2);
  }
}

async function openMenu(page, field) {
  const target = page.locator(field);
  await target.click();
  await expect.poll(() => page.frames().filter(frame => frame.url().endsWith('/inline-menu.html')).length).toBe(1);
  const menu = page.frames().find(frame => frame.url().endsWith('/inline-menu.html'));
  await expect(menu.getByRole('button', { name: /Fixture primary/ })).toBeVisible();
  await expect(target).toBeFocused();
  await expect(menu.getByRole('checkbox')).toHaveCount(0);
  return menu;
}

async function noMenu(page, field) {
  const offer = page.waitForEvent('framenavigated', {
    predicate: frame => frame.url().endsWith('/inline-menu.html'), timeout: 900,
  }).then(() => true, error => { if (error.name !== 'TimeoutError') throw error; return false; });
  await page.locator(field).first().click();
  await expect(page.locator(fillHost)).toHaveCount(0);
  await page.keyboard.press('Alt+Shift+L');
  assert.equal(await offer, false, 'An unmarked or unavailable login target must not open the fill menu');
  for (const actual of await page.locator('form input').evaluateAll(fields => fields.map(field => field.value))) assert.equal(actual, '');
}

async function run(name, primary, secondary, buildHash) {
  assert(Object.hasOwn(browsers, name), `Unsupported test browser: ${name}`);
  const profile = await fs.mkdtemp(path.join(os.tmpdir(), 'vault-login-marks-'));
  let context, page;
  const errors = [], stage = value => console.log(`${name}: ${value}`);
  try {
    const executablePath = process.env.VAULT_BROWSER_PATH || browsers[name];
    await fs.access(executablePath);
    const headless = !nativeMenu && (process.env.VAULT_HEADED == null ? name !== 'helium' : process.env.VAULT_HEADED !== '1');
    context = await chromium.launchPersistentContext(profile, {
      executablePath, headless,
      args: [`--disable-extensions-except=${extension}`, `--load-extension=${extension}`, '--enable-unsafe-extension-debugging',
        '--no-proxy-server', ...(nativeMenu ? ['--force-renderer-accessibility'] : [])],
      viewport: nativeMenu ? null : { width: 850, height: 720 },
    });
    context.on('weberror', error => errors.push(error.error().message));
    context.on('console', message => { if (message.type() === 'error') errors.push(message.text()); });
    context.on('requestfailed', request => {
      const error = request.failure()?.errorText;
      if (error !== 'net::ERR_ABORTED') errors.push(`${request.url()}: ${error}`);
    });
    const worker = context.serviceWorkers()[0] || await context.waitForEvent('serviceworker', { timeout: 15000 });
    await waitForBuiltInFilters(context, name);
    await (await waitForSetupTab(context, worker.url())).close();
    const id = new URL(worker.url()).host;
    const vault = await context.newPage();
    await vault.goto(`chrome-extension://${id}/popup.html?view=fixture`);
    const send = message => vault.evaluate(async message => {
      const reply = await chrome.runtime.sendMessage({ target: 'vault', ...message });
      if (!reply.ok) throw new Error(reply.error);
      return reply.value;
    }, message);
    await send({ type: 'create', masterPassword: master });
    await send({ type: 'create-pin', pin, proof: { method: 'master', secret: master } });
    await send({ type: 'set-autofill-copy-otp', enabled: false });
    for (const [title, guarded] of [['Fixture primary', false], ['Fixture protected', true]]) {
      await send({ type: 'upsert', itemJson: JSON.stringify({ title, requireReprompt: guarded, data: {
        kind: 'login', username, password, uris: [{ uri: primary.origin }], totpUri: 'JBSWY3DPEHPK3PXP',
      } }) });
    }
    page = await context.newPage();
    await page.goto(`${primary.origin}/gate`);
    const cdp = await context.newCDPSession(page);
    const clickPicker = (label, click) => pickerButton(page, cdp, label, click);
    const popup = (fn, expand) => withCurrentSite(context, page, id, fn, expand);
    const openPicker = async (label = '标记登录框') => {
      await popup(async evaluate => {
        await popupButton(evaluate, label, true);
        await expect(page.locator(markHost)).toBeVisible();
      }, label !== '标记登录框');
      assert(await page.locator(markHost).evaluate(node => node.shadowRoot === null));
      await page.bringToFront();
    };
    if (nativeMenu) {
      stage('native context menu');
      await openNativeMenu(context, worker, page, profile);
      await expect(page.locator(markHost)).toBeVisible();
      await expect(page.locator('#badge')).toHaveValue('');
      await expect(page.locator('#new-pin')).toHaveValue('');
      await clickPicker('取消');
      await expect(page.locator(markHost)).toHaveCount(0);
      stage('native context menu in an embedded frame');
      await checkEmbeddedNativeMenu(context, worker, page, cdp, vault, profile, primary, secondary);
      await page.goto(`${primary.origin}/gate`);
    }
    stage('cancel');
    await noMenu(page, '#new-pin');
    await openPicker();
    await page.locator('#badge').click();
    await clickPicker('用户名 · 已选', false);
    await clickPicker('取消');
    await expect(page.locator(markHost)).toHaveCount(0);
    await page.reload();
    await noMenu(page, '#badge');

    stage('save all three roles');
    await openPicker();
    await page.locator('#badge').click();
    await clickPicker('密码');
    await page.locator('#new-pin').click();
    await clickPicker('两步验证码');
    await page.locator('#stamp').click();
    await clickPicker('两步验证码 · 已选', false);
    await page.screenshot({ path: path.join(output, `login-marks-${name}-picker.png`) });
    await clickPicker('保存标记');
    await expect(page.locator(markHost)).toHaveCount(0);

    stage('reload, explicit fill and verification');
    await send({ type: 'lock' });
    await send({ type: 'unlock', password: master });
    await page.reload();
    await popup(evaluate => popupButton(evaluate, '重新标记登录框'), true);
    await page.bringToFront();
    for (const field of ['#badge', '#new-pin', '#stamp']) await expect(page.locator(field)).toHaveValue('');
    const menu = await openMenu(page, '#new-pin');
    await menu.getByRole('button', { name: /Fixture protected/ }).click();
    await expect(menu.getByLabel('本机 PIN', { exact: true })).toBeFocused();
    await expect(page.locator('#new-pin')).toHaveValue('');
    await menu.getByLabel('本机 PIN', { exact: true }).fill(pin);
    await menu.getByLabel('本机 PIN', { exact: true }).press('Enter');
    await expect(page.locator('#badge')).toHaveValue(username);
    await expect(page.locator('#new-pin')).toHaveValue(password);
    await expect.poll(() => menu.isDetached()).toBe(true);
    for (const field of ['#stamp', '#spare-pass', '#spare-user']) await expect(page.locator(field)).toHaveValue('');

    const otp = await openMenu(page, '#stamp');
    await otp.getByRole('button', { name: /Fixture primary/ }).click();
    await expect(page.locator('#stamp')).toHaveValue(/^\d{6}$/);

    stage('ambiguous/hidden and site scope');
    for (const scenario of ['duplicate', 'hidden']) {
      await page.goto(`${primary.origin}/gate?scenario=${scenario}`);
      // The valid username should offer filling on its first focus, even while settings load.
      const present = await openMenu(page, '#badge');
      await present.getByRole('button', { name: '关闭填充菜单', exact: true }).click();
      if (scenario === 'duplicate') await noMenu(page, '#new-pin');
      await noMenu(page, '#spare-pass');
    }
    await page.goto(`${primary.origin}/gate?scenario=hidden-user`);
    const partial = await openMenu(page, '#new-pin');
    await partial.getByRole('button', { name: /Fixture primary/ }).click();
    await expect(page.locator('#new-pin')).toHaveValue(password);
    for (const selector of ['#badge', '#spare-user', '#spare-pass']) await expect(page.locator(selector)).toHaveValue('');
    await expect.poll(async () => (await cdp.send('Accessibility.getFullAXTree')).nodes.some(
      node => !node.ignored && node.name?.value?.includes('已跳过这些框。请重新标记。'))).toBe(true);
    for (const url of [`${primary.origin}/other-gate`, `${secondary.origin}/gate`]) {
      await page.goto(url);
      await popup(async evaluate => {
        await popupButton(evaluate, '标记登录框');
        if (url.startsWith(secondary.origin)) await expect.poll(() => evaluate(() =>
          [...document.querySelectorAll('main button.btn-primary')].some(button => button.textContent === '标记登录框') &&
          document.querySelector('main').textContent.includes('识别不到登录框？在网页上点选输入框。'))).toBe(true);
      });
      await page.bringToFront();
      await noMenu(page, '#new-pin');
    }
    stage('two forms and two login steps at the same URL');
    await page.goto(`${primary.origin}/steps`);
    const fillPrimary = async field => {
      const menu = await openMenu(page, field);
      await menu.getByRole('button', { name: /Fixture primary/ }).click();
      return menu;
    };
    const filledFirstStep = async () => {
      await fillPrimary('#step-one');
      await expect(page.locator('#step-one')).toHaveValue(username);
      await expect(page.locator(fillHost)).toHaveCount(0);
    };
    const noSubmittedForm = () => expect(page.locator('body')).not.toHaveAttribute('data-submit-count', /.*/);
    const saveField = async (field, role) => {
      await openPicker();
      if (role !== '用户名') await clickPicker(role);
      await page.locator(field).click();
      await clickPicker(`${role} · 已选`, false);
      await clickPicker('保存标记');
      await expect(page.locator(markHost)).toHaveCount(0);
    };
    await saveField('#step-one', '用户名');
    await saveField('#other-badge', '用户名');
    stage('marked username alone does not authorize an unmarked password');
    await page.reload();
    await filledFirstStep();
    await page.locator('#next').click();
    await noMenu(page, '#step-two');
    await noSubmittedForm();
    await saveField('#step-two', '密码');

    stage('marked password continues in the original form in the same authorization');
    await page.reload();
    await filledFirstStep();
    await expect(page.locator('#step-two')).toHaveCount(0);
    await expect(page.locator('#other-badge')).toHaveValue('');
    await page.locator('#next').click();
    await expect(page.locator('#step-two')).toHaveValue(password);
    await expect(page.locator('#step-one')).toHaveCount(0);
    await expect(page.locator(fillHost)).toHaveCount(0);
    await noSubmittedForm();
    await expect(page.locator('#other-badge')).toHaveValue('');
    await fillPrimary('#other-badge');
    await expect(page.locator('#other-badge')).toHaveValue(username);

    for (const scenario of ['other-form', 'changed-action', 'duplicate']) {
      stage(`marked password does not continue with ${scenario}`);
      await page.goto(`${primary.origin}/steps?scenario=${scenario}`);
      await filledFirstStep();
      await page.locator('#next').click();
      const second = page.locator('[id="step-two"]');
      await expect(second).toHaveCount(scenario === 'duplicate' ? 2 : 1);
      if (scenario === 'other-form') await new Promise(resolve => setTimeout(resolve, stagedAuthorizationMs));
      else await expect.poll(() => cdp.send('Accessibility.getFullAXTree').then(({ nodes }) =>
        nodes.some(node => node.name?.value === '未能继续填入密码。请在密码框重新选择凭证。'))).toBe(true);
      assert((await second.evaluateAll(fields => fields.map(field => field.value))).every(value => value === ''));
      await noSubmittedForm();
    }

    stage('locked username gesture continues with its authenticated mark after inline PIN');
    await send({ type: 'lock' });
    await page.goto(`${primary.origin}/steps?scenario=locked`);
    const lockedMenu = await fillPrimary('#step-one');
    const pinInput = lockedMenu.getByLabel('本机 PIN', { exact: true });
    await expect(pinInput).toBeFocused();
    await expect(page.locator('#step-one')).toHaveValue('');
    await expect(page.locator('#step-two')).toHaveCount(0);
    await pinInput.fill(pin);
    await pinInput.press('Enter');
    await expect(page.locator('#step-two')).toHaveValue(password);
    await expect(page.locator(fillHost)).toHaveCount(0);
    await noSubmittedForm();

    stage('mark changes and deletion revoke waiting auth and staged continuation');
    const currentPage = async () => {
      await page.bringToFront();
      return vault.evaluate(async url => {
        const [active] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
        if (active?.url !== url || active.id == null) throw new Error('The fixture tab is not active');
        return { tabId: active.id, windowId: active.windowId, url };
      }, page.url());
    };
    const marksOnPage = async () => vault.evaluate(async page => {
      const reply = await chrome.runtime.sendMessage({ target: 'vault-autofill', type: 'mark-manage', page });
      if (!reply?.ok) throw new Error(reply?.error ?? 'mark-manage failed');
      return reply.value.marks;
    }, await currentPage());
    const keyOf = mark => `${mark.id}:${mark.revision}:${mark.contentId ?? ''}:${mark.pending ? 'pending' : mark.enabled ? 'enabled' : 'disabled'}`;
    const enableMark = async (mark, enabled) => vault.evaluate(async ({ page, key, enabled }) => {
      const reply = await chrome.runtime.sendMessage({ target: 'vault-autofill', type: 'mark-enable', page, key, enabled });
      if (!reply?.ok) throw new Error(reply?.error ?? 'mark-enable failed');
      return reply.value.marks;
    }, { page: await currentPage(), key: keyOf(mark), enabled });
    const deleteMark = async mark => vault.evaluate(async ({ page, key }) => {
      const reply = await chrome.runtime.sendMessage({ target: 'vault-autofill', type: 'mark-delete', page, key });
      if (!reply?.ok) throw new Error(reply?.error ?? 'mark-delete failed');
      return reply.value.marks;
    }, { page: await currentPage(), key: keyOf(mark) });
    const openProtectedPrompt = async field => {
      const promptMenu = await openMenu(page, field);
      await promptMenu.getByRole('button', { name: /Fixture protected/ }).click();
      await expect(promptMenu.getByLabel('本机 PIN', { exact: true })).toBeFocused();
      return promptMenu;
    };
    const markChangesRevokeWaitingAuth = { added: false, changed: false, deleted: false };

    // 1. Waiting reprompt prompt on /gate revoked by mark change, deletion, and addition.
    await page.goto(`${primary.origin}/gate`);
    const gateMark = (await marksOnPage()).find(entry => entry.fields.password?.id === 'new-pin');
    assert(gateMark);
    const changedPrompt = await openProtectedPrompt('#new-pin');
    const disabledGateMarks = await enableMark(gateMark, false);
    await expect.poll(() => changedPrompt.isDetached()).toBe(true);
    await expect(page.locator('#new-pin')).toHaveValue('');
    await expect(page.locator('#badge')).toHaveValue('');
    const enabledGateMarks = await enableMark(disabledGateMarks.find(entry => entry.id === gateMark.id), true);

    const activeGateMark = enabledGateMarks.find(entry => entry.id === gateMark.id);
    assert(activeGateMark);
    const deletedPrompt = await openProtectedPrompt('#new-pin');
    await deleteMark(activeGateMark);
    await expect.poll(() => deletedPrompt.isDetached()).toBe(true);
    await expect(page.locator('#new-pin')).toHaveValue('');
    await expect(page.locator('#badge')).toHaveValue('');

    // With /gate unmarked, #spare-pass is an ordinary password input; adding a new mark revokes its waiting prompt.
    const addedPrompt = await openProtectedPrompt('#spare-pass');
    await saveField('#new-pin', '密码');
    await expect.poll(() => addedPrompt.isDetached()).toBe(true);
    await expect(page.locator('#spare-pass')).toHaveValue('');
    await expect(page.locator('#new-pin')).toHaveValue('');
    await expect(page.locator('#badge')).toHaveValue('');

    // 2. Five-second staged login continuation on /steps revoked by mark change, add, and deletion.
    const expectStagedRevoked = async () => {
      await page.locator('#next').click();
      await expect(page.locator('#step-two')).toHaveCount(1);
      await new Promise(resolve => setTimeout(resolve, 600));
      await expect(page.locator('#step-two')).toHaveValue('');
      await expect(page.locator(fillHost)).toHaveCount(0);
      await noSubmittedForm();
    };
    await page.goto(`${primary.origin}/steps`);
    const stepTwoMark = (await marksOnPage()).find(entry => entry.fields.password?.id === 'step-two');
    assert(stepTwoMark);
    await filledFirstStep();
    const disabledStepMarks = await enableMark(stepTwoMark, false);
    await expectStagedRevoked();
    markChangesRevokeWaitingAuth.changed = true;
    await enableMark(disabledStepMarks.find(entry => entry.id === stepTwoMark.id), true);

    await page.goto(`${primary.origin}/steps`);
    const otherMark = (await marksOnPage()).find(entry => entry.fields.username?.id === 'other-badge');
    if (otherMark) await deleteMark(otherMark);
    await page.reload();
    await filledFirstStep();
    await saveField('#other-badge', '用户名');
    await expectStagedRevoked();
    markChangesRevokeWaitingAuth.added = true;

    await page.goto(`${primary.origin}/steps`);
    const liveStepTwoMark = (await marksOnPage()).find(entry => entry.fields.password?.id === 'step-two');
    assert(liveStepTwoMark);
    await filledFirstStep();
    await deleteMark(liveStepTwoMark);
    await expectStagedRevoked();
    markChangesRevokeWaitingAuth.deleted = true;
    assert.deepEqual(markChangesRevokeWaitingAuth, { added: true, changed: true, deleted: true });

    if (!headless) {
      stage('native SidePanel marking entry');
      await page.goto(`${primary.origin}/gate`);
      await checkSidePanel(context, page, vault, worker, id);
      await page.bringToFront();
      await clickPicker('取消');
      await expect(page.locator(markHost)).toHaveCount(0);
    }
    assert.deepEqual(errors, []);
    const report = { browser: name, buildHash, nativeContextMenu: nativeMenu, nativeEmbeddedContextMenu: nativeMenu,
      nativeSidePanel: !headless,
      popupEntry: true, noMatchGuidance: true, cancelledWithoutSaving: true, persistedAfterUnlockAndReload: true,
      selectedRoles: ['username', 'password', 'otp'], noAutofillBeforeUse: true, protectedFill: true, protectedPinFocused: true,
      unmarkedFieldsUntouched: true, firstFocusAfterNavigation: true, ambiguityRejected: true, hiddenFallbackRejected: true,
      routeAndPortIsolated: true, partialFillWarned: true, separateFormsAndSteps: true,
      markedSameFormContinuation: true, lockedThenMarkedContinuation: true, changedOrUnmarkedTargetsRejected: true,
      markChangesRevokeWaitingAuth, errors };
    await fs.writeFile(path.join(output, `login-marks-${name}.json`), JSON.stringify(report, null, 2) + '\n');
    console.log(JSON.stringify(report));
  } catch (error) {
    if (page && !page.isClosed()) await page.screenshot({ path: path.join(output, `login-marks-${name}-failure.png`) }).catch(() => undefined);
    throw error;
  } finally {
    await context?.close();
    assert(path.dirname(profile) === path.resolve(os.tmpdir()) && path.basename(profile).startsWith('vault-login-marks-'));
    await fs.rm(profile, { recursive: true, maxRetries: 3, retryDelay: 200 });
  }
}

(async () => {
  const buildHash = await extensionBuildHash(extension);
  const secondary = await fixture();
  let primary;
  try {
    primary = await fixture(secondary.origin);
    await fs.mkdir(output, { recursive: true });
    const requested = process.argv.slice(2);
    for (const name of requested.length ? requested : Object.keys(browsers)) await run(name, primary, secondary, buildHash);
  } finally {
    primary?.server.close();
    secondary.server.close();
  }
})().catch(error => { console.error(error); process.exitCode = 1; });
