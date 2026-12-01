const { chromium, expect } = require('@playwright/test');
const { buildSync } = require('esbuild');
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const { setTimeout: delay } = require('node:timers/promises');
const { evaluateNativePopup, extensionBuildHash, waitForBuiltInFilters, waitForSetupTab } = require('./browser-fixtures.cjs');

const root = path.resolve(__dirname, '..');
const extension = path.resolve(root, process.env.VAULT_EXTENSION_PATH || 'apps/extension/.output/chrome-mv3');
const output = path.resolve(root, process.env.VAULT_TEST_OUTPUT || 'test-results/wave-2');
const browsers = {
  edge: 'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe',
  helium: 'C:/Program Files/imput/Helium/Application/chrome.exe',
};
const credentials = { account: 'wave2-fixture-user', password: 'Synthetic-Wave2-Password#001' };
const master = 'Synthetic-Wave2-Master#001';
const title = 'Wave 2 Fixture Login';
const secondTitle = 'Other Wave 2 Fixture Login';
const authorizationMs = 5000;
const styles = `<style>
  body{font:16px system-ui;margin:30px}
  form,[role=form]{max-width:440px;padding:12px}
  label{display:block;line-height:1.55;margin-bottom:12px}
  input{display:block;width:272px;padding:7px;font:inherit}
  iframe{width:560px;height:340px}
</style>`;
const fixture = `<!doctype html><meta charset="utf-8"><title>Vault local login fixture</title>${styles}
  <div id="fixture"></div><script src="/wave-2-fixture.js"></script>`;
const bundle = buildSync({
  stdin: { contents: require('node:fs').readFileSync(path.join(__dirname, 'wave-2-forms.fixture.jsx'), 'utf8'),
    sourcefile: 'wave-2-forms.fixture.jsx', resolveDir: path.join(root, 'apps/extension'), loader: 'jsx' },
  bundle: true, write: false, format: 'iife', define: { 'process.env.NODE_ENV': '"production"' },
}).outputFiles[0].text;

async function serve() {
  const server = http.createServer((request, response) => {
    const url = new URL(request.url, 'http://127.0.0.1');
    if (url.pathname === '/wave-2-fixture.js') return response.writeHead(200, { 'Content-Type': 'text/javascript' }).end(bundle);
    if (url.pathname === '/favicon.ico') return response.writeHead(204).end();
    response.writeHead(200, { 'Content-Type': 'text/html;charset=utf-8' }).end(fixture);
  });
  await new Promise((resolve, reject) => server.once('error', reject).listen(0, '127.0.0.1', resolve));
  return { origin: `http://127.0.0.1:${server.address().port}`, close: () => new Promise(resolve => server.close(resolve)) };
}

const observe = page => page.evaluate(expected => window.formFixture.observation(expected), credentials);
const poll = (page, name, message) => expect.poll(async () => (await observe(page))[name], { message, timeout: 5000 });
const getFrame = page => page.frames().find(frame => frame.url().endsWith('/inline-menu.html'));
const action = (frame, label) => frame.getByRole('button', { name: label, exact: true });

async function load(page, origin, mode, query = '') {
  await page.goto(`${origin}/${mode}${query}`);
  if (mode.startsWith('shadow-')) await action(page, 'Open login').click();
  await expect(page.getByLabel('Account', { exact: true })).toBeVisible();
  const state = await observe(page);
  assert(state.accountEmpty && state.passwordEmpty, 'Form must start blank before any user action');
  assert.equal(state.accountInput + state.passwordWrites + state.submits, 0, 'Loading a page never writes or submits');
}

async function openMenu(page, label) {
  await page.getByLabel(label, { exact: true }).click();
  const icon = page.locator('[data-vault-ui]');
  await expect(icon).toBeVisible();
  assert(!getFrame(page), 'Focusing an input must not open the account list');
  const box = await icon.boundingBox();
  assert(box, 'A visible Vault button needs a click target');
  await page.mouse.click(box.x + box.width / 2, box.y + box.height / 2);
  await expect.poll(() => !!getFrame(page), { message: 'Explicit click opened the account list' }).toBe(true);
  const frame = getFrame(page);
  const item = frame.getByRole('button', { name: new RegExp('^' + title) });
  await expect(item).toBeVisible();
  await expect(frame.getByRole('button', { name: new RegExp('^' + secondTitle) })).toBeVisible();
  const confirmation = frame.getByRole('checkbox', { name: '我确认网站来源，允许本次操作', exact: true });
  await expect(confirmation).toBeVisible();
  await expect(item).toBeDisabled();
  await confirmation.check();
  // Every fixture is HTTP loopback; the risk confirmation is still required.
  await expect(item).toBeEnabled();
  return { frame, item };
}

async function chooseAccount(page, mode) {
  const { frame, item } = await openMenu(page, 'Account');
  let state = await observe(page);
  assert(state.accountEmpty && state.passwordEmpty && state.passwordWrites === 0, 'Opening the list does not fill');
  await item.click();
  const only = action(frame, '仅填账号');
  const continueButton = action(frame, '填入并继续');
  if (mode === 'no-continue') {
    const stillVisible = async locator => {
      try { return !frame.isDetached() && await locator.isVisible(); }
      catch (error) { if (frame.isDetached()) return false; throw error; }
    };
    await expect.poll(async () => (await observe(page)).accountAccepted ||
      await stillVisible(only) || await stillVisible(continueButton)).toBe(true);
    assert(!await stillVisible(continueButton), 'An unsupported form must not offer password continuation');
    if (await stillVisible(only)) await only.click();
    await poll(page, 'accountAccepted', 'Normal account action fills the selected account').toBe(true);
  } else {
    await expect(only).toBeVisible();
    await expect(continueButton).toBeVisible();
    state = await observe(page);
    assert(state.accountEmpty && state.passwordEmpty && state.passwordWrites === 0, 'Selecting an account card does not apply either action');
    await (mode === 'continue' ? continueButton : only).click();
    await expect.poll(async () => {
      if ((await observe(page)).accountAccepted) return 'filled';
      try {
        const error = await frame.getByRole('alert').filter({ hasText: /失效|已变化|已改变|过期|解锁|取消|已停用|正在处理/ })
          .allTextContents();
        if (error.length) return error.join(' ');
      } catch (error) { if (!frame.isDetached()) throw error; }
      return 'account still empty';
    }, { message: 'Explicit action fills the selected account' }).toBe('filled');
  }
  const after = await observe(page);
  assert.equal(after.accountInput, 1, 'Account assigned exactly once');
  assert.equal(after.accountChange, 1, 'Account change delivered exactly once');
  assert.equal(after.reactAccount, 1, 'Controlled account state updated');
  assert.equal(after.submits, 0, 'No automatic submit');
}

async function choosePassword(page) {
  const { item } = await openMenu(page, 'Password');
  assert((await observe(page)).passwordEmpty, 'Opening the menu does not write a password');
  await item.click();
  await poll(page, 'passwordAccepted', 'Selected password reaches the field and the React state').toBe(true);
  assert((await observe(page)).accountAccepted, 'Selected account is preserved alongside the password');
}

async function expectPassword(page, version = 0, writes = 1) {
  await poll(page, 'passwordAccepted', 'The unique original form password receives the selected credential').toBe(true);
  const state = await observe(page);
  assert.equal(state.passwordWrites, writes, 'Only the expected number of password writes occurs');
  assert.equal(state.reactPassword, writes, 'Controlled password receives the change');
  assert.deepEqual(state.passwordEvents[version], { input: 1, change: 1 });
  assert.equal(state.submits, 0, 'No automatic submit');
}

async function expectNoPassword(page, writes = 0) {
  // Observe after the fixture's DOM change and allow an observer callback to run.
  await delay(400);
  const state = await observe(page);
  assert(state.passwordEmpty, 'A password must not be written without a current authorized target');
  assert.equal(state.passwordWrites, writes, 'A transient write would still produce an event');
  assert.equal(state.submits, 0, 'No automatic submit');
}

async function checkDiagnostic(context, page, extensionId, revealEmbedded = false) {
  const cdp = await context.browser().newBrowserCDPSession();
  const targets = async type => (await cdp.send('Target.getTargets', { filter: [{ type, exclude: false }] })).targetInfos;
  const before = new Set((await targets('page')).map(target => target.targetId));
  let popup;
  try {
    const tab = (await targets('tab')).find(target => target.url === page.url());
    assert(tab, 'The fixture must be the current toolbar tab');
    await cdp.send('Extensions.triggerAction', { id: extensionId, targetId: tab.targetId });
    await expect.poll(async () => {
      popup = (await targets('page')).find(target => target.url === `chrome-extension://${extensionId}/popup.html` && !before.has(target.targetId));
      return !!popup;
    }, { timeout: 6000, message: 'Open the real toolbar popup for the fixture tab' }).toBe(true);
    const inspect = (task, ...args) => evaluateNativePopup(cdp, popup.targetId, `(${task})(...${JSON.stringify(args)})`);
    const panel = stage => {
      const summary = [...document.querySelectorAll('.current-site summary')].find(node => node.textContent.trim() === '填充诊断');
      const panel = summary?.parentElement;
      if (!panel) return false;
      if (stage === 'open' || stage === 'close') {
        if (panel.open !== (stage === 'open')) summary.click();
        return true;
      }
      const text = panel.querySelector('[role=status]')?.textContent ?? '';
      return {
        matchedReason: /没有.*匹配|未匹配|未找到.*账号/.test(text),
        embeddedReason: text.includes('检测到内嵌页面'),
        action: [...panel.querySelectorAll('button,a')].some(node => node.textContent.trim() === '查看关联域名'),
        redacted: !/https?:\/\/|wave2-fixture-user|Synthetic-Wave2-Password|fixture-private-(path|query)/.test(text),
      };
    };
    await expect.poll(() => inspect(panel, 'open'), { message: 'Current site exposes a fill diagnostic' }).toBe(true);
    await expect.poll(() => inspect(panel, 'status'), { message: 'Opening the panel scans the active tab' })
      .toEqual({ matchedReason: true, embeddedReason: false, action: true, redacted: true });
    if (revealEmbedded) {
      assert(await inspect(panel, 'close'));
      await page.evaluate(() => window.formFixture.mountFrame());
      await expect(page.frameLocator('iframe[title="Embedded login fixture"]').getByLabel('Password')).toBeVisible();
      assert(await inspect(panel, 'open'));
      await expect.poll(() => inspect(panel, 'status'), { message: 'Reopening rechecks a newly embedded page in an open shadow tree' })
        .toEqual({ matchedReason: false, embeddedReason: true, action: false, redacted: true });
    }
  } finally {
    if (popup) await cdp.send('Target.closeTarget', { targetId: popup.targetId }).catch(() => undefined);
    await cdp.detach();
  }
}

async function run(browser, origins, build, selection) {
  const { primary, unmatched } = origins;
  const executablePath = process.env.VAULT_BROWSER_PATH || browsers[browser];
  await fs.access(executablePath);
  const temp = await fs.realpath(os.tmpdir());
  const prefix = 'vault-wave2-';
  const profile = await fs.mkdtemp(path.join(temp, prefix));
  let context;
  const result = { browser, build, cases: [] };
  try {
    context = await chromium.launchPersistentContext(profile, {
      executablePath,
      headless: process.env.VAULT_HEADED == null ? browser !== 'helium' : process.env.VAULT_HEADED !== '1',
      args: [`--disable-extensions-except=${extension}`, `--load-extension=${extension}`, '--enable-unsafe-extension-debugging',
        '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1', '--no-proxy-server', '--disable-background-networking'],
      viewport: { width: 1000, height: 800 },
    });
    result.version = context.browser().version();
    await context.route(/^https?:/, route => [primary, unmatched].includes(new URL(route.request().url()).origin)
      ? route.continue() : route.abort('blockedbyclient'));
    const isVault = worker => worker.url().endsWith('/background.js');
    const worker = context.serviceWorkers().find(isVault) || await context.waitForEvent('serviceworker', {
      predicate: isVault, timeout: 20000,
    });
    await waitForBuiltInFilters(context, browser);
    const vault = await waitForSetupTab(context, worker.url());
    const send = message => vault.evaluate(async message => {
      const result = await chrome.runtime.sendMessage({ target: 'vault', ...message });
      if (!result?.ok) throw new Error(result?.error ?? 'No Vault reply');
      return result.value;
    }, message);
    await send({ type: 'create', masterPassword: master });
    for (const [label, { account, password }] of [
      [title, credentials], [secondTitle, { account: 'other-fixture', password: 'Other-Synthetic-Password#001' }],
    ]) await send({ type: 'upsert', itemJson: JSON.stringify({
      title: label, data: { kind: 'login', username: account, password, uris: [{ uri: primary }] },
    }) });

    const exercise = async (name, check) => {
      if (selection && selection !== name) return;
      const page = await context.newPage();
      const errors = [];
      page.on('pageerror', error => errors.push(error.message));
      try {
        await check(page);
        assert.deepEqual(errors, [], 'Synthetic page did not emit runtime errors');
        result.cases.push({ name, passed: true });
        console.log(`${browser} ${name}: pass`);
      } catch (error) {
        result.cases.push({ name, passed: false, error: error.message });
        console.error(`${browser} ${name}: ${error.message}`);
      } finally { await page.close(); }
    };

    for (const mode of ['plain', 'shadow-modal', 'div-ready']) await exercise(mode, async page => {
      await load(page, primary, mode);
      await choosePassword(page);
      await expectPassword(page);
    });
    for (const mode of ['readonly-on-focus', 'type-switch-on-focus']) await exercise(mode, async page => {
      await load(page, primary, mode);
      await page.getByLabel('Account').click();
      await expect(page.locator('[data-vault-ui]')).toBeVisible();
      await choosePassword(page); // The only focus on Password; the page itself enables or reclassifies it.
      await expectPassword(page);
    });
    await exercise('account-only', async page => {
      await load(page, primary, 'late-password');
      await chooseAccount(page, 'only');
      await poll(page, 'passwordReady', 'The website independently mounts a usable password after receiving its account').toBe(true);
      await expectNoPassword(page);
    });
    for (const mode of ['late-password', 'shadow-late', 'replace-before-write']) await exercise(mode, async page => {
      await load(page, primary, mode);
      await chooseAccount(page, 'continue');
      await expectPassword(page, mode === 'replace-before-write' ? 1 : 0);
    });
    for (const [name, method] of [['replace-after-write', 'replacePassword'], ['clear-after-write', 'clearPassword']]) await exercise(name, async page => {
      await load(page, primary, 'late-password');
      await chooseAccount(page, 'continue');
      await expectPassword(page);
      await page.evaluate(method => window.formFixture[method](), method);
      await expectNoPassword(page, 1);
      if (method === 'replacePassword') {
        await choosePassword(page);
        await expectPassword(page, 1, 2);
      }
    });
    await exercise('already-ready', async page => {
      await load(page, primary, 'plain');
      await chooseAccount(page, 'no-continue');
      await expectNoPassword(page);
    });
    await exercise('div-account-only', async page => {
      await load(page, primary, 'div-login');
      await chooseAccount(page, 'no-continue');
      await poll(page, 'passwordReady', 'The form-less region mounted its password').toBe(true);
      await expectNoPassword(page);
    });
    await exercise('replace-entire-form', async page => {
      await load(page, primary, 'deferred');
      await chooseAccount(page, 'continue');
      await page.evaluate(() => window.formFixture.swapForm());
      await poll(page, 'formVersion', 'The website replaced the entire form in the same document').toBe('1');
      await expectNoPassword(page);
    });
    await exercise('changed-submit-target', async page => {
      await load(page, primary, 'deferred');
      await chooseAccount(page, 'continue');
      await page.evaluate(() => window.formFixture.changeSubmitTarget());
      await poll(page, 'passwordReady', 'The original form presents a password with a different submit target').toBe(true);
      await expectNoPassword(page);
    });
    await exercise('confirmation-field', async page => {
      await load(page, primary, 'confirm-field');
      await chooseAccount(page, 'continue');
      await page.evaluate(() => window.formFixture.mountPassword());
      await poll(page, 'passwordReady', 'The confirmation field appears with conflicting autocomplete metadata').toBe(true);
      await expectNoPassword(page);
    });
    await exercise('navigation', async page => {
      await load(page, primary, 'deferred');
      await chooseAccount(page, 'continue');
      await load(page, primary, 'plain');
      await expectNoPassword(page);
    });
    await exercise('expired', async page => {
      await load(page, primary, 'deferred');
      await chooseAccount(page, 'continue');
      await delay(authorizationMs + 200);
      await page.evaluate(() => window.formFixture.mountPassword());
      await poll(page, 'passwordReady', 'Password appears after the short grant expires').toBe(true);
      await expectNoPassword(page);
    });
    await exercise('separate-frame', async page => {
      await load(page, primary, 'frame', '?frame=' + encodeURIComponent(`${unmatched}/plain`));
      await chooseAccount(page, 'continue');
      await page.evaluate(() => window.formFixture.mountFrame());
      const child = page.frameLocator('iframe[title="Embedded login fixture"]');
      await expect(child.getByLabel('Password')).toBeVisible();
      await expectNoPassword(page);
      const embedded = page.frames().find(frame => frame.url() === `${unmatched}/plain`);
      assert(embedded, 'The separate loopback origin has an actual embedded document');
      await expectNoPassword(embedded);
    });
    await exercise('current-site-diagnostic', async page => {
      await load(page, unmatched, 'fixture-private-path', '?source=fixture-private-query');
      await checkDiagnostic(context, page, new URL(worker.url()).host);
      await expectNoPassword(page);
    });
    await exercise('reopen-shadow-diagnostic', async page => {
      await load(page, unmatched, 'shadow-late', '?frame=' + encodeURIComponent(`${primary}/plain`));
      await checkDiagnostic(context, page, new URL(worker.url()).host, true);
      await expectNoPassword(page);
    });
    assert(result.cases.length, `Unknown Wave 2 case: ${selection}`);
  } catch (error) {
    result.setupError = error.message;
    console.error(`${browser} setup: ${error.message}`);
  } finally {
    await context?.close();
    const cleanup = await fs.realpath(profile);
    assert(path.dirname(cleanup) === temp && path.basename(cleanup).startsWith(prefix));
    await fs.rm(cleanup, { recursive: true, maxRetries: 3, retryDelay: 200 });
  }
  return result;
}

async function main() {
  const names = process.argv.slice(2);
  assert(names.every(name => Object.hasOwn(browsers, name)), 'Specify edge and/or helium');
  const selection = process.env.VAULT_WAVE2_CASE;
  const build = await extensionBuildHash(extension);
  const primary = await serve();
  let unmatched;
  try {
    unmatched = await serve();
    const results = [];
    for (const browser of names.length ? names : Object.keys(browsers)) {
      results.push(await run(browser, { primary: primary.origin, unmatched: unmatched.origin }, build, selection));
    }
    assert.equal(await extensionBuildHash(extension), build, 'Extension changed during Wave 2 verification');
    await fs.mkdir(output, { recursive: true });
    await fs.writeFile(path.join(output, 'wave-2-forms.json'), JSON.stringify({ build, selection, results }, null, 2) + '\n');
    if (results.some(result => result.setupError || result.cases.some(test => !test.passed))) process.exitCode = 1;
  } finally {
    await unmatched?.close();
    await primary.close();
  }
}

main().catch(error => { console.error(error.message); process.exitCode = 1; });
