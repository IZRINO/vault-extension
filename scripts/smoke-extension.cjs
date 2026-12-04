const { chromium, expect } = require('@playwright/test');
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const path = require('node:path');
const os = require('node:os');
const { waitForSetupTab } = require('./browser-fixtures.cjs');
const { webdavFixture } = require('./webdav-fixture.cjs');
const root = path.resolve(__dirname, '..');
const extension = path.resolve(root, process.env.VAULT_EXTENSION_PATH || 'apps/extension/.output/chrome-mv3');
const output = path.resolve(root, process.env.VAULT_TEST_OUTPUT || 'test-results');
const candidates = {
  edge: 'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe',
  helium: 'C:/Program Files/imput/Helium/Application/chrome.exe',
};
async function fillDavInputs(page, config) {
  await page.getByLabel('服务商', { exact: true }).selectOption('custom');
  await page.getByLabel('WebDAV 根地址', { exact: true }).fill(config.base);
  await page.getByLabel('网盘账号', { exact: true }).fill(config.username);
  await page.getByLabel('应用专用密码', { exact: true }).fill(config.password);
  await page.getByRole('checkbox', { name: /允许本机 HTTP 调试/ }).check();
}
async function verifyReadOnlySetup(page) {
  const dav = await webdavFixture();
  const storedConnection = () => page.evaluate(async () => {
    const keys = ['webDavSealed', 'webDavClock'];
    return [await chrome.storage.local.get(keys), await chrome.storage.session.get(keys)];
  });
  try {
    assert.deepEqual(await storedConnection(), [{}, {}]);
    assert.deepEqual(dav.requests, [], 'The installation tab must not contact WebDAV before a test');
    const folder = page.getByLabel('同步目录名', { exact: true });
    const test = page.getByRole('button', { name: '测试连接', exact: true });
    await fillDavInputs(page, dav.config);
    const probe = async (directory, outcome, expectedPath) => {
      const start = dav.requests.length;
      const prior = [...dav.objects];
      const folders = [...dav.folders];
      await folder.fill(directory);
      await test.click();
      await expect(page.getByRole('status')).toContainText(outcome);
      await expect(test).toBeEnabled();
      assert.deepEqual(dav.requests.slice(start), [{ method: 'PROPFIND', path: expectedPath, ifMatch: undefined }]);
      assert.deepEqual([...dav.objects], prior);
      assert.deepEqual([...dav.folders], folders);
    };
    await probe('vault', /目录还不存在/, '/dav/vault/');
    await probe('scratch', /目标目录为空/, '/dav/scratch/');
    const file = { bytes: Buffer.from('synthetic directory marker'), tag: '"fixture-probe-only"' };
    dav.objects.set('/dav/scratch/head.bin', file);
    await probe('scratch', /没有找到完整的密码库/, '/dav/scratch/');
    dav.objects.set('/dav/scratch/snap_fixture.bin', file);
    dav.folders.add('/dav/scratch/wal/');
    await probe('scratch', /找到已有密码库/, '/dav/scratch/');
    const result = await page.evaluate(() => chrome.runtime.sendMessage({ target: 'vault', type: 'webdav-status' }));
    assert.equal(result?.ok, true);
    assert.equal(result.value.saved, false, 'Setup probe must not save the application password');
  } finally { await dav.close(); }
  await page.getByRole('button', { name: '测试连接', exact: true }).click();
  await expect(page.getByRole('alert')).toContainText('请检查网络和网盘地址，再测试连接');
  const detail = page.locator('details').filter({ has: page.locator('summary', { hasText: '技术详情' }) });
  await expect(detail.locator('pre')).toBeHidden();
  await detail.locator('summary').click();
  const diagnostic = JSON.parse(await detail.locator('pre').innerText());
  assert.equal(diagnostic.code, 'network');
  assert(diagnostic.steps.some(step => step.phase === 'connection' && step.method === 'PROPFIND' && step.status === 'unknown'));
  assert.deepEqual(await storedConnection(), [{}, {}]);
}

async function verifyCircuitRecovery(page, send) {
  const dav = await webdavFixture();
  const retest = page.getByRole('button', { name: '重测已保存的连接', exact: true });
  const save = page.getByRole('button', { name: '测试并保存连接', exact: true });
  const password = page.getByLabel('应用专用密码', { exact: true });
  const edit = page.getByRole('button', { name: '修改连接', exact: true });
  const correction = page.getByRole('button', { name: '修正连接设置', exact: true });
  const editor = page.getByRole('heading', { name: '修改网盘连接', exact: true });
  const paused = page.getByRole('status').filter({ hasText: '网盘连接已暂停' });
  const sealed = () => page.evaluate(async () => (await chrome.storage.local.get('webDavSealed')).webDavSealed);
  try {
    const settings = page.getByRole('navigation', { name: '主导航' }).getByRole('button', { name: '设置', exact: true });
    try {
      await settings.click();
      await expect(settings).toHaveAttribute('aria-current', 'page');
      await expect(page.getByRole('heading', { name: '设置', exact: true })).toBeVisible();
      await page.getByRole('main').getByRole('button', { name: /^网盘连接/ }).click();
    } catch (error) {
      console.error(await page.locator('body').ariaSnapshot(), (await page.pageErrors()).map(error => error.message));
      throw error;
    }
    await fillDavInputs(page, dav.config);
    await page.getByLabel('同步目录名', { exact: true }).fill('scratch');
    await save.click();
    await expect(retest).toBeEnabled();
    await edit.focus();
    await page.keyboard.press('Enter');
    await expect(editor).toBeFocused();
    await expect(edit).toHaveAttribute('aria-expanded', 'true');
    await page.getByRole('button', { name: '取消修改', exact: true }).click();
    await expect(edit).toBeFocused();

    dav.state.stopNextProbe = 429;
    await retest.click();
    await expect(paused).toContainText('稍后');
    assert.equal((await send({ type: 'webdav-status' })).paused, 429);
    const beforeRecovery = dav.requests.length;
    await page.getByRole('button', { name: '重测并保存连接', exact: true }).click();
    await expect(paused).toHaveCount(0);
    await expect(page.getByRole('heading', { name: '已保存的连接', exact: true })).toBeFocused();
    assert.deepEqual(dav.requests.slice(beforeRecovery), [{ method: 'PROPFIND', path: '/dav/scratch/', ifMatch: undefined }]);
    assert.equal((await send({ type: 'webdav-status' })).paused, undefined);

    const before = await sealed();
    dav.state.stopNextProbe = 401;
    await retest.click();
    await expect(paused).toContainText('修正连接设置');
    await expect(retest).toHaveCount(0);
    assert.equal((await send({ type: 'webdav-status' })).paused, 401);
    const start = dav.requests.length;

    await correction.click();
    await expect(editor).toBeFocused();
    await password.fill(dav.config.password);
    await save.click();
    await expect(page.getByRole('alert')).toContainText('修正连接设置');
    assert.deepEqual(dav.requests.slice(start), []);
    assert.deepEqual(await sealed(), before);

    dav.state.password = 'fixture-replaced-app-password';
    await password.fill(dav.state.password);
    await save.click();
    await expect(retest).toBeEnabled();
    await expect(paused).toHaveCount(0);
    assert.deepEqual(dav.requests.slice(start), [{ method: 'PROPFIND', path: '/dav/scratch/', ifMatch: undefined }]);
    assert.notDeepEqual(await sealed(), before);
    assert(!JSON.stringify(await sealed()).includes(dav.state.password));
    assert.equal((await send({ type: 'webdav-status' })).paused, undefined);
    assert.deepEqual([...dav.objects], []);
    assert.deepEqual([...dav.folders], ['/dav/', '/dav/scratch/']);
  } finally { await dav.close(); }
}

async function run(name) {
  const executablePath = process.env.VAULT_BROWSER_PATH || candidates[name];
  await fs.access(executablePath);
  const profile = await fs.mkdtemp(path.join(os.tmpdir(), 'vault-smoke-' + name + '-'));
  const context = await chromium.launchPersistentContext(profile, { executablePath, headless: process.env.VAULT_HEADED !== '1',
    args: ['--disable-extensions-except=' + extension, '--load-extension=' + extension], viewport: { width: 900, height: 850 } });
  const errors = [];
  const result = { browser: name, version: context.browser().version(), extension: path.relative(root, extension) };
  try {
    const worker = context.serviceWorkers()[0] || await context.waitForEvent('serviceworker', { timeout: 20000 });
    const id = new URL(worker.url()).host;
    const page = await waitForSetupTab(context, worker.url());
    const setupUrl = page.url();
    page.on('pageerror', error => errors.push(error.message));
    page.on('console', message => { if (message.type() === 'error') errors.push(message.text()); });
    const begin = page.getByRole('heading', { name: '开始使用 Vault', exact: true });
    const createLocal = page.getByRole('button', { name: '创建本地密码库', exact: true });
    const connect = page.getByRole('button', { name: '连接已有网盘', exact: true });
    await expect(begin).toBeVisible();
    for (const width of [400, 330]) {
      await page.setViewportSize({ width, height: 600 });
      await expect(createLocal).toBeVisible();
      await expect(connect).toBeVisible();
      await expect(page.getByRole('button', { name: '从本地备份恢复', exact: true })).toBeVisible();
      assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    }
    await page.setViewportSize({ width: 900, height: 850 });
    await expect(page.getByLabel('WebDAV 根地址', { exact: true })).toHaveCount(0);
    await connect.click();
    await expect(page.getByRole('heading', { name: '连接已有网盘', exact: true })).toBeFocused();
    const providers = page.getByLabel('服务商', { exact: true });
    await expect(providers).toHaveValue('nutstore');
    await expect(providers.locator('option')).toHaveText(['坚果云', 'Koofr', '自定义 WebDAV']);
    result.openedSetupOnInstall = true;
    await verifyReadOnlySetup(page);
    result.readOnlySetupProbe = true;
    await page.getByRole('button', { name: '返回设置入口', exact: true }).click();
    await expect(begin).toBeVisible();
    await createLocal.click();
    await expect(page.getByLabel('主密码', { exact: true })).toBeFocused();
    await page.getByLabel('主密码', { exact: true }).fill('Browser-Test-Master#2026');
    await page.getByLabel('再次输入主密码').fill('Browser-Test-Master#2026');
    await page.getByRole('button', { name: '创建本地密码库', exact: true }).click();
    await page.getByRole('button', { name: '下载应急恢复包' }).waitFor();
    const recoveryCode = await page.locator('.recovery-code').innerText();
    const downloadEvent = page.waitForEvent('download');
    await page.getByRole('button', { name: '下载应急恢复包' }).click();
    assert.equal((await downloadEvent).suggestedFilename(), 'Vault-Emergency-Kit.txt');
    await page.getByRole('button', { name: '我已保存，进入密码库' }).click();
    await page.getByRole('button', { name: '添加登录项' }).click();
    await page.getByLabel('名称', { exact: true }).fill('Browser-Secret_9981');
    await page.getByLabel('用户名', { exact: true }).fill('test-user');
    await page.getByLabel('密码', { exact: true }).fill('Never-Persist-Plaintext#9981');
    await page.getByRole('button', { name: '添加网站', exact: true }).click();
    await page.getByLabel('网站 1', { exact: true }).fill('https://example-bank.com');
    await page.getByRole('button', { name: '保存凭证', exact: true }).click();
    await page.getByText('凭证已保存。').waitFor();
    const send = message => page.evaluate(async message => {
      const reply = await chrome.runtime.sendMessage({ target: 'vault', ...message });
      if (!reply.ok) throw new Error(reply.error);
      return reply.value;
    }, message);
    const readFiles = () => page.evaluate(() => new Promise((resolve, reject) => {
      const open = indexedDB.open('vault-extension');
      open.onerror = () => reject(open.error);
      open.onsuccess = () => {
        const db = open.result;
        const request = db.transaction('vault').objectStore('vault').get('active');
        request.onsuccess = () => { const files = request.result; db.close(); resolve({ head: Array.from(files.head), snap: Array.from(files.snap) }); };
        request.onerror = () => reject(request.error);
      };
    }));
    const persisted = await readFiles();
    const local = await page.evaluate(() => chrome.storage.local.get(null));
    const { lockedAccountIndex, ...otherLocal } = local;
    const secret = 'Never-Persist-Plaintext#9981';
    const title = 'Browser-Secret_9981';
    for (const marker of [title, secret, 'example-bank.com']) {
      assert(!Buffer.from(persisted.head).toString().includes(marker));
      assert(!Buffer.from(persisted.snap).toString().includes(marker));
      assert(!JSON.stringify(otherLocal).includes(marker));
    }
    assert(!JSON.stringify(lockedAccountIndex).includes(secret));
    assert(!JSON.stringify(lockedAccountIndex).includes('example-bank.com'));
    const projected = lockedAccountIndex.accounts.find(row => row.title === title);
    assert(projected);
    assert.deepEqual(Object.keys(projected).sort(), ['hasOtp', 'itemId', 'keys', 'requireReprompt', 'title', 'username']);
    assert.equal(projected.username, 'test-user');
    result.encryptedPersistence = true;
    const cdp = await context.newCDPSession(page);
    let versions = [];
    cdp.on('ServiceWorker.workerVersionUpdated', event => { versions = event.versions; });
    await cdp.send('ServiceWorker.enable');
    await expect.poll(() => versions.find(version => version.scriptURL.startsWith('chrome-extension://' + id))).toBeTruthy();
    const version = versions.find(version => version.scriptURL.startsWith('chrome-extension://' + id));
    await cdp.send('ServiceWorker.stopWorker', { versionId: version.versionId });
    const start = performance.now();
    assert((await send({ type: 'status' })).unlocked);
    result.wakeMs = Math.round(performance.now() - start);
    assert.equal((await send({ type: 'list' })).length, 1);
    await verifyCircuitRecovery(page, send);
    result.davCircuitRecoveryReadOnly = true;
    const proof = { method: 'master', secret: 'Browser-Test-Master#2026' };
    await send({ type: 'create-pin', pin: '734928', proof });
    await send({ type: 'lock' });
    const pinField = page.getByLabel('本机 PIN', { exact: true });
    await expect(pinField).toBeFocused();
    await page.getByRole('button', { name: '使用应急恢复码', exact: true }).click();
    await expect(page.getByLabel('应急恢复码', { exact: true })).toBeFocused();
    await page.getByRole('button', { name: '返回解锁', exact: true }).click();
    await expect(pinField).toBeFocused();
    const recoveryPage = await context.newPage();
    try {
      await recoveryPage.goto(`chrome-extension://${id}/sidepanel.html?view=recover`);
      await expect(recoveryPage.getByLabel('应急恢复码', { exact: true })).toBeFocused();
      await expect(recoveryPage).toHaveURL(`chrome-extension://${id}/sidepanel.html`);
      await recoveryPage.getByRole('button', { name: '返回解锁', exact: true }).click();
      await expect(recoveryPage.getByLabel('本机 PIN', { exact: true })).toBeFocused();
    } finally { await recoveryPage.close(); }
    for (let i = 0; i < 4; i++) await assert.rejects(send({ type: 'unlock-pin', pin: '111111' }));
    await pinField.fill('111111');
    await page.getByRole('button', { name: '解锁', exact: true }).click();
    await expect(page.getByRole('alert')).toContainText('快捷解锁已移除');
    await expect(page.getByLabel('主密码', { exact: true })).toBeFocused();
    await expect(page.getByRole('button', { name: '使用 PIN', exact: true })).toHaveCount(0);
    await assert.rejects(send({ type: 'unlock-pin', pin: '734928' }));
    const settings = await page.evaluate(async () => (await chrome.storage.local.get('settings')).settings);
    assert(!('pinWrap' in settings));
    await send({ type: 'unlock', password: proof.secret });
    const item = await send({ type: 'get-edit', id: (await send({ type: 'list' }))[0].id });
    item.requireReprompt = true;
    await send({ type: 'upsert', itemJson: JSON.stringify(item) });
    await assert.rejects(send({ type: 'get', id: item.id, repromptVerified: true }));
    assert.equal((await send({ type: 'get', id: item.id, proof })).title, item.title);
    const { bytes: backup } = await send({ type: 'export', password: 'Backup-Password-2026!', proof });
    assert(!Buffer.from(backup).toString().includes('Never-Persist-Plaintext#9981'));
    await send({ type: 'trash', id: item.id, trashed: true });
    await send({ type: 'delete', id: item.id });
    assert.equal((await send({ type: 'list' })).length, 0);
    const backupPreview = await send({ type: 'preview-vaultpack', bytes: backup, password: 'Backup-Password-2026!', proof });
    assert.equal(backupPreview.added, 1);
    assert.equal(await send({ type: 'import', bytes: backup, password: 'Backup-Password-2026!', proof, stamp: backupPreview.stamp }), 1);
    const beforeRotation = await readFiles();
    await send({ type: 'lock' });
    await send({ type: 'recover', recoveryCode, newPassword: 'Recovered-Master#2026' });
    assert.deepEqual((await readFiles()).snap, beforeRotation.snap);
    const newProof = { method: 'master', secret: 'Recovered-Master#2026' };
    assert.equal((await send({ type: 'get', id: item.id, proof: newProof })).data.password, 'Never-Persist-Plaintext#9981');
    await page.reload();
    await page.getByRole('button', { name: '密码库', exact: true }).waitFor();
    await page.getByRole('button', { name: '生成器', exact: true }).click();
    await page.getByLabel('类型', { exact: true }).selectOption('passphrase');
    await page.getByLabel('单词数', { exact: true }).fill('7');
    await page.getByRole('button', { name: '生成', exact: true }).click();
    await expect.poll(async () => (await page.locator('output').innerText()).split('-').length).toBe(7);
    await cdp.send('WebAuthn.enable');
    let authenticator = await cdp.send('WebAuthn.addVirtualAuthenticator', { options: {
      protocol: 'ctap2', ctap2Version: 'ctap2_1', transport: 'internal', hasResidentKey: true,
      hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true, hasPrf: true,
    } });
    await page.getByRole('button', { name: '设置', exact: true }).click();
    await page.getByRole('button', { name: /解锁与自动锁定/ }).click();
    await page.getByRole('button', { name: '设置系统解锁', exact: true }).click();
    await page.getByRole('dialog').getByLabel('主密码', { exact: true }).fill(newProof.secret);
    await page.getByRole('dialog').getByRole('button', { name: '验证', exact: true }).click();
    await expect(page.getByRole('button', { name: '移除系统解锁', exact: true })).toBeVisible();
    assert((await send({ type: 'status' })).prf);
    await send({ type: 'create-pin', pin: '734928', proof: newProof });
    await page.reload();
    await page.getByRole('button', { name: /Browser-Secret_9981.*打开前需要验证/ }).click();
    const verification = page.getByRole('dialog', { name: '再次验证身份' });
    await expect(verification.getByLabel('本机 PIN', { exact: true })).toBeFocused();
    await verification.getByLabel('验证方式').selectOption('master');
    await expect(verification.getByLabel('主密码', { exact: true })).toBeFocused();
    await verification.getByLabel('验证方式').selectOption('pin');
    await expect(verification.getByLabel('本机 PIN', { exact: true })).toBeFocused();
    await verification.getByRole('button', { name: '系统解锁', exact: true }).click();
    await expect(page.getByRole('heading', { name: 'Browser-Secret_9981', exact: true })).toBeVisible();
    result.protectedEntryPinFocusAndSystemVerification = true;
    await send({ type: 'lock' });
    const lockedPopup = await context.newPage();
    try {
      await lockedPopup.setViewportSize({ width: 400, height: 600 });
      await lockedPopup.goto(`chrome-extension://${id}/popup.html`);
      await expect(lockedPopup.getByLabel('本机 PIN', { exact: true })).toBeFocused();
      await expect(lockedPopup.getByRole('button', { name: '系统解锁', exact: true })).toBeVisible();
      assert(await lockedPopup.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    } finally { await lockedPopup.close(); }
    await page.reload();
    await expect(pinField).toBeFocused();
    await page.getByRole('button', { name: '系统解锁', exact: true }).click();
    await expect(page.getByRole('button', { name: '密码库', exact: true })).toBeVisible();
    await send({ type: 'remove-prf' });
    await send({ type: 'remove-pin' });
    await page.reload();
    await cdp.send('WebAuthn.removeVirtualAuthenticator', authenticator);
    authenticator = await cdp.send('WebAuthn.addVirtualAuthenticator', { options: {
      protocol: 'ctap2', ctap2Version: 'ctap2_1', transport: 'internal', hasResidentKey: true,
      hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true, hasPrf: false,
    } });
    await page.getByRole('button', { name: '设置', exact: true }).click();
    await page.getByRole('button', { name: /解锁与自动锁定/ }).click();
    await page.getByRole('button', { name: '设置系统解锁', exact: true }).click();
    await page.getByRole('dialog').getByLabel('主密码', { exact: true }).fill(newProof.secret);
    await page.getByRole('dialog').getByRole('button', { name: '验证', exact: true }).click();
    await expect(page.getByRole('alert')).toContainText('PIN');
    assert.equal((await send({ type: 'status' })).prf, undefined);
    await cdp.send('WebAuthn.removeVirtualAuthenticator', authenticator);
    result.virtualPrfAndFallback = true;
    const clip = () => page.evaluate(async () => {
      const text = await navigator.clipboard.readText();
      if (text === 'Clipboard-Secret-9981') return 'fixture';
      if (text === 'ordinary-copy-must-survive') return 'replacement';
      return text === '' ? 'empty' : 'external-copy';
    });
    await send({ type: 'copy-sensitive', value: 'Clipboard-Secret-9981' });
    assert.equal(await clip(), 'fixture');
    await expect.poll(clip, { timeout: 45000, intervals: [1000] }).toBe('empty');
    await send({ type: 'copy-sensitive', value: 'Clipboard-Secret-9981' });
    await page.evaluate(() => navigator.clipboard.writeText('ordinary-copy-must-survive'));
    assert.equal(await clip(), 'replacement');
    await expect.poll(() => page.evaluate(async () => (await chrome.storage.session.get('clipboard')).clipboard), { timeout: 45000, intervals: [1000] }).toBeUndefined();
    assert.equal(await clip(), 'replacement', 'The fixture clipboard replacement survives Vault cleanup');
    result.clipboardCleanupAndPreservation = true;
    assert.equal((await page.evaluate(() => chrome.runtime.getContexts({ contextTypes: ['OFFSCREEN_DOCUMENT'] }))).length, 0);
    const popup = await context.newPage();
    popup.on('pageerror', error => errors.push(error.message));
    await popup.setViewportSize({ width: 400, height: 600 });
    await popup.goto('chrome-extension://' + id + '/popup.html');
    await popup.getByRole('button', { name: '密码库', exact: true }).waitFor();
    assert(await popup.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    await fs.mkdir(output, { recursive: true });
    await popup.screenshot({ path: path.join(output, name + '-popup.png') });
    await page.setViewportSize({ width: 330, height: 760 });
    assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    await page.screenshot({ path: path.join(output, name + '-sidepanel.png'), fullPage: true });
    await page.evaluate(() => chrome.storage.session.set({ active: { key: Array(32).fill(0), wrap: [], lastActivityMs: Date.now() - 3600000, unlockedAtMs: Date.now() - 3600000 } }));
    const running = versions.find(entry => entry.scriptURL.startsWith('chrome-extension://' + id) && entry.runningStatus === 'running');
    if (running) await cdp.send('ServiceWorker.stopWorker', { versionId: running.versionId });
    assert.equal((await send({ type: 'status' })).unlocked, false);
    assert.deepEqual(context.pages().filter(candidate => candidate.url() === setupUrl), [page]);
    errors.push(...(await page.pageErrors()).map(error => error.message),
      ...(await page.consoleMessages()).filter(message => message.type() === 'error').map(message => message.text()));
    assert.deepEqual(errors, []);
    result.consoleErrors = errors;
    result.passed = true;
    console.log(JSON.stringify(result));
    return result;
  } finally {
    await context.close();
    const resolved = path.resolve(profile);
    if (path.dirname(resolved) !== path.resolve(os.tmpdir()) || !path.basename(resolved).startsWith('vault-smoke-' + name + '-')) {
      throw new Error('Refusing to remove a profile outside the test temporary directory');
    }
    await fs.rm(resolved, { recursive: true, force: true, maxRetries: 3, retryDelay: 200 });
  }
}
(async () => {
  const results = [];
  for (const name of process.argv.slice(2).length ? process.argv.slice(2) : ['edge', 'helium']) results.push(await run(name));
  await fs.writeFile(path.join(output, 'browser-smoke.json'), JSON.stringify(results, null, 2));
})().catch(error => { console.error(error); process.exitCode = 1; });
