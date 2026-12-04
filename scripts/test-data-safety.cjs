const { chromium, expect } = require('@playwright/test');
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const os = require('node:os');
const { waitForSetupTab } = require('./browser-fixtures.cjs');
const path = require('node:path');

const root = path.resolve(__dirname, '..');
const extension = path.resolve(root, process.env.VAULT_EXTENSION_PATH || 'apps/extension/.output/chrome-mv3');
const browsers = {
  edge: 'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe',
  helium: 'C:/Program Files/imput/Helium/Application/chrome.exe',
};
const sourcePassword = 'Safety-Test-Source#2026';
const restorePassword = 'Safety-Test-Restore#2026';
const backupPassword = 'Safety-Test-Backup#2026';
const proof = secret => ({ method: 'master', secret });
const output = path.resolve(root, process.env.VAULT_TEST_OUTPUT || 'test-results');

async function run(name) {
  const executablePath = process.env.VAULT_BROWSER_PATH || browsers[name];
  assert(executablePath, 'Unknown browser: ' + name);
  await fs.access(executablePath);
  const tempRoot = path.resolve(os.tmpdir());
  const directory = await fs.mkdtemp(path.join(tempRoot, 'vault-data-safety-'));
  const errors = [];
  async function withVault(profile, acceptDownloads, view, action) {
    const context = await chromium.launchPersistentContext(path.join(directory, profile), {
      executablePath, acceptDownloads, headless: process.env.VAULT_HEADED !== '1',
      args: ['--disable-extensions-except=' + extension, '--load-extension=' + extension],
      viewport: view === 'popup' ? { width: 400, height: 600 } : { width: 330, height: 760 },
    });
    try {
      const worker = context.serviceWorkers()[0] || await context.waitForEvent('serviceworker', { timeout: 20000 });
      const id = new URL(worker.url()).host;
      const page = view === 'setup' ? await waitForSetupTab(context, worker.url()) : await context.newPage();
      page.on('pageerror', error => errors.push(error.message));
      page.on('console', message => { if (message.type() === 'error') errors.push(message.text()); });
      page.on('requestfailed', request => {
        if (request.url().startsWith('chrome-extension://')) errors.push(request.url() + ': ' + request.failure()?.errorText);
      });
      page.on('response', response => {
        if (response.status() >= 400 && response.url().startsWith('chrome-extension://')) errors.push(response.url() + ': ' + response.status());
      });
      if (view !== 'setup') await page.goto(`chrome-extension://${id}/${view}.html`);
      const send = message => page.evaluate(async message => {
        const reply = await chrome.runtime.sendMessage({ target: 'vault', ...message });
        if (!reply.ok) throw new Error(reply.error);
        return reply.value;
      }, message);
      await action({ page, send });
    } finally {
      await context.close();
    }
  }
  const backupPath = path.join(directory, 'restorable.vaultpack');
  const screenshot = async (page, stage) => {
    assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    await page.screenshot({ path: path.join(output, `data-safety-${name}-${stage}.png`), animations: 'disabled' });
  };
  const add = (send, title) => send({ type: 'upsert', itemJson: JSON.stringify({
    title, data: { kind: 'login', username: 'sample', password: 'Previous-Test-Password#2026' },
  }) });
  const countChanges = async send => (await send({ type: 'status' })).changesSinceBackup;
  const beginRestore = async page => {
    await page.getByRole('button', { name: '从本地备份恢复', exact: true }).click({ timeout: 4000 });
    await expect(page.getByRole('heading', { name: '先设置新的主密码', exact: true })).toBeVisible();
    await page.getByLabel('主密码', { exact: true }).fill(restorePassword);
    await page.getByLabel('再次输入主密码', { exact: true }).fill(restorePassword);
    await page.getByText('高级选项', { exact: true }).click();
    await page.getByRole('checkbox', { name: /调整加密强度/ }).uncheck();
    await page.getByRole('button', { name: '创建本地密码库', exact: true }).click();
    await expect(page.getByRole('heading', { name: '保存应急恢复包', exact: true })).toBeVisible();
  };

  try {
    await fs.mkdir(output, { recursive: true });
    await withVault('lock-kit', true, 'setup', async ({ page, send }) => {
      await beginRestore(page);
      await expect(page.getByText('你的恢复码', { exact: true })).toBeVisible();
      await send({ type: 'lock' });
      assert.equal((await send({ type: 'status' })).unlocked, false);
      await expect(page.getByText('你的恢复码', { exact: true })).toHaveCount(0);
      await expect(page.getByRole('button', { name: '下载应急恢复包', exact: true })).toHaveCount(0);
      await expect(page.getByRole('heading', { name: '解锁密码库', exact: true })).toBeVisible();
    });
    let exportedItem;
    let beforeBackup;
    // Deny browser downloads in the first run to exercise a real browser-side cancellation.
    await withVault('source', false, 'popup', async ({ page, send }) => {
      const setupTab = await waitForSetupTab(page.context(), page.url());
      await expect(setupTab.getByRole('heading', { name: '开始使用 Vault', exact: true })).toBeVisible();
      await send({ type: 'create', masterPassword: sourcePassword, calibrate: false });
      await setupTab.evaluate(() => window.dispatchEvent(new Event('focus')));
      await expect(setupTab.getByRole('button', { name: '设置', exact: true })).toBeVisible();
      await setupTab.close();
      for (const title of ['Keep my login', 'Visible trash', 'Hidden trash']) await add(send, title);
      const items = await send({ type: 'list' });
      const keptId = items.find(item => item.title === 'Keep my login').id;
      for (const item of items.filter(item => item.id !== keptId)) await send({ type: 'trash', id: item.id, trashed: true });
      const get = (type = 'get') => send({ type, id: keptId, proof: proof(sourcePassword) });
      await page.reload();
      await page.getByText('Keep my login', { exact: true }).click();
      await page.getByRole('button', { name: '编辑', exact: true }).click();
      const titleDraft = page.getByLabel('名称', { exact: true });
      await titleDraft.fill('Unsaved local title');
      await page.getByLabel('标签', { exact: true }).fill('draft tag');
      const otherEdit = await get('get-edit');
      await send({ type: 'upsert', itemJson: JSON.stringify({ ...otherEdit, note: 'Other edit already saved' }) });
      await page.getByRole('button', { name: '保存凭证', exact: true }).click();
      await expect(page.getByRole('alert')).toContainText('你的输入仍保留');
      await expect(titleDraft).toHaveValue('Unsaved local title');
      assert.equal((await get()).note, 'Other edit already saved');
      const protectedEdit = await get('get-edit');
      await send({ type: 'upsert', itemJson: JSON.stringify({ ...protectedEdit, title: 'Current title', requireReprompt: true }) });
      const verifyProtectedEdit = async () => {
        const dialog = page.getByRole('dialog');
        await expect(dialog.getByRole('heading', { name: '再次验证身份' })).toBeVisible();
        await dialog.getByLabel('主密码', { exact: true }).fill(sourcePassword);
        await dialog.getByRole('button', { name: '验证', exact: true }).click();
      };
      await page.getByRole('button', { name: '载入最新版本并保留草稿' }).click();
      await verifyProtectedEdit();
      await expect(titleDraft).toHaveValue('Current title');
      await expect(page.getByLabel('标签', { exact: true })).toHaveValue('draft tag');
      await expect(page.getByLabel('备注', { exact: true })).toHaveValue('Other edit already saved');
      await expect(page.getByRole('button', { name: '保存凭证', exact: true })).toBeDisabled();
      await page.getByRole('button', { name: '采用我的修改', exact: true }).click();
      await expect(titleDraft).toHaveValue('Unsaved local title');
      assert.equal((await get()).title, 'Current title', 'Draft review must not save automatically');
      await page.getByRole('button', { name: '保存凭证', exact: true }).click();
      await verifyProtectedEdit();
      await expect(page.getByText('凭证已保存。', { exact: true })).toBeVisible();
      assert.equal((await get()).title, 'Unsaved local title');
      assert.equal((await get()).note, 'Other edit already saved');
      const keep = await get('get-edit');
      keep.requireReprompt = true;
      keep.data.password = 'Current-Test-Password#2026';
      keep.customFields = [{ name: 'Sample', value: 'Hidden test content', hidden: true }];
      await send({ type: 'upsert', itemJson: JSON.stringify(keep), proof: proof(sourcePassword) });
      for (let index = 0; index < 2; index++) {
        const item = await get('get-edit');
        await send({ type: 'upsert', itemJson: JSON.stringify({ ...item, note: 'Backup test note ' + index }), proof: proof(sourcePassword) });
      }
      exportedItem = await get();
      await page.reload();
      await page.getByRole('button', { name: '回收站', exact: true }).click();
      await page.getByRole('searchbox').fill('Visible trash');
      await expect(page.getByText('回收站共 2 条凭证。当前搜索显示 1 条。')).toBeVisible();
      const clear = page.getByRole('button', { name: '清空回收站', exact: true });
      const dialog = page.getByRole('dialog');
      await clear.click();
      await expect(dialog).toContainText('全部 2 条凭证');
      await expect(dialog).toContainText('未出现在当前搜索结果里的条目');
      await screenshot(page, 'trash-confirmation');
      await dialog.getByRole('button', { name: '取消' }).click();
      assert.equal((await send({ type: 'list' })).filter(item => item.trashed).length, 2);
      await clear.click();
      await dialog.getByRole('button', { name: '清空回收站', exact: true }).click();
      await expect(page.getByText('回收站已清空。')).toBeVisible();
      assert.deepEqual((await send({ type: 'list' })).map(item => item.id), [keptId]);

      beforeBackup = await countChanges(send);
      assert(beforeBackup >= 10);
      await openBackup(page);
      const canceled = await requestDownload(page);
      assert(await canceled.failure(), 'the first download must fail or be canceled');
      assert.equal(await countChanges(send), beforeBackup);
      await screenshot(page, 'backup-confirmation');
      await page.getByRole('button', { name: '未保存', exact: true }).click();
      await expect(page.getByRole('button', { name: '文件已保存', exact: true })).toHaveCount(0);
      assert.equal(await countChanges(send), beforeBackup);
    });

    await withVault('source', true, 'sidepanel', async ({ page, send }) => {
      await send({ type: 'unlock', password: sourcePassword });
      await page.reload();
      assert.equal(await countChanges(send), beforeBackup);
      await openBackup(page);
      await (await requestDownload(page)).saveAs(backupPath);
      assert((await fs.stat(backupPath)).size > 0);
      await add(send, 'Saved after exporting');
      assert.equal(await countChanges(send), beforeBackup + 1);
      await page.getByRole('button', { name: '文件已保存', exact: true }).click();
      await expect(page.getByText('已记录这次备份。')).toBeVisible();
      assert.equal(await countChanges(send), 1);
      for (let index = 0; index < 9; index++) await add(send, 'Change after backup ' + index);
      await page.reload();
      await page.getByRole('button', { name: '密码库', exact: true }).click();
      await expect(page.getByText('最近改动尚未备份', { exact: true })).toBeVisible();
      await expect(page.getByText('已确认本地加密备份', { exact: true })).toBeVisible();
      await expect(page.getByText('尚未备份', { exact: true })).toHaveCount(0);
    });

    await withVault('new-profile', true, 'setup', async ({ page, send }) => {
      assert.equal((await send({ type: 'status' })).configured, false);
      await beginRestore(page);
      const proceed = page.getByRole('button', { name: '我已保存，选择备份文件', exact: true });
      await expect(proceed).toBeDisabled();
      const recovery = page.waitForEvent('download');
      await page.getByRole('button', { name: '下载应急恢复包', exact: true }).click();
      const kit = await recovery;
      assert.equal(kit.suggestedFilename(), 'Vault-Emergency-Kit.txt');
      assert.equal(await kit.failure(), null);
      await proceed.evaluate(button => {
        button.addEventListener('click', () => {
          const send = chrome.runtime.sendMessage;
          chrome.runtime.sendMessage = function (message, ...args) {
            if (message?.target === 'vault' && message.type === 'status') {
              chrome.runtime.sendMessage = send;
              return Promise.reject(new Error('测试：后台状态暂不可读'));
            }
            return send.call(this, message, ...args);
          };
        }, { capture: true, once: true });
      });
      await proceed.click();
      await expect(page.getByRole('alert')).toContainText('测试：后台状态暂不可读');
      await expect(page.getByText('你的恢复码', { exact: true })).toHaveCount(0);
      await page.getByRole('button', { name: '重试', exact: true }).click();
      await expect(page.getByRole('button', { name: '导入备份', exact: true })).toHaveAttribute('aria-pressed', 'true');
      await page.getByLabel('导入加密备份').setInputFiles(backupPath);
      const previewBackup = async password => {
        await page.getByLabel('备份密码', { exact: true }).fill(password);
        await page.getByRole('button', { name: '验证并预览', exact: true }).click();
        await enterProof(page, restorePassword);
      };
      await previewBackup('Wrong-Test-Password#2026');
      await expect(page.getByRole('alert')).toContainText('无法读取此备份');
      assert.deepEqual(await send({ type: 'list' }), []);
      await previewBackup(backupPassword);
      await expect(page.getByRole('button', { name: '确认合入', exact: true })).toBeEnabled();
      assert.deepEqual(await send({ type: 'list' }), []);
      await page.getByRole('button', { name: '取消', exact: true }).click();
      assert.deepEqual(await send({ type: 'list' }), []);
      await previewBackup(backupPassword);
      await page.getByRole('button', { name: '确认合入', exact: true }).click();
      await enterProof(page, restorePassword);
      await expect(page.getByText('已合并 1 条凭证。')).toBeVisible();
      const [item] = await send({ type: 'list' });
      assert(item.requireReprompt);
      assert.equal(item.id, exportedItem.id);
      await assert.rejects(send({ type: 'get', id: item.id }), /再次验证/);
      const restored = await send({ type: 'get', id: item.id, proof: proof(restorePassword) });
      assert.deepEqual(restored.data, exportedItem.data);
      assert.equal(restored.data.passwordHistory.length, 1);
      assert.deepEqual(restored.customFields, exportedItem.customFields);
      assert.equal(restored.note, exportedItem.note);
      await assert.rejects(send({ type: 'get', id: item.id, proof: proof(sourcePassword) }));
      assert.equal((await send({ type: 'webdav-status' })).saved, false);
      await screenshot(page, 'fresh-restore');
    });
    assert.deepEqual(errors, []);
    console.log(JSON.stringify({ browser: name, recoveryKitHiddenOnLock: true, resumedRestoreAfterStatusFailure: true,
      trashScope: true, canceledDownloadKeptReminder: true, savedBackupKeptLaterEdits: true, restoredFromInstallSetup: true, pageErrors: errors }));
  } finally {
    const resolved = path.resolve(directory);
    assert(path.dirname(resolved) === tempRoot && path.basename(resolved).startsWith('vault-data-safety-'));
    await fs.rm(resolved, { recursive: true, maxRetries: 3, retryDelay: 200 });
  }
}

async function openBackup(page) {
  await page.getByRole('button', { name: '设置', exact: true }).click();
  await page.getByRole('button', { name: /^备份与恢复/ }).click();
}
async function enterProof(page, password) {
  const dialog = page.getByRole('dialog');
  await dialog.getByLabel('主密码', { exact: true }).fill(password);
  await dialog.getByRole('button', { name: '验证', exact: true }).click();
}
async function requestDownload(page) {
  await page.getByLabel('备份密码', { exact: true }).fill(backupPassword);
  await page.getByLabel('再次输入备份密码', { exact: true }).fill(backupPassword);
  await page.getByRole('button', { name: '导出加密备份', exact: true }).click();
  const download = page.waitForEvent('download');
  await enterProof(page, sourcePassword);
  await expect(page.getByRole('button', { name: '文件已保存', exact: true })).toBeVisible();
  return download;
}

(async () => {
  for (const name of process.argv.length > 2 ? process.argv.slice(2) : Object.keys(browsers)) await run(name);
})().catch(error => { console.error(error); process.exitCode = 1; });
