const { expect } = require('@playwright/test');
const assert = require('node:assert/strict');
const { execFile } = require('node:child_process');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const { promisify } = require('node:util');
const { callBrowserTarget, evaluateNativePopup, extensionBuildHash } = require('./browser-fixtures.cjs');
const { openBrowser, publishTogether } = require('./test-pack-sync.cjs');
const { webdavFixture } = require('./webdav-fixture.cjs');

const extension = path.resolve(process.env.VAULT_EXTENSION_PATH || 'apps/extension/.output/chrome-mv3');
const output = path.resolve(process.env.VAULT_TEST_OUTPUT || 'test-results');
const master = 'Synthetic-Toolbar-Master#2026';
const profilePrefix = 'vault-native-toolbar-';
const visuals = {
  off: { label: '网盘同步未开启' },
  synced: { label: '已同步', color: '#0e7f52' },
  waiting: { label: '等待同步', color: '#596368' },
  running: { label: '同步中', color: '#364953' },
  conflicts: { label: '需要合并', color: '#945800', badge: '1' },
  failed: { label: '同步失败', color: '#b3261e' },
  blocked: { label: '同步失败', color: '#b3261e' },
};
const execute = promisify(execFile);
const sync = device => device.send({ type: 'webdav-sync' });

async function openNative(name, resources) {
  const device = await openBrowser(name, resources, undefined, { profilePrefix, args: ['--lang=zh-CN'] });
  const cdp = await device.view.context().browser().newBrowserCDPSession();
  let pid;
  try {
    const { processInfo } = await cdp.send('SystemInfo.getProcessInfo');
    pid = processInfo.find(process => process.type === 'browser')?.id;
    assert(Number.isInteger(pid), 'Native input must target this fixture process');
    const { targetInfos } = await cdp.send('Target.getTargets');
    const targetId = targetInfos.find(target => target.type === 'page' && target.url === device.view.url())?.targetId;
    assert(targetId, 'The browser window must contain the fixture tab');
    const { windowId } = await cdp.send('Browser.getWindowForTarget', { targetId });
    await cdp.send('Browser.setWindowBounds', { windowId, bounds: { windowState: 'maximized' } });
  } finally { await cdp.detach(); }
  const action = () => device.view.evaluate(async () => ({
    pinned: (await chrome.action.getUserSettings()).isOnToolbar,
    title: await chrome.action.getTitle({}),
    badge: await chrome.action.getBadgeText({}),
  }));
  const native = async (operation, extra = []) => {
    await device.view.bringToFront();
    try {
      const { stdout } = await execute('powershell.exe', [
        '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', path.join(__dirname, 'test-native-toolbar.ps1'),
        '-Browser', name, '-BrowserPid', String(pid), '-Profile', device.profile, '-Operation', operation, ...extra,
      ], { windowsHide: true, encoding: 'utf8', timeout: 10_000 });
      return JSON.parse(stdout);
    } catch (error) {
      throw new Error(`${name} ${operation}: ${error.stderr || error.message}`);
    }
  };
  assert.equal((await action()).pinned, false);
  // Pass localized labels over argv so Windows PowerShell 5.1 can read its helper as ASCII.
  const pinArgs = name === 'edge'
    ? ['-PinName', '将 Vault · 本地密码库 固定到工具栏', '-WarningName', '关闭开发人员模式下的扩展', '-CloseName', '关闭']
    : ['-PinName', '固定“Vault · 本地密码库”'];
  const { pinControl } = await native('Pin', pinArgs);
  await expect.poll(async () => (await action()).pinned).toBe(true);
  console.log(`${name}: fixed Vault using ${pinControl}`);
  return {
    ...device, name, pinControl, action, native, captures: {},
  };
}

async function capture(device, kind, prefix = 'native-toolbar') {
  const { label, color, badge = '' } = visuals[kind];
  await expect.poll(async () => (await device.send({ type: 'webdav-indicator' })).kind).toBe(kind);
  await expect.poll(device.action).toMatchObject({ pinned: true, title: expect.stringContaining(`Vault · ${label}`), badge });
  const api = await device.action();
  const image = `${prefix}-${device.name}-${kind}.png`;
  const args = ['-Title', `Vault · ${label}`, '-ImagePath', path.join(output, image)];
  if (color) args.push('-BadgeColor', color);
  if (kind === 'conflicts') args.push('-ConflictBadge');
  const native = await device.native('Capture', args);
  const after = await device.action();
  const visibleTitle = native.tooltip.split(/\r?\n/)[0];
  const accessibleTitle = native.action.split(/\r?\n/)[0];
  // Edge may append the browser-managed badge count to its accessible button name.
  assert([visibleTitle, ...(badge ? [`${visibleTitle}，${badge}`] : [])].includes(accessibleTitle));
  assert([api.title, after.title].includes(visibleTitle), 'The real tooltip must match the toolbar API title');
  assert.equal(after.badge, badge);
  assert.equal(after.pinned, true);
  assert.equal((await device.send({ type: 'webdav-indicator' })).kind, kind);
  const evidence = { api: { ...api, title: visibleTitle }, native, image };
  device.captures[kind] = evidence;
  console.log(`${device.name}: ${label} in native tooltip, ${native.badgePixels} matching badge pixels`);
  return evidence;
}

async function verifyNativePopup(dav, device, kind, beforeAction) {
  const { label } = visuals[kind];
  const titlePrefix = `Vault · ${label}`;
  const observed = await capture(device, kind, 'native-popup-toolbar');
  const indicator = await device.send({ type: 'webdav-indicator' });
  const popupUrl = new URL('/popup.html', device.view.url()).href;
  const cdp = await device.view.context().browser().newBrowserCDPSession();
  let popup;
  try {
    const findPopup = async () => {
      const { targetInfos } = await cdp.send('Target.getTargets', { filter: [{ type: 'page' }] });
      return targetInfos.find(target => target.url === popupUrl);
    };
    assert.equal(await findPopup(), undefined, 'The toolbar must open a new Popup target');
    const { clicked } = await device.native('OpenPopup', ['-Title', titlePrefix]);
    assert(clicked.startsWith(titlePrefix));
    await expect.poll(async () => Boolean(popup = await findPopup()), {
      message: 'A physical click on the pinned action opens the real toolbar Popup',
    }).toBe(true);
    const evaluate = (fn, ...args) => evaluateNativePopup(cdp, popup.targetId, `(${fn})(...${JSON.stringify(args)})`);
    const expandedNode = async () => {
      const { nodes } = await callBrowserTarget(cdp, popup.targetId, 'Accessibility.getFullAXTree');
      return nodes.find(node => !node.ignored && node.name?.value === `网盘同步：${label}` &&
        ['DisclosureTriangle', 'button'].includes(node.role?.value));
    };
    await expect.poll(expandedNode, { message: 'The Popup sync summary has a readable accessibility name' }).toBeDefined();
    const summary = await expandedNode();
    assert.equal(summary.properties.find(property => property.name === 'expanded')?.value.value, false);
    const displayedLabel = await evaluate(() => {
      const trigger = document.querySelector('.sync-capsule summary');
      if (document.visibilityState !== 'visible' || !trigger.getClientRects().length) return null;
      trigger.click();
      return trigger.querySelector('[role=status]').textContent;
    });
    assert.equal(displayedLabel, label);
    const expanded = await expandedNode();
    assert.equal(expanded.properties.find(property => property.name === 'expanded')?.value.value, true);
    const detail = await evaluate(() => {
      const body = document.querySelector('.sync-capsule-body');
      const time = body.querySelector('time');
      return {
        visible: Boolean(body.getClientRects().length), paragraphs: [...body.querySelectorAll('p')].map(p => p.textContent),
        time: time?.dateTime ?? null, displayedTime: time?.textContent ?? null,
        actions: [...body.querySelectorAll('button:not(:disabled)')].map(button => button.textContent),
      };
    });
    assert(detail.visible);
    if (indicator.lastSuccessAt) {
      assert.equal(detail.time, new Date(indicator.lastSuccessAt).toISOString());
      assert(observed.api.title.includes(detail.displayedTime));
    } else {
      assert.equal(detail.time, null);
      assert(detail.paragraphs.includes('上次同步成功：尚未完成'));
    }
    if (indicator.reason) {
      assert(detail.paragraphs.includes(indicator.reason));
      assert(observed.api.title.includes(indicator.reason));
    }
    const image = `native-popup-${device.name}-${kind}.png`;
    const { data } = await callBrowserTarget(cdp, popup.targetId, 'Page.captureScreenshot', { format: 'png' });
    await fs.writeFile(path.join(output, image), Buffer.from(data, 'base64'));
    const since = dav.requests.length;
    const next = kind === 'failed' ? '重试' : kind === 'synced' ? '立即同步' : '验证写入能力';
    assert.deepEqual(detail.actions, kind === 'waiting' ? [next] : [next, '网盘设置']);
    const click = (scope, text) => evaluate((scope, text) => {
      const button = [...document.querySelector(scope).querySelectorAll('button:not(:disabled)')].find(node =>
        node.textContent === text && node.getClientRects().length);
      button?.click();
      return Boolean(button);
    }, scope, text);
    beforeAction?.();
    assert(await click('.sync-capsule-body', next));
    let writeProof;
    let recovered;
    if (kind !== 'waiting') {
      await expect.poll(() => dav.requests.slice(since).some(row =>
        row.method === 'PROPFIND' && row.path === '/dav/vault/versions/')).toBe(true);
      await expect.poll(async () => (await device.send({ type: 'webdav-indicator' })).kind).toBe('synced');
      if (kind === 'failed') {
        await expect.poll(() => evaluate(() => document.querySelector('.sync-capsule summary')?.getAttribute('aria-label')))
          .toBe('网盘同步：已同步');
        recovered = await device.action();
        assert(recovered.title.startsWith('Vault · 已同步'));
        const { data } = await callBrowserTarget(cdp, popup.targetId, 'Page.captureScreenshot', { format: 'png' });
        const image = `native-popup-${device.name}-retried.png`;
        await fs.writeFile(path.join(output, image), Buffer.from(data, 'base64'));
        recovered = { ...recovered, image };
      }
    } else {
      await expect.poll(async () => evaluate(() => [...document.querySelectorAll('main button')].some(button =>
        button.textContent === '验证写入能力' && button.getClientRects().length))).toBe(true);
      assert(await click('main', next));
      await expect.poll(() => evaluate(() => {
        const heading = [...document.querySelectorAll('main form h2')].find(node => node.textContent === '验证网盘写入');
        const input = heading?.parentElement.querySelector('input[type=password]');
        return Boolean(input?.getClientRects().length && input.required && !input.value &&
          [...input.labels].some(label => label.textContent.trim() === '当前主密码'));
      }), { message: 'Read-only sync must offer a separate form requiring the current master password' }).toBe(true);
      assert.equal((await device.send({ type: 'webdav-status' })).writeVerified, false);
      writeProof = { currentMasterRequired: true, remainsReadOnly: true };
    }
    const checkedMethods = [...new Set(dav.requests.slice(since).map(row => row.method))];
    assert(checkedMethods.every(method => ['PROPFIND', 'GET'].includes(method)),
      'The selected Popup action must not write to the unchanged fixture');
    console.log(`${device.name}: native Popup ${displayedLabel}, ${summary.name.value}, ${next}`);
    return { state: kind, version: device.version, toolbar: observed, popup: { image, summary: summary.name.value,
      accessibilityRole: summary.role.value, detail, next, checkedMethods, writeProof, recovered } };
  } finally {
    if (popup) await cdp.send('Target.closeTarget', { targetId: popup.targetId }).catch(() => undefined);
    await cdp.detach();
  }
}

async function seedVault(dav, device) {
  await device.send({ type: 'create', masterPassword: master, calibrate: false });
  await device.send({ type: 'upsert', itemJson: JSON.stringify({
    id: '', title: 'Toolbar fixture login',
    data: { kind: 'login', username: 'synthetic', password: 'Synthetic-Toolbar-Entry#42', uris: [] },
  }) });
  await device.send({ type: 'set-equivalent-domains', groups: [['example.com', 'example.net']] });
  await device.send({ type: 'webdav-create', input: dav.config, masterPassword: master });
  await sync(device);
}

async function restoreVault(dav, device) {
  await device.send({ type: 'webdav-join', input: dav.config, method: 'master', secret: master });
  const { stamp } = await device.send({ type: 'webdav-site-rules' });
  await device.send({ type: 'webdav-site-rules-choice', use: true, stamp });
}

async function runPopupMatrix(dav, resources, build) {
  const edge = await openNative('edge', resources);
  await seedVault(dav, edge);
  const synced = await verifyNativePopup(dav, edge, 'synced');
  const helium = await openNative('helium', resources);
  await restoreVault(dav, helium);
  const readOnly = await verifyNativePopup(dav, helium, 'waiting');
  assert.equal(await extensionBuildHash(extension), build, 'The extension changed during native Popup verification');
  await fs.writeFile(path.join(output, 'native-toolbar-popup.json'),
    JSON.stringify({ build, browsers: { edge: synced, helium: readOnly } }, null, 2) + '\n', 'utf8');
}

async function runPopupRetry(dav, resources, build) {
  const edge = await openNative('edge', resources);
  await seedVault(dav, edge);
  const since = dav.requests.length;
  const restore = () => { dav.state.beforePackList = undefined; };
  dav.state.beforePackList = () => 503;
  let failure;
  try {
    await assert.rejects(sync(edge), /HTTP 503/);
    failure = await verifyNativePopup(dav, edge, 'failed', restore);
  } finally { restore(); }
  const recovered = await capture(edge, 'synced', 'native-retry-toolbar');
  assert.equal(failure.popup.recovered.title, recovered.api.title);
  assert(dav.requests.slice(since).every(row => ['PROPFIND', 'GET'].includes(row.method)));
  assert.equal(await extensionBuildHash(extension), build);
  await fs.writeFile(path.join(output, 'native-toolbar-popup-retry.json'),
    JSON.stringify({ build, browser: 'edge', transientHttpStatus: 503, failure, recovered, remoteWrites: 0 }, null, 2) + '\n', 'utf8');
}

async function captureRunning(dav, device) {
  const entering = Promise.withResolvers();
  const resume = Promise.withResolvers();
  let timer;
  dav.state.beforePackList = () => { entering.resolve(); return resume.promise; };
  const flight = sync(device).then(value => ({ value }), error => ({ error }));
  try {
    await Promise.race([entering.promise, new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error(`${device.name} never reached the held WebDAV request`)), 6500);
    })]);
    await capture(device, 'running');
  } finally {
    clearTimeout(timer);
    dav.state.beforePackList = undefined;
    resume.resolve();
    const observed = await flight;
    if (observed.error) throw observed.error;
    assert.equal(observed.value.pending, false);
  }
}

async function captureFailure(dav, device) {
  const record = [...dav.objects.keys()].findLast(name => /\/versions\/v_[0-9a-f]{32}\.txt$/.test(name));
  assert(record, 'The fixture must have authenticated sync history');
  const missing = dav.objects.get(record);
  try {
    dav.objects.delete(record);
    await assert.rejects(sync(device), /缺少|回滚/);
    await capture(device, 'failed');
  } finally { dav.objects.set(record, missing); }
  assert.equal((await sync(device)).pending, false);
}

async function run() {
  assert.equal(process.platform, 'win32', 'This check needs the unlocked Windows desktop');
  process.env.VAULT_HEADED = '1';
  await fs.mkdir(output, { recursive: true });
  const build = await extensionBuildHash(extension);
  console.log(`Unpacked candidate SHA-256: ${build}`);
  const resources = { profiles: new Set(), contexts: new Set() };
  const dav = await webdavFixture();
  try {
    if (process.argv.includes('--popup-retry')) {
      await runPopupRetry(dav, resources, build);
      return;
    }
    if (process.argv.includes('--popup-only')) {
      await runPopupMatrix(dav, resources, build);
      return;
    }
    const edge = await openNative('edge', resources);
    await capture(edge, 'off');
    await seedVault(dav, edge);
    await capture(edge, 'synced');
    await captureRunning(dav, edge);
    await edge.send({ type: 'set-equivalent-domains', groups: [['example.com', 'example.net', 'example.org']] });
    await edge.send({ type: 'lock' });
    await capture(edge, 'waiting');
    await edge.send({ type: 'unlock', password: master });
    await sync(edge);

    const helium = await openNative('helium', resources);
    await capture(helium, 'off');
    await restoreVault(dav, helium);
    await capture(helium, 'waiting');
    await helium.send({ type: 'webdav-enable-write', masterPassword: master });
    await sync(helium);
    await capture(helium, 'synced');
    await captureRunning(dav, helium);

    await Promise.all([edge.send({ type: 'set-equivalent-domains', groups: [['example.com', 'example.org']] }),
      helium.send({ type: 'set-equivalent-domains', groups: [['example.co.uk', 'example.com']] })]);
    await publishTogether(dav, edge, helium);
    for (const device of [edge, helium]) await sync(device);
    for (const device of [edge, helium]) await capture(device, 'conflicts');
    const conflict = await edge.send({ type: 'webdav-rule-conflicts' });
    await edge.send({ type: 'webdav-rule-conflict-choice', stamp: conflict.stamp, index: 0, choice: 'first' });
    for (const device of [edge, helium]) await sync(device);
    for (const device of [edge, helium]) {
      await captureFailure(dav, device);
      dav.state.stopNextProbe = 429;
      await sync(device).catch(() => undefined);
      assert.equal((await device.send({ type: 'webdav-status' })).paused, 429);
      await capture(device, 'blocked');
    }
    const report = { build, browsers: Object.fromEntries([edge, helium].map(device => [device.name, {
      version: device.version, pinControl: device.pinControl, captures: device.captures,
    }])) };
    await fs.writeFile(path.join(output, 'native-toolbar.json'), JSON.stringify(report, null, 2) + '\n', 'utf8');
  } finally {
    try {
      await Promise.all([...resources.contexts].map(context => context.close()));
      const temporary = await fs.realpath(os.tmpdir());
      await Promise.all([...resources.profiles].map(async profile => {
        const target = await fs.realpath(profile);
        assert.equal(path.dirname(target), temporary);
        assert.match(path.basename(target), /^vault-native-toolbar-[a-zA-Z0-9]{6}$/);
        await fs.rm(target, { recursive: true, maxRetries: 3, retryDelay: 200 });
      }));
    } finally { await dav.close(); }
  }
}

run().catch(error => { console.error(error); process.exitCode = 1; });
