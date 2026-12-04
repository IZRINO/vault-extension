const { expect } = require('@playwright/test');
const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const { once } = require('node:events');
const fs = require('node:fs/promises');
const { createServer, request } = require('node:http');
const os = require('node:os');
const path = require('node:path');
const { extensionBuildHash } = require('./browser-fixtures.cjs');
const { openBrowser, publishTogether } = require('./test-pack-sync.cjs');
const { webdavFixture } = require('./webdav-fixture.cjs');

const names = ['edge', 'helium'];
const devices = { edge: 'Edge Wave 3 fixture', helium: 'Helium Wave 3 fixture' };
const master = 'Synthetic-Wave3-Master#62';
const wrong = 'Synthetic-Wave3-Wrong#62';
const password = 'Synthetic-Wave3-Initial#62';
const newest = 'Wave 3 newest version only';
const folder = 'wave-3-private-directory';
const root = `/dav/${folder}/`;
const upstreamHeaders = { 'x-request-id': 'wave3-synthetic-request-id', 'set-cookie': 'wave3-cookie=synthetic' };
const bodyMarker = 'wave3-synthetic-response-body';
const weakTag = 'wave3-synthetic-weak-etag';
const proof = { method: 'master', secret: master };
const recordPath = /\/(?:pack-root\.txt|versions\/v_[a-f0-9]+\.txt|packages\/p_[a-f0-9]+\.(?:bin|json))$/;
const mutations = new Set(['MKCOL', 'PUT', 'MOVE', 'DELETE']);
const diagnosticsMode = process.argv.includes('--diagnostics');
const output = path.resolve(process.env.VAULT_TEST_OUTPUT ||
  (diagnosticsMode ? 'test-results/wave-3/diagnostic-faults' : 'test-results/wave-3'));
const button = (page, name) => page.getByRole('button', { name, exact: true });
const alert = (page, text) => page.getByRole('alert').filter({ hasText: text });
const sync = device => device.send({ type: 'webdav-sync' });
const status = device => device.send({ type: 'webdav-status' });
const list = device => device.send({ type: 'list' });
const conflicts = device => device.send({ type: 'webdav-conflicts' });
const keys = (object, allowed) => Object.keys(object).every(key => allowed.includes(key));
const auth = (username, password) => 'Basic ' + Buffer.from(`${username}:${password}`).toString('base64');

async function diagnosticProxy(dav) {
  const clients = Object.fromEntries(names.map(name => [name, {
    username: `wave3-synthetic-account-${name}`, password: `wave3-synthetic-app-password-${name}`, requests: [],
  }]));
  const server = createServer((incoming, outgoing) => {
    const pathname = new URL(incoming.url, 'http://127.0.0.1').pathname;
    const client = Object.values(clients).find(({ username }) =>
      Buffer.from(incoming.headers.authorization?.slice(6) ?? '', 'base64').toString().startsWith(`${username}:`));
    const observed = { method: incoming.method, pathname, status: null };
    if (incoming.method === 'MOVE' && incoming.headers.destination) {
      observed.destination = new URL(incoming.headers.destination).pathname;
      observed.overwrite = incoming.headers.overwrite;
    }
    client?.requests.push(observed);
    const fail = status => {
      observed.status = status;
      outgoing.writeHead(status, { ...upstreamHeaders, 'content-type': 'text/plain' }).end(bodyMarker);
    };
    if (!client || incoming.headers.authorization !== auth(client.username, client.password)) {
      incoming.resume();
      fail(401);
      return;
    }
    if (incoming.method === 'PROPFIND' && pathname === root && client.stopConnection) {
      incoming.resume();
      fail(client.stopConnection);
      client.stopConnection = undefined;
      return;
    }
    const upstream = request({ hostname: '127.0.0.1', port: dav.port, path: incoming.url, method: incoming.method,
      headers: { ...incoming.headers, authorization: auth(dav.config.username, dav.state.password) } }, response => {
      observed.status = response.statusCode;
      if (client.readFault && incoming.method === 'GET' && response.statusCode === 200 &&
          pathname.startsWith(`${root}pack_verify_`)) {
        const headers = { ...response.headers, ...upstreamHeaders };
        if (client.readFault === 'body_empty') {
          response.resume();
          outgoing.writeHead(200, { ...headers, connection: 'close' });
          outgoing.flushHeaders();
          outgoing.end();
          return;
        }
        if (client.readFault === 'body_mismatch') {
          response.resume();
          outgoing.writeHead(200, headers).end(Buffer.alloc(Number(headers['content-length']), bodyMarker));
          return;
        }
        if (client.readFault === 'etag_missing') delete headers.etag;
        if (client.readFault === 'etag_weak') headers.etag = `W/"${weakTag}"`;
        outgoing.writeHead(200, headers);
        response.pipe(outgoing);
      } else if ([405, 503].includes(response.statusCode) && incoming.method !== 'MKCOL') {
        response.resume();
        fail(response.statusCode);
      } else {
        outgoing.writeHead(response.statusCode, { ...response.headers, ...upstreamHeaders });
        response.pipe(outgoing);
      }
    });
    upstream.on('error', () => outgoing.destroy());
    outgoing.on('close', () => upstream.destroy());
    incoming.pipe(upstream);
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  return {
    clients,
    config: ({ username, password }, directory = folder) => ({
      ...dav.config, base: `http://127.0.0.1:${server.address().port}/dav/`, folder: directory, username, password,
    }),
    close: () => new Promise((resolve, reject) => server.close(error => error ? reject(error) : resolve())),
  };
}

async function tabTo(page, control) {
  await expect(control).toBeVisible({ timeout: 15000 });
  for (let count = 0; count < 50; count++) {
    if (await control.evaluate(node => document.activeElement === node)) return;
    await page.keyboard.press('Tab');
  }
  await expect(control, 'Keyboard navigation must reach the control').toBeFocused();
}

async function activate(page, control) {
  await expect(control).toBeEnabled();
  await tabTo(page, control);
  await page.keyboard.press('Enter');
}

async function insert(page, control, value) {
  await tabTo(page, control);
  await page.keyboard.press('Control+a');
  await page.keyboard.insertText(value);
}

async function assertNarrow(page, selector) {
  assert.deepEqual(page.viewportSize(), { width: 330, height: 600 });
  await expect.poll(() => page.locator(selector).evaluateAll(nodes =>
    nodes.length > 0 && nodes.every(node => node.scrollWidth <= node.clientWidth + 1))).toBe(true);
}

async function settings(page) {
  await page.reload();
  await activate(page, button(page, '设置'));
  await activate(page, page.getByRole('button', { name: /^网盘连接/ }));
  await expect(page.getByRole('heading', { name: '已保存的连接', exact: true })).toBeVisible();
}

async function login(device, title, secret, id = '') {
  const item = id ? await device.send({ type: 'get-edit', id }) : {
    id, data: { kind: 'login', username: title, uris: [{ uri: 'https://wave3.example.test' }] },
  };
  item.title = title;
  item.data.password = secret;
  await device.send({ type: 'upsert', itemJson: JSON.stringify(item) });
}

function remoteFiles(dav) {
  return [...dav.objects].filter(([key]) => recordPath.test(key)).map(([key, object]) =>
    [key, createHash('sha256').update(object.bytes).digest('hex')]).sort();
}

function assertNoCloudWrite(requests) {
  assert(!requests.some(row => mutations.has(row.method)), 'Observed a WebDAV mutation during a local operation');
}

async function stageAndResolve(dav, all, name) {
  const device = all[name];
  const title = `Wave 3 credential for ${name}`;
  const secrets = Object.fromEntries(names.map(peer => [devices[peer], `Synthetic-Wave3-${peer}-choice#62`]));
  await login(all.edge, title, password);
  await sync(all.edge);
  await sync(all.helium);
  const { id } = (await list(all.edge)).find(row => row.title === title);
  await Promise.all(names.map(peer => login(all[peer], title, secrets[devices[peer]], id)));
  await publishTogether(dav, all.edge, all.helium);
  for (const peer of names) await sync(all[peer]);
  const { rows } = await conflicts(device);
  assert.equal(rows.length, 1);
  const [row] = rows;
  assert.equal(row.id, id);
  assert.deepEqual(row.fields, ['data.password']);
  assert.deepEqual([row.ours.source, row.theirs.source].sort(), Object.values(devices).sort());

  await settings(device.view);
  const [page] = await Promise.all([device.view.context().waitForEvent('page'),
    activate(device.view, button(device.view, '处理 1 项同步冲突'))]);
  try {
    await page.waitForURL('**/sidepanel.html?view=conflicts');
    await page.setViewportSize({ width: 330, height: 600 });
    const heading = page.getByRole('heading', { name: '同步冲突 · 1', exact: true });
    await expect(heading).toBeFocused();
    const summary = page.locator('summary').filter({ hasText: title });
    await activate(page, summary);
    const versions = page.getByRole('list', { name: '参与对比的版本' });
    for (const label of ['共同版本', '版本 A', '版本 B', ...Object.values(devices)]) await expect(versions).toContainText(label);
    await expect(versions.locator('time[datetime]')).toHaveCount(3);
    await assertNarrow(page, 'main, .sync-diff-row');
    const content = page.getByRole('main');
    const assertMasked = async () => {
      const text = await content.textContent();
      assert(text.includes('••••••••'), 'Expected protected conflict fields to show a password mask');
      assert(![password, ...Object.values(secrets)].some(value => text.includes(value)), 'Secret appeared in unverified conflict DOM');
    };
    await assertMasked();
    await page.screenshot({ path: path.join(output, `${name}-conflict-330.png`) });
    await activate(page, button(page, '全部选版本 A'));
    await activate(page, button(page, '预览 1 项裁决'));
    await expect(page.getByRole('heading', { name: '合并结果' })).toBeFocused();
    await expect(page.getByText('确认裁决后先保存到本机，网盘将在同步时更新。')).toBeVisible();
    await expect(page.locator('.sync-result-item')).toBeVisible();
    await assertMasked();
    const before = remoteFiles(dav), traffic = device.client.requests.length;
    const passwordField = page.getByLabel('当前主密码', { exact: true });
    await insert(page, passwordField, wrong);
    await activate(page, button(page, '确认裁决'));
    await expect(alert(page, '主密码验证失败')).toBeVisible();
    assert.equal((await conflicts(device)).rows.length, 1);
    await insert(page, passwordField, master);
    await activate(page, button(page, '确认裁决'));
    await expect(heading).toHaveCount(0);
    assert.equal((await conflicts(device)).rows.length, 0);
    assert.equal((await device.send({ type: 'get', id })).data.password, secrets[row.ours.source]);
    assertNoCloudWrite(device.client.requests.slice(traffic));
    assert.deepEqual(remoteFiles(dav), before);
    await sync(device);
    const peer = all[names.find(other => other !== name)];
    await sync(peer);
    assert.equal((await conflicts(peer)).rows.length, 0);
    assert.equal((await peer.send({ type: 'get', id })).data.password, secrets[row.ours.source]);
    return { comparedVersions: 3, namedDevices: true, masked: true, rejectedWrongMaster: true, localThenPeer: true };
  } finally {
    await page.close();
  }
}

function assertSafeReport(text, diagnostic, code, method, statusCode, markers) {
  const forbidden = [...markers, folder, '/dav/', 'http://', '127.0.0.1', 'Basic ', 'authorization',
    'cookie', 'request-id', 'Vault WebDAV pack test', 'D:multistatus', 'fixture-'];
  assert(!forbidden.some(marker => text.toLowerCase().includes(marker.toLowerCase())), 'Diagnostic contained a forbidden marker');
  assert(keys(diagnostic, ['provider', 'protocol', 'code', 'steps']));
  assert.equal(diagnostic.provider, 'custom');
  assert(['unknown', 'pack'].includes(diagnostic.protocol));
  assert.equal(diagnostic.code, code);
  for (const step of diagnostic.steps) {
    assert(keys(step, ['phase', 'method', 'writeMethod', 'status', 'code', 'etag', 'declaredBytes', 'receivedBytes', 'time']));
    assert(['connection', 'target', 'readback', 'exclusive_create', 'unchanged', 'move_source',
      'move_destination', 'versions', 'cleanup', 'publish'].includes(step.phase));
    assert([undefined, 'PROPFIND', 'GET', 'HEAD', 'PUT', 'MOVE', 'DELETE', 'MKCOL'].includes(step.method));
    assert([undefined, 'put', 'move'].includes(step.writeMethod));
    assert([undefined, 'missing', 'weak', 'strong'].includes(step.etag));
    assert([undefined, 'auth_failed', 'permission_denied', 'rate_limited', 'network', 'http_error', 'directory_unverified',
      'body_empty', 'body_mismatch', 'etag_missing', 'etag_weak', 'exclusive_create_ignored',
      'atomic_write_unsupported', 'write_unverified'].includes(step.code));
    assert(step.status === 'unknown' || Number.isInteger(step.status) && step.status >= 100 && step.status <= 599);
    for (const bytes of [step.declaredBytes, step.receivedBytes]) assert(bytes === undefined || Number.isSafeInteger(bytes) && bytes >= 0);
    assert(Number.isSafeInteger(step.time) && step.time > 0);
  }
  assert(diagnostic.steps.some(step => step.method === method && step.status === statusCode));
}

async function reportText(page) {
  const summary = page.locator('summary').filter({ hasText: '技术详情' });
  const fold = page.locator('details').filter({ has: summary });
  const shown = fold.locator('pre');
  await expect(summary).toBeVisible({ timeout: 20000 });
  await expect(fold).not.toHaveAttribute('open', '');
  await expect(shown).toBeHidden();
  await activate(page, summary);
  const text = await shown.innerText();
  return { text, diagnostic: JSON.parse(text), shown };
}

async function verifyCopied(page, text) {
  // Keep system clipboard untouched while observing the real page's copy action.
  await page.evaluate(() => {
    Object.defineProperty(navigator.clipboard, 'writeText', { configurable: true, value: async value => {
      window.wave3CopiedDiagnostic = value;
    } });
  });
  try {
    await activate(page, button(page, '复制脱敏诊断'));
    await expect(page.getByText('已复制脱敏诊断。', { exact: true })).toBeVisible();
    assert(await page.evaluate(expected => window.wave3CopiedDiagnostic === expected, text),
      'Rendered and copied diagnostic differ');
  } finally {
    await page.evaluate(() => {
      delete navigator.clipboard.writeText;
      delete window.wave3CopiedDiagnostic;
    });
  }
}

async function verifyPauses(device, markers) {
  const { client, view: page } = device;
  await settings(page);
  const results = [];
  for (const [statusCode, code, message] of [
    [401, 'auth_failed', '请核对账号和应用专用密码'],
    [403, 'permission_denied', '请核对账号对同步目录的读写权限'],
    [429, 'rate_limited', '请稍后重测连接'],
  ]) {
    if (statusCode === 401) client.password += '-rotated';
    else client.stopConnection = statusCode;
    const at = client.requests.length;
    await activate(page, button(page, '重测已保存的连接'));
    await expect(alert(page, message)).toBeVisible({ timeout: 20000 });
    await expect(page.getByText('已暂停', { exact: true })).toBeVisible();
    assert(client.requests.slice(at).some(row => row.method === 'PROPFIND' && row.status === statusCode));
    const { text, diagnostic } = await reportText(page);
    assertSafeReport(text, diagnostic, code, 'PROPFIND', statusCode, markers);
    assert.equal((await status(device)).paused, statusCode);
    const stopped = client.requests.length;
    assert.equal((await sync(device)).kind, 'paused');
    await device.send({ type: 'lock' });
    assert.equal((await device.send({ type: 'unlock', password: master })).unlocked, true);
    // Let the real unlock-triggered background check pass its 1.2 s scheduling delay.
    await new Promise(resolve => setTimeout(resolve, 1500));
    assert.equal(client.requests.length, stopped);
    assert.equal((await status(device)).paused, statusCode);
    await settings(page);
    if (statusCode === 401) {
      await activate(page, button(page, '修正连接设置'));
      await insert(page, page.getByLabel('应用专用密码', { exact: true }), client.password);
      await expect(page.locator('.dav-diagnostic')).toHaveCount(0);
      await activate(page, button(page, '测试并保存连接'));
    } else {
      await activate(page, button(page, '重测并保存连接'));
    }
    await expect(page.getByText('找到已有密码库。连接测试已完成。', { exact: true })).toBeVisible();
    assert.equal((await status(device)).paused, undefined);
    assert.equal((await status(device)).writeVerified, false);
    results.push(statusCode);
  }
  return results;
}

async function verifyHistory(dav, device, name) {
  const { client, view: page } = device;
  await settings(page);
  const trigger = button(page, '查看历史版本');
  const heading = page.getByRole('heading', { name: '网盘历史', exact: true });
  const versions = page.getByRole('list', { name: '可预览的网盘版本' });
  const beforeList = client.requests.length;
  dav.state.beforePackList = () => 503;
  try {
    await activate(page, trigger);
    await expect(page.getByRole('alert')).toBeVisible({ timeout: 20000 });
    assert(client.requests.slice(beforeList).some(row => row.method === 'PROPFIND' && row.pathname === `${root}versions/` && row.status === 503));
    dav.state.beforePackList = undefined;
    await activate(page, button(page, '重试读取历史'));
    await expect(heading).toBeFocused();
    await expect(versions).toBeVisible({ timeout: 20000 });
    const ordered = versions.getByRole('button');
    await expect(ordered.first()).toContainText('当前网盘版本');
    await activate(page, ordered.nth(1));
    const preview = page.getByRole('heading', { name: '恢复预览', exact: true });
    await expect(preview).toBeFocused({ timeout: 20000 });
    await expect(page.getByText('此版本仅可恢复到本机。', { exact: true })).toBeVisible();
    await expect(page.getByText(/将移除 1 条/)).toBeVisible();
    await expect(button(page, '恢复并发布到网盘')).toHaveCount(0);
    await assertNarrow(page, '.sync-history, .sync-history-list');
    await page.screenshot({ path: path.join(output, `${name}-history-330.png`) });
    const before = remoteFiles(dav), traffic = client.requests.length;
    const passwordField = page.getByLabel('主密码', { exact: true });
    await insert(page, passwordField, wrong);
    await activate(page, button(page, '仅恢复到本机'));
    await expect(alert(page, '主密码验证失败')).toBeVisible({ timeout: 20000 });
    await expect(preview).toBeFocused();
    assert((await list(device)).some(item => item.title === newest && !item.trashed));
    await insert(page, passwordField, master);
    await activate(page, button(page, '仅恢复到本机'));
    await expect(page.getByText('历史恢复仅保存在本机。启用网盘写入后，本机变更将参与同步。', { exact: true })).toBeVisible();
    await expect(trigger).toBeFocused();
    assert(!(await list(device)).some(item => item.title === newest && !item.trashed));
    assert.equal((await status(device)).localRestoreHeld, true);
    assert.deepEqual(remoteFiles(dav), before);
    const restoreTraffic = client.requests.slice(traffic);
    assertNoCloudWrite(restoreTraffic);
    assert(restoreTraffic.some(row => row.method === 'PROPFIND'), 'Expected current version revalidation during confirmation');
    return { listRetried: true, rejectedWrongMaster: true, localOnly: true,
      confirmReadRequests: restoreTraffic.length, confirmMutationRequests: 0 };
  } finally {
    dav.state.beforePackList = undefined;
  }
}

async function verifyBlockedWrite(dav, device, name, markers) {
  const { client, view: page } = device;
  const draft = `Wave 3 local draft ${name}`;
  await login(device, draft, password);
  await activate(page, button(page, '验证写入能力'));
  await insert(page, page.getByLabel('当前主密码', { exact: true }), master);
  const traffic = client.requests.length, before = remoteFiles(dav);
  dav.state.ignorePutAbsent = true;
  try {
    await activate(page, button(page, '验证并启用网盘写入'));
    await expect(alert(page, '网盘不支持正常发布所需的安全写入')).toBeVisible({ timeout: 20000 });
  } finally {
    dav.state.ignorePutAbsent = false;
  }
  assert.equal((await status(device)).writeVerified, false);
  assert.deepEqual(remoteFiles(dav), before);
  assert((await list(device)).some(item => item.title === draft && !item.trashed));
  const probes = client.requests.slice(traffic);
  assert(probes.some(row => row.method === 'PUT' && row.status === 201 && row.pathname.includes('pack_verify_')));
  assert(!probes.some(row => mutations.has(row.method) && (recordPath.test(row.pathname) || recordPath.test(row.destination ?? ''))));
  const { text, diagnostic, shown } = await reportText(page);
  assertSafeReport(text, diagnostic, 'atomic_write_unsupported', 'MOVE', 405, markers);
  assert(diagnostic.steps.some(step => step.code === 'exclusive_create_ignored' && step.writeMethod === 'put'));
  await shown.screenshot({ path: path.join(output, `${name}-safe-diagnostic.png`) });

  await verifyCopied(page, text);
  await activate(page, button(page, '取消'));
  await expect(page.locator('.dav-diagnostic')).toHaveCount(0);
  return { blocked: true, localDraftPreserved: true, foldedByDefault: true, clipboard: 'page-scoped assertion',
    safeRenderAndCopy: true };
}

async function seedVault(device, input) {
  await device.send({ type: 'create', masterPassword: master, calibrate: false });
  await login(device, 'Wave 3 original entry', password);
  await device.send({ type: 'webdav-create', input, masterPassword: master, deviceName: devices.edge });
}

async function joinVault(device, input) {
  await device.send({ type: 'webdav-join', input, ...proof });
  const rules = await device.send({ type: 'webdav-site-rules' });
  if (rules) await device.send({ type: 'webdav-site-rules-choice', use: false, stamp: rules.stamp });
}

async function onboardingConnection(device, input, kind, feedback, expectedHttp) {
  const { view: page, client } = device;
  const connect = button(page, '连接已有网盘');
  await expect(connect.or(page.getByLabel('服务商'))).toBeVisible();
  if (await connect.isVisible()) await activate(page, connect);
  await page.getByLabel('服务商').selectOption('custom');
  for (const [label, value] of [['WebDAV 根地址', input.base], ['同步目录名', input.folder],
    ['网盘账号', input.username], ['应用专用密码', input.password]]) {
    await page.getByLabel(label, { exact: true }).fill(value);
  }
  await page.getByRole('checkbox', { name: /允许本机 HTTP 调试/ }).check();
  const at = client.requests.length;
  await activate(page, button(page, '测试连接'));
  await expect(page.getByText(feedback, { exact: true })).toBeFocused();
  const create = button(page, '验证写入并在网盘建库');
  const join = button(page, '恢复到本机');
  if (kind === 'existing') await expect(join).toBeVisible();
  else await expect(join).toHaveCount(0);
  if (kind === 'missing' || kind === 'empty') await expect(create).toBeVisible();
  else await expect(create).toHaveCount(0);
  const traffic = client.requests.slice(at);
  assertNoCloudWrite(traffic);
  assert(traffic.some(row => row.method === 'PROPFIND' && row.pathname === `/dav/${input.folder}/` && row.status === expectedHttp));
  return expectedHttp;
}

async function verifyWriteCases(dav, device, markers) {
  const { view: page, client } = device;
  await settings(page);
  const cases = [
    ['body_empty', '未收到网盘文件的内容', 'GET', 200],
    ['body_mismatch', '网盘传回的文件与预期不符', 'GET', 200],
    ['etag_missing', '网盘未提供可核对的文件版本', 'GET', 200],
    ['etag_weak', '网盘提供的文件版本无法用于验证写入', 'GET', 200],
    ['exclusive_create_ignored', '未能确认网盘会保留同名文件', 'MOVE', 204],
    ['exclusive_move_supported', undefined, 'MOVE', 412],
  ];
  const results = {};
  for (const [name, message, method, http] of cases) {
    await activate(page, button(page, '验证写入能力'));
    await insert(page, page.getByLabel('当前主密码', { exact: true }), master);
    const before = remoteFiles(dav), at = client.requests.length;
    if (method === 'GET') client.readFault = name;
    else {
      dav.state.ignorePutAbsent = true;
      dav.state.move = message ? 'replace' : 'enforce';
    }
    try {
      const submit = button(page, '验证并启用网盘写入');
      await activate(page, submit);
      if (message) {
        const feedback = alert(page, message);
        await expect(feedback).toBeVisible({ timeout: 20000 });
        // The final connection status refresh moves focus to the diagnostic.
        // Wait for that handoff before navigating its controls with Tab and Enter.
        await expect(feedback.locator('xpath=..')).toBeFocused({ timeout: 20000 });
      } else await expect(page.getByRole('heading', { name: '验证网盘写入', exact: true })).toHaveCount(0, { timeout: 20000 });
      const { text, diagnostic } = await reportText(page);
      assertSafeReport(text, diagnostic, message ? name : undefined, method, http, markers);
      const step = diagnostic.steps.find(step => step.method === method && step.status === http &&
        (message ? step.code === name : step.writeMethod === 'move'));
      assert(step, `Expected a matching probe step for ${name}`);
      if (method === 'GET') {
        assert.equal(step.phase, 'readback');
        assert(step.declaredBytes > 0);
        assert.equal(step.receivedBytes, name === 'body_empty' ? 0 : step.declaredBytes);
        if (name.startsWith('etag_')) assert.equal(step.etag, name === 'etag_missing' ? 'missing' : 'weak');
      } else {
        assert(diagnostic.steps.some(step => step.method === 'PUT' && step.status === 201 && step.code === 'exclusive_create_ignored'));
        assert(client.requests.slice(at).some(row => row.method === 'MOVE' && row.status === http && row.overwrite === 'F'));
        if (!message) assert(diagnostic.steps.some(step => step.phase === 'versions' && step.method === 'PROPFIND' && step.status === 207));
      }
      await verifyCopied(page, text);
      assert.equal((await status(device)).writeVerified, !message);
      assert.deepEqual(remoteFiles(dav), before);
      assert(!client.requests.slice(at).some(row => mutations.has(row.method) && (recordPath.test(row.pathname) || recordPath.test(row.destination ?? ''))));
      results[name] = { phase: step.phase, method, http, etag: step.etag, declaredBytes: step.declaredBytes,
        receivedBytes: step.receivedBytes, writeVerified: !message, productionWrites: 0, safeRenderAndCopy: true };
      if (message) {
        await activate(page, button(page, '取消'));
        await expect(page.locator('.dav-diagnostic')).toHaveCount(0);
      }
    } finally {
      client.readFault = undefined;
      dav.state.move = undefined;
      dav.state.ignorePutAbsent = false;
    }
  }
  return results;
}

async function verifyHistoryPublication(dav, all, name) {
  const device = all[name], peer = all[names.find(other => other !== name)];
  const { view: page, client } = device;
  const title = `Wave 3 published history fixture ${name}`;
  const hasTitle = async target => (await list(target)).some(item => item.title === title && !item.trashed);
  await login(device, title, password);
  assert.equal((await sync(device)).pending, false);
  await sync(peer);
  assert(await hasTitle(peer));
  await settings(page);
  const open = button(page, '查看历史版本');
  await activate(page, open);
  const versions = page.getByRole('list', { name: '可预览的网盘版本' }).getByRole('button');
  await expect(versions.first()).toContainText('当前网盘版本');
  await activate(page, versions.nth(1));
  await expect(page.getByRole('heading', { name: '恢复预览', exact: true })).toBeFocused({ timeout: 20000 });
  await expect(page.getByText('确认后会以恢复结果发布新的网盘版本。', { exact: true })).toBeVisible();
  await expect(page.getByText(/将移除 1 条/)).toBeVisible();
  await expect(button(page, '仅恢复到本机')).toHaveCount(0);
  const versionRecords = () => [...dav.objects.keys()].filter(key => /\/versions\/v_[a-f0-9]+\.txt$/.test(key));
  const before = versionRecords(), at = client.requests.length;
  await insert(page, page.getByLabel('主密码', { exact: true }), master);
  await activate(page, button(page, '恢复并发布到网盘'));
  await expect(open).toBeFocused({ timeout: 20000 });
  const added = versionRecords().filter(key => !before.includes(key));
  assert.equal(added.length, 1);
  assert(client.requests.slice(at).some(row => row.method === 'MOVE' && row.status === 201 && row.destination === added[0]));
  await sync(peer);
  assert(!await hasTitle(device) && !await hasTitle(peer));
  return { publishedVersions: added.length, appearedOnPeer: true };
}

async function verifyDiagnosticMatrix(dav, proxy, all, markers) {
  const results = Object.fromEntries(names.map(name => [name, { version: all[name].version, directories: {} }]));
  dav.folders.add('/dav/wave3-empty/');
  dav.folders.add('/dav/wave3-incomplete/');
  dav.objects.set('/dav/wave3-incomplete/synthetic.txt', { bytes: Buffer.from(bodyMarker), tag: '"fixture-unrelated"' });
  for (const name of names) {
    for (const [kind, text, http] of [
      ['missing', '目标目录还不存在。确认建库时会创建目录并在其中验证写入。', 404],
      ['empty', '已连接，目标目录为空。建库前还需验证写入。', 207],
      ['incomplete', '目录非空，但没有找到完整的密码库。请核对目录或检查远端文件。', 207],
    ]) {
      const device = all[name];
      results[name].directories[kind] = await onboardingConnection(device, proxy.config(device.client, `wave3-${kind}`), kind, text, http);
    }
  }
  await seedVault(all.edge, proxy.config(all.edge.client));
  const found = '找到已有密码库。连接测试已完成。';
  results.helium.directories.existing = await onboardingConnection(all.helium, proxy.config(all.helium.client), 'existing', found, 207);
  await joinVault(all.helium, proxy.config(all.helium.client));
  await settings(all.edge.view);
  const at = all.edge.client.requests.length;
  await activate(all.edge.view, button(all.edge.view, '重测已保存的连接'));
  await expect(all.edge.view.getByText(found, { exact: true })).toBeFocused();
  const traffic = all.edge.client.requests.slice(at);
  assertNoCloudWrite(traffic);
  assert(traffic.some(row => row.method === 'PROPFIND' && row.pathname === root && row.status === 207));
  results.edge.directories.existing = 207;

  for (const name of names) {
    console.log(`${name}: target status and write-proof diagnostics`);
    results[name].writeProof = await verifyWriteCases(dav, all[name], markers);
  }
  dav.state.move = 'enforce';
  try {
    for (const name of names) {
      console.log(`${name}: publish a restored history version`);
      results[name].historyPublished = await verifyHistoryPublication(dav, all, name);
    }
  } finally {
    dav.state.move = undefined;
  }
  return results;
}

async function run() {
  assert(process.env.VAULT_EXTENSION_PATH, 'Set VAULT_EXTENSION_PATH to the unpacked candidate ZIP');
  const extension = path.resolve(process.env.VAULT_EXTENSION_PATH);
  const build = (await extensionBuildHash(extension)).slice(0, 12);
  const { version } = JSON.parse(await fs.readFile(path.join(extension, 'manifest.json'), 'utf8'));
  await fs.mkdir(output, { recursive: true });
  const resources = { contexts: new Set(), profiles: new Set() };
  const dav = await webdavFixture();
  let proxy;
  try {
    proxy = await diagnosticProxy(dav);
    const all = {};
    for (const name of names) {
      const device = all[name] = await openBrowser(name, resources, undefined, { install: extension, profilePrefix: 'vault-wave-3-' });
      device.client = proxy.clients[name];
      await device.view.setViewportSize({ width: 330, height: 600 });
    }
    const markers = [bodyMarker, weakTag, master, wrong, password, ...Object.values(upstreamHeaders), ...names.flatMap(name => {
      const { username, password } = all[name].client;
      return [username, password, auth(username, password).slice(6), auth(username, password + '-rotated').slice(6)];
    })];
    if (diagnosticsMode) {
      const results = await verifyDiagnosticMatrix(dav, proxy, all, markers);
      const report = { build, version, viewport: { width: 330, height: 600 }, results };
      await fs.writeFile(path.join(output, 'wave-3-webdav-faults.json'), JSON.stringify(report, null, 2) + '\n', 'utf8');
      console.log(JSON.stringify(report));
      return;
    }
    await seedVault(all.edge, proxy.config(all.edge.client));
    await joinVault(all.helium, proxy.config(all.helium.client));
    await all.helium.send({ type: 'webdav-enable-write', masterPassword: master });
    const enrolled = await all.helium.send({ type: 'webdav-devices' });
    await all.helium.send({ type: 'webdav-device-change', action: enrolled.registered ? 'rename' : 'register',
      id: enrolled.active, name: devices.helium, proof });
    await sync(all.helium);
    await sync(all.edge);

    const results = {};
    for (const name of names) {
      console.log(`${name}: 330x600 keyboard conflict review`);
      results[name] = { version: all[name].version, conflict: await stageAndResolve(dav, all, name) };
    }
    await login(all.edge, newest, password);
    await sync(all.edge);
    await sync(all.helium);
    for (const name of names) {
      const device = all[name];
      const result = results[name];
      console.log(`${name}: settings authentication, permissions, rate limit, history and write proof`);
      result.pauses = await verifyPauses(device, markers);
      result.history = await verifyHistory(dav, device, name);
      result.writeProof = await verifyBlockedWrite(dav, device, name, markers);
    }
    const report = { build, version, viewport: { width: 330, height: 600 }, results };
    await fs.writeFile(path.join(output, 'wave-3-webdav.json'), JSON.stringify(report, null, 2) + '\n', 'utf8');
    console.log(JSON.stringify(report));
  } finally {
    const cleanup = settled => {
      for (const result of settled) if (result.status === 'rejected') {
        console.error('Wave 3 fixture cleanup failed', result.reason);
        process.exitCode = 1;
      }
    };
    cleanup(await Promise.allSettled([...resources.contexts].map(context => context.close())));
    cleanup(await Promise.allSettled([...resources.profiles].map(async profile => {
      assert.equal(path.dirname(profile), path.resolve(os.tmpdir()));
      assert(path.basename(profile).startsWith('vault-wave-3-'));
      await fs.rm(profile, { recursive: true, maxRetries: 3, retryDelay: 200 });
    })));
    if (proxy) await proxy.close();
    await dav.close();
  }
}

run().catch(error => { console.error(error); process.exitCode = 1; });
