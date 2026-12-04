const { expect } = require('@playwright/test');
const assert = require('node:assert/strict');
const { execFile } = require('node:child_process');
const { createHash } = require('node:crypto');
const { once } = require('node:events');
const fs = require('node:fs/promises');
const { createServer } = require('node:http');
const os = require('node:os');
const path = require('node:path');
const { promisify } = require('node:util');
const { extensionBuildHash } = require('./browser-fixtures.cjs');
const { openBrowser } = require('./test-pack-sync.cjs');
const { webdavFixture } = require('./webdav-fixture.cjs');

const root = path.resolve(__dirname, '..');
const prefix = 'vault-wave-4-old-client-';
const vaultRoot = '/dav/vault/';
const vendors = {
  edge: 'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe',
  helium: 'C:/Program Files/imput/Helium/Application/chrome.exe',
};
const releases = {
  '0.2.0': { tagCommit: '883ad61f1c0ee29bd6e3b56042d085dfb625a4bc',
    sha256: '7b6f236af3be53ba04cc82b1fae0008d80c51fd814db97b6e6971458cad74d92' },
  '0.2.1': { tagCommit: '8a7300529c8c767195edc56dadabec7d8146e878',
    sha256: '8290651e647bc8b5bb4d009a6c5e65b60b116dfd147509aac7799af3a9e3932a' },
};
const master = 'Synthetic-Wave-Four-Old-Client#42';
const proof = { method: 'master', secret: master };
const fixturePassword = 'Synthetic-Wave-Four-Old-Account#42';
const baseline = 'W4 Shared baseline';
const stagedTitle = 'W4 Staged legacy edit';
const laterTitle = 'W4 Revised after staging';
const capability = 'login-marks-v1';
const marker = { form: 'wave-four-legacy-gate', username: 'wave-four-legacy-user', password: 'wave-four-legacy-pin' };
const picker = '[data-vault-mark-picker]';
const recordPattern = /^\/dav\/vault\/versions\/v_[0-9a-f]{32}\.txt$/;
const writeMethods = new Set(['PUT', 'MOVE', 'MKCOL', 'DELETE']);
const sha256 = value => createHash('sha256').update(value).digest('hex');
const unpack = promisify(execFile);
const recordName = id => `${vaultRoot}versions/v_${id}.txt`;
const packageName = id => `${vaultRoot}packages/p_${id}.bin`;
const records = dav => [...dav.objects.keys()].filter(name => recordPattern.test(name)).sort();
const sync = device => device.send({ type: 'webdav-sync' });
const stageLabel = (browser, version, step) => console.log(`${browser} v${version} ${step}`);

async function checkedRelease(version, entry) {
  const zip = path.join(root, 'test-results', `release-v${version}`, `Vault-${version}-chrome-mv3.zip`);
  assert.equal(sha256(await fs.readFile(zip)), entry.sha256, `Published ZIP SHA-256 for v${version}`);
  return { ...entry, version, zip };
}

async function fixtureSite() {
  const server = createServer((req, response) => {
    if (req.url !== '/gate') { response.writeHead(404).end(); return; }
    response.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
    response.end(`<!doctype html><html lang="zh-CN"><meta charset="utf-8"><title>登录框同步测试</title>
      <style>body{margin:24px;font:16px system-ui}label{display:block;margin:12px 0}</style>
      <form id="${marker.form}">
        <label>编号 <input id="${marker.username}" autocomplete="off"></label>
        <label>密钥 <input id="${marker.password}" type="password" autocomplete="new-password"></label>
      </form></html>`);
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const origin = `http://127.0.0.1:${server.address().port}`;
  return { origin, url: origin + '/gate', close: () => new Promise(resolve => server.close(resolve)) };
}

async function unlocked(device) {
  if (!(await device.send({ type: 'status' })).unlocked) await device.send({ type: 'unlock', password: master });
  assert.equal((await device.send({ type: 'status' })).unlocked, true);
}

async function reloadInstallation(device, browser) {
  const context = device.view.context();
  const panelUrl = device.view.url();
  const workerUrl = new URL('/background.js', panelUrl).href;
  const previous = context.serviceWorkers().find(worker => worker.url() === workerUrl);
  let extensions;
  const id = new URL(panelUrl).hostname;
  try {
    // Re-register the on-disk extension before waking its replacement worker.
    if (browser === 'helium') {
      extensions = await context.newPage();
      await extensions.goto('chrome://extensions/');
      const item = extensions.locator(`extensions-item[id="${id}"]`);
      await expect(item).toBeVisible();
      const developerMode = extensions.locator('extensions-toolbar #devMode');
      if (!await developerMode.evaluate(toggle => toggle.checked)) await developerMode.click();
      await expect.poll(() => developerMode.evaluate(toggle => toggle.checked)).toBe(true);
      const reload = item.locator('#dev-reload-button');
      await reload.click();
    } else {
      await device.view.evaluate(() => { setTimeout(() => chrome.runtime.reload(), 100); });
    }
    await expect.poll(() => !context.serviceWorkers().includes(previous),
      { timeout: 10000, message: 'The original extension worker stops when the installation reloads' }).toBe(true);
    const view = await context.newPage();
    await expect.poll(async () => {
      try { await view.goto(panelUrl); return 'ready'; }
      catch (error) {
        if (/net::ERR_BLOCKED_BY_CLIENT/.test(error.message)) return 'unloaded during the reload';
        throw error;
      }
    }, { timeout: 10000, message: 'The trusted extension page opens after the reload' }).toBe('ready');
    const send = message => view.evaluate(async message => {
      const reply = await chrome.runtime.sendMessage({ target: 'vault', ...message });
      if (!reply?.ok) throw new Error(reply?.error ?? 'Vault did not respond after reloading the installation');
      return reply.value;
    }, message);
    return { ...device, view, send };
  } catch (error) {
    if (extensions) {
      const items = await extensions.locator(`extensions-item[id="${id}"]`).evaluateAll(nodes => nodes.map(({ data }) => ({
        state: data?.state, version: data?.version, location: data?.location,
        installWarnings: data?.installWarnings, disableReasons: data?.disableReasons,
      })));
      const errors = await extensions.locator('extensions-load-error').evaluateAll(nodes => nodes.map(node => node.loadError));
      const developerMode = await extensions.locator('extensions-toolbar #devMode').evaluate(toggle => toggle.checked);
      throw new Error(`Reload diagnostics ${JSON.stringify({ developerMode, items, errors })}`, { cause: error });
    }
    throw error;
  } finally { await extensions?.close(); }
}

const items = device => device.send({ type: 'list' });
const titles = async device => (await items(device)).map(row => row.title).sort();
async function write(device, origin, id, title, username) {
  const current = id ? await device.send({ type: 'get-edit', id }) : {
    id, data: { kind: 'login', username, password: fixturePassword, uris: [{ uri: origin }] },
  };
  return device.send({ type: 'upsert', itemJson: JSON.stringify({ ...current, title }) });
}

// Readonly verification from the same trusted extension page. Only fingerprints
// and version metadata cross the Playwright boundary.
async function persisted(device) {
  return device.view.evaluate(async () => {
    const get = request => new Promise((resolve, reject) => {
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error);
    });
    const digest = async bytes => Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes)),
      byte => byte.toString(16).padStart(2, '0')).join('');
    const db = await get(indexedDB.open('vault-extension'));
    let files, anchor;
    try {
      const tx = db.transaction(['vault', 'remoteState'], 'readonly');
      files = await get(tx.objectStore('vault').get('active'));
      anchor = await get(tx.objectStore('remoteState').get(files.vaultId));
    } finally { db.close(); }
    const pack = anchor.pack, outbox = pack.outbox;
    return { vaultId: files.vaultId, extensionId: chrome.runtime.id, runtimeVersion: chrome.runtime.getManifest().version,
      snapshotSha256: await digest(files.snap), base: pack.base, dirty: pack.dirty,
      known: pack.known.map(version => ({ id: version.id, capability: version.requiredCapability ?? null,
        recordAuth: !!version.recordAuth?.mac })),
      outbox: outbox ? { id: outbox.version.id, parents: outbox.version.parents, sha256: await digest(outbox.ciphertext),
        recordSha256: outbox.version.sha256, bytes: outbox.ciphertext.length } : null };
  });
}

async function currentSite(device, page, type) {
  return device.view.evaluate(async ({ type, url }) => {
    const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
    if (tab?.url !== url) throw new Error('The fixture site is no longer the active browser tab');
    const reply = await chrome.runtime.sendMessage({
      target: 'vault-autofill', type, page: { url, tabId: tab.id, windowId: tab.windowId },
    });
    if (!reply?.ok) throw new Error(reply?.error ?? 'The marking controller did not respond');
    return reply.value;
  }, { type, url: page.url() });
}

async function clickPicker(page, session, label) {
  const button = async () => (await session.send('Accessibility.getFullAXTree')).nodes.find(node =>
    !node.ignored && node.role?.value === 'button' && node.name?.value === label);
  await expect.poll(async () => !!await button(), { message: `Actual mark picker control ${label}` }).toBe(true);
  const node = await button();
  assert(!node.properties?.some(property => property.name === 'disabled' && property.value.value));
  const { quads } = await session.send('DOM.getContentQuads', { backendNodeId: node.backendDOMNodeId });
  assert(quads[0], 'The closed-shadow picker control must be visible');
  const [x1, y1, , , x3, y3] = quads[0];
  await page.mouse.click((x1 + x3) / 2, (y1 + y3) / 2);
}

async function visitSite(device, site, action) {
  const page = await device.view.context().newPage();
  try {
    await page.goto(site.url);
    await page.bringToFront();
    return await action(page);
  } finally { await page.close(); }
}

async function createMark(device, site) {
  return visitSite(device, site, async page => {
    await expect.poll(async () => {
      try { await currentSite(device, page, 'mark-start'); return true; }
      catch (error) {
        if (/此网页尚不能标记/.test(error.message)) return false;
        throw error;
      }
    }).toBe(true);
    await expect(page.locator(picker)).toBeVisible();
    const session = await page.context().newCDPSession(page);
    try {
      await page.locator(`#${marker.username}`).click();
      await clickPicker(page, session, '密码');
      await page.locator(`#${marker.password}`).click();
      await clickPicker(page, session, '保存标记');
      await expect(page.locator(picker)).toHaveCount(0);
      const { marks } = await currentSite(device, page, 'mark-manage');
      assert.equal(marks.length, 1);
      const [mark] = marks;
      assert.equal(mark.form.id, marker.form);
      assert.equal(mark.fields.username.id, marker.username);
      assert.equal(mark.fields.password.id, marker.password);
      assert.equal(mark.enabled, true);
      return mark;
    } finally { await session.detach(); }
  });
}

async function join(device, config) {
  await device.send({ type: 'webdav-join', input: config, ...proof });
  const rules = await device.send({ type: 'webdav-site-rules' });
  if (rules) await device.send({ type: 'webdav-site-rules-choice', use: false, stamp: rules.stamp });
  await device.send({ type: 'webdav-enable-write', masterPassword: master });
  assert.equal((await device.send({ type: 'webdav-status' })).writeVerified, true);
}

function record(dav, name) {
  const object = dav.objects.get(name);
  assert(object, `Expected WebDAV version record ${name}`);
  const [fields, mac] = JSON.parse(object.bytes.toString('utf8'));
  assert.equal(Buffer.from(mac, 'base64').length, 32);
  return { fields, wireSha256: sha256(object.bytes), bytes: object.bytes.length };
}

function classifications(requests) {
  return Object.fromEntries([...new Set(requests.map(request => request.method))].sort()
    .map(method => [method, requests.filter(request => request.method === method).length]));
}

async function checkedTempDirectory(directory) {
  const resolved = await fs.realpath(directory);
  assert.equal(path.dirname(resolved), await fs.realpath(os.tmpdir()));
  assert(path.basename(resolved).startsWith(prefix), 'Only remove a directory created by this fixture');
  return resolved;
}

async function compatibilityCase(browser, release, candidate) {
  const resources = { profiles: new Set(), contexts: new Set() };
  const installRoot = await fs.mkdtemp(path.join(os.tmpdir(), prefix));
  resources.profiles.add(installRoot);
  const install = path.join(installRoot, 'extension');
  const launch = profile => openBrowser(browser, resources, profile, { install, profilePrefix: prefix, args: ['--no-proxy-server'] });
  let dav, site;
  try {
    await fs.mkdir(install);
    await unpack('tar.exe', ['-xf', release.zip, '-C', install], { windowsHide: true });
    const manifest = JSON.parse(await fs.readFile(path.join(install, 'manifest.json'), 'utf8'));
    assert.equal(manifest.version, release.version);
    const releaseBuild = await extensionBuildHash(install);

    dav = await webdavFixture();
    site = await fixtureSite();
    stageLabel(browser, release.version, 'staging the authenticated old snapshot');
    const old = await launch();
    const oldProfile = old.profile;
    await old.send({ type: 'create', masterPassword: master });
    await write(old, site.origin, '', baseline, 'shared-account');
    await old.send({ type: 'webdav-create', input: dav.config, masterPassword: master, deviceName: 'Legacy fixture' });
    const initial = await persisted(old);
    assert.equal(initial.runtimeVersion, release.version);
    const oldRoot = record(dav, vaultRoot + 'pack-root.txt');
    assert.equal(oldRoot.fields.length, 9);
    assert.equal(oldRoot.fields[2], initial.vaultId);
    assert.equal((await old.send({ type: 'webdav-status' })).writeVerified, true);
    dav.state.packCommitFailure = 'before';
    const prepareStart = dav.requests.length;
    await write(old, site.origin, '', stagedTitle, 'legacy-account');
    await assert.rejects(sync(old), /无法连接/);
    const staged = await persisted(old);
    assert(staged.outbox, 'The old client must durably stage a real outbox');
    assert.deepEqual(staged.outbox.parents, [oldRoot.fields[1]]);
    assert.equal(staged.outbox.sha256, staged.outbox.recordSha256);
    const oldRecord = recordName(staged.outbox.id), oldPackage = packageName(staged.outbox.id);
    assert.equal(sha256(dav.objects.get(oldPackage).bytes), staged.outbox.sha256);
    assert.equal(dav.objects.has(oldRecord), false);
    assert(dav.requests.slice(prepareStart).some(request => request.method === 'PUT' && request.path === oldRecord));

    const queuedItem = (await items(old)).find(item => item.title === stagedTitle);
    assert(queuedItem?.id);
    await write(old, site.origin, queuedItem.id, laterTitle, 'legacy-account');
    const revised = await persisted(old);
    assert.deepEqual(revised.outbox, staged.outbox);
    assert.notEqual(revised.snapshotSha256, staged.snapshotSha256);
    assert.equal(revised.dirty, true);
    const localTitles = [baseline, laterTitle].sort();
    assert.deepEqual(await titles(old), localTitles);
    await old.close();
    dav.state.packCommitFailure = undefined;

    stageLabel(browser, release.version, 'publishing a marked version from the candidate');
    const author = await openBrowser(browser, resources, undefined,
      { install: candidate.install, profilePrefix: prefix, args: ['--no-proxy-server'] });
    await join(author, dav.config);
    const authorBefore = await persisted(author);
    assert.equal(authorBefore.vaultId, initial.vaultId);
    assert.equal(authorBefore.runtimeVersion, candidate.version);
    assert.deepEqual(await titles(author), [baseline]);
    assert.deepEqual(records(dav), []);
    const createdMark = await createMark(author, site);
    const authorResult = await sync(author);
    assert.equal(authorResult.pending, false);
    const [markedName] = records(dav);
    assert.deepEqual(records(dav), [markedName]);
    const marked = record(dav, markedName);
    const markedId = marked.fields[1];
    assert.equal(marked.fields.length, 10);
    assert.equal(marked.fields[2], initial.vaultId);
    assert.equal(marked.fields[9], capability);
    assert.deepEqual(marked.fields[3], [oldRoot.fields[1]]);
    assert.equal((await persisted(author)).base, markedId);
    await author.close();

    stageLabel(browser, release.version, 'reopening the old browser profile and checking for writes');
    const legacyRoundStart = dav.requests.length;
    const restarted = await launch(oldProfile);
    const reopened = await persisted(restarted);
    assert.equal(reopened.extensionId, initial.extensionId);
    assert.equal(reopened.runtimeVersion, release.version);
    assert.equal(reopened.snapshotSha256, revised.snapshotSha256);
    assert.deepEqual(reopened.outbox, staged.outbox);
    await unlocked(restarted);
    assert.deepEqual(await titles(restarted), localTitles);
    await assert.rejects(sync(restarted), /请升级后重试/);
    assert.equal((await restarted.send({ type: 'webdav-status' })).pending, true);
    assert.deepEqual(await titles(restarted), localTitles);
    const stopped = await persisted(restarted);
    assert.deepEqual(stopped.outbox, staged.outbox);
    assert.equal(stopped.snapshotSha256, revised.snapshotSha256);
    await restarted.close();
    const legacyRound = dav.requests.slice(legacyRoundStart);
    const writeAttempts = legacyRound.filter(request => writeMethods.has(request.method));
    assert.deepEqual(writeAttempts, []);
    assert(legacyRound.some(request => request.method === 'PROPFIND' && request.path === vaultRoot + 'versions/'));
    const seen = dav.transfers.slice(legacyRoundStart).find(transfer =>
      transfer.method === 'GET' && transfer.path === markedName && transfer.downloadBytes === marked.bytes);
    assert(seen, 'The actual older extension must read the newly enumerated version record');
    assert.equal(dav.objects.has(oldRecord), false);

    stageLabel(browser, release.version, 'upgrading the same profile and checking the merged result');
    const temp = await checkedTempDirectory(installRoot);
    const resolvedInstall = await fs.realpath(install);
    assert.equal(path.dirname(resolvedInstall), temp);
    await fs.rename(resolvedInstall, path.join(temp, 'previous-extension'));
    await fs.cp(candidate.install, install, { recursive: true, errorOnExist: true, force: false });
    assert.equal(await extensionBuildHash(install), candidate.buildSha256);
    const upgraded = await reloadInstallation(await launch(oldProfile), browser);
    const installed = await persisted(upgraded);
    assert.equal(installed.extensionId, initial.extensionId);
    assert.equal(installed.runtimeVersion, candidate.version);
    assert.deepEqual(installed.outbox, staged.outbox);
    assert.equal(installed.snapshotSha256, revised.snapshotSha256);

    const upgradeRoundStart = dav.requests.length;
    await unlocked(upgraded);
    await expect.poll(async () => (await sync(upgraded)).pending, { timeout: 15000, message: 'The upgraded outbox must settle' }).toBe(false);
    const after = await persisted(upgraded);
    assert.equal(after.vaultId, initial.vaultId);
    assert.equal(after.outbox, null);
    assert.equal(after.dirty, false);
    assert.notEqual(after.base, markedId);
    assert.deepEqual(after.known.find(version => version.id === markedId), { id: markedId, capability, recordAuth: true });
    assert.deepEqual(await titles(upgraded), localTitles);
    assert.equal((await items(upgraded)).find(item => item.title === laterTitle).id, queuedItem.id);
    const merged = record(dav, recordName(after.base));
    assert.deepEqual(merged.fields[3], [markedId]);
    assert.equal(merged.fields[9], capability);
    assert.deepEqual(records(dav), [markedName, recordName(after.base)].sort());
    assert.equal(dav.objects.has(oldRecord), false);
    assert.equal(sha256(dav.objects.get(oldPackage).bytes), staged.outbox.sha256);
    assert.equal(record(dav, markedName).wireSha256, marked.wireSha256);
    const upgradeRound = dav.requests.slice(upgradeRoundStart);
    assert(upgradeRound.some(request => request.method === 'PUT' && request.path === recordName(after.base)));
    assert.equal(upgradeRound.some(request => writeMethods.has(request.method) && [oldRecord, oldPackage].includes(request.path)), false);
    await visitSite(upgraded, site, async page => {
      const { marks } = await currentSite(upgraded, page, 'mark-manage');
      assert.equal(marks.length, 1);
      assert.deepEqual(marks[0].fields, createdMark.fields);
      assert.deepEqual(marks[0].form, createdMark.form);
      assert.equal(marks[0].id, createdMark.id);
      assert.equal(marks[0].revision, createdMark.revision);
      assert.equal(marks[0].pending, undefined);
      assert.equal(marks[0].enabled, true);
    });
    assert.equal(record(dav, vaultRoot + 'pack-root.txt').wireSha256, oldRoot.wireSha256);
    for (const { bytes } of dav.objects.values()) {
      for (const secret of [fixturePassword, laterTitle, ...Object.values(marker)]) {
        assert.equal(bytes.includes(secret), false, 'Remote fixture files must contain no plaintext marker or login data');
      }
    }
    return { browser, browserVersion: upgraded.version, oldRuntimeVersion: reopened.runtimeVersion,
      release: { version: release.version, tagCommit: release.tagCommit, zipSha256: release.sha256, buildSha256: releaseBuild },
      candidate: { runtimeVersion: installed.runtimeVersion, buildSha256: candidate.buildSha256, extensionReloaded: true },
      sameProfileAndVault: true, rootVersion: oldRoot.fields[1], outbox: staged.outbox,
      laterSnapshotSha256: revised.snapshotSha256, retainedAfterRestartAndStop: true,
      seenVersion: { id: markedId, requiredCapability: capability, recordSha256: marked.wireSha256, bytes: seen.downloadBytes },
      oldClientRequests: classifications(legacyRound), oldClientWrites: writeAttempts.length,
      mergedVersion: after.base, upgradedRequests: classifications(upgradeRound),
      earlierVersionAndRulesPreserved: true, localRevisionRetained: true, receivingDeviceAppliedAuthenticatedMark: true };
  } finally {
    await Promise.allSettled([...resources.contexts].map(context => context.close()));
    await Promise.all([dav?.close(), site?.close(), ...[...resources.profiles].map(async directory =>
      fs.rm(await checkedTempDirectory(directory), { recursive: true, maxRetries: 3, retryDelay: 200 }))]);
  }
}

async function main() {
  const requested = process.argv.slice(2).filter(arg => arg !== '--check-assets');
  const browsers = requested.length ? requested : Object.keys(vendors);
  const legacy = await Promise.all(Object.entries(releases).map(([version, entry]) => checkedRelease(version, entry)));
  for (const browser of browsers) {
    assert(Object.hasOwn(vendors, browser), `Choose edge or helium, received ${browser}`);
    await fs.access(vendors[browser]);
  }
  if (process.argv.includes('--check-assets')) {
    for (const release of legacy) {
      const { stdout } = await unpack('tar.exe', ['-tf', release.zip], { windowsHide: true });
      assert(stdout.split(/\r?\n/).includes('manifest.json'));
      console.log(`Vault v${release.version} ZIP SHA-256 ${release.sha256}`);
    }
    console.log(`Browser executables available for ${browsers.join(', ')}`);
    return;
  }
  assert(process.env.VAULT_EXTENSION_PATH, 'Set VAULT_EXTENSION_PATH to the unpacked candidate ZIP');
  const install = path.resolve(root, process.env.VAULT_EXTENSION_PATH);
  const { version } = JSON.parse(await fs.readFile(path.join(install, 'manifest.json'), 'utf8'));
  const candidate = { install, version, buildSha256: await extensionBuildHash(install) };
  const output = path.resolve(root, process.env.VAULT_TEST_OUTPUT || 'test-results/wave-4');
  await fs.mkdir(output, { recursive: true });
  for (const browser of browsers) {
    for (const release of legacy) {
      const report = await compatibilityCase(browser, release, candidate);
      const file = path.join(output, `old-client-${browser}-v${release.version}.json`);
      await fs.writeFile(file, JSON.stringify(report, null, 2) + '\n', 'utf8');
      console.log(`${browser} v${release.version} ${report.oldClientWrites} old-client writes, merged ${report.mergedVersion}. ${file}`);
    }
  }
}

main().catch(error => { console.error(error); process.exitCode = 1; });
