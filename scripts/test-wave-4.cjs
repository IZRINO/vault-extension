const { chromium, expect } = require('@playwright/test');
const assert = require('node:assert/strict');
const { createHash, generateKeyPairSync, randomBytes, randomUUID } = require('node:crypto');
const { once } = require('node:events');
const fs = require('node:fs/promises');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const { evaluateNativePopup, extensionBuildHash, waitForBuiltInFilters, waitForSetupTab } = require('./browser-fixtures.cjs');
const { webdavFixture } = require('./webdav-fixture.cjs');

const root = path.resolve(__dirname, '..');
const install = path.resolve(root, process.env.VAULT_EXTENSION_PATH || 'apps/extension/.output/chrome-mv3');
const output = path.resolve(root, process.env.VAULT_TEST_OUTPUT || 'test-results');
const browsers = {
  edge: process.env.VAULT_EDGE_PATH || 'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe',
  helium: process.env.VAULT_HELIUM_PATH || 'C:/Program Files/imput/Helium/Application/chrome.exe',
};
const master = 'Synthetic-Wave-Four-Master#426';
const targetMaster = 'Synthetic-Wave-Four-Target#619';
const backupPassword = 'Synthetic-Wave-Four-Archive#284';
const title = 'WaveFourFixtureExactCredential';
const username = 'WaveFourFixtureExactAccount';
const password = 'WaveFourFixturePassword#903';
const note = 'WaveFourPrivateFixtureNote';
const totpSeed = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
const fields = {
  form: 'WaveFourPrivateFormLocator',
  user: 'WaveFourPrivateBadgeEntry',
  original: 'WaveFourPrivatePinInitial',
  edge: 'WaveFourPrivatePinDesk',
  helium: 'WaveFourPrivatePinTravel',
  ordinary: 'ordinary-password',
  other: 'outside-password',
};
const samples = [fields.form, fields.user, fields.original, fields.edge, fields.helium, title, username, password];
const rootRecord = '/dav/vault/pack-root.txt';
const versionRecord = /^\/dav\/vault\/versions\/v_[\da-f]{32}\.txt$/;
const packageObject = /^\/dav\/vault\/packages\/p_[\da-f]{32}\.bin$/;
const encoding = text => ['utf8', 'utf16le'].map(name => Buffer.from(text, name));
const needles = samples.flatMap(encoding);
const pickerHost = '[data-vault-mark-picker]';
const fillHost = '[data-vault-ui]';
const masterProof = (secret = master) => ({ method: 'master', secret });
const digest = bytes => createHash('sha256').update(bytes).digest('hex');

function registerSecret(text, bytes) {
  const spellings = new Set([text]);
  if (bytes) {
    spellings.add(bytes.toString('base64'));
    spellings.add(bytes.toString('base64url'));
    spellings.add(bytes.toString('hex'));
    needles.push(Buffer.from(bytes));
  }
  for (const spelling of spellings) {
    samples.push(spelling);
    needles.push(...encoding(spelling));
  }
}

function registerRecoveryCode(code) {
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  assert(typeof code === 'string' && /^(?:[A-HJ-NP-Z2-9]{4}-){12}[A-HJ-NP-Z2-9]{4}$/.test(code),
    'Expected a new synthetic recovery code');
  const compact = code.replaceAll('-', '');
  // The final four bits are the checksum. Scan the original 32-byte secret too.
  const bits = Array.from(compact, character => alphabet.indexOf(character).toString(2).padStart(5, '0')).join('');
  const raw = Buffer.from(bits.slice(0, 256).match(/.{8}/g).map(byte => Number.parseInt(byte, 2)));
  try {
    registerSecret(code);
    registerSecret(compact, raw);
  } finally { raw.fill(0); }
}

async function listen(server) {
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  return `http://127.0.0.1:${server.address().port}`;
}

const closeServer = server => new Promise((resolve, reject) =>
  server.close(error => error ? reject(error) : resolve()));

async function siteFixture() {
  const server = http.createServer((request, response) => {
    if (request.url !== '/signin') { response.writeHead(404).end(); return; }
    response.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
    response.end(`<!doctype html><html lang="zh-CN"><meta charset="utf-8"><title>Wave 4 合成登录</title>
      <style>body{margin:20px 24px;max-width:520px;font:16px system-ui}label{display:flex;align-items:center;
      justify-content:space-between;gap:16px;margin:6px 0}input{padding:4px;width:255px}fieldset{margin:8px 0}</style>
      <form id="${fields.form}"><fieldset><legend>争议表单</legend>
      <label>通行编号<input id="${fields.user}" autocomplete="off"></label>
      <label>初始口令<input id="${fields.original}" type="password" autocomplete="new-password"></label>
      <label>设备一口令<input id="${fields.edge}" type="password" autocomplete="new-password"></label>
      <label>设备二口令<input id="${fields.helium}" type="password" autocomplete="new-password"></label>
      <label>普通用户名<input id="ordinary-username" autocomplete="username"></label>
      <label>普通密码<input id="${fields.ordinary}" type="password" autocomplete="current-password"></label>
      </fieldset></form>
      <form id="outside-form"><fieldset><legend>另一张表单</legend>
      <label>普通用户名<input id="outside-username" autocomplete="username"></label>
      <label>普通密码<input id="${fields.other}" type="password" autocomplete="current-password"></label>
      </fieldset></form></html>`);
  });
  const origin = await listen(server);
  return { origin, url: `${origin}/signin`, close: () => closeServer(server) };
}

async function recordingDav(dav) {
  const bodies = [];
  const collect = (stream, meta) => {
    const chunks = [];
    stream.on('data', chunk => chunks.push(chunk));
    stream.on('end', () => {
      const bytes = Buffer.concat(chunks);
      if (bytes.length) bodies.push({ ...meta, bytes: bytes.length, plaintext: needles.some(needle => bytes.includes(needle)) });
    });
  };
  const server = http.createServer((request, response) => {
    const details = { method: request.method, path: request.url };
    collect(request, { ...details, direction: 'upload' });
    const upstream = http.request({
      host: '127.0.0.1', port: dav.port, path: request.url, method: request.method, headers: request.headers,
    }, result => {
      collect(result, { ...details, status: result.statusCode, direction: 'download' });
      response.writeHead(result.statusCode, result.headers);
      result.pipe(response);
    });
    upstream.on('error', error => {
      if (response.headersSent) response.destroy(error);
      else response.writeHead(502).end();
    });
    request.pipe(upstream);
  });
  const origin = await listen(server);
  return { bodies, input: { ...dav.config, base: `${origin}/dav/` }, close: () => closeServer(server) };
}

async function browser(name, profiles, contexts, fixture, label = name) {
  const executablePath = browsers[name];
  await fs.access(executablePath);
  const profile = await fs.mkdtemp(path.join(os.tmpdir(), 'vault-wave-four-'));
  profiles.add(profile);
  const context = await chromium.launchPersistentContext(profile, {
    executablePath, headless: name !== 'helium' && process.env.VAULT_HEADED !== '1',
    viewport: { width: 820, height: 710 },
    args: [`--disable-extensions-except=${install}`, `--load-extension=${install}`, '--no-proxy-server', '--enable-unsafe-extension-debugging'],
  });
  contexts.add(context);
  const isVaultWorker = worker => worker.url().startsWith('chrome-extension://') && worker.url().endsWith('/background.js');
  const worker = context.serviceWorkers().find(isVaultWorker) ||
    await context.waitForEvent('serviceworker', { predicate: isVaultWorker, timeout: 20_000 });
  await waitForBuiltInFilters(context, name);
  const setup = await waitForSetupTab(context, worker.url());
  const view = await context.newPage();
  await view.goto(new URL('/sidepanel.html', worker.url()).href);
  await setup.close();
  const page = await context.newPage();
  await page.goto(fixture.url);
  const cdp = await context.newCDPSession(page);
  const send = (message, target = 'vault') => view.evaluate(async ({ message, target }) => {
    const reply = await chrome.runtime.sendMessage({ ...message, target });
    if (!reply?.ok) throw new Error(reply?.error ?? 'Vault did not respond');
    return reply.value;
  }, { target, message });
  const current = async () => {
    await page.bringToFront();
    return view.evaluate(async url => {
      const [active] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
      if (active?.url !== url || active.id == null) throw new Error('The expected synthetic tab is not active');
      return { tabId: active.id, windowId: active.windowId, url };
    }, fixture.url);
  };
  return { name, label, context, view, page, cdp, send, current, url: fixture.url, origin: fixture.origin,
    browserVersion: context.browser().version(), manifestVersion: await view.evaluate(() => chrome.runtime.getManifest().version),
    async close() { await context.close(); contexts.delete(context); },
  };
}

const sync = device => device.send({ type: 'webdav-sync' });
const status = device => device.send({ type: 'status' });
const marks = async device => (await device.send({ type: 'mark-manage', page: await device.current() }, 'vault-autofill')).marks;
const controversies = device => device.send({ type: 'login-mark-conflicts' });
const markKey = mark => `${mark.id}:${mark.revision}:${mark.contentId ?? ''}:${mark.pending ? 'pending' : mark.enabled ? 'enabled' : 'disabled'}`;

async function pickerButton(device, name, click = true) {
  const { page, cdp } = device;
  await expect(page.locator(pickerHost)).toBeVisible();
  const find = async () => (await cdp.send('Accessibility.getFullAXTree')).nodes.find(node =>
    !node.ignored && node.role?.value === 'button' && node.name?.value === name);
  await expect.poll(async () => Boolean(await find()), { timeout: 6000, message: `${device.label} picker ${name}` }).toBe(true);
  if (!click) return;
  const node = await find();
  assert(!node.properties?.some(property => property.name === 'disabled' && property.value.value));
  const { quads } = await cdp.send('DOM.getContentQuads', { backendNodeId: node.backendDOMNodeId });
  assert(quads[0], `Picker button ${name} has no visible position`);
  const [x, y, , , right, bottom] = quads[0];
  await page.mouse.click((x + right) / 2, (y + bottom) / 2);
}

async function markPassword(device, passwordField, previous) {
  const { page } = device;
  await device.send({ type: 'mark-start', page: await device.current(), ...(previous && { key: markKey(previous) }) }, 'vault-autofill');
  assert.equal(await page.locator(pickerHost).evaluate(node => node.shadowRoot), null);
  await page.locator(`#${fields.user}`).click();
  await pickerButton(device, '用户名 · 已选', false);
  await pickerButton(device, '密码');
  await page.locator(`#${passwordField}`).click();
  await pickerButton(device, '密码 · 已选', false);
  await pickerButton(device, '保存标记');
  await expect(page.locator(pickerHost)).toHaveCount(0);
  const result = (await marks(device)).find(mark => mark.fields.password?.id === passwordField);
  assert(result?.enabled && !result.pending, `${device.label} saved and adopted the actual picker result`);
  if (previous) assert.equal(result.id, previous.id);
  return result;
}

async function setMarkEnabled(device, mark, enabled) {
  const response = await device.send({ type: 'mark-enable', page: await device.current(), key: markKey(mark), enabled }, 'vault-autofill');
  const selected = response.marks.find(entry => entry.id === mark.id);
  assert.equal(selected?.enabled, enabled);
  assert.equal(selected.pending, undefined);
  assert.equal(selected.contentId, mark.contentId);
  return selected;
}

function menuFrames(page) {
  return page.frames().filter(frame => frame.url().endsWith('/inline-menu.html'));
}

async function visibleAccount(page) {
  await expect.poll(() => menuFrames(page).length).toBe(1);
  const [menu] = menuFrames(page);
  const account = menu.getByText(title, { exact: true });
  await expect(account).toBeVisible();
  await expect(menu.getByRole('checkbox')).toHaveCount(0);
  return account;
}

async function menuFor(device, id) {
  const { page } = device;
  await page.bringToFront();
  const field = page.locator(`#${id}`);
  await field.click();
  const account = await visibleAccount(page);
  await expect(field).toBeFocused();
  await expect(field).toHaveValue('');
  return account;
}

async function fill(device, id) {
  await menuFor(device, id);
  await device.page.keyboard.press('ArrowDown');
  await device.page.keyboard.press('Enter');
  await expect(device.page.locator(`#${id}`)).toHaveValue(password);
  await expect.poll(() => menuFrames(device.page).length).toBe(0);
}

async function noFill(device, id) {
  const { page } = device;
  await page.bringToFront();
  const offered = page.waitForEvent('framenavigated', {
    predicate: frame => frame.url().endsWith('/inline-menu.html'), timeout: 850,
  }).then(() => true, error => {
    if (error.name !== 'TimeoutError') throw error;
    return false;
  });
  await page.locator(`#${id}`).click();
  await page.keyboard.press('Alt+Shift+L');
  await expect(page.locator(fillHost)).toHaveCount(0);
  assert.equal(await offered, false, `No fill offer on ${id}`);
  await expect(page.locator(`#${id}`)).toHaveValue('');
}

async function scanLocal(device) {
  return device.view.evaluate(async ({ samples, needles, title, username }) => {
    const contains = (bytes, needle) => bytes.some((byte, index) => byte === needle[0] &&
      needle.every((value, offset) => bytes[index + offset] === value));
    const hasBytes = bytes => needles.some(needle => contains(bytes, needle));
    const has = value => {
      if (typeof value === 'string') return samples.some(sample => value.includes(sample));
      if (ArrayBuffer.isView(value)) return hasBytes(new Uint8Array(value.buffer, value.byteOffset, value.byteLength));
      if (value instanceof ArrayBuffer) return hasBytes(new Uint8Array(value));
      if (Array.isArray(value) && value.every(byte => Number.isInteger(byte) && byte >= 0 && byte <= 255))
        return hasBytes(Uint8Array.from(value));
      return value && typeof value === 'object' && Object.entries(value).some(([key, child]) => has(key) || has(child));
    };
    const read = request => new Promise((resolve, reject) => {
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error);
    });
    const db = await read(indexedDB.open('vault-extension'));
    try {
      const stores = Array.from(db.objectStoreNames);
      const tx = db.transaction(stores, 'readonly');
      const [active, records] = await Promise.all([
        read(tx.objectStore('vault').get('active')),
        Promise.all(stores.map(async name => {
          const store = tx.objectStore(name);
          const [keys, rows] = await Promise.all([read(store.getAllKeys()), read(store.getAll())]);
          return [name, { rows: rows.length, hits: keys.filter(has).length + rows.filter(has).length }];
        })),
      ]);
      if (!(active?.snap instanceof Uint8Array) || !active.snap.length) throw new Error('No encrypted active snapshot');
      const storesScan = Object.fromEntries(records);
      const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', active.snap));
      const storage = await chrome.storage.local.get(null);
      const index = storage.lockedAccountIndex;
      const fieldsAre = (record, allowed) => !!record && typeof record === 'object' && !Array.isArray(record) &&
        Object.keys(record).length === allowed.length && allowed.every(key => Object.hasOwn(record, key));
      const digest = /^[a-f0-9]{64}$/;
      const indexValid = index === undefined ||
        (fieldsAre(index, ['version', 'state', 'blocked', 'accounts', 'checksum']) && index.version === 1 &&
          digest.test(index.state) && digest.test(index.checksum) && Array.isArray(index.blocked) &&
          index.blocked.every(key => /^b:[a-f0-9]{64}$/.test(key)) &&
          Array.isArray(index.accounts) && index.accounts.every(row =>
            fieldsAre(row, ['itemId', 'title', 'username', 'hasOtp', 'requireReprompt', 'keys']) &&
            typeof row.itemId === 'string' && typeof row.title === 'string' && typeof row.username === 'string' &&
            typeof row.hasOtp === 'boolean' && typeof row.requireReprompt === 'boolean' &&
            Array.isArray(row.keys) && row.keys.every(key => /^(?:[doex]|p[1-9][0-9]{0,3}):[a-f0-9]{64}$/.test(key)) &&
            !has({ ...row, title: row.title === title ? '' : row.title, username: row.username === username ? '' : row.username })));
      return {
        snapshotHash: Array.from(hash, byte => byte.toString(16).padStart(2, '0')).join(''),
        snapshotBytes: active.snap.byteLength, anchors: storesScan.remoteState.rows, walRows: storesScan.pendingWal.rows,
        activeHits: Number(has(active)), anchorHits: storesScan.remoteState.hits, walHits: storesScan.pendingWal.hits,
        indexedDbStores: storesScan,
        storageHits: Object.entries(storage).filter(([key, value]) => key === 'lockedAccountIndex' ? !indexValid : has(key) || has(value)).length,
        indexedAccountCount: index?.accounts?.length ?? 0,
        legacyLoginMarksPresent: Object.hasOwn(storage, 'loginMarksSealed'),
      };
    } finally { db.close(); }
  }, { samples, needles: needles.map(needle => [...needle]), title, username });
}

function assertLocalScan(result) {
  assert.equal(result.activeHits + result.anchorHits + result.walHits + result.storageHits, 0);
  assert(Object.values(result.indexedDbStores).every(store => store.hits === 0), 'Synthetic plaintext in a local IndexedDB store');
  assert.equal(result.legacyLoginMarksPresent, false);
}

async function addCredential(device, origin) {
  const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const der = privateKey.export({ format: 'der', type: 'pkcs8' });
  const scalar = Buffer.from(privateKey.export({ format: 'jwk' }).d, 'base64url');
  let bytes;
  try {
    registerSecret(note);
    registerSecret(totpSeed, Buffer.from('12345678901234567890', 'ascii'));
    registerSecret(der.toString('base64url'), der);
    // The internal Passkey bundle stores the scalar without the PKCS#8 envelope.
    registerSecret(scalar.toString('base64url'), scalar);
    bytes = [...Buffer.from(JSON.stringify({ encrypted: false, items: [{
      type: 1, id: randomUUID(), name: title, notes: note, login: {
        username, password, uris: [{ uri: origin }], totp: totpSeed, fido2Credentials: [{
          credentialId: randomBytes(32).toString('base64url'), rpId: 'localhost',
          userHandle: Buffer.from(username).toString('base64url'), userName: username,
          keyType: 'public-key', keyAlgorithm: 'ECDSA', discoverable: true, counter: '0',
          keyValue: der.toString('base64url'),
        }],
      },
    }] }))];
    const input = { format: 'bitwarden', bytes };
    const preview = await device.send({ type: 'preview-migration', ...input });
    assert.deepEqual([preview.ready, preview.passkeys, preview.ignoredPasskeys, preview.ignoredOtp], [1, 1, 0, 0]);
    assert.equal(await device.send({ type: 'import-migration', ...input, stamp: preview.stamp, proof: masterProof() }), 1);
  } finally {
    bytes?.fill(0);
    der.fill(0);
    scalar.fill(0);
  }
}

async function verifyCredential(device, secret) {
  const items = await device.send({ type: 'list' });
  assert.equal(items.length, 1);
  const [item] = items;
  assert(item.title === title && item.kind === 'login' && item.hasTotp, 'Synthetic login and its TOTP must be present');
  const detail = await device.send({ type: 'get-edit', id: item.id });
  assert(detail.note === note && detail.data.password === password && detail.data.username === username &&
    typeof detail.data.totpUri === 'string' && new URL(detail.data.totpUri).searchParams.get('secret') === totpSeed,
  'Protected login data must survive the authenticated transfer');
  const { passkeys, skippedPasskeys } = await device.send({ type: 'export-migration', format: 'bitwarden',
    encrypted: true, password: backupPassword, proof: masterProof(secret) });
  assert.deepEqual([passkeys, skippedPasskeys], [1, 0]);
  return { entries: items.length, passkeys, passwordAndTotpAndNoteRetained: true };
}

async function verifyBackup(source, receiver, initial) {
  const before = await status(source);
  assert.equal(before.changesSinceBackup, 1);
  assert.deepEqual(await source.send({ type: 'list' }), []);
  const archive = await source.send({ type: 'export', password: backupPassword, proof: masterProof() });
  await source.send({ type: 'backup-saved', receipt: archive.receipt });
  assert.equal((await status(source)).changesSinceBackup, 0);
  const bytes = Buffer.from(archive.bytes);
  assert(bytes.length > 0);
  assert(needles.every(needle => !bytes.includes(needle)), 'Archive contains synthetic marker plaintext');
  const identity = await status(receiver);
  const initialScan = await scanLocal(receiver);
  const request = { bytes: archive.bytes, password: backupPassword, proof: masterProof(targetMaster) };
  const preview = includeMarks => receiver.send({ ...request, type: 'preview-vaultpack', includeMarks });
  const perform = (stamp, includeMarks) => receiver.send({ ...request, type: 'import', stamp, includeMarks });
  const standard = await preview(undefined);
  assert.deepEqual([standard.added, standard.updated, standard.loginMarks?.added], [0, 0, 1]);
  assert.equal(standard.loginMarks?.present, true);
  assert.equal(await perform(standard.stamp, undefined), 0);
  assert.equal((await scanLocal(receiver)).snapshotHash, initialScan.snapshotHash);
  assert.deepEqual(await marks(receiver), []);
  await assert.rejects(perform(standard.stamp, true), /重新预览/);
  const selected = await preview(true);
  assert.notEqual(selected.stamp, standard.stamp);
  const result = await perform(selected.stamp, true);
  assert.equal(result.count, 0);
  assert.equal(result.loginMarks.added, 1);
  const [restored] = await marks(receiver);
  assert.equal(restored.id, initial.id);
  assert(restored.pending && !restored.enabled);
  const after = await status(receiver);
  assert.equal(after.vaultId, identity.vaultId);
  assert.equal(after.keyEpoch, identity.keyEpoch);
  assert.equal(after.changesSinceBackup, 1);
  assert.equal((await preview(true)).loginMarks.identical, 1);
  const scan = await scanLocal(receiver);
  assertLocalScan(scan);
  return { bytes: bytes.length, sha256: digest(bytes), defaultPreservedSnapshot: true,
    optionBoundConfirmation: true, markerOnlyCommitted: true, targetIdentityPreserved: true,
    repeatedPreviewIdentical: true, pendingLocalAdoption: true, localStorage: scan };
}

async function verifyCredentialBackup(source, receiver) {
  const archive = await source.send({ type: 'export', password: backupPassword, proof: masterProof() });
  const bytes = Buffer.from(archive.bytes);
  assert(bytes.length > 0 && needles.every(needle => !bytes.includes(needle)), 'Credential archive contains synthetic plaintext');
  const input = { bytes: archive.bytes, password: backupPassword, proof: masterProof(targetMaster) };
  const preview = await receiver.send({ type: 'preview-vaultpack', ...input });
  assert.equal(preview.added, 1);
  assert.equal(await receiver.send({ type: 'import', ...input, stamp: preview.stamp }), 1);
  const credential = await verifyCredential(receiver, targetMaster);
  const scan = await scanLocal(receiver);
  assertLocalScan(scan);
  return { bytes: bytes.length, sha256: digest(bytes), plaintextMatches: 0, restored: credential, localStorage: scan };
}

async function verifyDiagnosticNavigation(device) {
  const { context, view, url, origin } = device;
  const popupUrl = new URL('/popup.html', view.url());
  const cdp = await context.browser().newBrowserCDPSession();
  const targets = async type => (await cdp.send('Target.getTargets', { filter: [{ type, exclude: false }] })).targetInfos;
  let popup;
  try {
    const before = new Set((await targets('page')).map(target => target.targetId));
    const tab = (await targets('tab')).find(target => target.url === url);
    assert(tab, 'The disputed form must be in the current toolbar tab');
    await cdp.send('Extensions.triggerAction', { id: popupUrl.host, targetId: tab.targetId });
    await expect.poll(async () => {
      popup = (await targets('page')).find(target => target.url === popupUrl.href && !before.has(target.targetId));
      return !!popup;
    }, { timeout: 6000, message: `${device.name}: open the native Vault Popup for the disputed form` }).toBe(true);
    const inspect = (fn, ...args) => evaluateNativePopup(cdp, popup.targetId, `(${fn})(...${JSON.stringify(args)})`);
    // Wave 2 uses DOM activation in the native Popup target for its diagnostic controls.
    const click = (selector, label) => expect.poll(() => inspect((selector, label) => {
      const node = [...document.querySelectorAll(selector)].find(node =>
        node.textContent.trim() === label && !node.disabled && node.getAttribute('aria-disabled') !== 'true' &&
        node.getClientRects().length > 0);
      if (!node) return false;
      node.click();
      return true;
    }, selector, label), { message: `${device.name}: activate visible ${label}` }).toBe(true);
    const diagnostic = '存在待裁决的登录框标记。此表单已暂停填充。';
    const focus = () => inspect(() => {
      const panel = [...document.querySelectorAll('.current-site details')].find(node =>
        node.querySelector('summary')?.textContent.trim() === '填充诊断');
      return {
        opened: panel?.open === true && panel.getClientRects().length > 0,
        status: panel?.querySelector('[role="status"]')?.textContent.trim(),
        returned: document.activeElement?.textContent.trim() === '前往裁决' &&
          panel?.contains(document.activeElement) === true,
      };
    });
    await click('.current-site summary', '填充诊断');
    await expect.poll(focus).toMatchObject({ opened: true, status: diagnostic });
    await click('.current-site button', '前往裁决');
    await expect.poll(() => inspect((origin, candidateIds) => {
      const summary = document.activeElement;
      const details = summary?.closest('.mark-review details');
      const candidates = details?.querySelector('.mark-comparison')?.textContent ?? '';
      return summary?.tagName === 'SUMMARY' && summary.textContent.trim() === `${origin} · 2 版` &&
        details?.open === true && candidateIds.every(id => candidates.includes(id));
    }, origin, [fields.edge, fields.helium]), { message: `${device.name}: open and focus the matching candidate` }).toBe(true);
    const viewport = await inspect(() => ({ width: innerWidth, height: innerHeight }));
    await click('.sync-conflicts button', '返回');
    await expect.poll(focus, { message: `${device.name}: return to the focused diagnostic action` })
      .toEqual({ opened: true, status: diagnostic, returned: true });
    return { context: 'native-popup', viewport, candidateFocused: true, returnedToDiagnostic: true };
  } finally {
    if (popup) await cdp.send('Target.closeTarget', { targetId: popup.targetId }).catch(() => undefined);
    await cdp.detach();
  }
}

async function verifyConflict(edge, helium, dav, original) {
  const received = (await marks(helium))[0];
  assert.equal(received.id, original.id);
  assert(received.enabled && !received.pending);
  await fill(helium, fields.original);
  await helium.page.reload();
  const paused = await setMarkEnabled(helium, received, false);
  assert((await marks(edge))[0].enabled);
  await noFill(helium, fields.original);
  const enabled = await setMarkEnabled(helium, paused, true);
  await helium.page.reload();
  await menuFor(helium, fields.original);
  await helium.page.keyboard.press('Escape');
  await expect.poll(() => menuFrames(helium.page).length).toBe(0);
  const icon = helium.page.locator(fillHost);
  await expect(icon).toBeVisible();
  const box = await icon.boundingBox();
  await helium.page.mouse.click(box.x + box.width / 2, box.y + box.height / 2);
  await (await visibleAccount(helium.page)).click();
  await expect(helium.page.locator(`#${fields.original}`)).toHaveValue(password);
  await expect.poll(() => menuFrames(helium.page).length).toBe(0);
  await helium.page.reload();
  const edgeEdit = await markPassword(edge, fields.edge, original);
  const heliumEdit = await markPassword(helium, fields.helium, enabled);
  assert.notEqual(edgeEdit.contentId, heliumEdit.contentId);
  assert.equal(edgeEdit.revision, heliumEdit.revision);
  await sync(edge);
  await menuFor(edge, fields.edge);
  const result = await sync(helium);
  assert.equal(result.kind, 'conflicts');
  await sync(edge);
  await expect.poll(() => menuFrames(edge.page).length).toBe(0);

  const review = await controversies(edge);
  const [group] = review.conflicts;
  assert.equal(review.conflicts.length, 1);
  assert.deepEqual(group.ids, [original.id]);
  const row = review.rows.find(row => row.id === original.id);
  assert.deepEqual(row.versions.map(mark => mark.fields.password.id).sort(), [fields.edge, fields.helium].sort());
  const scanDuringConflict = await scanLocal(edge);
  assertLocalScan(scanDuringConflict);

  const diagnosticNavigation = {};
  for (const device of [edge, helium]) {
    const page = await device.current();
    const diagnosis = await device.send({ type: 'diagnose',
      page: { tabId: page.tabId, windowId: page.windowId, origin: device.origin } }, 'vault-autofill');
    assert.equal(diagnosis.state, 'mark-conflict');
    assert.equal(diagnosis.conflict, (await controversies(device)).conflicts[0].ids[0]);
    diagnosticNavigation[device.name] = await verifyDiagnosticNavigation(device);
    await noFill(device, fields.ordinary);
    await fill(device, fields.other);
    await expect(device.page.locator(`#${fields.ordinary}`)).toHaveValue('');
    await device.page.reload();
  }

  const keep = { id: original.id, index: row.versions.findIndex(mark => mark.fields.password.id === fields.edge) };
  const decision = { type: 'login-mark-resolve', token: group.token, keep, adopt: true };
  await edge.send(decision);
  await assert.rejects(edge.send(decision), /重新预览/);
  const [resolved] = await marks(edge);
  assert(resolved.enabled && !resolved.pending && resolved.fields.password.id === fields.edge);
  const prior = [...dav.objects.keys()].filter(key => versionRecord.test(key)).length;
  assert.equal((await sync(edge)).pending, false);
  assert([...dav.objects.keys()].filter(key => versionRecord.test(key)).length > prior);
  assert.equal((await sync(helium)).pending, false);
  const [remotelyResolved] = await marks(helium);
  assert(remotelyResolved.enabled && !remotelyResolved.pending);
  assert.equal(remotelyResolved.contentId, resolved.contentId);
  assert.deepEqual((await controversies(helium)).conflicts, []);
  await fill(helium, fields.edge);
  assert.equal((await sync(helium)).pending, false);
  assert.deepEqual((await controversies(helium)).conflicts, []);
  return { receivedEnabled: true, perDevicePause: true, focusOpenedAndKeyboardFilled: true, escapeIconReopened: true,
    candidateCount: row.versions.length, staleMenuClosed: true,
    bothDiagnostics: 'mark-conflict', diagnosticNavigation, ordinaryRecognitionPaused: true, independentFormFilled: true,
    staleDecisionRejected: true, remoteResolutionEnabled: true, repeatedPullStayedResolved: true, scanDuringConflict };
}

async function verifyHistory(edge, helium, dav, olderId) {
  const history = await edge.send({ type: 'webdav-history' });
  assert(history.some(entry => !entry.current && entry.id === olderId), 'The original marked version is restorable');
  const preview = includeMarks => edge.send({ type: 'webdav-history-preview', id: olderId, includeMarks });
  const restore = (stamp, includeMarks) => edge.send({
    type: 'webdav-history-restore', id: olderId, stamp, includeMarks, destination: 'remote', proof: masterProof(),
  });
  const standard = await preview(undefined);
  assert.equal(standard.blocked, false);
  assert.deepEqual([standard.loginMarks.present, standard.loginMarks.changed], [true, 1]);
  await assert.rejects(restore(standard.stamp, true), /重新预览/);
  assert.equal(await restore(standard.stamp, undefined), 1);
  assert.equal((await marks(edge))[0].fields.password.id, fields.edge);
  const selected = await preview(true);
  assert.notEqual(selected.stamp, standard.stamp);
  const prior = [...dav.objects.keys()].filter(key => versionRecord.test(key)).length;
  assert.equal(await restore(selected.stamp, true), 1);
  assert.equal([...dav.objects.keys()].filter(key => versionRecord.test(key)).length, prior + 1);
  assert.equal((await sync(helium)).pending, false);
  const [restoredHere] = await marks(edge);
  const [restoredPeer] = await marks(helium);
  assert.equal(restoredHere.fields.password.id, fields.original);
  assert.equal(restoredPeer.fields.password.id, fields.original);
  assert(restoredHere.pending && !restoredHere.enabled);
  assert(restoredPeer.enabled && !restoredPeer.pending);
  await noFill(edge, fields.original);
  await helium.page.reload();
  await fill(helium, fields.original);
  return { defaultRetainedCurrentMark: true, optionBoundConfirmation: true, publishedNewVersion: true,
    replaced: selected.loginMarks.changed, restoringDeviceAwaitsAdoption: true, peerAppliedPublishedVersion: true };
}

async function verifyDeletion(edge, helium) {
  const [restored] = await marks(edge);
  await edge.send({ type: 'mark-delete', page: await edge.current(), key: markKey(restored) }, 'vault-autofill');
  assert.deepEqual(await marks(edge), []);
  assert.equal((await sync(edge)).pending, false);
  assert.equal((await sync(helium)).pending, false);
  assert.deepEqual(await marks(helium), []);
  await helium.page.reload();
  await noFill(helium, fields.original);
  return { localAndRemoteDeleted: true };
}

async function create(device, secret) {
  const { recoveryCode } = await device.send({ type: 'create', masterPassword: secret, calibrate: false });
  registerRecoveryCode(recoveryCode);
  await device.send({ type: 'set-autolock', minutes: null });
}

async function main() {
  const args = process.argv.slice(2);
  if (args[0] === '--help') {
    console.log('node scripts/test-wave-4.cjs');
    console.log('VAULT_EXTENSION_PATH selects the shared unpacked candidate, VAULT_TEST_OUTPUT selects the report directory.');
    return;
  }
  assert.equal(args.length, 0, 'Use --help to see the test invocation');
  await fs.mkdir(output, { recursive: true });
  const report = { buildHash: await extensionBuildHash(install), outcome: 'failed', steps: [] };
  const contextSet = new Set(), profiles = new Set();
  const steps = step => { report.steps.push(step); console.log(`wave 4 ${step}`); };
  let fixture, dav, recorder;
  try {
    fixture = await siteFixture();
    dav = await webdavFixture();
    recorder = await recordingDav(dav);
    steps('marker-only backup and opt-in');
    const edge = await browser('edge', profiles, contextSet, fixture);
    await create(edge, master);
    const original = await markPassword(edge, fields.original);
    const receiver = await browser('edge', profiles, contextSet, fixture, 'independent backup target');
    try {
      await create(receiver, targetMaster);
      report.backup = await verifyBackup(edge, receiver, original);
      steps('credential backup and synthetic secret scan');
      await addCredential(edge, fixture.origin);
      report.credentialBackup = await verifyCredentialBackup(edge, receiver);
    } finally { await receiver.close(); }
    steps('whole-pack genesis and join');
    await edge.send({ type: 'webdav-create', input: recorder.input, masterPassword: master, deviceName: 'Wave Four Edge' });
    const root = dav.objects.get(rootRecord);
    assert(root?.bytes.length);
    const [[, initialVersion]] = JSON.parse(root.bytes.toString('utf8'));
    const helium = await browser('helium', profiles, contextSet, fixture);
    report.browsers = Object.fromEntries([edge, helium].map(device => [device.name, {
      browserVersion: device.browserVersion, manifestVersion: device.manifestVersion,
    }]));
    assert.equal(edge.manifestVersion, helium.manifestVersion);
    const joined = await helium.send({
      type: 'webdav-join', input: recorder.input, method: 'master', secret: master,
    });
    assert.equal(joined.vaultId, (await status(edge)).vaultId);
    await helium.send({ type: 'set-autolock', minutes: null });
    const options = await helium.send({ type: 'webdav-site-rules' });
    if (options) await helium.send({ type: 'webdav-site-rules-choice', use: false, stamp: options.stamp });
    await helium.send({ type: 'webdav-enable-write', masterPassword: master });
    assert.equal((await helium.send({ type: 'webdav-status' })).writeVerified, true);
    report.syncedCredential = await verifyCredential(helium, master);

    steps('same-vault enablement, concurrent edits, diagnostics and resolution');
    report.conflict = await verifyConflict(edge, helium, dav, original);
    steps('history preview, option binding and publication');
    report.history = await verifyHistory(edge, helium, dav, initialVersion);
    steps('synchronized mark deletion');
    report.deletion = await verifyDeletion(edge, helium);
    steps('raw bytes and local persistence');
    const local = await Promise.all([scanLocal(edge), scanLocal(helium)]);
    for (const scan of local) assertLocalScan(scan);
    assert(dav.objects.size > 0);
    for (const [name, { bytes }] of dav.objects)
      assert(needles.every(needle => !bytes.includes(needle)), `Synthetic plaintext found in remote object ${name}`);
    const traffic = recorder.bodies.filter(body => packageObject.test(body.path) && body.bytes > 0);
    assert(traffic.some(body => body.method === 'PUT' && body.direction === 'upload'));
    assert(traffic.some(body => body.method === 'GET' && body.direction === 'download' && body.status === 200));
    const plaintext = recorder.bodies.filter(body => body.plaintext);
    assert.deepEqual(plaintext, [], 'Synthetic plaintext leaked in raw loopback traffic');
    report.encryption = { local, persistedRemoteObjects: dav.objects.size, rawBodies: recorder.bodies.length,
      rawPackageBodies: traffic.length, plaintextMatches: plaintext.length,
      sampleKinds: ['loginMarkLocator', 'password', 'totpSeed', 'note', 'passkeyPrivateKey', 'recoveryCode'],
      recoveryCodeCount: 2 };
    report.outcome = 'passed';
  } catch (error) {
    report.failure = { stage: report.steps.at(-1), message: String(error.message ?? error) };
    throw error;
  } finally {
    try {
      await Promise.allSettled([...contextSet].map(context => context.close()));
      await recorder?.close();
      await dav?.close();
      await fixture?.close();
      const temp = await fs.realpath(os.tmpdir());
      for (const profile of profiles) {
        const resolved = await fs.realpath(profile);
        assert.equal(path.dirname(resolved), temp);
        assert(path.basename(resolved).startsWith('vault-wave-four-'));
        await fs.rm(resolved, { recursive: true, maxRetries: 3, retryDelay: 200 });
      }
    } finally {
      await fs.writeFile(path.join(output, 'wave-4-login-marks.json'), JSON.stringify(report, null, 2) + '\n', 'utf8');
      console.log(`Wave 4 report at ${path.join(output, 'wave-4-login-marks.json')}`);
    }
  }
}

main().catch(error => { console.error(error); process.exitCode = 1; });
