const { chromium, expect } = require('@playwright/test');
const assert = require('node:assert/strict');
const { createHash, createPublicKey, randomBytes, verify } = require('node:crypto');
const { createServer } = require('node:http');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const { extensionBuildHash, waitForBuiltInFilters, waitForSetupTab } = require('./browser-fixtures.cjs');
const { webdavFixture } = require('./webdav-fixture.cjs');

const extension = path.resolve(process.env.VAULT_EXTENSION_PATH || 'apps/extension/.output/chrome-mv3');
const output = path.resolve(process.env.VAULT_TEST_OUTPUT || 'test-results');
const browsers = {
  edge: 'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe',
  helium: 'C:/Program Files/imput/Helium/Application/chrome.exe',
};
const master = 'Local-Passkey-Pack-Fixture#2026';
const sourceMaster = 'Independent-Source-Pack-Fixture#2026';
const filePassword = 'Local-Pack-Export-Fixture#2026';
const wildcardOrigin = 'https://login.vault-passkey.test:8443';
const wildcardRule = 'https://*.vault-passkey.test:8443';
const davRoot = '/dav/vault/';
const packagePathRe = /^\/dav\/vault\/packages\/p_[0-9a-f]{32}\.bin$/;
const recordPathRe = /^\/dav\/vault\/versions\/v_[0-9a-f]{32}\.txt$/;
const hash = data => createHash('sha256').update(data).digest();
const decode = data => Buffer.from(data, 'base64url');
const davRecords = dav => [...dav.objects.keys()].filter(name => recordPathRe.test(name));
const davPackages = dav => [...dav.objects.keys()].filter(name => packagePathRe.test(name));
const davWrites = (dav, since) => dav.requests.slice(since).filter(({ method }) => !['GET', 'PROPFIND'].includes(method));

function readCbor(bytes) {
  let offset = 0;
  function take(size) {
    assert(offset + size <= bytes.length, 'Truncated attestation CBOR');
    const value = bytes.subarray(offset, offset + size);
    offset += size;
    return value;
  }
  function value() {
    const tag = take(1)[0];
    let length = tag & 31;
    if (length === 24) length = take(1)[0];
    else if (length === 25) length = take(2).readUInt16BE();
    else assert(length <= 23, 'Unsupported CBOR length in the local verifier');
    switch (tag >> 5) {
      case 0: return length;
      case 1: return -1 - length;
      case 2: return take(length);
      case 3: return take(length).toString('utf8');
      case 5: {
        const fields = new Map();
        while (length--) {
          const key = value();
          assert(!fields.has(key), 'Duplicate CBOR map key');
          fields.set(key, value());
        }
        return fields;
      }
      default: assert.fail(`Unexpected CBOR type: ${tag >> 5}`);
    }
  }
  const result = value();
  assert.equal(offset, bytes.length);
  return result;
}

async function fixture() {
  const html = challenge => `<!doctype html>
      <html><title>Local WebAuthn verifier</title><body>
      <label>Account <input type="text" autocomplete="username webauthn"></label>
      <button id="start">Start ceremony</button>
      <output></output>
      <script>
      window.challenge = '${challenge}';
      const from64 = value => Uint8Array.from(atob(value.replaceAll('-', '+').replaceAll('_', '/')), char => char.charCodeAt(0));
      window.settings = { kind: 'assert', conditional: false, uv: 'discouraged' };
      window.start = async () => {
        window.outcome = undefined;
        const { kind, alg, conditional, uv, rp = location.hostname, allow, exclude, abort, user = 22 } = settings;
        const challenge = from64(window.challenge);
        try {
          const result = kind === 'register'
            ? await navigator.credentials.create({ signal: abort?.signal, publicKey: {
                rp: { id: rp, name: 'Local verifier' }, user: { id: new Uint8Array([21, user, alg + 10]), name: 'local fixture ' + alg, displayName: 'Fixture' },
                challenge, pubKeyCredParams: [{ type: 'public-key', alg }],
                excludeCredentials: exclude ? [{ type: 'public-key', id: from64(exclude) }] : [],
                authenticatorSelection: { userVerification: uv, residentKey: 'required' }, attestation: 'none', extensions: { credProps: true }
              } })
            : await navigator.credentials.get({ mediation: conditional ? 'conditional' : 'optional', signal: abort?.signal, publicKey: {
                rpId: rp, challenge, userVerification: uv, allowCredentials: allow ? [{ type: 'public-key', id: from64(allow) }] : []
              } });
          window.outcome = { value: result.toJSON(), shape: result instanceof PublicKeyCredential && result.rawId instanceof ArrayBuffer &&
            result.response.clientDataJSON instanceof ArrayBuffer &&
            (kind === 'register' ? result.response instanceof AuthenticatorAttestationResponse && result.response.getPublicKey() instanceof ArrayBuffer :
              result.response instanceof AuthenticatorAssertionResponse && result.response.signature instanceof ArrayBuffer) };
        } catch (error) { window.outcome = { error: error.name }; }
        document.querySelector('output').textContent = window.outcome.error || 'Verified by test runner';
      };
      document.querySelector('#start').onclick = start;
      </script></body></html>`;
  let served = 0;
  const challenges = new Map();
  const reply = (req, res) => {
    if (req.url === '/favicon.ico') { res.writeHead(204).end(); return; }
    ++served;
    const challenge = randomBytes(32).toString('base64url');
    if (/^\/issued\/[a-f0-9]{32}$/.test(req.url)) challenges.set(req.url, challenge);
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' }).end(html(challenge));
  };
  const listen = (server, host, port) => new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, resolve);
  });
  const ipv4 = createServer(reply), ipv6 = createServer(reply);
  const done = () => Promise.all([ipv4, ipv6].filter(server => server.listening)
    .map(server => new Promise(resolve => server.close(resolve))));
  await listen(ipv4, '127.0.0.1', 0);
  const { port } = ipv4.address();
  // Browsers can resolve the same localhost RP to either loopback family.
  try { await listen(ipv6, '::1', port); }
  catch (error) {
    if (!['EADDRNOTAVAIL', 'EAFNOSUPPORT'].includes(error.code)) { await done(); throw error; }
  }
  const origin = `http://localhost:${port}`;
  return { origin, consumeChallenge(url) {
    const endpoint = new URL(url).pathname;
    const challenge = challenges.get(endpoint);
    assert(challenge, 'The local RP must have issued this challenge');
    challenges.delete(endpoint);
    return challenge;
  }, async page(local, trackChallenge = false) {
    const page = await local.context.newPage();
    await page.bringToFront();
    const before = served;
    const url = trackChallenge ? `${origin}/issued/${randomBytes(16).toString('hex')}` : origin;
    const response = await page.goto(url, { waitUntil: 'domcontentloaded' }).catch(error => {
      throw new Error(`Local WebAuthn verifier did not load (HTTP requests served: ${served - before})`, { cause: error });
    });
    assert.equal(response?.status(), 200, 'The loopback verifier must serve the ceremony page');
    return page;
  }, async wildcardPage(local) {
    const page = await local.context.newPage();
    // Playwright supplies all bytes for this reserved test origin, with no external RP.
    await page.route(`${wildcardOrigin}/**`, route => route.fulfill({
      contentType: 'text/html', body: html(randomBytes(32).toString('base64url')),
    }));
    await page.goto(`${wildcardOrigin}/`);
    assert(await page.evaluate(() => window.isSecureContext));
    return page;
  }, done };
}

async function open(name, localMaster = master) {
  const profile = await fs.mkdtemp(path.join(os.tmpdir(), 'vault-passkeys-pack-'));
  let context;
  const close = async () => {
    await context?.close();
    assert.equal(path.dirname(profile), path.resolve(os.tmpdir()));
    assert(path.basename(profile).startsWith('vault-passkeys-pack-'));
    await fs.rm(profile, { recursive: true, maxRetries: 3, retryDelay: 200 });
  };
  try {
    context = await chromium.launchPersistentContext(profile, {
      executablePath: process.env.VAULT_BROWSER_PATH || browsers[name],
      headless: process.env.VAULT_HEADED == null ? name !== 'helium' : process.env.VAULT_HEADED !== '1',
      args: ['--disable-extensions-except=' + extension, '--load-extension=' + extension],
    });
    const worker = context.serviceWorkers().find(item => item.url().endsWith('/background.js')) ||
      await context.waitForEvent('serviceworker', { predicate: item => item.url().endsWith('/background.js'), timeout: 20000 });
    await waitForBuiltInFilters(context, name);
    const setup = await waitForSetupTab(context, worker.url());
    const root = `chrome-extension://${new URL(worker.url()).host}`;
    const view = await context.newPage();
    await view.goto(`${root}/sidepanel.html`);
    if (setup) await setup.close();
    const send = message => view.evaluate(async message => {
      const response = await chrome.runtime.sendMessage({ target: 'vault', ...message });
      if (!response?.ok) throw new Error(response?.error ?? 'No response from background');
      return response.value;
    }, message);
    const kit = localMaster && await send({ type: 'create', masterPassword: localMaster, calibrate: false });
    return { context, close, send, root, view, kit, password: localMaster ?? master, version: context.browser().version() };
  } catch (error) {
    await close();
    throw error;
  }
}

const auth = (response, kind, origin, challenge, flags) => {
  assert.equal(response.shape, true, 'The page should receive WebAuthn prototypes and buffers');
  const { value } = response;
  const json = decode(value.response.clientDataJSON);
  const client = JSON.parse(json);
  assert.deepEqual(client, { challenge, crossOrigin: false, origin, type: kind });
  const data = decode(value.response.authenticatorData);
  assert.deepEqual(data.subarray(0, 32), hash('localhost'));
  assert.equal(data[32], flags);
  return { value, data, json };
};
const result = async (page, timeout) => {
  await page.waitForFunction(() => !!window.outcome, undefined, { timeout });
  return page.evaluate(() => window.outcome);
};
const set = async (page, settings) => page.evaluate(value => { window.settings = value; window.outcome = undefined; }, settings);
const panel = local => local.context.pages().find(value => value.url().startsWith(`${local.root}/passkey-prompt.html#`));
async function nextPanel(local) {
  await expect.poll(() => !!panel(local), { timeout: 15000 }).toBe(true);
  return panel(local);
}

async function register(local, page, alg, increment = false) {
  await set(page, { kind: 'register', alg, uv: 'required' });
  await page.getByText('Start ceremony').click();
  const prompt = await nextPanel(local);
  await expect(prompt.getByRole('heading', { name: '保存通行密钥' })).toBeVisible();
  await expect(prompt.getByRole('button', { name: '保存', exact: true })).toBeDisabled();
  if (increment) await prompt.getByRole('checkbox', { name: /递增签名计数/ }).check();
  await prompt.getByLabel('主密码', { exact: true }).fill(local.password);
  await prompt.getByRole('button', { name: '保存', exact: true }).click();
  const reg = auth(await result(page), 'webauthn.create', new URL(page.url()).origin, await page.evaluate(() => window.challenge), 0x4d);
  const id = decode(reg.value.id);
  assert.deepEqual(reg.data.subarray(37, 53), Buffer.alloc(16));
  assert.equal(reg.data.readUInt16BE(53), id.length);
  assert.deepEqual(reg.data.subarray(55, 55 + id.length), id);
  const attestation = readCbor(decode(reg.value.response.attestationObject));
  assert.equal(attestation.get('fmt'), 'none');
  assert.equal(attestation.get('attStmt').size, 0);
  assert.deepEqual(attestation.get('authData'), reg.data);
  const cose = readCbor(attestation.get('authData').subarray(55 + id.length));
  assert.equal(cose.get(3), alg);
  assert.equal(cose.get(-2).length, 32);
  assert.deepEqual([cose.get(1), cose.get(-1)], alg === -7 ? [2, 1] : [1, 6]);
  const x = cose.get(-2).toString('base64url');
  const jwk = alg === -7 ? { kty: 'EC', crv: 'P-256', x, y: cose.get(-3).toString('base64url') } : { kty: 'OKP', crv: 'Ed25519', x };
  const publicKey = createPublicKey({ format: 'jwk', key: jwk });
  assert.deepEqual(publicKey.export({ format: 'der', type: 'spki' }), decode(reg.value.response.publicKey));
  assert.deepEqual(reg.value.clientExtensionResults, { credProps: { rk: true } });
  assert.equal(publicKey.asymmetricKeyType, alg === -7 ? 'ec' : 'ed25519');
  return { alg, id: reg.value.id, publicKey };
}

async function sign(local, page, expected, conditional, flags, count = 0, issuedChallenge) {
  const before = await local.send({ type: 'status' });
  await page.bringToFront();
  await set(page, { kind: 'assert', conditional, uv: flags & 4 ? 'required' : 'discouraged', allow: expected.id });
  if (conditional) {
    await page.evaluate(() => { void window.start(); });
    assert.equal(await page.evaluate(() => PublicKeyCredential.isConditionalMediationAvailable()), true);
    await page.getByLabel('Account').click();
    const iframe = () => page.frames().find(frame => frame.url().endsWith('.inline'));
    await expect.poll(() => !!iframe(), { timeout: 12000 }).toBe(true);
    assert.equal(await page.evaluate(() => document.querySelectorAll('iframe[src*="passkey"]').length), 0);
    await iframe().getByRole('button', { name: /local fixture/ }).click();
  } else await page.getByText('Start ceremony').click();
  const prompt = await nextPanel(local);
  if (!conditional) await prompt.getByRole('radio').first().check();
  if (flags & 4) await prompt.getByLabel('主密码', { exact: true }).fill(local.password);
  await prompt.getByRole('button', { name: '确认登录' }).click();
  const challenge = issuedChallenge ?? await page.evaluate(() => window.challenge);
  const assertion = auth(await result(page), 'webauthn.get', new URL(page.url()).origin, challenge, flags);
  assert.equal(assertion.value.id, expected.id);
  assert.equal(assertion.data.readUInt32BE(33), count);
  assert.equal(verify(
    expected.alg === -7 ? 'sha256' : null,
    Buffer.concat([assertion.data, hash(assertion.json)]),
    expected.publicKey,
    decode(assertion.value.response.signature),
  ), true);
  assert.equal((await local.send({ type: 'status' })).changesSinceBackup, before.changesSinceBackup + (count > 0 ? 1 : 0));
}

async function verifyCanceledCeremonies(local, page, credential, timeout = false) {
  const before = (await local.send({ type: 'status' })).changesSinceBackup;
  const settings = { kind: 'assert', allow: credential.id, uv: 'required' };
  await page.bringToFront();
  await set(page, settings);
  await page.evaluate(() => { window.settings.abort = new AbortController(); });
  await page.getByText('Start ceremony').click();
  const aborted = await nextPanel(local);
  await page.evaluate(() => window.settings.abort.abort());
  assert.equal((await result(page)).error, 'AbortError');
  await expect.poll(() => aborted.isClosed()).toBe(true);
  await page.bringToFront();
  await set(page, settings);
  await page.getByText('Start ceremony').click();
  const stale = await nextPanel(local);
  await page.reload({ waitUntil: 'domcontentloaded' });
  await expect.poll(() => stale.isClosed()).toBe(true);
  assert.equal(await page.evaluate(() => window.outcome), undefined);
  if (timeout) {
    await page.bringToFront();
    await set(page, settings);
    await page.getByText('Start ceremony').click();
    const expiring = await nextPanel(local);
    await page.waitForFunction(() => !!window.outcome, undefined, { timeout: 67_000 });
    assert.equal((await result(page)).error, 'NotAllowedError');
    await expect.poll(() => expiring.isClosed()).toBe(true);
  }
  assert.equal((await local.send({ type: 'status' })).changesSinceBackup, before);
}

async function verifyNativeFallback(local, page, wildcard) {
  const cdp = await local.context.newCDPSession(page);
  try {
    await cdp.send('WebAuthn.enable');
    const device = await cdp.send('WebAuthn.addVirtualAuthenticator', { options: {
      protocol: 'ctap2', transport: 'usb', hasResidentKey: true, hasUserVerification: true,
      isUserVerified: true, automaticPresenceSimulation: true,
    } });
    const before = (await local.send({ type: 'list' })).length;
    await page.bringToFront();
    await set(page, { kind: 'register', alg: -7, uv: 'required' });
    await page.getByText('Start ceremony').click();
    const prompt = await nextPanel(local);
    await prompt.getByRole('button', { name: '改用系统 / USB 密钥' }).click()
      .catch(error => { if (!prompt.isClosed()) throw error; });
    const registered = await result(page);
    assert.equal(registered.shape, true);
    const getCredentials = () => cdp.send('WebAuthn.getCredentials', device);
    const nativeCredentials = (await getCredentials()).credentials;
    assert.equal(nativeCredentials.length, 1);
    const nextCount = nativeCredentials[0].signCount + 1;
    const origin = new URL(page.url()).origin;
    const flag = passkeyDisabled => local.send({ type: 'set-autofill-site', origin: wildcard ?? origin, flags: { passkeyDisabled } });
    await flag(true);
    await page.bringToFront();
    await set(page, { kind: 'assert', uv: 'required', allow: registered.value.id });
    await page.getByText('Start ceremony').click();
    const asserted = await result(page);
    assert.equal(asserted.value.id, registered.value.id);
    assert.equal(decode(asserted.value.response.authenticatorData).readUInt32BE(33), nextCount);
    assert.equal((await getCredentials()).credentials[0].signCount, nextCount);
    assert(!panel(local), 'Per-site disable must not open a Vault Passkey prompt');
    assert.equal((await local.send({ type: 'list' })).length, before);
    await flag(false);
    if (wildcard) {
      await page.bringToFront();
      await set(page, { kind: 'register', alg: -7, uv: 'required', user: 23 });
      await page.getByText('Start ceremony').click();
      const pending = await nextPanel(local);
      await flag(true);
      assert.equal((await result(page)).shape, true, 'A waiting ceremony must return to the virtual native authenticator');
      await expect.poll(() => pending.isClosed()).toBe(true);
      assert.equal((await getCredentials()).credentials.length, 2);
      assert.equal((await local.send({ type: 'list' })).length, before);
      await flag(false);
    }
    await cdp.send('WebAuthn.removeVirtualAuthenticator', device);
  } finally { await cdp.detach(); }
}

async function dismissSiteRulesIfShown(local) {
  const siteRules = await local.send({ type: 'webdav-site-rules' });
  if (siteRules) await local.send({ type: 'webdav-site-rules-choice', use: false, stamp: siteRules.stamp });
}

async function runCorePackFlow() {
  const site = await fixture();
  const dav = await webdavFixture();
  const locals = [];
  const addLocal = async (name, localMaster) => {
    const local = await open(name, localMaster);
    locals.push(local);
    return local;
  };
  try {
    const first = await addLocal('edge', master);
    const proof = { method: 'master', secret: master };
    assert.equal((await first.send({ type: 'webdav-test', input: dav.config })).kind, 'missing');
    await first.send({ type: 'webdav-create', input: dav.config, masterPassword: master, deviceName: 'Fixture Edge device' });
    const davStatus = await first.send({ type: 'webdav-status' });
    assert.equal(davStatus.format, 'pack');
    assert.equal(davStatus.writeVerified, true);
    assert(dav.objects.has(`${davRoot}pack-root.txt`));
    assert.equal(davPackages(dav).length, 1);
    assert.equal(davRecords(dav).length, 0);
    const devices = await first.send({ type: 'webdav-devices' });
    assert.equal(devices.rows.find(row => row.id === devices.active).name, 'Fixture Edge device');

    dav.state.packCommitFailure = 'before';
    const page = await site.page(first);
    const keys = [];
    for (const alg of [-7, -8]) keys.push(await register(first, page, alg));
    await sign(first, page, keys[0], false, 0x09);
    await assert.rejects(first.send({ type: 'webdav-sync' }));
    assert.equal(davRecords(dav).length, 0);
    await sign(first, page, keys[1], true, 0x0d);

    await set(page, { kind: 'assert', uv: 'required', allow: keys[0].id });
    await page.getByText('Start ceremony').click();
    const wrong = await nextPanel(first);
    await wrong.getByRole('radio').first().check();
    await wrong.getByLabel('主密码', { exact: true }).fill('wrong-test-password');
    await wrong.getByRole('button', { name: '确认登录' }).click();
    await expect(wrong.getByRole('alert')).toBeVisible();
    assert.equal(await page.evaluate(() => window.outcome), undefined);
    await wrong.bringToFront();
    await wrong.getByLabel('主密码', { exact: true }).focus();
    await wrong.keyboard.press('Escape').catch(error => { if (!wrong.isClosed()) throw error; });
    assert.equal((await result(page)).error, 'NotAllowedError');

    await set(page, { kind: 'assert', uv: 'required', allow: keys[0].id });
    await page.getByText('Start ceremony').click();
    await nextPanel(first);
    await first.send({ type: 'lock' });
    assert.equal((await result(page)).error, 'NotAllowedError');
    await first.send({ type: 'unlock', password: master });
    await verifyCanceledCeremonies(first, page, keys[0], true);

    dav.state.packCommitFailure = undefined;
    assert.equal((await first.send({ type: 'webdav-sync' })).pending, false);
    assert.equal(davRecords(dav).length, 1);
    await sign(first, page, keys[0], false, 0x19);
    await sign(first, page, keys[1], false, 0x1d);
    await verifyNativeFallback(first, page);
    const edgeWildcard = await site.wildcardPage(first);
    try { await verifyNativeFallback(first, edgeWildcard, wildcardRule); }
    finally { await edgeWildcard.close(); }

    const pack = await first.send({ type: 'export', password: filePassword, proof });
    await first.send({ type: 'lock' });

    const second = await addLocal('helium', null);
    const beforeJoin = dav.requests.length;
    await assert.rejects(second.send({ type: 'webdav-join', input: dav.config, method: 'master', secret: filePassword }));
    assert.equal((await second.send({ type: 'status' })).configured, false);
    await second.send({ type: 'webdav-join', input: dav.config, method: 'recovery', secret: first.kit.recoveryCode });
    await dismissSiteRulesIfShown(second);
    const other = await site.page(second);
    await sign(second, other, keys[0], true, 0x19);
    await sign(second, other, keys[1], false, 0x1d);
    await verifyCanceledCeremonies(second, other, keys[0]);
    await verifyNativeFallback(second, other);
    const heliumWildcard = await site.wildcardPage(second);
    try { await verifyNativeFallback(second, heliumWildcard, wildcardRule); }
    finally { await heliumWildcard.close(); }
    assert.deepEqual(davWrites(dav, beforeJoin), [], 'Join and read-only Helium checks must only issue GET/PROPFIND');

    const restored = await addLocal('helium', sourceMaster);
    const importMessage = { bytes: pack.bytes, password: filePassword, proof: { method: 'master', secret: sourceMaster } };
    const preview = await restored.send({ type: 'preview-vaultpack', ...importMessage });
    assert.deepEqual([preview.added, preview.updated, preview.skipped], [2, 0, 0]);
    await assert.rejects(restored.send({ type: 'import', ...importMessage, stamp: 'stale-preview' }), /重新预览/);
    assert.equal((await restored.send({ type: 'list' })).length, 0);
    assert.equal(await restored.send({ type: 'import', ...importMessage, stamp: preview.stamp }), 2);
    const backupPage = await site.page(restored);
    await sign(restored, backupPage, keys[0], true, 0x19);
    await sign(restored, backupPage, keys[1], false, 0x1d);

    const incremental = [];
    for (const alg of [-7, -8]) incremental.push(await register(second, other, alg, true));
    for (const key of incremental) await sign(second, other, key, false, 0x09, 1);
    await second.send({ type: 'lock' });
    await second.send({ type: 'unlock', password: master });
    for (const key of incremental) await sign(second, other, key, false, 0x09, 2);

    return { edge: first.version, helium: second.version };
  } finally {
    const browsersClosed = await Promise.allSettled(locals.reverse().map(local => local.close()));
    const serversClosed = await Promise.allSettled([site.done(), dav.close()]);
    for (const cleanup of [...browsersClosed, ...serversClosed]) if (cleanup.status === 'rejected') {
      console.error('Core passkey pack fixture cleanup failed:', cleanup.reason);
      process.exitCode = 1;
    }
  }
}

async function runWholePackHistoryRecovery() {
  const dav = await webdavFixture();
  const locals = [];
  let site;
  const currentMaster = 'Rotated-Pack-History-E2E-Fixture#2026';
  const sync = local => local.send({ type: 'webdav-sync' });
  const syncSettled = async local => {
    let result = await sync(local);
    if (result.kind === 'deferred') result = await sync(local);
    return result;
  };
  const history = local => local.send({ type: 'webdav-history' });
  const list = local => local.send({ type: 'list' });
  const identities = items => items.map(({ id, title }) => `${id}:${title}`).sort();
  const join = (local, secret) => local.send({ type: 'webdav-join', input: dav.config, method: 'master', secret });
  const addLocal = async (name, password) => {
    const local = await open(name, password);
    locals.push(local);
    return local;
  };
  const add = (local, title, data = {}, note = '') => local.send({ type: 'upsert', itemJson: JSON.stringify({
    id: '', title, note, data: { kind: 'login', username: 'fixture', password: 'fixture-only', uris: [], ...data },
  }) });
  const preview = (local, id) => local.send({ type: 'webdav-history-preview', id });
  const restore = (local, prepared, destination, secret = currentMaster) => local.send({
    type: 'webdav-history-restore', id: prepared.id, stamp: prepared.stamp, destination, proof: { method: 'master', secret },
  });
  const assertFresh = async (local, key, count) => {
    const page = await site.page(local, true);
    try { await sign(local, page, key, false, 0x19, count, site.consumeChallenge(page.url())); }
    finally { await page.close(); }
  };
  const assertUnchanged = async (local, since, items, changeCount) => {
    assert.deepEqual(davWrites(dav, since), [], 'No WebDAV mutation before an authorized restore');
    assert.deepEqual(await list(local), items);
    assert.equal((await local.send({ type: 'status' })).changesSinceBackup, changeCount);
  };

  try {
    site = await fixture();
    const first = await addLocal('edge', master);
    const hotpTitle = 'History HOTP pack fixture';
    await add(first, hotpTitle, { totpUri: 'otpauth://hotp/History?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&counter=0' });
    const hotpId = (await list(first)).find(row => row.title === hotpTitle)?.id;
    assert(hotpId);
    const registration = await site.page(first);
    const incremental = [await register(first, registration, -7, true), await register(first, registration, -8, true)];
    const zero = await register(first, registration, -8);
    await registration.close();
    const originalItems = identities(await list(first));
    await first.send({ type: 'webdav-create', input: dav.config, masterPassword: master, deviceName: 'History Edge pack fixture' });
    const [original] = await history(first);
    assert.equal(original.epoch, 1);
    assert.equal(original.count, 4);
    assert(original.current && original.time > 0);
    assert(dav.objects.has(`${davRoot}pack-root.txt`));

    assert.deepEqual(await first.send({ type: 'next-hotp', id: hotpId }), { value: '755224', counter: '0', kind: 'hotp' });
    for (const key of incremental) await assertFresh(first, key, 1);
    for (let index = 1; index <= 5; index++) await add(first, `Added after history ${index}`, {}, randomBytes(1200).toString('hex'));
    assert.equal((await syncSettled(first)).pending, false);
    const [latest] = await history(first);
    assert(latest.epoch > original.epoch && latest.count === 9);

    await first.send({ type: 'change-password', currentPassword: master, newPassword: currentMaster });
    assert.equal((await sync(first)).pending, false);

    const second = await addLocal('helium', null);
    await join(second, currentMaster);
    await dismissSiteRulesIfShown(second);
    const readOnly = await preview(second, original.id);
    assert.deepEqual([readOnly.readOnly, readOnly.bulk, readOnly.blocked, readOnly.before, readOnly.after, readOnly.removed],
      [true, true, false, 9, 4, 5]);

    const baseline = await list(second);
    const baselineChanges = (await second.send({ type: 'status' })).changesSinceBackup;
    const oldPackagePath = `${davRoot}packages/p_${original.id}.bin`;
    const historicalPackage = dav.objects.get(oldPackagePath);
    assert(historicalPackage, 'Historical whole-pack object is retained remotely');
    const absent = dav.requests.length;
    try {
      dav.objects.delete(oldPackagePath);
      await assert.rejects(preview(second, original.id), /整包读回不完整|密文哈希不符/);
      dav.objects.set(oldPackagePath, { ...historicalPackage, bytes: Buffer.concat([historicalPackage.bytes, Buffer.from([0])]) });
      await assert.rejects(preview(second, original.id), /整包读回不完整|密文哈希不符/);
    } finally { dav.objects.set(oldPackagePath, historicalPackage); }
    await assertUnchanged(second, absent, baseline, baselineChanges);

    await second.send({ type: 'webdav-enable-write', masterPassword: currentMaster });
    const changeCount = (await second.send({ type: 'status' })).changesSinceBackup;
    const beforePreview = dav.requests.length;
    const canceled = await preview(second, original.id);
    assert(!canceled.readOnly && canceled.bulk);
    await assertUnchanged(second, beforePreview, baseline, changeCount);

    await add(first, 'Legitimate concurrent edit');
    assert.equal((await sync(first)).pending, false);
    await first.send({ type: 'lock' });
    assert.equal((await sync(second)).pending, false);
    const beforeItems = await list(second);
    assert(beforeItems.some(row => row.title === 'Legitimate concurrent edit'));
    const beforeChanges = (await second.send({ type: 'status' })).changesSinceBackup;
    const stale = dav.requests.length;
    await assert.rejects(restore(second, canceled, 'remote'), /重新预览/);
    await assertUnchanged(second, stale, beforeItems, beforeChanges);

    const beforeConfirm = dav.requests.length;
    const prepared = await preview(second, original.id);
    assert.deepEqual([prepared.bulk, prepared.before, prepared.after, prepared.removed], [true, 10, 4, 6]);
    await assert.rejects(restore(second, prepared, 'remote', master), /主密码/);
    await assertUnchanged(second, beforeConfirm, beforeItems, beforeChanges);

    const [beforeVersion] = await history(second);
    const beforeRecords = davRecords(dav);
    const beforePublish = dav.requests.length;
    assert.equal(await restore(second, await preview(second, original.id), 'remote'), 4);
    assert.equal(davRecords(dav).length, beforeRecords.length + 1);
    const [published] = await history(second);
    assert.deepEqual([published.epoch, published.count, published.current], [beforeVersion.epoch + 1, 4, true]);
    assert.notEqual(published.id, original.id);
    const publishedWrites = davWrites(dav, beforePublish);
    assert(publishedWrites.some(({ method, path }) => method === 'PUT' && path === `${davRoot}packages/p_${published.id}.bin`));
    assert(publishedWrites.some(({ method, path }) => method === 'PUT' && path === `${davRoot}versions/v_${published.id}.txt`));

    await first.send({ type: 'unlock', password: currentMaster });
    assert.equal((await sync(first)).kind, 'synced');
    const recovered = await list(second);
    assert.deepEqual(identities(recovered), originalItems);
    assert.deepEqual(await list(first), recovered);

    const publishedRecordPath = `${davRoot}versions/v_${published.id}.txt`;
    const publishedRecord = dav.objects.get(publishedRecordPath);
    assert(publishedRecord);
    const replay = dav.requests.length;
    try {
      dav.objects.delete(publishedRecordPath);
      await assert.rejects(sync(first), /缺少|共同版本/);
      assert.deepEqual(await list(first), recovered);
    } finally { dav.objects.set(publishedRecordPath, publishedRecord); }
    assert.deepEqual(davWrites(dav, replay), []);

    const noWrites = dav.requests.length;
    const recordsBeforeZero = davRecords(dav);
    await assertFresh(second, zero, 0);
    assert.equal((await sync(second)).pending, false);
    assert.deepEqual(davWrites(dav, noWrites), [], 'A zero-count assertion must not publish a WebDAV version');
    assert.deepEqual(davRecords(dav), recordsBeforeZero);
    assert.deepEqual(await second.send({ type: 'next-hotp', id: hotpId }), { value: '287082', counter: '1', kind: 'hotp' });
    for (const key of incremental) await assertFresh(second, key, 2);
    await second.send({ type: 'lock' });
    await first.send({ type: 'lock' });

    const reader = await addLocal('edge', null);
    const readStart = dav.requests.length;
    await assert.rejects(join(reader, master));
    assert.equal((await reader.send({ type: 'status' })).configured, false);
    await join(reader, currentMaster);
    await dismissSiteRulesIfShown(reader);
    const localOnly = await preview(reader, latest.id);
    assert(localOnly.readOnly);
    assert.equal(await restore(reader, localOnly, 'local'), 9);
    assert.equal((await list(reader)).length, 9);
    assert((await reader.send({ type: 'webdav-status' })).localRestoreHeld);
    await sync(reader);
    assert.equal((await list(reader)).length, 9);
    assert.deepEqual(davWrites(dav, readStart), []);

    return {
      previewAndWrongMasterStaleRejected: true,
      missingAndCorruptPackageRejectedZeroWrites: true,
      rolledBackRemoteRejectedZeroWrites: true,
      remoteRestorePublished: true,
      readOnlyLocalRestoreZeroWrites: true,
      defaultSignCountZeroNoSyncWrites: true,
      hotpNoRollbackCounterAfter: 1,
      incrementalSignCountAfterRestore: 2,
    };
  } finally {
    const browsersClosed = await Promise.allSettled(locals.reverse().map(local => local.close()));
    const serversClosed = await Promise.allSettled([site?.done(), dav.close()]);
    for (const cleanup of [...browsersClosed, ...serversClosed]) if (cleanup.status === 'rejected') {
      console.error('History pack fixture cleanup failed:', cleanup.reason);
      process.exitCode = 1;
    }
  }
}

async function main() {
  const buildHash = await extensionBuildHash(extension);
  const core = await runCorePackFlow();
  const historyRecovery = await runWholePackHistoryRecovery();
  const report = {
    buildHash,
    edge: core.edge,
    helium: core.helium,
    es256AndEd25519Registration: true,
    cborCoseSpkiVerified: true,
    failedPackUploadBS0: true,
    wrongMasterEscapeLockAborted: true,
    abortNavigationTimeoutCanceled: true,
    syncedPackBS1: true,
    conditionalUiVerified: true,
    nativeFallbackAndWildcardExcluded: true,
    heliumRecoveryJoinReadOnly: true,
    heliumSignedBothOriginalKeysBS1: true,
    vaultpackRestoreSignedBothKeysBS1: true,
    incrementalSignCountPersistedAcrossLock: true,
    historyRecovery,
  };
  await fs.mkdir(output, { recursive: true });
  await fs.writeFile(path.join(output, 'passkeys-pack.json'), JSON.stringify(report, null, 2) + '\n', 'utf8');
  console.log(JSON.stringify(report));
}

main().catch(error => { console.error(error); process.exitCode = 1; });
