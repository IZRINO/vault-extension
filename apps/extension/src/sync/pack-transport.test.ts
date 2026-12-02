import { describe, expect, it } from 'vitest';
import { createHmac, hkdfSync } from 'node:crypto';
import { DavDiagnosticTrace } from './dav-diagnostics';
import { PackIntegrityError, PackTransport, preparePackVersion } from './pack-transport';
import { webDavConfig } from './webdav';

const vaultId = '12121212-1212-4121-8121-121212121212';
const material = new Uint8Array(32).fill(7);
const cfg = webDavConfig({ provider: 'custom', base: 'https://dav.example/dav/', folder: 'vault',
  username: 'fixture', password: 'fixture' });
const koofr = webDavConfig({ provider: 'koofr', base: '', folder: 'vault', username: 'fixture', password: 'fixture' });
const genesisId = 'a'.repeat(32);
const payload = new Uint8Array([0xff, 0x00, 0x8b, 0x42]);
const genesisInput = { id: genesisId, vaultId, parents: [], createdAt: 10, keyEpoch: 1, head: Uint8Array.of(8, 0, 23) };
const genesisVersion = () => preparePackVersion(genesisInput, payload);
const koofrFolder = '/dav/Koofr/vault/';

function server(root = '/dav/') {
  const folders = new Set([root]);
  const files = new Map<string, { bytes: Uint8Array<ArrayBuffer>; etag: string }>();
  const requests: { method: string; path: string }[] = [];
  let generation = 0;
  const row = (href: string, collection = false) => {
    const file = files.get(href);
    return `<D:response><D:href>${href}</D:href><D:propstat><D:prop><D:resourcetype>${collection ? '<D:collection/>' : ''}</D:resourcetype>` +
      `${file ? `<D:getetag>${file.etag}</D:getetag><D:getcontentlength>${file.bytes.length}</D:getcontentlength>` : ''}` +
      '</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>';
  };
  const fetcher: typeof fetch = async (input, init) => {
    const path = new URL(String(input)).pathname, method = init?.method ?? 'GET';
    requests.push({ method, path });
    const file = files.get(path), headers = new Headers(init?.headers);
    switch (method) {
      case 'PROPFIND': {
        if (!folders.has(path)) return new Response(null, { status: 404 });
        const immediate = (name: string) => name !== path && name.startsWith(path) && !name.slice(path.length).replace(/\/$/, '').includes('/');
        const rows = [...folders].filter(immediate).map(name => row(name, true)).concat([...files.keys()].filter(immediate).map(name => row(name)));
        return new Response(`<D:multistatus xmlns:D="DAV:">${row(path, true)}${rows.join('')}</D:multistatus>`, { status: 207 });
      }
      case 'MKCOL':
        if (folders.has(path)) return new Response(null, { status: 405 });
        if (!folders.has(new URL('..', new URL(path, cfg.url)).pathname)) return new Response(null, { status: 409 });
        folders.add(path);
        return new Response(null, { status: 201 });
      case 'HEAD':
        if (!file) return new Response(null, { status: 404 });
        return new Response(null, { headers: { ETag: file.etag, 'Content-Length': String(file.bytes.length) } });
      case 'GET':
        if (!file) return new Response(null, { status: 404 });
        if (headers.get('If-None-Match') === file.etag) return new Response(null, { status: 304 });
        return new Response(file.bytes, { headers: { ETag: file.etag, 'Content-Length': String(file.bytes.length) } });
      case 'PUT':
        if (!folders.has(path.slice(0, path.lastIndexOf('/') + 1))) return new Response(null, { status: 409 });
        if ((headers.get('If-None-Match') === '*' && file) || (headers.has('If-Match') && headers.get('If-Match') !== file?.etag))
          return new Response(null, { status: 412 });
        if (!(init?.body instanceof Uint8Array)) throw new Error('Expected bytes');
        files.set(path, { bytes: new Uint8Array(init.body), etag: `"write-${++generation}"` });
        return new Response(null, { status: 201 });
      case 'DELETE':
        if (headers.get('If-Match') !== file?.etag) return new Response(null, { status: 412 });
        files.delete(path);
        return new Response(null, { status: 204 });
      default:
        throw new Error(`Unexpected request ${method} ${path}`);
    }
  };
  return { fetcher, files, folders, requests };
}

// This service accepts a second conditional PUT, as observed on Koofr.
// MOVE's destination protection is independent of the PUT behavior.
function replacingPutServer(root = '/dav/Koofr/') {
  const dav = server(root);
  const moves: { source: string; destination: string; status: number }[] = [];
  let nextTag = 0;
  const behavior = { replaceOnMove: false, noMove: false, loseReplyTo: '', ignoreIfMatchDelete: false };
  const request: typeof fetch = async (input, init) => {
    const url = new URL(String(input)), location = url.pathname, headers = new Headers(init?.headers);
    if (init?.method === 'DELETE' && behavior.ignoreIfMatchDelete) {
      if (!dav.files.has(location)) return new Response(null, { status: 404 });
      dav.files.delete(location);
      return new Response(null, { status: 204 });
    }
    if (init?.method === 'PUT' && headers.get('If-None-Match') === '*') {
      headers.delete('If-None-Match');
      return dav.fetcher(input, { ...init, headers });
    }
    if (init?.method !== 'MOVE') return dav.fetcher(input, init);
    const destination = new URL(headers.get('Destination')!);
    expect(destination.origin).toBe(url.origin);
    expect(destination.pathname.slice(0, destination.pathname.lastIndexOf('/'))).toBe(location.slice(0, location.lastIndexOf('/')));
    expect(headers.get('Overwrite')).toBe('F');
    const source = dav.files.get(location), previous = dav.files.get(destination.pathname);
    const status = behavior.noMove ? 405 : !source ? 404 : source.etag !== headers.get('If-Match') ? 412 :
      previous && !behavior.replaceOnMove ? 412 : previous ? 204 : 201;
    moves.push({ source: location, destination: destination.pathname, status });
    if (status === 201 || status === 204) {
      dav.files.set(destination.pathname, { bytes: source!.bytes.slice(), etag: `"moved-${++nextTag}"` });
      dav.files.delete(location);
      if (destination.pathname === behavior.loseReplyTo) {
        behavior.loseReplyTo = '';
        throw new TypeError('Lost MOVE response');
      }
    }
    return new Response(null, { status });
  };
  return { ...dav, behavior, moves, request };
}

describe('WebDAV encrypted packs', () => {
  it.each([undefined, 'json'] as const)('enumerates the authenticated login-mark capability with %s package encoding', async packageEncoding => {
    const dav = server();
    const genesis = await preparePackVersion({ ...genesisInput, packageEncoding }, payload);
    const writer = new PackTransport(cfg, {}, dav.fetcher);
    await writer.create(material, genesis, payload);
    const child = await preparePackVersion({ id: 'b'.repeat(32), vaultId, parents: [genesis.id], createdAt: 20,
      keyEpoch: 1, packageEncoding, requiredCapability: 'login-marks-v1' }, payload);
    await writer.publish(material, child, payload);

    const readFields = (path: string) => JSON.parse(new TextDecoder().decode(dav.files.get(`/dav/vault/${path}`)!.bytes))[0];
    const rootFields = readFields('pack-root.txt');
    const childFields = readFields(`versions/v_${child.id}.txt`);
    expect(rootFields).toHaveLength(9);
    expect(childFields).toEqual([packageEncoding === 'json' ? 2 : 1, child.id, vaultId, [genesis.id],
      child.sha256, payload.length, 20, 1, null, 'login-marks-v1']);

    const start = dav.requests.length;
    const listing = await new PackTransport(cfg, {}, dav.fetcher).list(material, vaultId);
    expect(listing.tips[0]?.requiredCapability).toBe('login-marks-v1');
    expect(listing.tips[0]?.packageEncoding).toBe(packageEncoding);
    const cached = await new PackTransport(cfg, {}, dav.fetcher).list(material, vaultId, structuredClone(listing.versions));
    expect(cached.tips).toEqual(listing.tips);
    expect(dav.requests.slice(start).filter(row => row.path.includes('/packages/'))).toEqual([]);
  });

  it.each(['add', 'remove', 'change'] as const)('rejects unauthenticated attempts to %s a capability', async action => {
    const dav = server(), genesis = await genesisVersion();
    const writer = new PackTransport(cfg, {}, dav.fetcher);
    await writer.create(material, genesis, payload);
    const child = await preparePackVersion({ id: 'b'.repeat(32), vaultId, parents: [genesis.id], createdAt: 20, keyEpoch: 1,
      requiredCapability: action === 'add' ? undefined : 'login-marks-v1' }, payload);
    await writer.publish(material, child, payload);
    const path = `/dav/vault/versions/v_${child.id}.txt`;
    const [fields, tag] = JSON.parse(new TextDecoder().decode(dav.files.get(path)!.bytes));
    if (action === 'remove') fields.splice(9);
    else fields[9] = action === 'add' ? 'login-marks-v1' : 'future-feature-v1';
    dav.files.set(path, { bytes: new TextEncoder().encode(JSON.stringify([fields, tag])), etag: '"altered"' });
    const start = dav.requests.length;
    const reader = new PackTransport(cfg, {}, dav.fetcher);
    await expect(reader.list(material, vaultId)).rejects.toThrow(/无法认证/);
    expect(dav.requests.slice(start).filter(row => row.path.includes('/packages/'))).toEqual([]);
  });

  it('rejects authenticated descendants that drop the capability and authenticates unknown declarations before refusing them', async () => {
    const dav = server(), genesis = await genesisVersion();
    const writer = new PackTransport(cfg, {}, dav.fetcher);
    await writer.create(material, genesis, payload);
    const child = await preparePackVersion({ id: 'b'.repeat(32), vaultId, parents: [genesis.id], createdAt: 20, keyEpoch: 1,
      requiredCapability: 'login-marks-v1' }, payload);
    await writer.publish(material, child, payload);
    const id = 'c'.repeat(32);
    const path = `/dav/vault/versions/v_${id}.txt`;
    const key = Buffer.from(hkdfSync('sha256', material, vaultId, 'vault:webdav-pack:version-record:v1', 32));
    const putRecord = (fields: unknown[], etag: string) => {
      const stamp = createHmac('sha256', key).update(JSON.stringify(fields)).digest('base64');
      dav.files.set(path, { bytes: new TextEncoder().encode(JSON.stringify([fields, stamp])), etag });
    };
    const fields = [1, id, vaultId, [child.id], child.sha256, child.bytes, 21, 1, null];
    putRecord(fields, '"missing-capability"');
    const reader = new PackTransport(cfg, {}, dav.fetcher);
    await expect(reader.list(material, vaultId)).rejects.toBeInstanceOf(PackIntegrityError);
    putRecord([...fields, 'future-feature-v1'], '"future-capability"');
    key.fill(0);
    await expect(reader.list(material, vaultId)).rejects.toThrow(/不支持的格式/);
  });

  it('withholds a new root capability from unauthenticated join candidates', async () => {
    const dav = server();
    const genesis = await preparePackVersion({ ...genesisInput, requiredCapability: 'login-marks-v1' }, payload);
    await new PackTransport(cfg, {}, dav.fetcher).create(material, genesis, payload);
    const reader = new PackTransport(cfg, {}, dav.fetcher);
    const [candidate] = await reader.joinCandidates();
    expect(candidate?.head).toEqual(genesis.head);
    expect(candidate).not.toHaveProperty('requiredCapability');
    expect((await reader.list(material, vaultId)).root.requiredCapability).toBe('login-marks-v1');
  });

  it('rechecks the active capability before staging a legacy fork and recognizes an earlier publication', async () => {
    const dav = server(), genesis = await genesisVersion();
    const writer = new PackTransport(cfg, {}, dav.fetcher);
    await writer.create(material, genesis, payload);
    const input = { vaultId, parents: [genesis.id], createdAt: 20, keyEpoch: 1 };
    const legacy = await preparePackVersion({ ...input, id: 'b'.repeat(32) }, payload);
    const active = await preparePackVersion({ ...input, id: 'c'.repeat(32), requiredCapability: 'login-marks-v1' }, payload);
    const staged = await preparePackVersion({ ...input, id: 'd'.repeat(32) }, payload);
    await writer.publish(material, legacy, payload);
    await writer.publish(material, active, payload);

    const peer = new PackTransport({ ...cfg, writeVerified: true }, {}, dav.fetcher);
    const start = dav.requests.length;
    await expect(peer.publish(material, staged, payload)).rejects.toThrow(/登录框标记/);
    expect(dav.requests.slice(start).every(row => ['GET', 'PROPFIND'].includes(row.method) &&
      !row.path.includes('/packages/'))).toBe(true);
    await expect(peer.publish(material, legacy, payload, { verifyExistingPackage: true })).resolves.toMatchObject({ id: legacy.id });
    expect(dav.requests.slice(start).every(row => ['GET', 'PROPFIND'].includes(row.method))).toBe(true);
  });

  it('preserves another writer’s initial package if it appears after the preflight GET', async () => {
    const dav = replacingPutServer();
    const genesis = await preparePackVersion({ ...genesisInput, packageEncoding: 'json' }, payload);
    const path = `${koofrFolder}packages/p_${genesis.id}.json`;
    const other = { bytes: new TextEncoder().encode('{"ciphertext":"AQIDBA=="}'), etag: '"existing-concurrent-pack"' };
    let raced = false;
    const request: typeof fetch = (target, init) => {
      const destination = new Headers(init?.headers).get('Destination');
      if (!raced && ((init?.method === 'PUT' && new URL(String(target)).pathname === path) ||
          (init?.method === 'MOVE' && destination && new URL(destination).pathname === path))) {
        raced = true;
        dav.files.set(path, other);
      }
      return dav.request(target, init);
    };
    await expect(new PackTransport(koofr, {}, request).create(material, genesis, payload)).rejects.toBeInstanceOf(PackIntegrityError);
    expect(raced).toBe(true);
    expect(dav.files.get(path)).toBe(other);
    expect(dav.files.has(koofrFolder + 'pack-root.txt')).toBe(false);
  });

  it('resumes a staged Koofr JSON pack and publishes a successor without replacing either device’s data', async () => {
    const dav = replacingPutServer();
    const genesis = await preparePackVersion({ ...genesisInput, packageEncoding: 'json' }, payload);
    const childBytes = Uint8Array.of(11, 22);
    const child = await preparePackVersion({ ...genesisInput, head: undefined, packageEncoding: 'json',
      id: 'b'.repeat(32), parents: [genesis.id] }, childBytes);
    const root = `${koofrFolder}pack-root.txt`, staged = `${koofrFolder}packages/p_${genesis.id}.json`;
    for (const dir of ['', 'versions/', 'packages/']) dav.folders.add(koofrFolder + dir);
    const original = { bytes: new TextEncoder().encode('{"ciphertext":"/wCLQg=="}'), etag: '"staged-by-previous-client"' };
    dav.files.set(staged, original);
    const writer = new PackTransport(koofr, {}, dav.request);
    await writer.create(material, genesis, payload);
    await writer.publish(material, child, childBytes);
    expect(dav.files.get(staged)).toBe(original);
    const published = [root, `${koofrFolder}packages/p_${child.id}.json`, `${koofrFolder}versions/v_${child.id}.txt`];
    expect(dav.moves.filter(move => published.includes(move.destination) && move.status === 201).map(move => move.destination)).toEqual(published);
    expect(dav.requests.filter(row => row.method === 'PUT' && published.includes(row.path))).toEqual([]);
    const peer = new PackTransport(koofr, {}, dav.request);
    const listing = await peer.list(material, vaultId);
    expect(listing.tips.map(v => v.id)).toEqual([child.id]);
    await expect(peer.download(listing.tips[0]!)).resolves.toEqual(childBytes);
  });

  it('enables Koofr uploads when DELETE ignores If-Match but MOVE keeps an existing file', async () => {
    const dav = replacingPutServer();
    dav.behavior.ignoreIfMatchDelete = true;
    const genesis = await preparePackVersion({ ...genesisInput, packageEncoding: 'json' }, payload);
    const diagnostic = new DavDiagnosticTrace('pack');
    const writer = new PackTransport(koofr, { diagnostic }, dav.request);
    await writer.create(material, genesis, payload);
    expect(writer.verifiedWriteMode).toBe('move');
    expect(diagnostic.report()).not.toHaveProperty('code');
    expect(diagnostic.report()?.steps).toEqual(expect.arrayContaining([expect.objectContaining({
      phase: 'exclusive_create', writeMethod: 'put', method: 'PUT', status: 201, code: 'exclusive_create_ignored',
    })]));
    const names = [...dav.files.keys()];
    expect(names.some(name => name.includes('pack_verify_'))).toBe(false);
    expect(names).toContain(`${koofrFolder}pack-root.txt`);
    expect(dav.moves.some(move => move.destination === `${koofrFolder}pack-root.txt` && move.status === 201)).toBe(true);
    expect(dav.requests.some(row => row.method === 'PUT' && row.path === `${koofrFolder}pack-root.txt`)).toBe(false);
  });

  it.each(['etag_missing', 'etag_weak'] as const)('reports %s on a MOVE temporary source before moving it', async code => {
    const dav = replacingPutServer(), genesis = await genesisVersion();
    const diagnostic = new DavDiagnosticTrace('pack');
    const request: typeof fetch = async (input, init) => {
      const response = await dav.request(input, init);
      if (init?.method !== 'GET' || !response.ok || !new URL(String(input)).pathname.startsWith(`${koofrFolder}pack_verify_`))
        return response;
      const headers = new Headers(response.headers);
      if (code === 'etag_missing') headers.delete('ETag');
      else headers.set('ETag', `W/${headers.get('ETag')}`);
      return new Response(response.body, { headers });
    };
    const writer = new PackTransport({ ...koofr, writeVerified: true, packWriteMode: 'move' }, { diagnostic }, request);
    const failure = writer.create(material, genesis, payload);
    await expect(failure).rejects.toMatchObject({ code });
    expect(diagnostic.report(await failure.catch(error => error))?.steps).toEqual(expect.arrayContaining([expect.objectContaining({
      phase: 'move_source', writeMethod: 'move', method: 'GET', status: 200, etag: code === 'etag_weak' ? 'weak' : 'missing',
    })]));
    expect(dav.moves).toHaveLength(0);
    expect(dav.files.has(`${koofrFolder}pack-root.txt`)).toBe(false);
  });

  it.each([
    ['noMove', 'atomic_write_unsupported', 405],
    ['replaceOnMove', 'exclusive_create_ignored', 204],
  ] as const)('keeps writing unverified after %s', async (fault, code, status) => {
    const dav = replacingPutServer(), genesis = await genesisVersion();
    dav.behavior[fault] = true;
    const diagnostic = new DavDiagnosticTrace('pack');
    const writer = new PackTransport(koofr, { diagnostic }, dav.request);
    const failure = writer.create(material, genesis, payload);
    await expect(failure).rejects.toMatchObject({ code });
    expect(diagnostic.report(await failure.catch(error => error))?.steps).toEqual(expect.arrayContaining([expect.objectContaining({
      phase: 'exclusive_create', writeMethod: 'move', method: 'MOVE', status, code,
    })]));
    expect(writer.verifiedWriteMode).toBeUndefined();
    expect(dav.files.has(`${koofrFolder}pack-root.txt`)).toBe(false);
  });

  it('records that a rejected same-name PUT still changed the original probe', async () => {
    const dav = replacingPutServer(), genesis = await genesisVersion();
    const diagnostic = new DavDiagnosticTrace('pack');
    let changed = false;
    const request: typeof fetch = async (input, init) => {
      const path = new URL(String(input)).pathname;
      const previous = dav.files.get(path);
      if (!changed && init?.method === 'PUT' && previous && path.startsWith(`${koofrFolder}pack_verify_`) &&
          new Headers(init.headers).get('If-None-Match') === '*') {
        changed = true;
        dav.files.set(path, { ...previous, etag: '"changed-despite-rejection"' });
        return new Response(null, { status: 412 });
      }
      return init?.method === 'MOVE' ? dav.request(input, init) : dav.fetcher(input, init);
    };
    const writer = new PackTransport(koofr, { diagnostic }, request);
    await writer.create(material, genesis, payload);
    expect(changed).toBe(true);
    expect(writer.verifiedWriteMode).toBe('move');
    expect(diagnostic.report()?.steps).toEqual(expect.arrayContaining([expect.objectContaining({
      phase: 'unchanged', writeMethod: 'put', method: 'GET', status: 200, code: 'exclusive_create_ignored',
    })]));
  });

  it('publishes a Koofr package and probes as JSON and reads back the original ciphertext', async () => {
    const dav = server('/dav/Koofr/');
    const packagePath = `${koofrFolder}packages/p_${genesisId}.json`;
    const packageWrites: { path: string; contentType: string | null }[] = [];
    const request: typeof fetch = (input, init) => {
      const path = new URL(String(input)).pathname;
      if (init?.method === 'PUT' && path.startsWith(`${koofrFolder}packages/`))
        packageWrites.push({ path, contentType: new Headers(init.headers).get('Content-Type') });
      return dav.fetcher(input, init);
    };
    const writer = new PackTransport(koofr, {}, request);
    const genesis = await preparePackVersion({ ...genesisInput, packageEncoding: 'json' }, payload);
    await writer.create(material, genesis, payload);
    expect([...dav.files.keys()].sort()).toEqual([`${koofrFolder}pack-root.txt`, packagePath]);
    expect(new TextDecoder().decode(dav.files.get(packagePath)!.bytes)).toBe('{"ciphertext":"/wCLQg=="}');
    expect(new TextDecoder().decode(dav.files.get(`${koofrFolder}pack-root.txt`)!.bytes)).toMatch(/^\[\[2,/);
    expect(packageWrites.find(write => write.path === packagePath)?.contentType).toMatch(/^application\/json(?:;|$)/);
    const probes = packageWrites.filter(write => write.path !== packagePath);
    expect(probes.length).toBeGreaterThan(0);
    expect(probes.every(write => /\/packages\/pack_verify_[a-f0-9]{32}\.json$/.test(write.path) &&
      /^application\/json(?:;|$)/.test(write.contentType ?? ''))).toBe(true);
    expect(writer.newPackageEncoding).toBe('json');
    expect(new PackTransport(cfg, {}).newPackageEncoding).toBeUndefined();
    const reader = new PackTransport(koofr, {}, dav.fetcher);
    const { root } = await reader.list(material, vaultId);
    expect(root).toMatchObject({ id: genesisId, bytes: 4, packageEncoding: 'json' });
    expect(reader.stats.packageDownloadBytes).toBe(0);
    await expect(reader.download(root)).resolves.toEqual(payload);
    expect(reader.stats.packageDownloadBytes).toBe(25);
  });

  it.each([
    { symptom: 'empty response with a nonzero declared length', body: null, code: 'body_empty', error: /25 字节.*0 字节/ },
    { symptom: 'same-size JSON carrying different ciphertext', body: '{"ciphertext":"/wCMQg=="}', code: 'body_mismatch', error: /密文哈希不符/ },
  ])('publishes no root after $symptom and resumes without overwriting the staged JSON', async ({ body, code, error }) => {
    const dav = server('/dav/Koofr/');
    const genesis = await preparePackVersion({ ...genesisInput, packageEncoding: 'json' }, payload);
    const packagePath = `${koofrFolder}packages/p_${genesis.id}.json`;
    const reader = new PackTransport(koofr, {}, dav.fetcher);
    const badRead: typeof fetch = async (input, init) => {
      const response = await dav.fetcher(input, init);
      if (init?.method === 'GET' && response.ok && new URL(String(input)).pathname === packagePath)
        return new Response(body, { headers: response.headers });
      return response;
    };
    const diagnostic = new DavDiagnosticTrace('pack');
    const failed = new PackTransport(koofr, { diagnostic }, badRead).create(material, genesis, payload);
    await expect(failed).rejects.toBeInstanceOf(PackIntegrityError);
    await expect(failed).rejects.toMatchObject({ code, message: expect.stringMatching(error) });
    expect(diagnostic.report(await failed.catch(reason => reason))?.steps).toEqual(expect.arrayContaining([expect.objectContaining({
      phase: 'readback', writeMethod: 'put', method: 'GET', status: 200, code, declaredBytes: 25, receivedBytes: body === null ? 0 : 25,
    })]));
    expect(dav.requests.filter(row => row.path === packagePath && row.method === 'PUT')).toHaveLength(1);
    expect(dav.requests.some(row => row.path === `${koofrFolder}pack-root.txt` && row.method === 'PUT')).toBe(false);
    await expect(reader.joinCandidates()).resolves.toEqual([]);

    await new PackTransport(koofr, {}, dav.fetcher).create(material, genesis, payload);
    expect(dav.requests.filter(row => row.path === packagePath && row.method === 'PUT')).toHaveLength(1);
    await expect(reader.joinCandidates()).resolves.toEqual([genesis]);
  });

  it('preserves a Koofr binary vault and rejects switching its format before uploading', async () => {
    const dav = server('/dav/Koofr/');
    const genesis = await genesisVersion();
    const previousWriter = new PackTransport(koofr, {}, dav.fetcher);
    await previousWriter.create(material, genesis, payload);
    const writer = new PackTransport(koofr, {}, dav.fetcher);
    await writer.verifyWrites(material, genesis);
    const updateBytes = Uint8Array.of(7, 3, 2);
    const otherFormat = await preparePackVersion({ id: 'b'.repeat(32), vaultId, parents: [genesis.id],
      keyEpoch: 1, createdAt: 20, packageEncoding: 'json' }, updateBytes);
    const prior = dav.requests.length;
    await expect(writer.publish(material, otherFormat, updateBytes)).rejects.toThrow(/无法认证/);
    expect(dav.requests.slice(prior).some(row => row.method === 'PUT')).toBe(false);
    const update = await preparePackVersion({ id: 'b'.repeat(32), vaultId, parents: [genesis.id],
      keyEpoch: 1, createdAt: 20 }, updateBytes);
    await writer.publish(material, update, updateBytes);

    const reader = new PackTransport(koofr, {}, dav.fetcher);
    const listing = await reader.list(material, vaultId);
    const start = dav.requests.length;
    expect(listing.tips.map(tip => tip.id)).toEqual([update.id]);
    await expect(reader.download(listing.root)).resolves.toEqual(payload);
    await expect(reader.download(listing.tips[0]!)).resolves.toEqual(updateBytes);
    expect(dav.requests.slice(start)).toEqual([
      { method: 'GET', path: `${koofrFolder}packages/p_${genesis.id}.bin` },
      { method: 'GET', path: `${koofrFolder}packages/p_${update.id}.bin` },
    ]);
  });

  it('publishes and downloads a JSON successor across encoding chunk boundaries', async () => {
    const dav = server('/dav/Koofr/');
    const genesis = await preparePackVersion({ ...genesisInput, packageEncoding: 'json' }, payload);
    await new PackTransport(koofr, {}, dav.fetcher).create(material, genesis, payload);
    const writer = new PackTransport(koofr, {}, dav.fetcher);
    await writer.verifyWrites(material, genesis);
    const bytes = Uint8Array.from({ length: 23_456 }, (_, at) => at & 0xff);
    const version = await preparePackVersion({ id: 'b'.repeat(32), vaultId, parents: [genesis.id], createdAt: 20,
      keyEpoch: 1, packageEncoding: 'json' }, bytes);
    await writer.publish(material, version, bytes);

    const path = `${koofrFolder}packages/p_${version.id}.json`;
    const wire = new TextDecoder().decode(dav.files.get(path)!.bytes);
    expect(JSON.parse(wire)).toEqual({ ciphertext: Buffer.from(bytes).toString('base64') });
    const reader = new PackTransport(koofr, {}, dav.fetcher);
    const { tips } = await reader.list(material, vaultId);
    expect(tips.map(tip => tip.id)).toEqual([version.id]);
    await expect(reader.download(tips[0]!)).resolves.toEqual(bytes);
    expect(reader.stats.packageDownloadBytes).toBe(wire.length);
  });

  it('proves writes in the selected directory, then stages and reads back the real package before committing genesis', async () => {
    const dav = server();
    const genesis = await genesisVersion();
    const writer = new PackTransport(cfg, {}, dav.fetcher);
    await writer.create(material, genesis, payload);
    const packagePath = `/dav/vault/packages/p_${genesisId}.bin`;
    const packageWrite = dav.requests.findIndex(row => row.path === packagePath && row.method === 'PUT');
    const packageRead = dav.requests.findIndex((row, at) => at > packageWrite && row.path === packagePath && row.method === 'GET');
    const firstProbeWrite = dav.requests.findIndex(row => row.path.startsWith('/dav/vault/pack_verify_') && row.method === 'PUT');
    const rootWrite = dav.requests.findIndex(row => row.path === '/dav/vault/pack-root.txt' && row.method === 'PUT');
    expect(firstProbeWrite).toBeGreaterThan(-1);
    expect(packageWrite).toBeGreaterThan(firstProbeWrite);
    expect(packageRead).toBeGreaterThan(packageWrite);
    expect(rootWrite).toBeGreaterThan(packageRead);
    expect(dav.requests.every(request => request.path.startsWith('/dav/vault/'))).toBe(true);
    expect([...dav.files.keys()].sort()).toEqual(['/dav/vault/pack-root.txt', packagePath]);
    const start = dav.requests.length;
    const reader = new PackTransport(cfg, {}, dav.fetcher);
    const listing = await reader.list(material, vaultId);
    expect(listing.root.id).toBe(genesisId);
    expect(listing.tips.map(version => version.id)).toEqual([genesisId]);
    expect(dav.requests.slice(start).every(row => !row.path.includes('/packages/'))).toBe(true);
    expect(reader.stats).toMatchObject({ metadataBytes: expect.any(Number), packageDownloadBytes: 0, packageUploadBytes: 0 });
    expect(reader.stats.metadataBytes).toBeGreaterThan(0);
    await expect(reader.download(listing.root)).resolves.toEqual(payload);
    expect(reader.stats.packageDownloadBytes).toBe(4);
  });

  it('keeps the last commit visible during interrupted publication and retries an ambiguous commit once', async () => {
    const dav = server(), genesis = await genesisVersion();
    await new PackTransport(cfg, {}, dav.fetcher).create(material, genesis, payload);
    const uploaded = Uint8Array.of(88, 17, 0), id = 'b'.repeat(32);
    const version = await preparePackVersion({ id, vaultId, parents: [genesis.id], createdAt: 20, keyEpoch: 1 }, uploaded);
    const packageName = `/dav/vault/packages/p_${id}.bin`;
    const recordName = `/dav/vault/versions/v_${id}.txt`;
    let outage: 'before-record' | 'after-record' | undefined = 'before-record';
    const request: typeof fetch = async (target, init) => {
      const pathname = new URL(String(target)).pathname;
      if (outage === 'before-record' && init?.method === 'PUT' && pathname === recordName) throw new TypeError('Disconnected');
      const result = await dav.fetcher(target, init);
      if (outage === 'after-record' && init?.method === 'PUT' && pathname === recordName) throw new TypeError('Lost reply');
      return result;
    };
    const writer = new PackTransport({ ...cfg, writeVerified: true }, {}, request);
    const reader = new PackTransport(cfg, {}, dav.fetcher);
    await expect(writer.publish(material, version, uploaded)).rejects.toThrow(/无法连接/);
    expect(dav.files.has(packageName)).toBe(true);
    expect((await reader.list(material, vaultId)).tips.map(item => item.id)).toEqual([genesis.id]);
    outage = 'after-record';
    await expect(writer.publish(material, version, uploaded)).rejects.toThrow(/无法连接/);
    expect((await reader.list(material, vaultId)).tips.map(item => item.id)).toEqual([id]);
    outage = undefined;
    const before = dav.requests.length;
    await writer.publish(material, version, uploaded);
    expect(dav.requests.slice(before).every(row => row.method !== 'PUT' && row.path !== packageName)).toBe(true);
    expect([...dav.files.keys()].filter(path => path === recordName)).toHaveLength(1);
    await expect(reader.download(version)).resolves.toEqual(uploaded);
  });

  it('verifies an already published package when real sync encounters its version during publication', async () => {
    const dav = server(), root = await genesisVersion();
    await new PackTransport(cfg, {}, dav.fetcher).create(material, root, payload);
    const version = await preparePackVersion({ id: 'b'.repeat(32), vaultId, parents: [root.id], createdAt: 2,
      keyEpoch: 1 }, payload);
    const writable = { ...cfg, writeVerified: true };
    await new PackTransport(writable, {}, dav.fetcher).publish(material, version, payload);
    const writer = new PackTransport(writable, {}, dav.fetcher), start = dav.requests.length;
    await expect(writer.publish(material, version, payload, { verifyExistingPackage: true })).resolves.toMatchObject(version);
    const packageName = `/dav/vault/packages/p_${version.id}.bin`;
    expect(dav.requests.slice(start).filter(row => row.path === packageName)).toEqual([{ method: 'GET', path: packageName }]);
    expect(writer.stats).toMatchObject({ packageDownloadBytes: payload.length, packageUploadBytes: 0 });
    dav.files.delete(packageName);
    await expect(writer.publish(material, version, payload, { verifyExistingPackage: true })).rejects.toBeInstanceOf(PackIntegrityError);
  });

  it('finds wrapping material for the newest epoch without a package and rejects a forged version record', async () => {
    const dav = server(), genesis = await genesisVersion();
    const writer = new PackTransport(cfg, {}, dav.fetcher);
    await writer.create(material, genesis, payload);
    const update = await preparePackVersion({ id: 'b'.repeat(32), vaultId, parents: [genesis.id],
      keyEpoch: 2, createdAt: 20, head: Uint8Array.of(3, 7) }, payload);
    await writer.publish(material, update, payload);
    const reader = new PackTransport(cfg, {}, dav.fetcher);
    const candidates = await reader.joinCandidates();
    expect(candidates).toEqual([update]);
    expect(reader.stats.packageDownloadBytes).toBe(0);
    await expect(reader.list(material, vaultId)).resolves.toMatchObject({ tips: [update] });
    const path = `/dav/vault/versions/v_${update.id}.txt`;
    const record = dav.files.get(path)!;
    // The operator can edit this metadata, but cannot produce a new record authentication tag.
    const body = new TextDecoder().decode(record.bytes);
    dav.files.set(path, { bytes: new TextEncoder().encode(body.replace(',20,2,', ',21,2,')), etag: '"forged"' });
    await expect(reader.list(material, vaultId)).rejects.toThrow(/无法认证/);
    expect(reader.stats.packageDownloadBytes).toBe(0);
  });

  it.each(['short child', 'invalid MAC', 'cached MAC', 'listing length', 'missing child', 'missing root', 'oversized known root'] as const)(
    'reports an integrity failure for a published or cached record after %s', async fault => {
      const dav = server(), root = await genesisVersion();
      const writer = new PackTransport(cfg, {}, dav.fetcher);
      await writer.create(material, root, payload);
      const child = await preparePackVersion({ id: 'b'.repeat(32), vaultId, parents: [root.id], createdAt: 2, keyEpoch: 1 }, payload);
      await writer.publish(material, child, payload);
      const known = structuredClone((await writer.list(material, vaultId)).versions);
      const path = `/dav/vault/versions/v_${child.id}.txt`;
      if (fault === 'short child') dav.files.set(path, { bytes: new Uint8Array(), etag: '"changed"' });
      if (fault === 'invalid MAC') {
        const [data] = JSON.parse(new TextDecoder().decode(dav.files.get(path)!.bytes));
        dav.files.set(path, { bytes: new TextEncoder().encode(JSON.stringify([data, btoa('x'.repeat(32))])), etag: '"changed"' });
      }
      if (fault === 'cached MAC') known[1]!.recordAuth!.mac = btoa('x'.repeat(32));
      if (fault === 'missing child') dav.files.delete(path);
      if (fault === 'missing root') dav.files.delete('/dav/vault/pack-root.txt');
      if (fault === 'oversized known root') dav.files.set('/dav/vault/pack-root.txt', { bytes: new Uint8Array(20_000), etag: '"changed"' });
      const request: typeof fetch = async (url, init) => {
        const response = await dav.fetcher(url, init);
        if (fault === 'listing length' && init?.method === 'PROPFIND') {
          const body = (await response.text()).replace(/<D:getcontentlength>\d+/, '<D:getcontentlength>0');
          return new Response(body, { status: 207 });
        }
        return response;
      };
      await expect(new PackTransport(cfg, {}, request).list(material, vaultId, known)).rejects.toBeInstanceOf(PackIntegrityError);
    });

  it('reports signed and actual lengths and publishes no root when the first real pack reads back empty', async () => {
    const dav = server(), genesis = await genesisVersion();
    const packagePath = `/dav/vault/packages/p_${genesis.id}.bin`;
    const request: typeof fetch = async (input, init) => {
      const response = await dav.fetcher(input, init);
      if (init?.method === 'GET' && new URL(String(input)).pathname === packagePath && response.ok) return new Response(null);
      return response;
    };
    await expect(new PackTransport(cfg, {}, request).create(material, genesis, payload)).rejects.toMatchObject({
      code: 'body_empty', message: expect.stringMatching(/4 字节.*0 字节/),
    });
    expect(dav.requests.filter(row => row.path === packagePath && row.method === 'PUT')).toHaveLength(1);
    expect(dav.requests.some(row => row.path === '/dav/vault/pack-root.txt' && row.method === 'PUT')).toBe(false);
    expect([...dav.files.keys()]).toEqual([packagePath]);
  });

  it('does not overwrite or remove a probe name found to be occupied', async () => {
    const dav = server(), genesis = await genesisVersion();
    const previous = { bytes: Uint8Array.of(19), etag: '"previous-probe"' };
    let occupiedProbe: string | undefined;
    const request: typeof fetch = async (input, init) => {
      const path = new URL(String(input)).pathname;
      if (!occupiedProbe && init?.method === 'GET' && path.startsWith('/dav/vault/pack_verify_')) {
        occupiedProbe = path;
        dav.files.set(path, previous);
      }
      return dav.fetcher(input, init);
    };
    await expect(new PackTransport(cfg, {}, request).create(material, genesis, payload)).rejects.toThrow(/同名测试文件/);
    expect(occupiedProbe).toBeDefined();
    expect(dav.files.get(occupiedProbe!)).toEqual(previous);
    expect(dav.requests.filter(row => row.path === occupiedProbe).map(row => row.method)).toEqual(['GET']);
    expect(dav.files.has('/dav/vault/pack-root.txt')).toBe(false);
  });

  it.each(['body_empty', 'body_mismatch', 'etag_missing', 'etag_weak'] as const)(
    'reports %s on probe read-back and leaves the unverifiable file alone', async code => {
      const dav = server(), genesis = await genesisVersion();
      let failedProbe: string | undefined;
      const request: typeof fetch = async (input, init) => {
        const path = new URL(String(input)).pathname;
        const response = await dav.fetcher(input, init);
        if (init?.method !== 'GET' || !response.ok || !path.startsWith('/dav/vault/pack_verify_')) return response;
        failedProbe = path;
        const headers = new Headers(response.headers);
        if (code === 'body_empty') {
          headers.delete('Content-Length');
          return new Response(null, { headers });
        }
        if (code === 'body_mismatch') {
          const bytes = new Uint8Array(await response.arrayBuffer());
          bytes[0] = bytes[0]! ^ 1;
          return new Response(bytes, { headers });
        }
        if (code === 'etag_missing') headers.delete('ETag');
        else headers.set('ETag', `W/${headers.get('ETag')}`);
        return new Response(response.body, { headers });
      };
      await expect(new PackTransport(cfg, {}, request).create(material, genesis, payload)).rejects.toMatchObject({ code });
      expect(failedProbe).toBeDefined();
      expect(dav.files.has(failedProbe!)).toBe(true);
      expect(dav.requests.filter(row => row.path === failedProbe).map(row => row.method)).toEqual(['GET', 'PUT', 'GET', 'GET']);
      expect(dav.files.has('/dav/vault/pack-root.txt')).toBe(false);
    });

  it.each(['', 'versions/', 'packages/'])('leaves a probe under %s with a lost reply out of future vault listings', async directory => {
    const dav = server(), genesis = await genesisVersion();
    const packagePath = `/dav/vault/packages/p_${genesis.id}.bin`;
    let uncertainProbe: string | undefined;
    const request: typeof fetch = async (input, init) => {
      const path = new URL(String(input)).pathname;
      const response = await dav.fetcher(input, init);
      if (!uncertainProbe && init?.method === 'PUT' && path.startsWith(`/dav/vault/${directory}pack_verify_`) && response.ok) {
        uncertainProbe = path;
        throw new TypeError('Lost initial probe PUT response');
      }
      return response;
    };
    const writer = new PackTransport(cfg, {}, request);
    await expect(writer.create(material, genesis, payload)).rejects.toThrow(/无法连接/);
    expect(uncertainProbe).toBeDefined();
    expect(dav.files.has(uncertainProbe!)).toBe(true);
    expect(dav.files.has('/dav/vault/pack-root.txt')).toBe(false);
    await writer.create(material, genesis, payload);
    expect(dav.requests.filter(row => row.path === packagePath && row.method === 'PUT')).toHaveLength(1);
    expect(dav.requests.filter(row => row.path === uncertainProbe).map(row => row.method)).toEqual(['GET', 'PUT']);
    const reader = new PackTransport(cfg, {}, dav.fetcher);
    await expect(reader.joinCandidates()).resolves.toMatchObject([genesis]);
    await expect(reader.list(material, vaultId)).resolves.toMatchObject({ tips: [genesis] });
    expect(dav.files.has(uncertainProbe!)).toBe(true);
  });

  it('accepts only exact reserved probe files in an authenticated root or while building a new vault', async () => {
    const dav = server(), genesis = await genesisVersion();
    const suspicious = '/dav/vault/pack_verify_not-a-probe.txt';
    dav.folders.add('/dav/vault/');
    dav.files.set(suspicious, { bytes: Uint8Array.of(87), etag: '"not-a-probe"' });
    const writer = new PackTransport(cfg, {}, dav.fetcher);
    await expect(writer.create(material, genesis, payload)).rejects.toThrow(/已有文件/);
    expect(dav.requests.every(row => row.method === 'PROPFIND')).toBe(true);
    dav.files.delete(suspicious);
    await writer.create(material, genesis, payload);
    dav.folders.add(`/dav/vault/pack_verify_${'a'.repeat(32)}.txt/`);
    const reader = new PackTransport(cfg, {}, dav.fetcher);
    await expect(reader.joinCandidates()).rejects.toThrow(/目录不完整/);
    await expect(reader.list(material, vaultId)).rejects.toThrow(/目录不完整/);
  });

  it('does not create missing protocol directories when an existing child already contains unrelated files', async () => {
    const dav = server(), genesis = await genesisVersion();
    const unrelated = '/dav/vault/versions/notes.txt';
    dav.folders.add('/dav/vault/');
    dav.folders.add('/dav/vault/versions/');
    dav.files.set(unrelated, { bytes: Uint8Array.of(87), etag: '"unrelated"' });
    const writer = new PackTransport(cfg, {}, dav.fetcher);
    await expect(writer.create(material, genesis, payload)).rejects.toThrow(/已有文件/);
    expect(dav.requests.every(row => row.method === 'PROPFIND')).toBe(true);
    expect([...dav.files.keys()]).toEqual([unrelated]);
    expect(dav.folders.has('/dav/vault/packages/')).toBe(false);
  });

  it('keeps the linked directory read-only when the real committed package does not round-trip', async () => {
    const dav = server(), genesis = await genesisVersion();
    await new PackTransport(cfg, {}, dav.fetcher).create(material, genesis, payload);
    const request: typeof fetch = async (input, init) => {
      const path = new URL(String(input)).pathname;
      const response = await dav.fetcher(input, init);
      if (path === `/dav/vault/packages/p_${genesis.id}.bin` && init?.method === 'GET' && response.ok)
        return new Response(null, { headers: response.headers });
      return response;
    };
    const diagnostic = new DavDiagnosticTrace('pack');
    const reader = new PackTransport(cfg, { diagnostic }, request);
    const start = dav.requests.length;
    const failure = reader.verifyWrites(material, genesis);
    await expect(failure).rejects.toMatchObject({ code: 'body_empty', message: expect.stringMatching(/4 字节.*0 字节/) });
    expect(diagnostic.report(await failure.catch(error => error))?.steps).toEqual(expect.arrayContaining([expect.objectContaining({
      phase: 'readback', method: 'GET', status: 200, code: 'body_empty', declaredBytes: 4, receivedBytes: 0,
    })]));
    const update = await preparePackVersion({ id: 'b'.repeat(32), vaultId, parents: [genesis.id],
      keyEpoch: 1, createdAt: 20 }, payload);
    await expect(reader.publish(material, update, payload)).rejects.toThrow(/仍只读/);
    expect(dav.requests.slice(start).filter(row => row.path.startsWith('/dav/vault/') && ['MKCOL', 'PUT', 'DELETE'].includes(row.method))).toEqual([]);
    await expect(reader.list(material, vaultId)).resolves.toMatchObject({ tips: [genesis] });
  });

  it('re-verifies a linked vault without mutating its root or packages', async () => {
    const dav = server(), genesis = await genesisVersion();
    await new PackTransport(cfg, {}, dav.fetcher).create(material, genesis, payload);
    const reader = new PackTransport(cfg, {}, dav.fetcher), start = dav.requests.length;
    await expect(reader.verifyWrites(material, genesis)).resolves.toBe(true);
    const writes = dav.requests.slice(start).filter(row => ['PUT', 'MKCOL', 'DELETE'].includes(row.method));
    expect(writes.length).toBeGreaterThan(0);
    expect(writes.every(row => /^\/dav\/vault\/(?:(?:versions\/)?pack_verify_[0-9a-f]{32}\.txt|packages\/pack_verify_[0-9a-f]{32}\.bin)$/
      .test(row.path))).toBe(true);
    expect([...dav.files.keys()].sort()).toEqual(['/dav/vault/pack-root.txt', `/dav/vault/packages/p_${genesis.id}.bin`]);
  });

  it('does not claim a root when version-record writes are denied despite a writable vault root', async () => {
    const dav = server(), genesis = await genesisVersion();
    const request: typeof fetch = (input, init) => {
      const path = new URL(String(input)).pathname;
      if (init?.method === 'PUT' && path.startsWith('/dav/vault/versions/'))
        return Promise.resolve(new Response(null, { status: 405 }));
      return dav.fetcher(input, init);
    };
    const writer = new PackTransport(cfg, {}, request);
    const failure: unknown = await writer.create(material, genesis, payload).catch(error => error);
    expect(failure).toMatchObject({ diagnosticCode: 'atomic_write_unsupported', message: expect.stringContaining('HTTP 405') });
    expect(dav.requests.some(row => row.method === 'PUT' && /^\/dav\/vault\/pack_verify_.*\.txt$/.test(row.path))).toBe(true);
    expect(dav.requests.some(row => row.method === 'PUT' && row.path === '/dav/vault/pack-root.txt')).toBe(false);
    expect([...dav.files.keys()]).toEqual([]);
  });

  it('requires the proof endpoint to list both sibling records alongside the last committed version', async () => {
    const dav = server(), genesis = await genesisVersion();
    const request: typeof fetch = async (input, init) => {
      const response = await dav.fetcher(input, init);
      if (init?.method === 'PROPFIND' && new URL(String(input)).pathname === '/dav/vault/versions/') {
        const records = [...dav.files.keys()].filter(path => path.startsWith('/dav/vault/versions/pack_verify_') && path.endsWith('.txt'));
        if (records.length >= 2) {
          const rows = (await response.text()).split('</D:response>');
          return new Response(rows.filter(row => !row.includes(`<D:href>${records[1]}</D:href>`)).join('</D:response>'), { status: 207 });
        }
      }
      return response;
    };
    await expect(new PackTransport(cfg, {}, request).create(material, genesis, payload)).rejects.toMatchObject({
      code: 'write_unverified', message: expect.stringContaining('独立版本记录'),
    });
    expect(dav.requests.some(row => row.path === '/dav/vault/pack-root.txt' && row.method === 'PUT')).toBe(false);
    expect([...dav.files.keys()]).toEqual([]);
  });

  it('uses only the root and one directory query at idle when known records have stable strong versions', async () => {
    const dav = server(), genesis = await genesisVersion();
    const writer = new PackTransport(cfg, {}, dav.fetcher);
    await writer.create(material, genesis, payload);
    const update = await preparePackVersion({ id: 'b'.repeat(32), vaultId, parents: [genesis.id],
      keyEpoch: 1, createdAt: 20 }, payload);
    await writer.publish(material, update, payload);
    const authenticated = await new PackTransport(cfg, {}, dav.fetcher).list(material, vaultId);
    const saved = structuredClone(authenticated.versions);
    const start = dav.requests.length;
    const reader = new PackTransport(cfg, {}, dav.fetcher);
    const current = await reader.list(material, vaultId, saved);
    expect(current.tips.map(item => item.id)).toEqual([update.id]);
    expect(dav.requests.slice(start)).toEqual([
      { method: 'GET', path: '/dav/vault/pack-root.txt' },
      { method: 'PROPFIND', path: '/dav/vault/versions/' },
    ]);
    expect(reader.stats.packageDownloadBytes).toBe(0);
  });

  it('checks the signed length against decoded ciphertext when HTTP encoding adds wire overhead', async () => {
    const dav = server(), genesis = await genesisVersion();
    await new PackTransport(cfg, {}, dav.fetcher).create(material, genesis, payload);
    const request: typeof fetch = async (input, init) => {
      const response = await dav.fetcher(input, init);
      if (init?.method === 'GET' && new URL(String(input)).pathname.endsWith('.bin') && response.ok) {
        // Browser fetch exposes decoded bytes but preserves the compressed wire length in the headers.
        response.headers.set('Content-Encoding', 'gzip');
        response.headers.set('Content-Length', '24');
      }
      return response;
    };
    const reader = new PackTransport(cfg, {}, request);
    const listing = await reader.list(material, vaultId);
    await expect(reader.download(listing.root)).resolves.toEqual(payload);
  });

  it('reports integrity failure for wrong staged ciphertext and permits retry on an HTTP 503', async () => {
    const dav = server(), genesis = await genesisVersion();
    await new PackTransport(cfg, {}, dav.fetcher).create(material, genesis, payload);
    const id = 'b'.repeat(32);
    const update = await preparePackVersion({ id, vaultId, parents: [genesis.id], keyEpoch: 1, createdAt: 20 }, payload);
    let readBack: 'corrupt' | 'unavailable' | 'normal' = 'corrupt';
    const request: typeof fetch = async (input, init) => {
      const response = await dav.fetcher(input, init);
      if (init?.method === 'GET' && new URL(String(input)).pathname.endsWith(`/p_${id}.bin`) && response.ok) {
        if (readBack === 'corrupt') return new Response(Uint8Array.of(0, 8, 18, 28), { headers: response.headers });
        if (readBack === 'unavailable') return new Response(null, { status: 503 });
      }
      return response;
    };
    const writer = new PackTransport({ ...cfg, writeVerified: true }, {}, request);
    await expect(writer.publish(material, update, payload)).rejects.toBeInstanceOf(PackIntegrityError);
    expect(dav.files.has(`/dav/vault/versions/v_${id}.txt`)).toBe(false);
    readBack = 'unavailable';
    await expect(writer.publish(material, update, payload)).rejects.not.toBeInstanceOf(PackIntegrityError);
    expect(dav.files.has(`/dav/vault/versions/v_${id}.txt`)).toBe(false);
    readBack = 'normal';
    await expect(writer.publish(material, update, payload)).resolves.toMatchObject(update);
  });

  it('checks again for an occupied target after the in-directory proof', async () => {
    const dav = server(), genesis = await genesisVersion();
    const legacyPath = '/dav/vault/head.bin';
    const request: typeof fetch = async (input, init) => {
      const path = new URL(String(input)).pathname;
      const response = await dav.fetcher(input, init);
      if (init?.method === 'DELETE' && path.startsWith('/dav/vault/pack_verify_') && response.ok)
        dav.files.set(legacyPath, { bytes: Uint8Array.of(42), etag: '"legacy"' });
      return response;
    };
    const writer = new PackTransport(cfg, {}, request);
    await expect(writer.create(material, genesis, payload)).rejects.toThrow(/已有文件/);
    expect(dav.requests.some(row => row.path === '/dav/vault/pack-root.txt' && row.method === 'PUT')).toBe(false);
    expect(dav.files.get(legacyPath)).toEqual({ bytes: Uint8Array.of(42), etag: '"legacy"' });
    expect([...dav.files.keys()]).toEqual([legacyPath]);
  });

  it('uses one root claim when two vaults create in the same directory simultaneously', async () => {
    const dav = server(), genesis = await genesisVersion();
    const other = await preparePackVersion({ id: 'b'.repeat(32), vaultId: '34343434-3434-4343-8343-343434343434',
      parents: [], keyEpoch: 1, createdAt: 20, head: Uint8Array.of(1, 2) }, Uint8Array.of(88));
    const barrier = Promise.withResolvers<void>(), concurrentProofs = Promise.withResolvers<void>();
    let claims = 0, proving = 0;
    const request = (): typeof fetch => {
      let started = false;
      return async (input, init) => {
        const path = new URL(String(input)).pathname;
        if (init?.method === 'PUT' && !started && path.startsWith('/dav/vault/pack_verify_')) {
          started = true;
          if (++proving === 2) concurrentProofs.resolve();
          await concurrentProofs.promise;
        }
        if (init?.method === 'PUT' && path === '/dav/vault/pack-root.txt') {
          if (++claims === 2) barrier.resolve();
          await barrier.promise;
        }
        return dav.fetcher(input, init);
      };
    };
    const first = new PackTransport(cfg, {}, request()), second = new PackTransport(cfg, {}, request());
    const outcomes = await Promise.allSettled([
      first.create(material, genesis, payload),
      second.create(material, other, Uint8Array.of(88)),
    ]);
    expect(outcomes.filter(result => result.status === 'fulfilled')).toHaveLength(1);
    expect(outcomes.find(result => result.status === 'rejected')).toMatchObject({ reason: expect.any(Error) });
    const winner = outcomes[0]!.status === 'fulfilled' ? genesis : other;
    const reader = new PackTransport(cfg, {}, dav.fetcher);
    expect((await reader.list(material, winner.vaultId)).root.id).toBe(winner.id);
    expect(dav.files.has(`/dav/vault/packages/p_${genesis.id}.bin`)).toBe(true);
    expect(dav.files.has(`/dav/vault/packages/p_${other.id}.bin`)).toBe(true);
  });

  it('does not attempt to claim the real root if another vault commits during its proof', async () => {
    const dav = server(), genesis = await genesisVersion();
    const other = await preparePackVersion({ id: 'b'.repeat(32), vaultId: '34343434-3434-4343-8343-343434343434',
      parents: [], keyEpoch: 1, createdAt: 20, head: Uint8Array.of(1, 2) }, Uint8Array.of(88));
    const proofStarted = Promise.withResolvers<void>(), winningRoot = Promise.withResolvers<void>();
    let paused = false;
    const slowRequests: { path: string; method: string }[] = [];
    const request: typeof fetch = async (input, init) => {
      const path = new URL(String(input)).pathname, method = init?.method ?? 'GET';
      slowRequests.push({ path, method });
      const response = await dav.fetcher(input, init);
      if (!paused && method === 'PUT' && path.startsWith('/dav/vault/pack_verify_')) {
        paused = true;
        proofStarted.resolve();
        await winningRoot.promise;
      }
      return response;
    };
    const slow = new PackTransport(cfg, {}, request);
    const create = expect(slow.create(material, genesis, payload)).rejects.toThrow(/另一台设备已建库/);
    try {
      await proofStarted.promise;
      await new PackTransport(cfg, {}, dav.fetcher).create(material, other, Uint8Array.of(88));
    } finally {
      winningRoot.resolve();
    }
    await create;
    expect(slowRequests.some(row => row.method === 'PUT' && row.path === '/dav/vault/pack-root.txt')).toBe(false);
    const reader = new PackTransport(cfg, {}, dav.fetcher);
    expect((await reader.list(material, other.vaultId)).root.id).toBe(other.id);
  });

  it('confirms an already committed root on the same attempt after its PUT response is lost', async () => {
    const dav = server(), genesis = await genesisVersion();
    const request: typeof fetch = async (input, init) => {
      const response = await dav.fetcher(input, init);
      if (init?.method === 'PUT' && new URL(String(input)).pathname === '/dav/vault/pack-root.txt' && response.ok)
        throw new TypeError('Connection ended before the reply');
      return response;
    };
    const transport = new PackTransport(cfg, {}, request);
    await expect(transport.create(material, genesis, payload)).resolves.toBeDefined();
    expect(dav.requests.filter(row => row.path === '/dav/vault/pack-root.txt' && row.method === 'PUT')).toHaveLength(1);
  });

  it('identifies a resumable genesis from one metadata read without enabling writes', async () => {
    const dav = server(), genesis = await genesisVersion();
    await new PackTransport(cfg, {}, dav.fetcher).create(material, genesis, payload);
    const reader = new PackTransport(cfg, {}, dav.fetcher), start = dav.requests.length;
    await expect(reader.matchesGenesis(genesis)).resolves.toBe(true);
    await expect(reader.matchesGenesis({ ...genesis, id: 'b'.repeat(32) })).resolves.toBe(false);
    expect(dav.requests.slice(start)).toEqual([
      { method: 'GET', path: '/dav/vault/pack-root.txt' },
      { method: 'GET', path: '/dav/vault/pack-root.txt' },
    ]);
    const next = await preparePackVersion({ id: 'c'.repeat(32), vaultId, parents: [genesis.id], createdAt: 20, keyEpoch: 1 }, payload);
    await expect(reader.publish(material, next, payload)).rejects.toThrow(/仍只读/);
  });

  it('enumerates both simultaneous descendants and refuses a listing that omits an observed branch', async () => {
    const dav = server(), genesis = await genesisVersion();
    await new PackTransport(cfg, {}, dav.fetcher).create(material, genesis, payload);
    const ids = ['b'.repeat(32), 'c'.repeat(32)];
    const barrier = Promise.withResolvers<void>();
    let commits = 0;
    const request: typeof fetch = async (input, init) => {
      if (init?.method === 'PUT' && new URL(String(input)).pathname.startsWith('/dav/vault/versions/')) {
        if (++commits === 2) barrier.resolve();
        await barrier.promise;
      }
      return dav.fetcher(input, init);
    };
    await Promise.all(ids.map(async (id, at) => {
      const data = Uint8Array.of(11 + at);
      const version = await preparePackVersion({ id, vaultId, parents: [genesis.id], createdAt: 20, keyEpoch: 1 }, data);
      await new PackTransport({ ...cfg, writeVerified: true }, {}, request).publish(material, version, data);
    }));
    const reader = new PackTransport(cfg, {}, dav.fetcher);
    const known = structuredClone((await reader.list(material, vaultId)).versions);
    expect(known.filter(version => version.parents.length).map(version => version.id).sort()).toEqual(ids);
    dav.files.delete(`/dav/vault/versions/v_${ids[1]}.txt`);
    await expect(new PackTransport(cfg, {}, dav.fetcher).list(material, vaultId, known)).rejects.toThrow(/缺少已验证的版本/);
  });

  it('rechecks a previously authenticated record when the listing supplies no strong ETag', async () => {
    const dav = server(), genesis = await genesisVersion();
    const writer = new PackTransport(cfg, {}, dav.fetcher);
    await writer.create(material, genesis, payload);
    const id = 'b'.repeat(32);
    const version = await preparePackVersion({ id, vaultId, parents: [genesis.id], createdAt: 20, keyEpoch: 1 }, payload);
    await writer.publish(material, version, payload);
    const known = (await new PackTransport(cfg, {}, dav.fetcher).list(material, vaultId)).versions;
    const path = `/dav/vault/versions/v_${id}.txt`;
    const original = dav.files.get(path)!;
    dav.files.set(path, { ...original, bytes: Uint8Array.of(23) });
    const request: typeof fetch = async (input, init) => {
      const response = await dav.fetcher(input, init);
      if (init?.method === 'PROPFIND' && new URL(String(input)).pathname.endsWith('/versions/')) {
        const listing = (await response.text()).replace(/<D:getetag>[^<]+<\/D:getetag>/g, '');
        return new Response(listing, { status: 207 });
      }
      return response;
    };
    const reader = new PackTransport(cfg, {}, request);
    await expect(reader.list(material, vaultId, known)).rejects.toThrow(/版本记录无效/);
    expect(dav.requests.at(-1)).toEqual({ method: 'GET', path });
  });

  it('rejects an oversized version history before starting individual version downloads', async () => {
    const dav = server(), genesis = await genesisVersion();
    await new PackTransport(cfg, {}, dav.fetcher).create(material, genesis, payload);
    for (let at = 0; at < 2048; at++) {
      const id = at.toString(16).padStart(32, '0');
      dav.files.set(`/dav/vault/versions/v_${id}.txt`, { bytes: Uint8Array.of(0), etag: '"unread"' });
    }
    const reader = new PackTransport(cfg, {}, dav.fetcher), start = dav.requests.length;
    await expect(reader.list(material, vaultId)).rejects.toThrow(/超过自动检查上限/);
    expect(dav.requests.slice(start).filter(row => row.path.includes('/versions/v_'))).toEqual([]);
  });

  it('refuses to stage an additional package when the reading capacity is reserved for pending concurrent commits', async () => {
    const dav = server(), genesis = await genesisVersion();
    await new PackTransport(cfg, {}, dav.fetcher).create(material, genesis, payload);
    const key = Buffer.from(hkdfSync('sha256', material, vaultId, 'vault:webdav-pack:version-record:v1', 32));
    let previous = genesis.id;
    for (let at = 1; at < 1984; at++) {
      const id = at.toString(16).padStart(32, '0');
      const record = [1, id, vaultId, [previous], genesis.sha256, payload.length, 11 + at, 1, null];
      const mac = createHmac('sha256', key).update(JSON.stringify(record)).digest('base64');
      const bytes = new TextEncoder().encode(JSON.stringify([record, mac]));
      dav.files.set(`/dav/vault/versions/v_${id}.txt`, { bytes, etag: `"fixture-${at}"` });
      previous = id;
    }
    key.fill(0);
    const transport = new PackTransport({ ...cfg, writeVerified: true }, {}, dav.fetcher);
    const listing = await transport.list(material, vaultId);
    expect(listing.versions).toHaveLength(1984);
    const next = await preparePackVersion({ id: 'c'.repeat(32), vaultId, parents: [previous], keyEpoch: 1, createdAt: 2500 }, payload);
    const start = dav.requests.length;
    await expect(transport.publish(material, next, payload)).rejects.toThrow(/超过自动检查上限/);
    expect(dav.requests.slice(start).filter(row => row.method === 'PUT')).toEqual([]);
  });
});
