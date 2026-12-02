import { describe, expect, it, vi } from 'vitest';
import { DavDiagnosticTrace, DavProbeFailure, formatDavDiagnostic, readDavDiagnostic } from './dav-diagnostics';
import { WebDavClient, WebDavNetworkError, WebDavStop, webDavConfig } from './webdav';

const privateValue = 'WV3_PRIVATE_MARKER';
const target = webDavConfig({ provider: 'custom', base: 'https://dav.example.test/dav/',
  folder: privateValue, username: `${privateValue}-account`, password: `${privateValue}-password` });
const probe = `pack_verify_${'1'.repeat(32)}.bin`;
const trace = () => new DavDiagnosticTrace('pack', () => 123_456);

describe('WebDAV diagnostic reports', () => {
  it.each([
    [401, 'auth_failed'], [403, 'permission_denied'], [429, 'rate_limited'],
  ] as const)('keeps the existing stop on HTTP %s and records only a fixed code', async (status, code) => {
    const diagnostic = trace();
    const stop = vi.fn();
    const fetcher: typeof fetch = async () => new Response(privateValue, {
      status, headers: { 'X-Request-ID': privateValue, 'Set-Cookie': `session=${privateValue}` },
    });
    const client = new WebDavClient(target, { diagnostic, stop }, fetcher).withProbe('connection');
    const error: unknown = await client.list().catch(reason => reason);
    expect(error).toBeInstanceOf(WebDavStop);
    expect(stop).toHaveBeenCalledExactlyOnceWith(status);
    expect(diagnostic.report(error)).toMatchObject({ provider: 'custom', protocol: 'pack', code,
      steps: [{ phase: 'connection', method: 'PROPFIND', status, code, time: 123_456 }] });
    expect(formatDavDiagnostic(diagnostic.report(error)!)).not.toContain(privateValue);
  });

  it('reports a successful download status that actually contains zero of 32 bytes', async () => {
    const diagnostic = trace();
    const fetcher: typeof fetch = async () => new Response(new Uint8Array(), {
      headers: { 'Content-Length': '32', ETag: `"${privateValue}"`, 'X-Request-ID': privateValue },
    });
    const client = new WebDavClient(target, { diagnostic }, fetcher).withProbe('readback', 'put');
    const error: unknown = await client.get(probe, 32).catch(reason => reason);
    expect(diagnostic.report(error)).toMatchObject({ code: 'body_empty', steps: [{
      phase: 'readback', method: 'GET', writeMethod: 'put', status: 200, etag: 'strong', declaredBytes: 32, receivedBytes: 0,
    }] });
    expect(formatDavDiagnostic(diagnostic.report(error)!)).not.toContain(privateValue);
  });

  it.each([[0, 'body_empty'], [3, 'body_mismatch']] as const)(
    'classifies a stalled download with a declared 32 bytes and %d received', async (receivedBytes, code) => {
      const diagnostic = trace();
      const fetcher: typeof fetch = async () => new Response(new ReadableStream<Uint8Array>({
        start(controller) { if (receivedBytes) controller.enqueue(new Uint8Array(receivedBytes)); },
        pull(controller) { controller.error(new TypeError(privateValue)); },
      }), { headers: { 'Content-Length': '32' } });
      const client = new WebDavClient(target, { diagnostic }, fetcher).withProbe('readback', 'put');
      const error: unknown = await client.get(probe, 32).catch(reason => reason);
      expect(error).toBeInstanceOf(WebDavNetworkError);
      expect(diagnostic.report(error)).toMatchObject({ code, steps: [{ status: 200, code, declaredBytes: 32, receivedBytes }] });
      expect(formatDavDiagnostic(diagnostic.report(error)!)).not.toContain(privateValue);
    });

  it('keeps wire and decoded byte counts distinct without treating compression as a mismatch', async () => {
    const diagnostic = trace();
    const file = Uint8Array.of(4, 8, 15);
    const client = new WebDavClient(target, { diagnostic }, async () => new Response(file, { headers: {
      'Content-Encoding': 'gzip', 'Content-Length': '23', ETag: `"${privateValue}"`,
    } })).withProbe('readback', 'put');
    await expect(client.get(probe, 64)).resolves.toMatchObject({ bytes: file });
    const report = diagnostic.report()!;
    expect(report.code).toBeUndefined();
    expect(JSON.parse(formatDavDiagnostic(report))).toMatchObject({ steps: [{
      status: 200, etag: 'strong', declaredBytes: 23, receivedBytes: 3, time: 123_456,
    }] });
  });

  it('distinguishes a weak tag from an absent one without exposing tag or body', async () => {
    const diagnostic = trace();
    let count = 0;
    const fetcher: typeof fetch = async () => new Response(privateValue, {
      headers: ++count === 1 ? { ETag: `W/"${privateValue}"` } : {},
    });
    const client = new WebDavClient(target, { diagnostic }, fetcher).withProbe('readback', 'put');
    expect(await client.get(probe, 64)).toMatchObject({ etag: undefined, etagKind: 'weak' });
    expect(await client.get(probe, 64)).toMatchObject({ etag: undefined, etagKind: 'missing' });
    const text = formatDavDiagnostic(diagnostic.report(new DavProbeFailure('etag_missing', privateValue))!);
    expect(text).toContain('etag_missing');
    expect(text).not.toContain(privateValue);
  });

  it('rebuilds a report from allowed primitive fields even when copied data has extra fields', () => {
    const report = readDavDiagnostic({
      provider: 'koofr', protocol: 'pack', code: 'body_mismatch', username: privateValue,
      steps: [{ phase: 'readback', method: 'GET', status: 200, etag: 'strong', receivedBytes: 8,
        time: 123_456, url: privateValue, password: privateValue, headers: { authorization: privateValue }, body: privateValue }],
    });
    expect(report).toEqual({
      provider: 'koofr', protocol: 'pack', code: 'body_mismatch',
      steps: [{ phase: 'readback', method: 'GET', status: 200, etag: 'strong', receivedBytes: 8, time: 123_456 }],
    });
    expect(formatDavDiagnostic(report!)).not.toContain(privateValue);
  });

  it('reports an absent HTTP response without recording the thrown network error', async () => {
    const diagnostic = trace();
    const fetcher: typeof fetch = async () => { throw new TypeError(privateValue); };
    const client = new WebDavClient(target, { diagnostic }, fetcher).withProbe('connection');
    const error: unknown = await client.list().catch(reason => reason);
    expect(diagnostic.report(error)).toMatchObject({
      code: 'network', steps: [{ phase: 'connection', method: 'PROPFIND', status: null, code: 'network' }],
    });
    expect(formatDavDiagnostic(diagnostic.report(error)!)).not.toContain(privateValue);
    expect(JSON.parse(formatDavDiagnostic(diagnostic.report(error)!))).toMatchObject({
      steps: [{ status: 'unknown', time: 123_456 }],
    });
  });
});
