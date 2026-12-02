const codes = [
  'auth_failed', 'permission_denied', 'rate_limited', 'network', 'http_error', 'directory_unverified',
  'body_empty', 'body_mismatch', 'etag_missing', 'etag_weak', 'exclusive_create_ignored',
  'atomic_write_unsupported', 'write_unverified',
] as const;
const phases = ['connection', 'target', 'readback', 'exclusive_create', 'unchanged', 'move_source',
  'move_destination', 'versions', 'wrong_tag', 'current_tag', 'stale_tag', 'cleanup', 'publish'] as const;
const methods = ['PROPFIND', 'GET', 'HEAD', 'PUT', 'MOVE', 'DELETE', 'MKCOL'] as const;
const writeMethods = ['put', 'move'] as const;
const providers = ['koofr', 'nutstore', 'custom'] as const;
const protocols = ['pack', 'legacy', 'unknown'] as const;
const etagKinds = ['missing', 'weak', 'strong'] as const;
const maxSteps = 160;

export type DavDiagnosticCode = typeof codes[number];
export type DavProbePhase = typeof phases[number];
export type DavHttpMethod = typeof methods[number];
export type DavWriteMethod = typeof writeMethods[number];
export type DavEtagKind = typeof etagKinds[number];
type Provider = typeof providers[number];
type Protocol = typeof protocols[number];

export interface DavDiagnosticStep {
  phase: DavProbePhase;
  method?: DavHttpMethod;
  writeMethod?: DavWriteMethod;
  status: number | null;
  code?: DavDiagnosticCode;
  etag?: DavEtagKind;
  declaredBytes?: number;
  receivedBytes?: number;
  time: number;
}

export interface DavDiagnosticReport {
  provider: Provider;
  protocol: Protocol;
  code?: DavDiagnosticCode;
  steps: DavDiagnosticStep[];
}

export class DavProbeFailure extends Error {
  constructor(readonly code: DavDiagnosticCode, message: string, options?: ErrorOptions) {
    super(message, options);
  }
}

export function davStopCode(status: 401 | 403 | 429) {
  return status === 401 ? 'auth_failed' : status === 403 ? 'permission_denied' : 'rate_limited';
}

function allowed<T extends string>(values: readonly T[], value: unknown): value is T {
  return typeof value === 'string' && values.includes(value as T);
}

function count(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

function object(value: unknown): Record<string, unknown> | undefined {
  return value && typeof value === 'object' ? value as Record<string, unknown> : undefined;
}

export function davDiagnosticCode(error: unknown): DavDiagnosticCode | undefined {
  for (let level = 0; level < 4 && error instanceof Error; level++) {
    const fields = object(error)!;
    if (allowed(codes, fields.diagnosticCode)) return fields.diagnosticCode;
    if (allowed(codes, fields.code)) return fields.code;
    error = error.cause;
  }
}

/** Rebuild the browser reply and clipboard data from primitive allowlisted fields. */
export function readDavDiagnostic(value: unknown): DavDiagnosticReport | undefined {
  const report = object(value);
  if (!report || !allowed(providers, report.provider) || !allowed(protocols, report.protocol) || !Array.isArray(report.steps)) return;
  const steps: DavDiagnosticStep[] = [];
  for (const entry of report.steps.slice(0, maxSteps)) {
    const step = object(entry);
    if (!step || !allowed(phases, step.phase) || !count(step.time)) continue;
    const status = count(step.status) && step.status >= 100 && step.status <= 599 ? step.status : null;
    steps.push({
      phase: step.phase,
      ...(allowed(methods, step.method) && { method: step.method }),
      ...(allowed(writeMethods, step.writeMethod) && { writeMethod: step.writeMethod }),
      status,
      ...(allowed(codes, step.code) && { code: step.code }),
      ...(allowed(etagKinds, step.etag) && { etag: step.etag }),
      ...(count(step.declaredBytes) && { declaredBytes: step.declaredBytes }),
      ...(count(step.receivedBytes) && { receivedBytes: step.receivedBytes }),
      time: step.time,
    });
  }
  if (steps.length) return {
    provider: report.provider, protocol: report.protocol,
    ...(allowed(codes, report.code) && { code: report.code }), steps,
  };
}

export class DavDiagnosticTrace {
  private provider: Provider = 'custom';
  private readonly steps: DavDiagnosticStep[] = [];

  constructor(private protocol: Protocol, private readonly now = Date.now) {}

  setProvider(provider: Provider) { this.provider = provider; }
  setProtocol(protocol: Protocol) { this.protocol = protocol; }

  private add(step: DavDiagnosticStep) {
    // Preserve the beginning and the most recent steps when a remote listing is large.
    if (this.steps.length === maxSteps) this.steps.splice(16, 1);
    this.steps.push(step);
    return step;
  }

  start(phase: DavProbePhase, method: DavHttpMethod, writeMethod?: DavWriteMethod) {
    return this.add({ phase, method, writeMethod, status: null, time: this.now() });
  }

  note(phase: DavProbePhase, code: DavDiagnosticCode, writeMethod?: DavWriteMethod, attachToRequest = true) {
    const step = attachToRequest && this.steps.findLast(step => step.phase === phase && step.writeMethod === writeMethod);
    if (step) step.code = code;
    else this.add({ phase, writeMethod, code, status: null, time: this.now() });
  }

  report(error?: unknown) {
    return readDavDiagnostic({ provider: this.provider, protocol: this.protocol, code: davDiagnosticCode(error), steps: this.steps });
  }
}

export function formatDavDiagnostic(report: DavDiagnosticReport) {
  const safe = readDavDiagnostic(report);
  if (!safe) return '';
  return JSON.stringify({
    ...safe,
    steps: safe.steps.map(step => ({ ...step, status: step.status ?? 'unknown' })),
  }, null, 2);
}

const userMessages: Record<DavDiagnosticCode, string> = {
  auth_failed: '网盘拒绝了登录。请核对账号和应用专用密码，再测试连接。',
  permission_denied: '网盘拒绝了访问。请核对账号对同步目录的读写权限，再测试连接。',
  rate_limited: '网盘请求过于频繁。请稍后重测连接。',
  network: '未能完成网盘请求。请检查网络和网盘地址，再测试连接。',
  http_error: '网盘拒绝了这项操作。请检查目录和权限，查看技术详情后重试。',
  directory_unverified: '无法核对网盘目录的内容。请检查网盘地址和同步目录，再测试连接。',
  body_empty: '未收到网盘文件的内容，写入安全尚未验证。请检查网盘的文件类型限制后重试。',
  body_mismatch: '网盘传回的文件与预期不符，写入安全尚未验证。请查看技术详情，再检查网盘。',
  etag_missing: '网盘未提供可核对的文件版本，无法验证写入。请查看技术详情或更换同步服务。',
  etag_weak: '网盘提供的文件版本无法用于验证写入。请查看技术详情或更换同步服务。',
  exclusive_create_ignored: '未能确认网盘会保留同名文件。请使用支持安全写入的网盘。',
  atomic_write_unsupported: '网盘不支持正常发布所需的安全写入。请使用支持安全写入的网盘。',
  write_unverified: '网盘写入安全尚未验证。请查看技术详情，检查目录和权限后重试。',
};

export function davDiagnosticMessage(report: DavDiagnosticReport) {
  return report.code ? userMessages[report.code] : undefined;
}
