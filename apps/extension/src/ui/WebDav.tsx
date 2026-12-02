import { useEffect, useId, useRef, useState } from 'react';
import { ChevronRight, RotateCw } from 'lucide-react';
import { SITE_FLAG_KEYS, type SiteFlags } from '../autofill-settings';
import type { DavConnectionStatus } from '../sync/connection';
import { davDiagnosticMessage, formatDavDiagnostic, type DavDiagnosticReport } from '../sync/dav-diagnostics';
import { deviceProfile } from '../sync/device-profile';
import type { SyncResult } from '../sync/run';
import type { DavProbe, WebDavEditInput, WebDavInput } from '../sync/webdav';
import { request, type DavJoinPreview, type DavRuleConflictsPreview, type DavSiteRulesPreview } from '../vault-messages';
import { AreaField, ErrorBanner, Ico, SecretField, SelectField, SwitchRow, TextField } from './components';
import { errorText } from './lib';
import type { EmergencyKit } from './Welcome';
import { openConflictReview } from './shell';
import { SyncHistory } from './SyncHistory';
import { SyncDevices } from './SyncDevices';

type ConnectionProbe = DavProbe & { createPending?: true };
type DavAction = 'test' | 'create' | 'verify' | 'sync' | 'other';
type ReportDiagnostic = (report: DavDiagnosticReport) => void;

const probeText: Record<DavProbe['kind'], string> = {
  empty: '已连接，目标目录为空。建库前还需验证写入。',
  existing: '找到已有密码库。连接测试已完成。',
  incomplete: '目录非空，但没有找到完整的密码库。请核对目录或检查远端文件。',
  missing: '目标目录还不存在。确认建库时会创建目录并在其中验证写入。',
};
const syncText: Record<SyncResult['kind'], string> = {
  synced: '同步完成。',
  unchanged: '没有新变更。',
  'read-only': '网盘当前只读，未上传本机变更。',
  deferred: '本机还有待同步的修改。',
  unlinked: '尚未连接密码库。',
  locked: '先解锁密码库。',
  paused: '网盘连接已暂停。',
  empty: '本机有效凭证为零，已拦截上传。本机和网盘数据保持原状。',
  conflicts: '无争议的变更已合入，部分凭证等待裁决。',
  'key-update': '另一台设备已修改主密码，请在解锁页验证新密码。',
  'confirm-deletion': '有一批删除尚未发送到网盘。',
};
const disabledLabels: Record<keyof SiteFlags, string> = {
  inlineDisabled: '隐藏填充图标',
  saveDisabled: '关闭密码保存提示',
  passkeyDisabled: '由浏览器处理通行密钥',
};
const providerLabels: Record<WebDavInput['provider'], string> = {
  nutstore: '坚果云', koofr: 'Koofr', custom: '自定义网盘',
};

function DomainGroupList({ groups }: { groups: string[][] }) {
  return groups.length
    ? <ul className="fold-body site-rule-list" role="list">{groups.map((group, index) => <li key={index}>{group.join('、')}</li>)}</ul>
    : <p className="fold-body hint">这一版没有关联域名。</p>;
}

export default function WebDav({ onboarding = false, stayLocal, onCreated, refresh, initialSyncResult, onOpenMarkConflicts }: {
  onboarding?: boolean; stayLocal?(next: 'create' | 'restore'): void; onCreated?(kit: EmergencyKit): void; refresh?(): Promise<void>;
  initialSyncResult?: SyncResult; onOpenMarkConflicts?(trigger: HTMLButtonElement): void;
}) {
  const [provider, setProvider] = useState<WebDavInput['provider']>('nutstore');
  const [base, setBase] = useState('');
  const [folder, setFolder] = useState('my-vault');
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [confirmHttp, setConfirmHttp] = useState(false);
  const [status, setStatus] = useState<DavConnectionStatus>();
  const [result, setResult] = useState<ConnectionProbe>();
  const [operation, setOperation] = useState<DavAction>();
  const [error, setError] = useState('');
  const [diagnostic, setDiagnostic] = useState<{ report: DavDiagnosticReport; revision: number }>();
  const [copyState, setCopyState] = useState<'copying' | 'copied' | 'failed'>();
  const [method, setMethod] = useState<'master' | 'recovery'>('master');
  const [secret, setSecret] = useState('');
  const [confirm, setConfirm] = useState('');
  const [deviceName, setDeviceName] = useState<string>();
  const [fromSaved, setFromSaved] = useState(false);
  const [syncResult, setSyncResult] = useState(initialSyncResult);
  const [editConnection, setEditConnection] = useState(false);
  const [replaceDirectory, setReplaceDirectory] = useState(false);
  const [replaceUsername, setReplaceUsername] = useState(false);
  const [verifyWrites, setVerifyWrites] = useState(false);
  const [readingHistory, setReadingHistory] = useState(false);
  const [editingDevices, setEditingDevices] = useState(false);
  const [localMaster, setLocalMaster] = useState('');
  const [joinReview, setJoinReview] = useState<DavJoinPreview>();
  const [siteRules, setSiteRules] = useState<DavSiteRulesPreview>();
  const [ruleConflicts, setRuleConflicts] = useState<DavRuleConflictsPreview>();
  const summaryHeading = useRef<HTMLHeadingElement>(null);
  const editTrigger = useRef<HTMLButtonElement>(null);
  const editHeading = useRef<HTMLHeadingElement>(null);
  const writeTrigger = useRef<HTMLButtonElement>(null);
  const writeHeading = useRef<HTMLHeadingElement>(null);
  const historyTrigger = useRef<HTMLButtonElement>(null);
  const restoreHistoryFocus = useRef(false);
  const rulesHeading = useRef<HTMLHeadingElement>(null);
  const probeFeedback = useRef<HTMLParagraphElement>(null);
  const deletionNotice = useRef<HTMLParagraphElement>(null);
  const diagnosticFeedback = useRef<HTMLDivElement>(null);
  const diagnosticRevision = useRef(0);
  const rulesHeadingId = useId();
  const editId = useId();
  const writeId = useId();
  const busy = operation !== undefined;
  const diagnosticText = diagnostic ? formatDavDiagnostic(diagnostic.report) : '';
  const input: WebDavInput = { provider, base, folder, username, password, confirmHttp };
  useEffect(() => { if (initialSyncResult) setSyncResult(initialSyncResult); }, [initialSyncResult]);
  useEffect(() => { if (syncResult?.kind === 'confirm-deletion') deletionNotice.current?.focus(); }, [syncResult]);
  useEffect(() => { if (result) probeFeedback.current?.focus(); }, [result]);
  useEffect(() => { if (!busy && diagnostic && error) diagnosticFeedback.current?.focus(); }, [busy, diagnostic, error]);
  useEffect(() => {
    if (readingHistory || !restoreHistoryFocus.current) return;
    restoreHistoryFocus.current = false;
    const trigger = historyTrigger.current;
    if (trigger && !trigger.disabled) trigger.focus();
    else summaryHeading.current?.focus();
  }, [readingHistory]);
  useEffect(() => {
    let live = true, revision = 0;
    const update = () => {
      const requested = ++revision;
      void request<DavConnectionStatus>({ type: 'webdav-status' }).then(value => {
        if (live && revision === requested) setStatus(value);
      }).catch(e => { if (live && revision === requested) setError(errorText(e)); });
    };
    const changed = (changes: Record<string, unknown>, area: string) => {
      if (area === 'local' && ('webDavClock' in changes || 'webDavPaused' in changes || 'webDavSealed' in changes)) update();
    };
    const notified = (message?: { target?: string; type?: string }) => {
      if (message?.target === 'vault-event' && ['sync-changed', 'webdav-pending', 'webdav-indicator', 'login-marks-changed'].includes(message.type ?? '')) update();
    };
    update();
    browser.storage.onChanged.addListener(changed);
    browser.runtime.onMessage.addListener(notified);
    return () => {
      live = false;
      browser.storage.onChanged.removeListener(changed);
      browser.runtime.onMessage.removeListener(notified);
    };
  }, []);
  const siteRulesPending = status?.siteRulesPending === true;
  useEffect(() => {
    if (!siteRulesPending) { setSiteRules(undefined); return; }
    let live = true;
    if (onboarding) rulesHeading.current?.focus();
    void request<DavSiteRulesPreview | null>({ type: 'webdav-site-rules' }).then(value => {
      if (live) {
        setSiteRules(value ?? undefined);
        if (!value) void request<DavConnectionStatus>({ type: 'webdav-status' }).then(current => {
          if (live) setStatus(current);
        }).catch(e => { if (live) setError(errorText(e)); });
      }
    }).catch(e => { if (live) setError(errorText(e)); });
    return () => { live = false; };
  }, [onboarding, siteRulesPending]);
  const reviewingRules = !!ruleConflicts && status?.siteRulesApplied === true;
  useEffect(() => { if (reviewingRules) rulesHeading.current?.focus(); }, [reviewingRules]);
  const resumingGenesis = result?.createPending === true;
  useEffect(() => {
    const end = status?.clockExpiresAt;
    if (end === undefined) return;
    const timer = window.setTimeout(() => setStatus(current => current?.clockExpiresAt === end
      ? { ...current, clockExpiresAt: undefined, offsetSeconds: null } : current), Math.max(0, end - Date.now()));
    return () => window.clearTimeout(timer);
  }, [status?.clockExpiresAt]);
  useEffect(() => {
    if (resumingGenesis || (result?.kind !== 'empty' && result?.kind !== 'missing')) return;
    let live = true;
    void deviceProfile().then(({ suggestedName }) => { if (live) setDeviceName(value => value ?? suggestedName); }).catch(() => undefined);
    return () => { live = false; };
  }, [result?.kind, resumingGenesis]);
  function clearDiagnostic() {
    setDiagnostic(undefined);
    setCopyState(undefined);
    return ++diagnosticRevision.current;
  }
  function clearResult(resetDiagnostic = true) {
    setResult(undefined); setJoinReview(undefined); setLocalMaster(''); setError(''); setSecret(''); setConfirm('');
    if (resetDiagnostic) clearDiagnostic();
  }
  const hasSaved = !onboarding && status?.saved === true;
  const editingSaved = hasSaved && editConnection;
  const recovery = status?.paused && status.saved && (status.pauseRecovery ?? 'credentials');
  const updatingCredentials = recovery === 'credentials';
  useEffect(() => { if (editingSaved) editHeading.current?.focus(); }, [editingSaved]);
  useEffect(() => { if (verifyWrites) writeHeading.current?.focus(); }, [verifyWrites]);
  function beginEditing() {
    setProvider(status?.connection?.provider ?? 'custom');
    setBase(''); setFolder(''); setUsername(''); setPassword(''); setConfirmHttp(false);
    setReplaceDirectory(false); setReplaceUsername(false); setVerifyWrites(false); setSyncResult(undefined);
    clearResult(); setEditConnection(true);
  }
  function cancelEditing() {
    setEditConnection(false); setPassword(''); clearResult(); editTrigger.current?.focus();
  }
  function beginWriteVerification() {
    setSecret(''); setError(''); clearDiagnostic(); setVerifyWrites(true); setSyncResult(undefined);
  }
  function cancelWriteVerification() {
    setSecret(''); setError(''); clearDiagnostic(); setVerifyWrites(false); writeTrigger.current?.focus();
  }
  async function run(action: (reportDiagnostic: ReportDiagnostic) => Promise<void>, kind: DavAction = 'other') {
    const revision = clearDiagnostic();
    let report: DavDiagnosticReport | undefined;
    setOperation(kind); setError('');
    try {
      await action(value => {
        if (diagnosticRevision.current !== revision) return;
        report = value;
        setDiagnostic({ report: value, revision });
      });
    }
    catch (e) {
      const message = report && diagnosticRevision.current === revision ? davDiagnosticMessage(report) : undefined;
      setError(message ?? errorText(e));
      await request<DavConnectionStatus>({ type: 'webdav-status' }).then(setStatus).catch(() => undefined);
    } finally { setOperation(undefined); }
  }
  async function copyDiagnostic() {
    if (!diagnosticText || copyState === 'copying') return;
    const revision = diagnosticRevision.current;
    setCopyState('copying');
    try {
      await navigator.clipboard.writeText(diagnosticText);
      if (diagnosticRevision.current === revision) setCopyState('copied');
    } catch {
      if (diagnosticRevision.current === revision) setCopyState('failed');
    }
  }
  function test(mode: 'entered' | 'saved' | 'recover') {
    clearResult(false);
    return run(async reportDiagnostic => {
      const entered: WebDavEditInput = { ...input,
        ...(editingSaved && !replaceDirectory && { retainDirectory: true }),
        ...(editingSaved && !replaceUsername && { retainUsername: true }),
      };
      const candidate: WebDavEditInput | undefined = mode === 'saved' ? undefined : mode === 'entered' ? entered : {
        provider: status?.connection?.provider ?? 'custom', base: '', folder: '', username: '', password: '',
        retainDirectory: true, retainUsername: true,
      };
      const remember = mode !== 'saved' && !onboarding;
      const value = await request<ConnectionProbe>({ type: 'webdav-test', input: candidate, remember }, reportDiagnostic);
      setResult(value);
      setFromSaved(!onboarding && (mode === 'saved' || value.kind !== 'incomplete'));
      if (remember && value.kind !== 'incomplete') {
        setEditConnection(false);
        setPassword('');
      }
      const current = await request<DavConnectionStatus>({ type: 'webdav-status' });
      setStatus(current);
      if (mode === 'recover' && !current.paused) summaryHeading.current?.focus();
    }, 'test');
  }
  const restore = () => run(async () => {
    try {
      if (onboarding) await request({ type: 'webdav-join', input, method, secret });
      else {
        const next = await request<DavJoinPreview>({ type: 'webdav-merge', input: fromSaved ? undefined : input, method, secret,
          proof: { method: 'master', secret: localMaster }, stamp: joinReview?.stamp });
        if (!joinReview) { setJoinReview(next); return; }
      }
      setPassword(''); clearResult();
      const current = await request<DavConnectionStatus>({ type: 'webdav-status' });
      setStatus(current);
      if (!current.siteRulesPending) await refresh?.();
    } catch (error) {
      if (error instanceof Error && error.message.includes('重新预览')) setJoinReview(undefined);
      throw error;
    } finally { setSecret(''); setLocalMaster(''); }
  });
  const chooseSiteRules = (use: boolean) => run(async () => {
    if (!siteRules) return;
    try {
      await request({ type: 'webdav-site-rules-choice', use, stamp: siteRules.stamp });
    } catch (error) {
      setSiteRules(await request<DavSiteRulesPreview | null>({ type: 'webdav-site-rules' }).catch(() => null) ?? undefined);
      throw error;
    }
    setStatus(await request<DavConnectionStatus>({ type: 'webdav-status' }));
    await refresh?.();
  });
  const retrySiteRules = () => run(async () => {
    const next = await request<DavSiteRulesPreview | null>({ type: 'webdav-site-rules' });
    setSiteRules(next ?? undefined);
    if (!next) {
      setStatus(await request<DavConnectionStatus>({ type: 'webdav-status' }));
      await refresh?.();
    }
  });
  async function loadRuleConflicts() {
    const next = await request<DavRuleConflictsPreview | null>({ type: 'webdav-rule-conflicts' });
    setRuleConflicts(next ?? undefined);
    setStatus(await request<DavConnectionStatus>({ type: 'webdav-status' }));
  }
  const chooseRuleConflict = (index: number, choice: 'first' | 'second') => run(async () => {
    if (!ruleConflicts) return;
    try {
      await request({ type: 'webdav-rule-conflict-choice', index, choice, stamp: ruleConflicts.stamp });
    } catch (error) {
      await loadRuleConflicts().catch(() => undefined);
      throw error;
    }
    await loadRuleConflicts();
  });
  const create = () => run(async reportDiagnostic => {
    if (onboarding && !resumingGenesis && secret !== confirm) throw new Error('两次主密码输入不一致。');
    const kit = await request<EmergencyKit | undefined>({ type: 'webdav-create', input: fromSaved ? undefined : input,
      masterPassword: secret, deviceName }, reportDiagnostic);
    setSecret(''); setPassword(''); setConfirm(''); setResult(undefined);
    if (kit) onCreated?.(kit);
    else await refresh?.();
    setStatus(await request<DavConnectionStatus>({ type: 'webdav-status' }));
  }, 'create');
  const sync = (confirmed: boolean) => run(async () => {
    const stamp = syncResult?.kind === 'confirm-deletion' ? syncResult.stamp : undefined;
    try {
      const value = await request<SyncResult>({ type: 'webdav-sync',
        confirmation: confirmed && stamp ? { stamp, proof: { method: 'master', secret } } : undefined });
      setSyncResult(value);
      await refresh?.();
      setStatus(await request<DavConnectionStatus>({ type: 'webdav-status' }));
    } finally { setSecret(''); }
  }, 'sync');
  const enable = () => run(async reportDiagnostic => {
    try {
      await request({ type: 'webdav-enable-write', masterPassword: secret }, reportDiagnostic);
      setStatus(await request<DavConnectionStatus>({ type: 'webdav-status' }));
      setVerifyWrites(false); setSyncResult(undefined);
      summaryHeading.current?.focus();
    } finally { setSecret(''); }
  }, 'verify');
  const offset = status?.saved ? status.offsetSeconds : result?.offsetSeconds;
  const latestResult = status?.pending === false && syncResult?.pending ? undefined : syncResult;
  const pending = status?.pending ?? latestResult?.pending;
  const syncDisplay = pending && (!latestResult || latestResult.kind === 'synced' || latestResult.kind === 'unchanged')
    ? 'deferred' : latestResult?.kind;
  const running = status?.indicator?.kind === 'running' || operation === 'sync';
  const readOnly = status?.linked === true && status.writeVerified === false && !status.paused;
  const canResolveSiteRules = status?.siteRulesApplied && !!status.siteRuleConflicts;
  const markConflicts = status?.loginMarkConflicts ?? 0;
  const primaryWriteVerification = readOnly && !status.conflicts && !markConflicts && !canResolveSiteRules;
  const itemConflictPrimary = hasSaved && !status.paused && !!status.conflicts;
  const markConflictPrimary = hasSaved && !status.paused && !status.conflicts && markConflicts > 0;
  const siteConflictPrimary = hasSaved && !status.paused && !status.conflicts && !markConflicts && canResolveSiteRules;
  const reviewMarks = (trigger: HTMLButtonElement) => {
    if (onOpenMarkConflicts) onOpenMarkConflicts(trigger);
    else void openConflictReview().catch(e => setError(errorText(e)));
  };
  const retry = status?.indicator?.action === 'retry';
  const retainedRecovery = status?.paused === 403
    ? '检查目录权限后，重测并保存连接。' : '请稍后重测并保存连接。';
  const pausedMessage = status?.paused && (updatingCredentials
    ? '请修正连接设置，填写新的应用专用密码，再测试并保存。'
    : status.saved ? retainedRecovery : '请核对设置后手动测试。');
  if (siteRulesPending) return <section className="section" aria-labelledby={rulesHeadingId} aria-busy={busy}>
    <h2 id={rulesHeadingId} ref={rulesHeading} tabIndex={-1}>预览网盘库的网站规则</h2>
    <p className="lede">{onboarding && '已加入网盘密码库。'}关联域名可以共用登录凭证。采用前，请核对这些网站。</p>
    {siteRules ? <>
      {siteRules.sites.length > 0 && <details className="fold" open>
        <summary>网站开关 · {siteRules.sites.length} 项<Ico of={ChevronRight} /></summary>
        <dl className="fold-body site-rule-list">
          {siteRules.sites.map(({ rule, flags }) => <div key={rule}>
            <dt>{rule}</dt>
            <dd className="hint">{SITE_FLAG_KEYS.filter(key => flags[key]).map(key => disabledLabels[key]).join('、') || '使用默认开关'}</dd>
          </div>)}
        </dl>
      </details>}
      {siteRules.domainGroups.length > 0 && <details className="fold" open>
        <summary>关联域名 · {siteRules.domainGroups.length} 组<Ico of={ChevronRight} /></summary>
        <DomainGroupList groups={siteRules.domainGroups} />
      </details>}
      {siteRules.sites.length === 0 && siteRules.domainGroups.length === 0 && <p className="hint">网盘库还没有网站规则。</p>}
      <p className="hint">此选择只影响这台设备。</p>
      <div className="actions">
        <button type="button" className="btn btn-primary" disabled={busy} onClick={() => void chooseSiteRules(true)}>采用网盘网站规则</button>
        <button type="button" className="btn" disabled={busy} onClick={() => void chooseSiteRules(false)}>跳过网站规则</button>
      </div>
    </> : error
      ? <button type="button" className="btn" disabled={busy} onClick={() => void retrySiteRules()}>重试预览</button>
      : <p className="hint" role="status">正在读取网站规则…</p>}
    {error && <ErrorBanner text={error} />}
  </section>;
  if (reviewingRules && ruleConflicts) return <section className="section" aria-labelledby={rulesHeadingId} aria-busy={busy}>
    <div className="actions">
      <button type="button" className="btn" disabled={busy} onClick={() => { setRuleConflicts(undefined); setError(''); }}>返回网盘设置</button>
    </div>
    <h2 id={rulesHeadingId} ref={rulesHeading} tabIndex={-1}>处理关联域名冲突</h2>
    <p className="lede">不同设备编辑了相同的关联设置。请核对哪些网站可以共用登录凭证，再选择一版。</p>
    {error && <ErrorBanner text={error} />}
    {ruleConflicts.alternatives.map(({ first, second }, index) =>
      <section key={index} className="section" aria-label={`关联域名冲突 ${index + 1}`}>
        {ruleConflicts.alternatives.length > 1 && <h3>第 {index + 1} 项</h3>}
        {([['first', '第一版', first], ['second', '第二版', second]] as const).map(([choice, label, groups]) =>
          <details key={choice} className="fold" open>
            <summary>{label}<Ico of={ChevronRight} /></summary>
            <DomainGroupList groups={groups} />
            <div className="fold-body">
              <button type="button" className="btn" disabled={busy} onClick={() => void chooseRuleConflict(index, choice)}>采用{label}</button>
            </div>
          </details>)}
      </section>)}
  </section>;
  if (readingHistory) return <SyncHistory close={() => setReadingHistory(false)} changed={async () => {
    await refresh?.();
    setStatus(await request<DavConnectionStatus>({ type: 'webdav-status' }));
    setSyncResult(undefined);
  }} />;
  if (editingDevices) return <SyncDevices close={() => setEditingDevices(false)} />;
  return <div className="form">
    {hasSaved && <section className="card dav-summary" aria-label="已保存的网盘连接">
      <h2 ref={summaryHeading} tabIndex={-1}>已保存的连接</h2>
      <div className="actions">
        {recovery === 'retest' && <button type="button" className="btn btn-primary" disabled={busy || editingSaved}
          onClick={() => void test('recover')}><Ico of={RotateCw} />{operation === 'test' ? '正在测试连接…' : '重测并保存连接'}</button>}
        {!status.paused && (status.conflicts ? <button className="btn btn-primary" type="button" disabled={busy || editingSaved}
          onClick={() => void openConflictReview().catch(e => setError(errorText(e)))}>处理 {status.conflicts} 项同步冲突</button>
          : markConflictPrimary ? <button className="btn btn-primary" type="button" disabled={busy || editingSaved}
            onClick={event => reviewMarks(event.currentTarget)}>处理 {markConflicts} 项登录框标记冲突</button>
          : canResolveSiteRules ? <button className="btn btn-primary" type="button" disabled={busy || editingSaved}
            onClick={() => void run(loadRuleConflicts)}>处理 {status.siteRuleConflicts} 项关联域名冲突</button>
          : primaryWriteVerification ? <button type="button" ref={writeTrigger} className="btn btn-primary" disabled={busy || running || editingSaved}
            aria-controls={verifyWrites ? writeId : undefined} aria-expanded={verifyWrites}
            onClick={verifyWrites ? cancelWriteVerification : beginWriteVerification}>验证写入能力</button>
          : status.linked && <button type="button" className="btn btn-primary" disabled={busy || running || editingSaved}
            onClick={() => void sync(false)}><Ico of={RotateCw} />{running ? '同步中…' : retry ? '重试' : '立即同步'}</button>)}
        <button type="button" ref={editTrigger} className={updatingCredentials ? 'btn btn-primary' : 'btn'} disabled={busy}
          aria-controls={editingSaved ? editId : undefined} aria-expanded={editingSaved}
          onClick={editingSaved ? cancelEditing : beginEditing}>{updatingCredentials ? '修正连接设置' : '修改连接'}</button>
      </div>
      <dl className="dav-details">
        {status.connection && <>
          <div><dt>服务商</dt><dd>{providerLabels[status.connection.provider]}</dd></div>
          <div><dt>同步目录</dt><dd>{status.connection.directory}</dd></div>
          <div><dt>网盘账号</dt><dd>{status.connection.username}</dd></div>
        </>}
        <div><dt>同步方式</dt><dd>{status.linked ? status.format === 'pack' ? '加密整包' : '旧版增量' : '尚未连接密码库'}</dd></div>
        <div><dt>上次同步成功</dt><dd>{status.indicator?.lastSuccessAt ? <time dateTime={new Date(status.indicator.lastSuccessAt).toISOString()}>
          {new Date(status.indicator.lastSuccessAt).toLocaleString('zh-CN')}</time> : '尚未完成'}</dd></div>
        <div><dt>当前状态</dt><dd role="status">{status.paused ? '已暂停' :
          readOnly && status.indicator?.kind === 'waiting' ? '只读' : status.indicator?.label ?? '正在读取连接状态…'}</dd></div>
      </dl>
      {status.indicator?.reason && !status.paused && !status.checkFailed && status.writeVerified !== false &&
        <p className="hint">{status.indicator.reason}</p>}
      {pausedMessage && <p className="banner banner-warn" role="status">网盘连接已暂停。{pausedMessage}</p>}
      {readOnly && !status.localRestoreHeld &&
        <p className="banner banner-warn" role="status">网盘当前只读。上传本机变更前需验证写入。</p>}
      {status.localRestoreHeld &&
        <p className="banner banner-warn" role="status">历史恢复仅保存在本机。启用网盘写入后，本机变更将参与同步。</p>}
      {status.checkFailed && !status.paused && <p className="banner banner-warn" role="status">
        上次同步检查失败，本机修改已保留。可以重试检查；若版本无法验证，请核对网盘历史或更新扩展。
      </p>}
    </section>}
    {!hasSaved && pausedMessage && <p className="banner banner-warn" role="status">网盘连接已暂停。{pausedMessage}</p>}
    {(!hasSaved || editingSaved) && <form className={editingSaved ? 'form card' : 'form'} id={editingSaved ? editId : undefined}
      onSubmit={event => { event.preventDefault(); if (!busy) void test('entered'); }}>
      {editingSaved && <h2 ref={editHeading} tabIndex={-1}>修改网盘连接</h2>}
      {editingSaved && <SwitchRow label="修改同步目录" checked={replaceDirectory} disabled={busy} onChange={value => {
        setReplaceDirectory(value); setPassword(''); clearResult();
      }} />}
      {(!editingSaved || replaceDirectory) && <>
      <SelectField label="服务商" value={provider} disabled={busy} onChange={value => { setProvider(value as WebDavInput['provider']); setConfirmHttp(false); clearResult(); }}>
        <option value="nutstore">坚果云</option><option value="koofr">Koofr</option><option value="custom">自定义 WebDAV</option>
      </SelectField>
      {provider === 'custom' && <TextField label="WebDAV 根地址" type="url" required value={base} maxLength={2048} disabled={busy} placeholder="https://nas.example.com/dav/"
        onChange={value => { setBase(value); setConfirmHttp(false); clearResult(); }} />}
      <TextField label="同步目录名" value={folder} maxLength={100} required disabled={busy} onChange={value => { setFolder(value); clearResult(); }} />
      {provider === 'custom' && /^http:/i.test(base) && <label className="check">
        <input type="checkbox" checked={confirmHttp} disabled={busy} onChange={event => { setConfirmHttp(event.target.checked); clearResult(); }} />
        <span>允许本机 HTTP 调试：网盘账号和密码将以未加密的方式发出。仅使用测试凭据。</span>
      </label>}
      </>}
      {editingSaved && <SwitchRow label="修改网盘账号" checked={replaceUsername} disabled={busy} onChange={value => {
        setReplaceUsername(value); setPassword(''); clearResult();
      }} />}
      {(!editingSaved || replaceUsername) && <TextField label="网盘账号" value={username} maxLength={320} required disabled={busy}
        onChange={value => { setUsername(value); clearResult(); }} autoComplete="off" />}
      <SecretField label="应用专用密码" value={password} maxLength={1024} required={!editingSaved || updatingCredentials || replaceDirectory || replaceUsername}
        disabled={busy} onChange={value => { setPassword(value); clearResult(); }} autoComplete="off"
        hint={editingSaved && !updatingCredentials
          ? replaceDirectory || replaceUsername ? '修改同步目录或网盘账号时，请填写应用专用密码。' : '留空沿用已保存的密码。'
          : undefined} />
      <p className="hint">测试连接只检查目录和密码库状态。</p>
      <div className="actions">
        <button className="btn btn-primary" disabled={busy}>{operation === 'test' ? '正在测试连接…' : onboarding ? '测试连接' : '测试并保存连接'}</button>
        {editingSaved && <button type="button" className="btn" disabled={busy} onClick={cancelEditing}>取消修改</button>}
      </div>
    </form>}
    {hasSaved && status.linked && !status.paused && verifyWrites && <form className="form card" id={writeId}
      onSubmit={event => { event.preventDefault(); if (!busy) void enable(); }}>
      <h2 ref={writeHeading} tabIndex={-1}>验证网盘写入</h2>
      <p className="hint">在所选目录中验证文件能否完整读回、同名文件能否保留，以及其他设备能否识别新版本。</p>
      <SecretField label="当前主密码" value={secret} onChange={setSecret} required maxLength={1024} disabled={busy} autoComplete="current-password" />
      <div className="actions"><button className="btn btn-primary" disabled={busy}>{operation === 'verify' ? '正在验证写入…' : '验证并启用网盘写入'}</button>
        <button type="button" className="btn" disabled={busy} onClick={cancelWriteVerification}>取消</button></div>
    </form>}
    {!!status?.drafts && <p className="banner banner-warn" role="status">有 {status.drafts} 份草稿仍保存在本机，尚未上传。</p>}
    {hasSaved && !editingSaved && <div className="actions">
      {readOnly && !verifyWrites && <button type="button" className="btn" disabled={busy || running} onClick={() => void sync(false)}>
        {operation === 'sync' ? '正在检查网盘变化…' : '仅检查网盘变化'}</button>}
      {!status.paused && !verifyWrites && <button type="button" className="btn" disabled={busy} onClick={() => void test('saved')}>
        <Ico of={RotateCw} />{operation === 'test' ? '正在测试连接…' : '重测已保存的连接'}</button>}
      {status.linked && <>
        {!primaryWriteVerification && !status.paused && <button type="button" className="btn" disabled={busy || running}
          ref={writeTrigger} aria-controls={verifyWrites ? writeId : undefined} aria-expanded={verifyWrites}
          onClick={verifyWrites ? cancelWriteVerification : beginWriteVerification}>验证写入能力</button>}
        {!verifyWrites && <>
          <button type="button" className="btn" ref={historyTrigger} disabled={busy || !!status.paused}
            onClick={() => { setError(''); clearDiagnostic(); restoreHistoryFocus.current = true; setReadingHistory(true); }}>查看历史版本</button>
          <button type="button" className="btn" disabled={busy} onClick={() => setEditingDevices(true)}>管理设备</button>
        </>}
      </>}
    </div>}
    {!siteConflictPrimary && canResolveSiteRules && <button className="btn" type="button" disabled={busy}
      onClick={() => void run(loadRuleConflicts)}>处理 {status.siteRuleConflicts} 项关联域名冲突</button>}
    {!itemConflictPrimary && !!status?.conflicts && <button className="btn" type="button" disabled={busy}
      onClick={() => void openConflictReview().catch(e => setError(errorText(e)))}>处理 {status.conflicts} 项同步冲突</button>}
    {!markConflictPrimary && markConflicts > 0 && <button className="btn" type="button" disabled={busy}
      onClick={event => reviewMarks(event.currentTarget)}>处理 {markConflicts} 项登录框标记冲突</button>}
    {!status?.checkFailed && syncDisplay && !['synced', 'unchanged', 'deferred', 'conflicts', 'read-only'].includes(syncDisplay) && <p className="banner banner-warn"
      role="status">{syncText[syncDisplay]}</p>}
    {latestResult?.kind === 'confirm-deletion' && <form className="form" onSubmit={event => { event.preventDefault(); if (!busy) void sync(true); }}>
      <p className="hint" ref={deletionNotice} tabIndex={-1}>移除 {latestResult.removed} 条有效凭证（{latestResult.before} → {latestResult.after} 条）。</p>
      <SecretField label="主密码" value={secret} onChange={setSecret} required maxLength={1024} disabled={busy} autoComplete="current-password" />
      <div className="actions"><button className="btn btn-primary" disabled={busy}>确认同步这批删除</button>
        <button type="button" className="btn" disabled={busy} onClick={() => { setSyncResult(undefined); setSecret(''); }}>取消</button></div>
    </form>}
    {result && <p role="status" ref={probeFeedback} tabIndex={-1} className={resumingGenesis || result.kind === 'incomplete' ? 'banner banner-warn' : 'banner banner-ok'}>
      {resumingGenesis ? '上次创建这个网盘库时中断了。' : probeText[result.kind]}</p>}
    {!resumingGenesis && (onboarding || (status && !status.linked && (fromSaved || !!password))) && result?.kind === 'existing' &&
      <form className="form" onSubmit={event => { event.preventDefault(); if (!busy) void restore(); }}>
      {joinReview && <section className="section" aria-label="合并预览">
        <p className="hint">本机 {joinReview.sourceCount} 条，网盘 {joinReview.targetCount} 条。合并后 {joinReview.mergedCount} 条，{joinReview.conflicts} 项待裁决。</p>
        <p className="banner banner-warn">请先保存源库的最新加密备份。确认后将切换到目标库，源库密文留存，PIN 和 Hello 需重新设置。网盘不会收到写入。</p>
      </section>}
      <SelectField label="验证已有网盘库" value={method} disabled={busy} onChange={value => { setSecret(''); setMethod(value as typeof method); }}>
        <option value="master">已有主密码</option><option value="recovery">应急恢复码</option>
      </SelectField>
      {method === 'recovery'
        ? <AreaField label="应急恢复码" rows={3} mono value={secret} onChange={setSecret} required maxLength={1024} disabled={busy} autoComplete="off" spellCheck={false} />
        : <SecretField label="网盘库主密码" value={secret} onChange={setSecret} required maxLength={1024} disabled={busy} autoComplete="current-password" />}
      {!onboarding && <SecretField label="本机源库主密码" value={localMaster} onChange={setLocalMaster} required maxLength={1024}
        disabled={busy} autoComplete="current-password" />}
      <div className="actions">
        <button className="btn btn-primary" disabled={busy}>{busy ? '正在验证…' : onboarding ? '恢复到本机' : joinReview ? '确认合并到目标库' : '验证并预览合并'}</button>
        {joinReview && <button type="button" className="btn" disabled={busy} onClick={() => { setJoinReview(undefined); setSecret(''); setLocalMaster(''); }}>取消合并</button>}
      </div>
    </form>}
    {!status?.linked && !status?.paused && (resumingGenesis || result?.kind === 'empty' || result?.kind === 'missing') && <form className="form" onSubmit={event => { event.preventDefault(); if (!busy) void create(); }}>
      {!resumingGenesis && <TextField label="本机名称" value={deviceName ?? ''} onChange={setDeviceName} maxLength={80} disabled={busy} />}
      <SecretField label={onboarding && !resumingGenesis ? '新主密码' : '当前主密码'} value={secret} onChange={setSecret} required
        minLength={onboarding ? 12 : undefined} maxLength={1024} disabled={busy} autoComplete={onboarding && !resumingGenesis ? 'new-password' : 'current-password'} />
      {onboarding && !resumingGenesis && <SecretField label="再次输入主密码" value={confirm} onChange={setConfirm} required disabled={busy}
        minLength={12} maxLength={1024} autoComplete="new-password" />}
      <button className="btn btn-primary" disabled={busy}>{operation === 'create' ? '正在验证并建库…' : resumingGenesis ? '继续创建网盘库' : '验证写入并在网盘建库'}</button>
    </form>}
    {(error || diagnosticText) && <div className="form" ref={diagnosticFeedback} tabIndex={-1}>
      {error && <ErrorBanner text={error} />}
      {diagnostic && diagnosticText && <details className="fold" key={diagnostic.revision}>
        <summary>技术详情<Ico of={ChevronRight} /></summary>
        <div className="fold-body">
          <div className="actions">
            <button className="btn" type="button" aria-disabled={copyState === 'copying'} onClick={() => void copyDiagnostic()}>
              {copyState === 'copying' ? '正在复制…' : '复制脱敏诊断'}
            </button>
            <span className="hint" role="status">{copyState === 'copied' ? '已复制脱敏诊断。' :
              copyState === 'failed' ? '复制失败，可以手动选中下方详情。' : ''}</span>
          </div>
          <pre className="dav-diagnostic">{diagnosticText}</pre>
        </div>
      </details>}
    </div>}
    {offset != null && <p className="hint">网盘时间与本机相差 {Math.abs(offset)} 秒，本机时钟{offset > 0 ? '偏慢' : '偏快'}。</p>}
    {status?.saved && <SwitchRow label="补偿时间验证码偏差" checked={status.compensation} disabled={busy || (!status.compensation && (status.paused != null || status.offsetSeconds == null))}
      onChange={enabled => void run(async () => setStatus(await request<DavConnectionStatus>({ type: 'webdav-clock', enabled })))} />}
    {status?.compensation && <p className="hint" role="status">{status.offsetSeconds == null
      ? '当前使用本机时间，等待有效的网盘时间偏差样本。' : '当前按网盘时间校正动态码。'}</p>}
    {stayLocal && <>
      <button type="button" className="btn btn-l btn-wide" disabled={busy} onClick={() => stayLocal('create')}>暂不配置，创建本地密码库</button>
      <button type="button" className="btn btn-l btn-wide" disabled={busy} onClick={() => stayLocal('restore')}>从本地备份恢复</button>
    </>}
  </div>;
}
