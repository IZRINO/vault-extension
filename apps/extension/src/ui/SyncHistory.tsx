import { useEffect, useRef, useState } from 'react';
import { ArrowLeft, History, RotateCcw } from 'lucide-react';
import { request, type SyncHistoryEntry, type SyncRestorePreview, type SyncRestoreResult } from '../vault-messages';
import { ErrorBanner, Ico, SecretField } from './components';
import { errorText } from './lib';

function VersionTime({ time }: { time: number }) {
  const date = new Date(time);
  return Number.isFinite(date.getTime())
    ? <time dateTime={date.toISOString()}>{date.toLocaleString('zh-CN')}</time>
    : <>时间未知</>;
}

const needsHistorySync = (message: string) => /请先(?:完成)?同步/.test(message);

export function SyncHistory({ close, changed }: { close(): void; changed(): Promise<void> }) {
  const [versions, setVersions] = useState<SyncHistoryEntry[]>();
  const [listError, setListError] = useState('');
  const [listAttempt, setListAttempt] = useState(0);
  const [preview, setPreview] = useState<SyncRestorePreview>();
  const [secret, setSecret] = useState('');
  const [operation, setOperation] = useState<{ kind: 'preview'; id: string } | { kind: 'restore' }>();
  const [error, setError] = useState('');
  const [completion, setCompletion] = useState('');
  const heading = useRef<HTMLHeadingElement>(null);
  const previewHeading = useRef<HTMLHeadingElement>(null);
  const completionNotice = useRef<HTMLParagraphElement>(null);
  const busy = operation !== undefined;
  const selectedVersion = versions?.find(version => version.id === preview?.id);
  const previewingVersion = operation?.kind === 'preview' ? versions?.find(version => version.id === operation.id) : undefined;
  const failure = listError || error;
  const needsSync = needsHistorySync(failure);

  useEffect(() => {
    let active = true;
    void request<SyncHistoryEntry[]>({ type: 'webdav-history' })
      .then(result => { if (active) setVersions(result); }, failure => { if (active) setListError(errorText(failure)); });
    return () => { active = false; };
  }, [listAttempt]);
  useEffect(() => { heading.current?.focus(); }, []);
  useEffect(() => { if (preview) previewHeading.current?.focus(); }, [preview]);
  useEffect(() => { if (!busy && preview && error) previewHeading.current?.focus(); }, [busy, error, preview]);
  useEffect(() => { if (completion) completionNotice.current?.focus(); }, [completion]);

  function reloadVersions() {
    setVersions(undefined);
    setListError('');
    setListAttempt(value => value + 1);
  }
  async function select(id: string) {
    setOperation({ kind: 'preview', id }); setPreview(undefined); setError(''); setSecret('');
    try { setPreview(await request<SyncRestorePreview>({ type: 'webdav-history-preview', id })); }
    catch (failure) {
      const message = errorText(failure);
      if (message.includes('找不到要恢复的历史快照')) reloadVersions();
      setError(message);
      heading.current?.focus();
    }
    finally { setOperation(undefined); }
  }
  async function restore() {
    if (!preview || (preview.blocked && !preview.readOnly) || busy) return;
    const destination = preview.readOnly ? 'local' : 'remote';
    setOperation({ kind: 'restore' }); setError('');
    try {
      const result = await request<SyncRestoreResult>({ type: 'webdav-history-restore', id: preview.id, stamp: preview.stamp, destination,
        proof: { method: 'master', secret } });
      const pending = typeof result === 'object' && result.kind === 'local-saved-pending';
      setPreview(undefined);
      if (pending) setCompletion('历史已恢复到本机，待网盘同步。请在设置中查看同步状态。');
      const refreshed = await changed().then(() => true, () => false);
      if (!pending) {
        if (refreshed) close();
        else setCompletion(destination === 'local' ? '历史已恢复到本机。请返回网盘设置查看状态。' :
          '历史已恢复并发布为新网盘版本。请返回网盘设置查看状态。');
      }
    } catch (failure) {
      const message = errorText(failure);
      setError(message);
      if (message.includes('重新预览') || needsHistorySync(message) || message.includes('网盘仍是只读')) {
        setPreview(undefined);
        heading.current?.focus();
        if (!needsHistorySync(message)) reloadVersions();
      }
    } finally { setOperation(undefined); setSecret(''); }
  }
  return <div className="form sync-conflicts sync-history">
    <div className="actions">
      {!completion && <button className="btn" type="button" onClick={close} disabled={busy}><Ico of={ArrowLeft} />返回</button>}
      <h3 ref={heading} tabIndex={-1}><Ico of={History} />网盘历史</h3>
    </div>
    {completion ? <>
      <p className="banner banner-ok" ref={completionNotice} tabIndex={-1} role="status">{completion}</p>
      <button className="btn btn-primary" type="button" onClick={close} disabled={busy}>返回网盘设置</button>
    </> : <>
      {failure && !preview && <ErrorBanner text={failure} />}
      {needsSync && <button className="btn" type="button" onClick={close}>返回网盘设置</button>}
      {!versions && (listError
        ? !needsSync && <button className="btn" type="button" onClick={() => {
          setError(''); reloadVersions(); heading.current?.focus();
        }}>重试读取历史</button>
        : <p className="hint" role="status">正在读取网盘版本…</p>)}
      {versions && !versions.length && <p className="hint" role="status">网盘还没有可查看的版本。</p>}
      {!needsSync && !!versions?.length && <>
        <p className="hint">选择一个版本，查看恢复后会有哪些变化。</p>
        <ul className="sync-history-list" aria-label="可预览的网盘版本" role="list">
          {versions.map(version => <li key={version.id}>
            <button className="btn sync-history-version" type="button" disabled={busy}
              aria-pressed={preview?.id === version.id} onClick={() => void select(version.id)}>
              <VersionTime time={version.time} />
              <span className="hint">{version.count} 条凭证{version.current && ' · 当前网盘版本'}</span>
            </button>
          </li>)}
        </ul>
      </>}
      {previewingVersion && <p className="hint" role="status">
        正在读取 <VersionTime time={previewingVersion.time} /> 版本的恢复预览…
      </p>}
      {preview && <form className="form" onSubmit={event => { event.preventDefault(); void restore(); }}>
        <h4 ref={previewHeading} tabIndex={-1}>恢复预览</h4>
        {selectedVersion && <p className="hint"><VersionTime time={selectedVersion.time} />{selectedVersion.current && ' · 当前网盘版本'}</p>}
        <p>当前有 {preview.before} 条有效凭证。恢复后有 {preview.after} 条，将移除 {preview.removed} 条。</p>
        {preview.blocked && <p className="banner banner-warn" role="alert">恢复结果为空库，不能发布到网盘。</p>}
        {preview.readOnly && <p className="banner banner-warn" role="status">此版本仅可恢复到本机。</p>}
        {!preview.readOnly && !preview.blocked && <p className="hint">确认后会以恢复结果发布新的网盘版本。</p>}
        {preview.bulk && <p className="banner banner-warn" role="alert">这会删除一批有效凭证。请确认选择的是正确的版本。</p>}
        {error && <ErrorBanner text={error} />}
        {(!preview.blocked || preview.readOnly) &&
          <SecretField label="主密码" value={secret} onChange={setSecret} required maxLength={1024} disabled={busy} autoComplete="current-password" />}
        <div className="actions">
          {(!preview.blocked || preview.readOnly) && <button className="btn btn-primary" disabled={busy}><Ico of={RotateCcw} />
            {operation?.kind === 'restore' ? '正在恢复…' : preview.readOnly ? '仅恢复到本机' : '恢复并发布到网盘'}
          </button>}
          <button className="btn" type="button" disabled={busy} onClick={() => {
            setPreview(undefined); setSecret(''); setError(''); heading.current?.focus();
          }}>取消预览</button>
        </div>
      </form>}
    </>}
  </div>;
}
