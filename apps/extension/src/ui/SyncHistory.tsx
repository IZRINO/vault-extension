import { useEffect, useRef, useState } from 'react';
import { ArrowLeft, History, RotateCcw } from 'lucide-react';
import { request, type HistoryLoginMarks, type SyncHistoryEntry, type SyncRestorePreview, type SyncRestoreResult } from '../vault-messages';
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
  const [includeMarks, setIncludeMarks] = useState(false);
  const [secret, setSecret] = useState('');
  const [operation, setOperation] = useState<{ kind: 'preview'; id: string; options?: true } | { kind: 'restore' }>();
  const [error, setError] = useState('');
  const [completion, setCompletion] = useState<{ message: string; marks?: HistoryLoginMarks }>();
  const heading = useRef<HTMLHeadingElement>(null);
  const previewHeading = useRef<HTMLHeadingElement>(null);
  const completionNotice = useRef<HTMLParagraphElement>(null);
  const versionButtons = useRef(new Map<string, HTMLButtonElement>());
  const focusedPreview = preview?.id;
  const busy = operation !== undefined;
  const selectedVersion = versions?.find(version => version.id === preview?.id);
  const previewingVersion = operation?.kind === 'preview' && !operation.options ? versions?.find(version => version.id === operation.id) : undefined;
  const updatingOptions = operation?.kind === 'preview' && operation.options;
  const failure = listError || error;
  const needsSync = needsHistorySync(failure);

  useEffect(() => {
    let active = true;
    void request<SyncHistoryEntry[]>({ type: 'webdav-history' })
      .then(result => { if (active) setVersions(result); }, failure => { if (active) setListError(errorText(failure)); });
    return () => { active = false; };
  }, [listAttempt]);
  useEffect(() => { heading.current?.focus(); }, []);
  useEffect(() => { if (focusedPreview) previewHeading.current?.focus(); }, [focusedPreview]);
  useEffect(() => { if (completion) completionNotice.current?.focus(); }, [completion]);

  function reloadVersions() {
    setVersions(undefined);
    setListError('');
    setListAttempt(value => value + 1);
  }
  async function select(id: string, withMarks = false, updating = false) {
    if (busy) return;
    setOperation({ kind: 'preview', id, ...(updating && { options: true }) });
    setError('');
    if (!updating) {
      setPreview(undefined); setIncludeMarks(false); setSecret('');
    }
    try {
      let next = await request<SyncRestorePreview>({ type: 'webdav-history-preview', id, includeMarks: withMarks });
      const keepOption = withMarks && next.loginMarks?.present === true && !next.loginMarks.unavailable;
      if (withMarks && !keepOption) next = await request<SyncRestorePreview>({ type: 'webdav-history-preview', id });
      setPreview(next);
      setIncludeMarks(keepOption);
    }
    catch (failure) {
      const message = errorText(failure);
      if (message.includes('重新预览') || message.includes('找不到要恢复的历史快照') || needsHistorySync(message)) {
        setPreview(undefined); setIncludeMarks(false); setSecret('');
        if (!needsHistorySync(message)) reloadVersions();
        setError(needsHistorySync(message) ? message : '状态已变化，请重新预览。');
        heading.current?.focus();
      } else {
        setError(message);
        if (!updating) heading.current?.focus();
      }
    }
    finally { setOperation(undefined); }
  }
  async function restore() {
    if (!preview || (preview.blocked && !preview.readOnly) || busy) return;
    const destination = preview.readOnly ? 'local' : 'remote';
    setOperation({ kind: 'restore' }); setError('');
    try {
      const result = await request<SyncRestoreResult>({ type: 'webdav-history-restore', id: preview.id, stamp: preview.stamp, destination,
        proof: { method: 'master', secret }, includeMarks });
      const pending = typeof result === 'object' && result.kind === 'local-saved-pending';
      const marks = includeMarks ? preview.loginMarks : undefined;
      setPreview(undefined);
      setIncludeMarks(false);
      const message = pending ? '历史已恢复到本机，待网盘同步。请在设置中查看同步状态。' : destination === 'local'
        ? '历史已恢复到本机。' : '历史已恢复并发布为新网盘版本。';
      if (pending || marks) setCompletion({ message, marks });
      const refreshed = await changed().then(() => true, () => false);
      if (!pending && !marks) {
        if (refreshed) close();
        else setCompletion({ message: `${message}请返回网盘设置查看状态。` });
      }
    } catch (failure) {
      const message = errorText(failure);
      setError(message.includes('重新预览') ? '状态已变化，请重新预览。' : message);
      if (message.includes('重新预览') || needsHistorySync(message) || message.includes('网盘仍是只读')) {
        setPreview(undefined);
        setIncludeMarks(false);
        heading.current?.focus();
        if (!needsHistorySync(message)) reloadVersions();
      } else previewHeading.current?.focus();
    } finally { setOperation(undefined); setSecret(''); }
  }
  return <div className="form sync-conflicts sync-history">
    <div className="actions">
      {!completion && <button className="btn" type="button" onClick={close} disabled={busy}><Ico of={ArrowLeft} />返回</button>}
      <h3 ref={heading} tabIndex={-1}><Ico of={History} />网盘历史</h3>
    </div>
    {completion ? <>
      <p className="banner banner-ok" ref={completionNotice} tabIndex={-1} role="status">{completion.message}</p>
      {completion.marks && <section className="mark-restore form">
        <h4>登录框标记</h4>
        <p>新增 {completion.marks.added} 条，替换 {completion.marks.changed} 条，删除 {completion.marks.removed} 条。</p>
        {completion.marks.added + completion.marks.changed > 0 &&
          <p className="hint">变更的标记待采用。请打开对应网页，在「当前网站 → 网站设置」中查看并采用。</p>}
      </section>}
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
            <button className="btn sync-history-version" type="button" disabled={busy} ref={node => {
              if (node) versionButtons.current.set(version.id, node);
              else versionButtons.current.delete(version.id);
            }}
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
        <section className="mark-restore form">
          <h4>登录框标记</h4>
          {preview.loginMarks?.present ? <>
            {preview.loginMarks.unavailable ? <p className="hint">此版本的标记无法恢复。可以单独恢复凭证。</p> :
              <p>可新增 {preview.loginMarks.added} 条，替换 {preview.loginMarks.changed} 条，删除 {preview.loginMarks.removed} 条。</p>}
            <label className="check">
              <input type="checkbox" checked={includeMarks} disabled={preview.loginMarks.unavailable || operation?.kind === 'restore'}
                aria-disabled={updatingOptions} onChange={event => void select(preview.id, event.target.checked, true)} />
              <span>同时恢复登录框标记</span>
            </label>
            {!preview.loginMarks.unavailable && <p className="hint">恢复时按当前库的新变更保存。新增或替换的标记需在本机采用。</p>}
            {updatingOptions && <p className="hint" role="status">正在更新标记恢复预览…</p>}
          </> : <p className="hint">此版本没有登录框标记数据。保留当前标记。</p>}
        </section>
        {preview.blocked && <p className="banner banner-warn" role="alert">恢复结果为空库，不能发布到网盘。</p>}
        {preview.readOnly && <p className="banner banner-warn" role="status">此版本仅可恢复到本机。</p>}
        {!preview.readOnly && !preview.blocked && <p className="hint">确认后会以恢复结果发布新的网盘版本。</p>}
        {preview.bulk && <p className="banner banner-warn" role="alert">这会删除一批有效凭证。请确认选择的是正确的版本。</p>}
        {error && <ErrorBanner text={error} />}
        {(!preview.blocked || preview.readOnly) &&
          <SecretField label="主密码" value={secret} onChange={setSecret} required maxLength={1024} disabled={busy} autoComplete="current-password" />}
        <div className="actions">
          {(!preview.blocked || preview.readOnly) && <button className="btn btn-primary" aria-disabled={busy}><Ico of={RotateCcw} />
            {operation?.kind === 'restore' ? '正在恢复…' : preview.readOnly ? '仅恢复到本机' : '恢复并发布到网盘'}
          </button>}
          <button className="btn" type="button" disabled={busy} onClick={() => {
            const previous = versionButtons.current.get(preview.id);
            setPreview(undefined); setIncludeMarks(false); setSecret(''); setError('');
            (previous ?? heading.current)?.focus();
          }}>取消预览</button>
        </div>
      </form>}
    </>}
  </div>;
}
