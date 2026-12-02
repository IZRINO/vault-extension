import { useEffect, useMemo, useRef, useState } from 'react';
import { ChevronRight } from 'lucide-react';
import type { LoginMarkConflict, PortableLoginMark } from '../login-marks';
import type { DavConnectionStatus } from '../sync/connection';
import { request, type LoginMarkConflictReview } from '../vault-messages';
import { ErrorBanner, Ico, SelectField } from './components';
import { errorText } from './lib';
import { loginMarkDetails } from './LoginMarkDetails';

type Candidate = { id: string; index: number; mark: PortableLoginMark };
type Selection = { key: string; adopt: boolean };
type Group = { conflict: LoginMarkConflict; candidates: Candidate[]; hasDeletion: boolean };
const candidateKey = ({ id, index }: Candidate) => `${id}:${index}`;
const versionName = (index: number) => `版本 ${index + 1}`;

function MarkComparison({ candidates }: { candidates: Candidate[] }) {
  const details = candidates.map(({ mark }) => loginMarkDetails(mark));
  return <dl className="mark-comparison">
    {details[0]?.map(([label], field) => {
      const values = details.map(version => version[field]![1]);
      return <div key={label}>
        <dt>{label}</dt>
        <dd>{new Set(values).size === 1 ? values[0] : <ul className="mark-comparison-values" role="list">
          {values.map((value, index) => <li key={candidateKey(candidates[index]!)}>
            <b>{versionName(index)}</b><span>{value}</span>
          </li>)}
        </ul>}</dd>
      </div>;
    })}
  </dl>;
}

export function LoginMarkConflicts({ target, focus, changed }: {
  target?: string; focus?: boolean; changed(): Promise<void>;
}) {
  const [review, setReview] = useState<LoginMarkConflictReview>();
  const [attempt, setAttempt] = useState(0);
  const [selections, setSelections] = useState<Record<string, Selection>>({});
  const [loading, setLoading] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [linked, setLinked] = useState(false);
  const heading = useRef<HTMLHeadingElement>(null);
  const targetSummary = useRef<HTMLElement>(null);
  const focused = useRef(false);
  const inFlight = useRef(false);
  const groups = useMemo(() => {
    const byId = new Map(review?.rows.map(row => [row.id, row]));
    return (review?.conflicts ?? []).map((conflict): Group => {
      const candidates: Candidate[] = [];
      let hasDeletion = false;
      for (const id of conflict.ids) byId.get(id)?.versions.forEach((mark, index) => {
        if (mark) candidates.push({ id, index, mark });
        else hasDeletion = true;
      });
      return { conflict, candidates, hasDeletion };
    });
  }, [review]);
  const matching = target ? groups.find(({ conflict }) => conflict.ids.includes(target)) : undefined;

  useEffect(() => {
    let active = true;
    void request<DavConnectionStatus>({ type: 'webdav-status' }).then(value => {
      if (active) setLinked(value.linked === true && value.format === 'pack');
    }).catch(() => undefined);
    return () => { active = false; };
  }, []);

  useEffect(() => {
    let active = true;
    void request<LoginMarkConflictReview>({ type: 'login-mark-conflicts' }).then(value => {
      if (active) setReview(value);
    }, failure => { if (active) setError(errorText(failure)); }).finally(() => {
      if (active) setLoading(false);
    });
    return () => { active = false; };
  }, [attempt]);

  useEffect(() => {
    if (!(target || focus) || loading || focused.current) return;
    focused.current = true;
    const summary = targetSummary.current;
    if (summary && summary.parentElement instanceof HTMLDetailsElement) summary.parentElement.open = true;
    (summary ?? heading.current)?.focus();
  }, [target, focus, loading]);

  function reload() {
    setLoading(true);
    setError('');
    setReview(undefined);
    setSelections({});
    setAttempt(value => value + 1);
  }

  async function submit(group: Group, selection: Selection) {
    if (inFlight.current || loading) return;
    const candidate = group.candidates.find(item => candidateKey(item) === selection.key);
    if (!candidate && selection.key !== 'delete') return;
    inFlight.current = true;
    setSubmitting(true);
    setNotice('');
    setError('');
    try {
      await request({
        type: 'login-mark-resolve', token: group.conflict.token, keep: candidate ? { id: candidate.id, index: candidate.index } : null,
        ...(candidate && selection.adopt && { adopt: true }),
      });
      const result = candidate ? selection.adopt ? '所选标记已保存并在本机采用。' : '所选标记已保存，待本机采用。' : '已保留删除。';
      setNotice(result + (linked ? '网盘将在同步时更新。' : ''));
      reload();
      heading.current?.focus();
      await changed().catch(() => undefined);
    } catch (failure) {
      const message = errorText(failure);
      if (message.includes('重新预览')) {
        reload();
        setNotice('状态已变化，正在重新预览登录框标记。');
        heading.current?.focus();
      } else setError(message);
    } finally {
      inFlight.current = false;
      setSubmitting(false);
    }
  }

  return <section className="form mark-review">
    <h2 ref={heading} tabIndex={-1}>待裁决的登录框标记{groups.length > 0 ? ` · ${groups.length}` : ''}</h2>
    <div className={notice ? 'hint' : 'sr-only'} role="status">{notice}</div>
    {error && <ErrorBanner text={error} />}
    {loading && <p className="hint" role="status">正在读取登录框标记…</p>}
    {!loading && !review && error && <button type="button" className="btn" onClick={() => { reload(); heading.current?.focus(); }}>
      重试读取标记
    </button>}
    {review && target && !matching && <p className="hint">这条标记已裁决或已变化。返回可重新检查当前网页。</p>}
    {review && !groups.length && !target && <p className="hint">没有待裁决的登录框标记。</p>}
    {groups.length > 0 && <p className="hint">
      选择要保留的规则。裁决会先保存到本机{linked ? '，等待同步' : ''}。
    </p>}
    {groups.map(group => {
      const { conflict, candidates, hasDeletion } = group;
      const selection = selections[conflict.token];
      const update = (choice: Selection) => setSelections(current => ({ ...current, [conflict.token]: choice }));
      const currentTarget = group === matching;
      return <details key={conflict.token} className="fold">
        <summary ref={currentTarget ? targetSummary : undefined}>
          <span>{candidates[0]?.mark.origin ?? '已删除的标记'} · {candidates.length} 版{hasDeletion && ' · 含删除'}</span>
          <Ico of={ChevronRight} />
        </summary>
        <div className="fold-body form">
          <MarkComparison candidates={candidates} />
          <SelectField label="裁决登录框标记" value={selection?.key ?? ''} disabled={submitting}
            onChange={key => update({ key, adopt: false })}>
            <option value="">请选择</option>
            {candidates.map((candidate, index) => <option key={candidateKey(candidate)} value={candidateKey(candidate)}>
              保留{versionName(index)}
            </option>)}
            <option value="delete">保留删除</option>
          </SelectField>
          <label className="check">
            <input type="checkbox" disabled={submitting || !selection?.key || selection.key === 'delete'}
              checked={selection?.adopt === true} onChange={event => {
                if (selection) update({ ...selection, adopt: event.target.checked });
              }} />
            <span>在本机采用所选标记</span>
          </label>
          <p className="hint">{selection?.key === 'delete' ? '确认后，此组标记将从密码库中移除。' : '只在对应网页主动填充时使用。'}</p>
          <button type="button" className="btn btn-primary" disabled={!selection?.key} aria-disabled={submitting}
            onClick={() => { if (selection) void submit(group, selection); }}>
            确认裁决
          </button>
        </div>
      </details>;
    })}
  </section>;
}
