import { useCallback, useEffect, useId, useLayoutEffect, useRef, useState } from 'react';
import { autofillRequest, type FillDiagnosis, type MarkPage } from '../autofill-messages';
import { SITE_FLAG_KEYS, type SiteFlags, type SiteRuleState } from '../autofill-settings';
import { ChevronRight, ScanLine, Trash2 } from 'lucide-react';
import { markKey, type LoginMark } from '../login-marks';
import type { ItemSummary } from '../vault-messages';
import { Ico, SelectField, SwitchRow } from './components';
import { useDialogs } from './dialogs';
import { LoginMarkDetails } from './LoginMarkDetails';
import { useOps } from './Main';

const labels: Record<keyof SiteFlags, string> = {
  inlineDisabled: '显示填充图标',
  saveDisabled: '提示保存新密码',
  passkeyDisabled: '允许接管通行密钥',
};
type SiteMark = { origin: string; marks: LoginMark[] };
const markLabels = { username: '用户名', password: '密码', otp: '两步验证码' } as const;
type Diagnosis = FillDiagnosis | { state: 'checking' };
const diagnosisText: Record<Exclude<Diagnosis['state'], 'disabled'>, string> = {
  checking: '正在检查当前网页…',
  locked: '密码库已锁定。解锁后再检查。',
  stale: '网页已变化。请重新检查。',
  'mark-conflict': '存在待裁决的登录框标记。此表单已暂停填充。',
  unavailable: '暂时无法检查这个网页。刷新网页后重试。',
  embedded: '检测到内嵌页面，未检查其中的登录框。请核对来源，再在内嵌页面里选择凭证。',
  'no-match': '当前网页没有匹配的登录凭证。可从上方新建，或核对同一登录服务的关联域名。',
  'username-only': '只识别到账号框。如果还有密码步骤，进入后可以再次选择凭证。',
  'no-form': '未识别到可用的登录框。若登录框已显示，可以手动标记。',
  undetermined: '识别到了密码框，但未确认问题原因。回到网页重新点选；仍失败时可手动标记。',
};

export default function SiteSettings({ items, onOpenDomains, onOpenMarkConflict, diagnosisReturn }: {
  items?: ItemSummary[]; onOpenDomains(): void;
  onOpenMarkConflict(target: string, trigger: HTMLButtonElement): void; diagnosisReturn: number;
}) {
  const { busy, work, fail, notify } = useOps();
  const dialogs = useDialogs();
  const heading = useId();
  const helper = useId();
  const [site, setSite] = useState<{ origin: string; host: string; page: MarkPage; rules?: SiteRuleState }>();
  const [match, setMatch] = useState<{ page: MarkPage; found: boolean }>();
  const [scope, setScope] = useState<{ origin: string; rule: string }>();
  const [siteMark, setSiteMark] = useState<{ page: MarkPage; marks: LoginMark[] }>();
  const [selectedMarkId, setSelectedMarkId] = useState<string>();
  const [checked, setChecked] = useState<{ page: MarkPage; result: Diagnosis }>();
  const checking = useRef(0);
  const returned = useRef(diagnosisReturn);
  const checkButton = useRef<HTMLButtonElement>(null);
  const conflictButton = useRef<HTMLButtonElement>(null);
  const reviewingConflict = useRef<{ page: MarkPage; id: string } | undefined>(undefined);
  const diagnostics = useRef<HTMLDetailsElement>(null);
  const options = useRef<HTMLDetailsElement>(null);
  useEffect(() => {
    let generation = 0;
    let tabId: number | undefined;
    let observedPage: MarkPage | undefined;
    let markRevision = 0;
    const refreshMarks = (page: MarkPage) => {
      const revision = ++markRevision;
      void autofillRequest<SiteMark>({ type: 'mark-manage', page }).then(({ marks }) => {
        if (observedPage === page && revision === markRevision) setSiteMark({ page, marks });
      }).catch(() => undefined);
    };
    const load = async () => {
      checking.current++;
      const request = ++generation;
      const [tab] = await browser.tabs.query({ active: true, currentWindow: true });
      if (request !== generation) return;
      tabId = tab?.id;
      observedPage = undefined;
      setSite(undefined);
      setSiteMark(undefined);
      if (tab?.id == null || !tab.url || !/^https?:\/\//.test(tab.url)) return;
      let url: URL;
      try { url = new URL(tab.url); } catch { return; }
      if (url.username || url.password) return;
      const page = { tabId: tab.id, windowId: tab.windowId, url: url.href };
      observedPage = page;
      setSite({ origin: url.origin, host: url.host, page });
      void autofillRequest<SiteRuleState>({ type: 'site-rules', origin: url.origin }).then(rules => {
        if (request === generation) setSite(current => current?.page === page ? { ...current, rules } : current);
      }).catch(error => { if (request === generation) fail(error); });
      refreshMarks(page);
    };
    const refresh = () => void load().catch(() => undefined);
    const onUpdated = (id: number, change: { url?: string; status?: string }) => {
      if (id !== tabId) return;
      if (change.status === 'loading') {
        checking.current++;
        setChecked(current => current && { page: current.page, result: { state: 'stale' } });
      }
      if (change.url != null) refresh();
    };
    const onChanged = (changes: Record<string, unknown>, area: string) => {
      if (area === 'local' && observedPage && Object.hasOwn(changes, 'loginMarksSealed')) refreshMarks(observedPage);
    };
    const marksChanged = (message?: { target?: string; type?: string }) => {
      if (message?.target !== 'vault-event' || message.type !== 'login-marks-changed' || !observedPage) return;
      refreshMarks(observedPage);
      checking.current++;
      setChecked(current => current && { page: current.page, result: { state: 'stale' } });
    };
    browser.tabs.onActivated.addListener(refresh);
    browser.tabs.onUpdated.addListener(onUpdated);
    browser.storage.onChanged.addListener(onChanged);
    browser.runtime.onMessage.addListener(marksChanged);
    refresh();
    return () => {
      checking.current++;
      generation++;
      observedPage = undefined;
      browser.tabs.onActivated.removeListener(refresh);
      browser.tabs.onUpdated.removeListener(onUpdated);
      browser.storage.onChanged.removeListener(onChanged);
      browser.runtime.onMessage.removeListener(marksChanged);
    };
  }, [fail]);
  const page = site?.page;
  useEffect(() => {
    if (!page || !items) return;
    let cancelled = false;
    setMatch(undefined);
    // Let the current-site entry and first list paint before checking the unlocked vault.
    const check = () => {
      void autofillRequest<boolean>({ type: 'mark-match', page }).then(found => {
        if (!cancelled) setMatch({ page, found });
      }).catch(() => undefined);
    };
    let idle: number | undefined;
    const frame = requestAnimationFrame(() => { idle = requestIdleCallback(check, { timeout: 500 }); });
    return () => {
      cancelled = true;
      cancelAnimationFrame(frame);
      if (idle !== undefined) cancelIdleCallback(idle);
    };
  }, [page, items]);
  const diagnosis = page && checked?.page === page ? checked.result : checked ? { state: 'stale' } as const : undefined;
  const origin = site?.origin;
  const check = useCallback((force = false, preserve = false) => {
    if (!page || !origin || busy || !force && diagnosis?.state === 'checking') return;
    const revision = ++checking.current;
    if (!preserve) setChecked({ page, result: { state: 'checking' } });
    const { tabId, windowId } = page;
    void autofillRequest<FillDiagnosis>({ type: 'diagnose', page: { tabId, windowId, origin } })
      .catch((): FillDiagnosis => ({ state: 'unavailable' })).then(result => {
        if (checking.current === revision) setChecked({ page, result });
      });
  }, [page, origin, busy, diagnosis?.state]);
  useLayoutEffect(() => {
    if (returned.current === diagnosisReturn) return;
    returned.current = diagnosisReturn;
    if (!diagnostics.current) return;
    const reviewed = reviewingConflict.current;
    const exact = reviewed?.page === page && diagnosis?.state === 'mark-conflict' && diagnosis.conflict === reviewed?.id;
    diagnostics.current.open = true;
    (exact ? conflictButton.current : checkButton.current)?.focus();
    check(true, exact);
  }, [diagnosisReturn, check, page, diagnosis]);
  useLayoutEffect(() => {
    if (diagnosis?.state === 'mark-conflict' || !reviewingConflict.current) return;
    if (document.activeElement === document.body && diagnostics.current?.open) checkButton.current?.focus();
  }, [diagnosis]);
  if (!site) return null;
  const noMatch = match?.page === site.page && !match.found;
  const rules = site.rules;
  const wildcard = scope?.origin === site.origin && rules
    ? rules.wildcardRules.find(entry => entry.rule === scope.rule)
    : undefined;
  const rule = wildcard?.rule ?? site.origin;
  const flags = wildcard?.flags ?? rules?.exact;
  const highlightMarking = noMatch && diagnosis?.state !== 'no-match';
  const marks = siteMark?.page === site.page ? siteMark.marks : [];
  const mark = marks.find(mark => mark.id === selectedMarkId) ?? marks[0];
  const inherited = rules ? SITE_FLAG_KEYS.filter(key => rules.effective[key] && !rules.exact[key]) : [];
  const update = (key: keyof SiteFlags, enabled: boolean, target = rule) => void work(async () => {
    await autofillRequest({ type: 'site', origin: target, flags: { [key]: !enabled } });
    const rules = await autofillRequest<SiteRuleState>({ type: 'site-rules', origin: site.origin });
    setSite(current => current?.page === site.page ? { ...current, rules } : current);
    if (key === 'inlineDisabled') {
      checking.current++;
      setChecked(undefined);
    }
  });
  const viewRules = () => {
    if (!options.current) return;
    if (diagnosis?.state === 'disabled' && diagnosis.inherited) {
      const restriction = rules?.wildcardRules.slice(0, -1).find(entry => entry.flags.inlineDisabled);
      if (restriction) setScope({ origin: site.origin, rule: restriction.rule });
    } else setScope(undefined);
    options.current.open = true;
    options.current.querySelector('summary')?.focus();
  };
  const startMarking = (key?: string) => void work(async () => {
    await autofillRequest({ type: 'mark-start', key, page: site.page });
    notify('已在当前网页打开标记。');
  });
  const toggleMark = (enabled: boolean) => void work(async () => {
    if (!mark) return;
    const result = await autofillRequest<SiteMark>({ type: 'mark-enable', page: site.page, key: markKey(mark), enabled });
    if (mark.pending && enabled) options.current?.querySelector('summary')?.focus();
    setSiteMark(current => current?.page === site.page ? { page: site.page, marks: result.marks } : current);
    if (mark.pending && enabled) notify('登录框标记已在本机采用。');
  });
  const deleteMark = async () => {
    if (!mark || !await dialogs.confirm({ title: '删除这条登录框标记？', body: '已保存的账号和密码不会删除。', confirmLabel: '删除标记', danger: true })) return;
    await work(async () => {
      const result = await autofillRequest<SiteMark>({ type: 'mark-delete', page: site.page, key: markKey(mark) });
      setSiteMark(current => current?.page === site.page ? { page: site.page, marks: result.marks } : current);
    });
  };
  return <section className="card current-site" aria-labelledby={heading}>
    <div className="current-site-head">
      <div>
        <h2 id={heading}>当前网站</h2>
        <p className="hint">{site.host}</p>
      </div>
      <button type="button" className={highlightMarking ? 'btn btn-primary' : 'btn'} disabled={busy}
        aria-describedby={highlightMarking ? helper : undefined} onClick={() => startMarking()}><Ico of={ScanLine} />标记登录框</button>
    </div>
    {highlightMarking && <p className="hint" id={helper}>识别不到登录框？在网页上点选输入框。</p>}
    <details className="fold site-options" ref={diagnostics} onToggle={event => {
      if (event.currentTarget.open) check();
    }}>
      <summary>填充诊断<Ico of={ChevronRight} /></summary>
      <div className="fold-body">
        <button type="button" className="btn" ref={checkButton} aria-disabled={busy || diagnosis?.state === 'checking'} onClick={() => check()}>检查当前网页</button>
        <div className="hint" role="status">{diagnosis && (diagnosis.state === 'disabled'
          ? diagnosis.inherited ? '子域规则关闭了此网页的填充图标。' : '此网站已关闭填充图标。'
          : diagnosisText[diagnosis.state])}</div>
        {diagnosis?.state === 'mark-conflict' && <button type="button" className="btn" ref={conflictButton} disabled={busy}
          onClick={event => {
            reviewingConflict.current = { page: site.page, id: diagnosis.conflict };
            onOpenMarkConflict(diagnosis.conflict, event.currentTarget);
          }}>前往裁决</button>}
        {diagnosis?.state === 'disabled' && (diagnosis.inherited
          ? <button type="button" className="btn" disabled={busy || !rules} onClick={viewRules}>查看网站规则</button>
          : <button type="button" className="btn" disabled={busy} onClick={() => {
            checkButton.current?.focus();
            update('inlineDisabled', true, site.origin);
          }}>开启填充图标</button>)}
        {diagnosis?.state === 'no-match' && <button type="button" className="btn" disabled={busy} onClick={onOpenDomains}>查看关联域名</button>}
        {(diagnosis?.state === 'no-form' || diagnosis?.state === 'undetermined') &&
          <button type="button" className="btn" disabled={busy} onClick={() => startMarking()}><Ico of={ScanLine} />去标记登录框</button>}
      </div>
    </details>
    {(rules || mark) && <details className="fold site-options" ref={options}>
      <summary>网站设置<Ico of={ChevronRight} /></summary>
      <div className="fold-body">
        {rules && rules.wildcardRules.length > 0 && <SelectField label="设置范围" value={rule} disabled={busy}
          onChange={selected => setScope({ origin: site.origin, rule: selected })}
          hint="子域规则沿用当前协议与端口，只作用于点号后所示域名的子域，不包含域名本身。">
          <option value={site.origin}>仅 {site.host}</option>
          {rules.wildcardRules.map(({ rule }) => <option key={rule} value={rule}>{rule.split('://')[1]}</option>)}
        </SelectField>}
        {inherited.length > 0 && <p className="hint" role="status">当前网页受子域规则限制。已关闭「{inherited.map(key => labels[key]).join('」、「')}」。</p>}
        {flags && SITE_FLAG_KEYS.map(key => <SwitchRow key={key} label={labels[key]} checked={!flags[key]} disabled={busy}
          hint={key === 'passkeyDisabled' && flags[key] ? '由浏览器或系统处理通行密钥。' : undefined}
          onChange={value => update(key, value)} />)}
        {marks.length > 1 && <SelectField label="当前页的登录框标记" value={mark?.id ?? ''} onChange={setSelectedMarkId} disabled={busy}>
          {marks.map((entry, index) => <option key={entry.id} value={entry.id}>{`标记 ${index + 1} · ${(Object.keys(entry.fields) as (keyof typeof markLabels)[]).map(role => markLabels[role]).join('、')}${entry.form.id || entry.form.name ? ` (${entry.form.id || entry.form.name})` : ''}${entry.pending ? ' · 待采用' : ''}`}</option>)}
        </SelectField>}
        {mark && <>
          {mark.pending ? <details className="fold mark-pending" key={markKey(mark)}>
            <summary><span>登录框标记待采用 · 查看并采用</span><Ico of={ChevronRight} /></summary>
            <div className="fold-body">
              <LoginMarkDetails mark={mark} />
              <p className="hint">采用后，只在这台设备上主动填充时使用。</p>
              <button type="button" className="btn btn-primary" disabled={busy} onClick={() => toggleMark(true)}>在本机采用</button>
            </div>
          </details> : <SwitchRow label="应用这条标记" checked={mark.enabled} disabled={busy} onChange={toggleMark}
            hint={'仅本机 · ' + (Object.keys(mark.fields) as (keyof typeof markLabels)[]).map(role => markLabels[role]).join('、')} />}
          <button type="button" className="btn" disabled={busy} onClick={() => startMarking(markKey(mark))}><Ico of={ScanLine} />重新标记登录框</button>
          <button type="button" className="btn" disabled={busy} onClick={() => void deleteMark()}><Ico of={Trash2} />删除标记</button>
        </>}
      </div>
    </details>}
  </section>;
}
