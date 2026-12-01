import { useEffect, useId, useState } from 'react';
import { autofillRequest, type MarkPage } from '../autofill-messages';
import { SITE_FLAG_KEYS, type SiteFlags, type SiteRuleState } from '../autofill-settings';
import { ChevronRight, ScanLine, Trash2 } from 'lucide-react';
import { markKey, type LoginMark } from '../login-marks';
import type { ItemSummary } from '../vault-messages';
import { Ico, SelectField, SwitchRow } from './components';
import { useDialogs } from './dialogs';
import { useOps } from './Main';

const labels: Record<keyof SiteFlags, string> = {
  inlineDisabled: '显示填充图标',
  saveDisabled: '提示保存新密码',
  passkeyDisabled: '允许接管通行密钥',
};
type SiteMark = { origin: string; marks: LoginMark[] };
const markLabels = { username: '用户名', password: '密码', otp: '两步验证码' } as const;

export default function SiteSettings({ items }: { items?: ItemSummary[] }) {
  const { busy, work, fail, notify } = useOps();
  const dialogs = useDialogs();
  const heading = useId();
  const helper = useId();
  const [site, setSite] = useState<{ origin: string; host: string; page: MarkPage; rules?: SiteRuleState }>();
  const [match, setMatch] = useState<{ page: MarkPage; found: boolean }>();
  const [scope, setScope] = useState<{ origin: string; rule: string }>();
  const [siteMark, setSiteMark] = useState<{ page: MarkPage; marks: LoginMark[] }>();
  const [selectedMarkId, setSelectedMarkId] = useState<string>();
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
    const onUpdated = (id: number, change: { url?: string }) => {
      if (id === tabId && change.url != null) refresh();
    };
    const onChanged = (changes: Record<string, unknown>, area: string) => {
      if (area === 'local' && observedPage && Object.hasOwn(changes, 'loginMarksSealed')) refreshMarks(observedPage);
    };
    browser.tabs.onActivated.addListener(refresh);
    browser.tabs.onUpdated.addListener(onUpdated);
    browser.storage.onChanged.addListener(onChanged);
    refresh();
    return () => {
      generation++;
      observedPage = undefined;
      browser.tabs.onActivated.removeListener(refresh);
      browser.tabs.onUpdated.removeListener(onUpdated);
      browser.storage.onChanged.removeListener(onChanged);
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
  if (!site) return null;
  const noMatch = match?.page === site.page && !match.found;
  const rules = site.rules;
  const wildcard = scope?.origin === site.origin && rules
    ? rules.wildcardRules.find(entry => entry.rule === scope.rule)
    : undefined;
  const rule = wildcard?.rule ?? site.origin;
  const flags = wildcard?.flags ?? rules?.exact;
  const marks = siteMark?.page === site.page ? siteMark.marks : [];
  const mark = marks.find(mark => mark.id === selectedMarkId) ?? marks[0];
  const inherited = rules ? SITE_FLAG_KEYS.filter(key => rules.effective[key] && !rules.exact[key]) : [];
  const update = (key: keyof SiteFlags, enabled: boolean) => void work(async () => {
    await autofillRequest({ type: 'site', origin: rule, flags: { [key]: !enabled } });
    const rules = await autofillRequest<SiteRuleState>({ type: 'site-rules', origin: site.origin });
    setSite(current => current?.page === site.page ? { ...current, rules } : current);
  });
  const startMarking = (key?: string) => void work(async () => {
    await autofillRequest({ type: 'mark-start', key, page: site.page });
    notify('已在当前网页打开标记。');
  });
  const toggleMark = (enabled: boolean) => void work(async () => {
    if (mark) await autofillRequest<SiteMark>({ type: 'mark-enable', page: site.page, key: markKey(mark), enabled });
  });
  const deleteMark = async () => {
    if (!mark || !await dialogs.confirm({ title: '删除这条登录框标记？', body: '已保存的账号和密码不会删除。', confirmLabel: '删除标记', danger: true })) return;
    await work(async () => { await autofillRequest<SiteMark>({ type: 'mark-delete', page: site.page, key: markKey(mark) }); });
  };
  return <section className="card current-site" aria-labelledby={heading}>
    <div className="current-site-head">
      <div>
        <h2 id={heading}>当前网站</h2>
        <p className="hint">{site.host}</p>
      </div>
      <button type="button" className={noMatch ? 'btn btn-primary' : 'btn'} disabled={busy}
        aria-describedby={noMatch ? helper : undefined} onClick={() => startMarking()}><Ico of={ScanLine} />标记登录框</button>
    </div>
    {noMatch && <p className="hint" id={helper}>识别不到登录框？在网页上点选输入框。</p>}
    {(rules || mark) && <details className="fold site-options">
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
          {marks.map((entry, index) => <option key={entry.id} value={entry.id}>{`标记 ${index + 1} · ${(Object.keys(entry.fields) as (keyof typeof markLabels)[]).map(role => markLabels[role]).join('、')}${entry.form.id || entry.form.name ? ` (${entry.form.id || entry.form.name})` : ''}`}</option>)}
        </SelectField>}
        {mark && <>
          <button type="button" className="btn" disabled={busy} onClick={() => startMarking(markKey(mark))}><Ico of={ScanLine} />重新标记登录框</button>
          <SwitchRow label="应用这条标记" checked={mark.enabled} disabled={busy} onChange={toggleMark}
            hint={'仅本机 · ' + (Object.keys(mark.fields) as (keyof typeof markLabels)[]).map(role => markLabels[role]).join('、')} />
          <button type="button" className="btn" disabled={busy} onClick={() => void deleteMark()}><Ico of={Trash2} />删除标记</button>
        </>}
      </div>
    </details>}
  </section>;
}
