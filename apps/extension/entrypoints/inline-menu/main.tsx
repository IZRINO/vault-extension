import { useEffect, useLayoutEffect, useRef, useState } from 'react';
import { createRoot } from 'react-dom/client';
import { autofillRequest, INLINE_FILL_PORT, type FillCandidate, type InlineAction, type MenuKey, type MenuState } from '../../src/autofill-messages';
import { clearItemProof, type ItemProof } from '../../src/vault-messages';
import { readPrf } from '../../src/webauthn';
import '../../src/ui/styles/index.css';
import './style.css';

type RequestInline = (action: InlineAction) => Promise<MenuState | null>;
const defaultMethod = (state: MenuState) => state.pinEnabled ? 'pin' : 'master';

function Menu() {
  const [token, setToken] = useState('');
  const [state, setState] = useState<MenuState>();
  const [selected, setSelected] = useState<FillCandidate>();
  const [checking, setChecking] = useState(false);
  const [method, setMethod] = useState<'master' | 'pin'>('master');
  const [secret, setSecret] = useState('');
  const [working, setWorking] = useState(false);
  const [error, setError] = useState('');
  const [active, setActive] = useState(0);
  const secretInput = useRef<HTMLInputElement>(null);
  const primary = useRef<HTMLButtonElement>(null);
  const choices = useRef<HTMLDivElement>(null);
  const requestInline = useRef<RequestInline | undefined>(undefined);
  const onPageKey = useRef<(key: MenuKey) => void>(undefined);
  const pendingAction = useRef(false);

  useEffect(() => {
    let port: ReturnType<typeof browser.runtime.connect> | undefined;
    let request = 0, disposed = false;
    const pending = new Map<number, { resolve: (value: MenuState | null) => void; reject: (reason: Error) => void }>();
    const receive = (event: MessageEvent) => {
      if (event.source !== parent || event.data?.target !== 'vault-menu' ||
        typeof event.data.token !== 'string' || !/^[a-f0-9-]{72}$/.test(event.data.token)) return;
      window.removeEventListener('message', receive);
      const menuToken = event.data.token as string;
      setToken(menuToken);
      const connected = port = browser.runtime.connect({ name: `${INLINE_FILL_PORT}:${menuToken}` });
      requestInline.current = action => new Promise((resolve, reject) => {
        const id = ++request;
        pending.set(id, { resolve, reject });
        try { connected.postMessage({ ...action, request: id }); }
        catch { pending.delete(id); reject(new Error('填充窗口已失效，请重新选择。')); }
      });
      connected.onMessage.addListener(message => {
        if (disposed) return;
        if (message?.type === 'connected') {
          void autofillRequest<MenuState>({ type: 'menu', token: menuToken }).then(value => {
            if (!disposed) { setState(value); setMethod(defaultMethod(value)); }
          }).catch(reason => { if (!disposed) setError(reason.message); });
        } else if (message?.type === 'key') onPageKey.current?.(message.key);
        else {
          const operation = pending.get(message?.request);
          if (!operation) return;
          pending.delete(message.request);
          if (message.ok) operation.resolve(message.value);
          else operation.reject(new Error(message.error));
        }
      });
      connected.onDisconnect.addListener(() => {
        requestInline.current = undefined;
        const reason = new Error('填充窗口已失效，请关闭后重新选择。');
        for (const operation of pending.values()) operation.reject(reason);
        pending.clear();
        if (!disposed) setError(reason.message);
      });
    };
    window.addEventListener('message', receive);
    if (parent !== window) parent.postMessage({ target: 'vault-menu-ready' }, '*');
    return () => {
      disposed = true;
      window.removeEventListener('message', receive);
      port?.disconnect();
    };
  }, []);

  const capture = state?.capture;
  const hasRisk = state?.crossOrigin || state?.insecure;
  const credentials = checking || !!capture?.requireReprompt;
  const hasChoices = !!state && !capture && !checking && !state.remoteKeyUpdate;
  const canNavigate = hasChoices && (state.candidates.length > 0 || !!state.locked);
  const close = () => { if (token) void autofillRequest({ type: 'close', token }).catch(() => undefined); };
  const setMode = (next: 'master' | 'pin') => { setMethod(next); setSecret(''); setError(''); };
  useLayoutEffect(() => {
    if (credentials) secretInput.current?.focus();
    else if (capture && !capture.ambiguous) primary.current?.focus();
  }, [credentials, capture, method]);
  useLayoutEffect(() => {
    if (token && state) void autofillRequest({ type: 'menu-ready', token, keyboard: canNavigate && !hasRisk,
      expanded: credentials || !!hasRisk }).catch(() => undefined);
  }, [token, state, canNavigate, credentials, hasRisk]);

  const run = async (action: () => Promise<unknown>) => {
    if (pendingAction.current) return;
    pendingAction.current = true;
    setWorking(true); setError('');
    try { await action(); }
    catch (reason) {
      setError(reason instanceof Error ? reason.message : '操作失败，请重试。');
      // PIN is removed after repeated failures. Read the current allowed methods.
      if (method === 'pin') {
        const latest = await autofillRequest<MenuState>({ type: 'menu', token }).catch(() => undefined);
        if (latest && !latest.pinEnabled) {
          setState(latest);
          setMethod('master');
        }
      }
    } finally { pendingAction.current = false; setWorking(false); setSecret(''); }
  };

  const finish = (candidate: FillCandidate | undefined, proof?: ItemProof) => autofillRequest(capture
    ? { type: 'save', token, confirmCrossOrigin: true, proof }
    : { type: 'fill', token, id: candidate!.id, confirmCrossOrigin: true, proof });
  const submitProof = (proof: ItemProof) => run(async () => {
    try { await authenticate(proof); }
    finally { clearItemProof(proof); }
  });
  const authenticate = async (proof: ItemProof) => {
    if (state?.locked) {
      if (!requestInline.current) throw new Error('填充窗口已失效，请重新选择。');
      const next = await requestInline.current({ type: 'unlock', proof });
      // A completed fill closes the document. A high-sensitivity item needs a second proof.
      if (next) {
        setState(next); setMethod(defaultMethod(next)); setActive(0);
        const protectedItem = selected ? next.candidates.find(item => item.id === selected.id) : undefined;
        setSelected(protectedItem);
        setChecking(!!protectedItem);
        if (protectedItem) queueMicrotask(() => secretInput.current?.focus());
      }
    } else await finish(selected, proof);
  };
  const choose = (candidate?: FillCandidate) => {
    if (!state || pendingAction.current || checking) return;
    if (state.locked) void run(async () => {
      if (!requestInline.current) throw new Error('填充窗口已失效，请重新选择。');
      await requestInline.current({ type: 'select', id: candidate?.id, confirmCrossOrigin: true });
      setSelected(candidate); setMethod(defaultMethod(state)); setChecking(true);
    });
    else if (candidate?.requireReprompt) {
      setSelected(candidate); setMethod(defaultMethod(state)); setChecking(true); setError('');
    } else if (candidate) void run(() => finish(candidate));
  };
  const navigate = (key: MenuKey, moveFocus: boolean) => {
    if (!canNavigate || pendingAction.current) return;
    if (key === 'Enter') { choose(state.candidates[active]); return; }
    const count = state.candidates.length;
    if (count < 1) return;
    const next = (active + (key === 'ArrowDown' ? 1 : count - 1)) % count;
    setActive(next);
    const row = choices.current?.querySelectorAll('button')[next];
    if (moveFocus) row?.focus();
    else row?.scrollIntoView({ block: 'nearest' });
  };
  onPageKey.current = key => { if (!hasRisk) navigate(key, false); };

  const heading = capture?.ambiguous ? '无法确定更新目标' : capture?.updating ? '更新网站密码' : capture ? '保存新凭证'
    : state?.remoteKeyUpdate ? '密码库需要重新验证' : checking ? state?.locked ? '解锁 Vault' : '再次验证'
      : state?.kind === 'otp' ? '选择验证码' : state?.kind === 'card' || state?.kind === 'identity' ? '选择凭证' : '选择账号';
  const vaultPage = browser.runtime.getURL('/sidepanel.html');
  return <div className="inline-shell" onKeyDown={event => {
    if (!event.isTrusted) return;
    if (event.key === 'Escape') { event.preventDefault(); close(); }
    if (!event.altKey && !event.metaKey && !event.ctrlKey && (event.key === 'ArrowUp' || event.key === 'ArrowDown') &&
        canNavigate && choices.current?.contains(event.target as Node)) {
      event.preventDefault(); navigate(event.key, true);
    }
  }}>
    <header className="inline-head">
      <h1>{heading}</h1>
      <button type="button" className="inline-close" aria-label="关闭填充菜单" onClick={event => { if (event.isTrusted) close(); }}>关闭</button>
    </header>
    <main className="inline-body">
      {state?.crossOrigin && <p className="banner banner-warn" role="alert">嵌入页来自 <strong>{state.site}</strong>，外层为 {state.topSite}。仅在信任两者时继续。</p>}
      {state?.insecure && <p className="banner banner-warn" role="alert"><strong>未加密连接。</strong> 填入的信息可能被他人看到。</p>}
      {error && <p className="banner banner-error" role="alert">{error}</p>}
      {!state && !error && <p role="status">正在查找凭证…</p>}
      {selected && checking && <p className="inline-account"><strong>{selected.title}</strong>{selected.account && <span>{selected.account}</span>}</p>}
      {capture && <p className="inline-account">{capture.account || '未填写账号'}</p>}
      {capture?.ambiguous && <p className="banner banner-warn" role="alert">有多条同账号凭证，请在密码库中选择要更新的条目。</p>}
      {state?.remoteKeyUpdate && <a className="btn btn-primary" href={vaultPage} target="_blank" rel="noreferrer">打开 Vault</a>}
      {hasChoices && <>
        {state.kind === 'otp' && state.candidates.some(candidate => candidate.otpKind === 'hotp') &&
          <p className="hint">选择计数验证码会推进一次计数。</p>}
        {!!state.candidates.length && <div className="inline-choices" ref={choices}>
          {state.candidates.map((candidate, index) => <button key={candidate.id} type="button" className="inline-choice"
            data-active={index === active} disabled={working} onFocus={() => setActive(index)}
            onClick={event => { if (event.isTrusted) choose(candidate); }}>
            <strong>{candidate.title}</strong>
            <span>{candidate.account || '未填写账号'}{candidate.requireReprompt ? ' · 需再次验证' : ''}</span>
          </button>)}
        </div>}
        {!state.candidates.length && (state.locked
          ? <button type="button" className="btn btn-primary" disabled={working} onClick={event => { if (event.isTrusted) choose(); }}>解锁查看账号</button>
          : <p className="hint">没有匹配的凭证。可在 Vault 添加此网站。</p>)}
      </>}
      {state && (checking || capture && !capture.ambiguous) && <form className="form" onSubmit={event => {
        event.preventDefault();
        if (!event.isTrusted) return;
        if (credentials) void submitProof({ method, secret });
        else void run(() => finish(undefined));
      }}>
        {credentials && <>
          {state.systemUnlock && <button type="button" className="btn" disabled={working} onClick={event => {
            if (!event.isTrusted || !state.systemUnlock) return;
            const { credentialId, salt } = state.systemUnlock;
            void run(async () => {
              let output: number[];
              try { output = await readPrf(credentialId, salt); }
              catch { throw new Error('此处无法使用系统解锁，请使用 PIN 或主密码。'); }
              try { await authenticate({ method: 'prf', output }); }
              finally { output.fill(0); }
            });
          }}>使用系统解锁</button>}
          <label className="field">{method === 'pin' ? '本机 PIN' : '主密码'}
            <input key={method} ref={secretInput} className="input" type="password" autoComplete="off" required
              inputMode={method === 'pin' ? 'numeric' : undefined} value={secret} maxLength={method === 'pin' ? 12 : 1024}
              onChange={event => setSecret(event.target.value)} />
          </label>
        </>}
        <button ref={primary} className="btn btn-primary" disabled={working}>
          {working ? '正在处理…' : capture ? capture.updating ? '确认更新密码' : '保存凭证'
            : state.locked ? selected ? '解锁并填入' : '解锁' : '验证并填充'}
        </button>
        {credentials && <div className="inline-alternatives">
          {state.pinEnabled && <button type="button" className="inline-link" disabled={working}
            onClick={() => setMode(method === 'pin' ? 'master' : 'pin')}>{method === 'pin' ? '使用主密码' : '使用 PIN'}</button>}
          {state.locked && <a className="inline-link" href={`${vaultPage}?view=recover`} target="_blank" rel="noreferrer">使用恢复码</a>}
          {checking && (state.locked || selected && state.candidates.length > 1) &&
            <button type="button" className="inline-link" disabled={working} onClick={() => { setChecking(false); setSelected(undefined); setSecret(''); setError(''); }}>返回账号列表</button>}
        </div>}
      </form>}
      {hasRisk && !state?.remoteKeyUpdate && !working && !checking && !capture && state?.candidates.length === 0 && !state.locked &&
        <a className="inline-link" href={vaultPage} target="_blank" rel="noreferrer">打开 Vault</a>}
    </main>
  </div>;
}
createRoot(document.getElementById('root')!).render(<Menu />);
