import { useEffect, useLayoutEffect, useRef, useState } from 'react';
import { ChevronRight, CircleCheck, Download, Fingerprint, Hash, KeyRound, LifeBuoy, Undo2 } from 'lucide-react';
import { autofillRequest, LOCKED_FILL_PORT, type LockedFillPrompt } from '../autofill-messages';
import { request, type VaultStatus } from '../vault-messages';
import { readPrf } from '../webauthn';
import { AreaField, ErrorBanner, Ico, SecretField } from './components';
import { download, errorText } from './lib';
import { ShellActions } from './shell';
import WebDav from './WebDav';

export interface EmergencyKit { recoveryCode: string; vaultId: string }
interface Strength { score: number; warnings: string[] }
type UnlockMode = 'master' | 'pin' | 'recovery';
type SetupPath = 'create' | 'connect' | 'restore';
const strengthNames = ['很弱', '较弱', '一般', '较强', '很强'];

function StrengthMeter({ strength }: { strength: Strength }) {
  const score = Math.max(0, Math.min(4, strength.score));
  return <div className="strength" data-score={score}>
    <div className="strength-bar" aria-hidden="true"><i /><i /><i /><i /></div>
    <p>强度：<b>{strengthNames[score]}</b>{strength.warnings.length > 0 && '。' + strength.warnings.join('；')}</p>
  </div>;
}

export default function Welcome({ status, refresh, onRecoveryEntry, onCreated }: {
  status: VaultStatus; refresh(): Promise<void>; onRecoveryEntry?(): void; onCreated(kit: EmergencyKit, restoreBackup?: boolean): void;
}) {
  const [modeOverride, setModeOverride] = useState<UnlockMode | undefined>(() =>
    onRecoveryEntry && status.configured && !status.unlocked && !status.remoteKeyUpdate ? 'recovery' : undefined);
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [recovery, setRecovery] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [calibrate, setCalibrate] = useState(true);
  const [strength, setStrength] = useState<Strength>();
  const [setupPath, setSetupPath] = useState<SetupPath>();
  const setupTitle = useRef<HTMLHeadingElement>(null);
  const systemRequest = useRef<AbortController | null>(null);
  const [pendingFill, setPendingFill] = useState<(LockedFillPrompt & { windowId: number }) | null>(null);
  const creating = !status.configured;
  const canUsePin = status.configured && status.pinEnabled && !status.remoteKeyUpdate;
  const mode = creating || status.remoteKeyUpdate ? 'master'
    : modeOverride === 'pin' && !canUsePin ? 'master'
      : modeOverride ?? (canUsePin ? 'pin' : 'master');
  const choosing = (creating && (setupPath === 'create' || setupPath === 'restore')) || mode === 'recovery';
  const recovering = mode === 'recovery';
  const canContinue = !creating && !status.unlocked && !status.remoteKeyUpdate && !recovering;
  const continuation = canContinue && pendingFill && pendingFill.expires > Date.now() ? pendingFill.token : undefined;
  const continuationWindow = pendingFill?.windowId;

  useEffect(() => {
    if (!canContinue) return;
    let generation = 0;
    const refreshPrompt = () => {
      const current = ++generation;
      void browser.windows.getCurrent().then(async ({ id }) => {
        if (id == null) return null;
        const prompt = await autofillRequest<LockedFillPrompt | null>({ type: 'locked-current', windowId: id });
        return prompt ? { ...prompt, windowId: id } : null;
      }).then(value => { if (current === generation) setPendingFill(value); })
        .catch(() => { if (current === generation) setPendingFill(null); });
    };
    const onMessage = (message: { target?: string; type?: string }) => {
      if (message?.target === 'vault-event' && message.type === 'locked-fill-changed') refreshPrompt();
    };
    browser.runtime.onMessage.addListener(onMessage);
    refreshPrompt();
    return () => { generation++; browser.runtime.onMessage.removeListener(onMessage); };
  }, [canContinue]);
  useEffect(() => {
    if (!continuation) return;
    const port = browser.runtime.connect({ name: `${LOCKED_FILL_PORT}:${continuationWindow}:${continuation}` });
    return () => port.disconnect();
  }, [continuation, continuationWindow]);

  const resume = continuation && continuationWindow != null ? { token: continuation, windowId: continuationWindow } : undefined;

  function cancelContinuation() {
    if (!continuation) return;
    setPendingFill(null);
    void autofillRequest({ type: 'locked-cancel', token: continuation, windowId: continuationWindow }).catch(() => undefined);
  }

  useLayoutEffect(() => setupTitle.current?.focus(), [setupPath]);
  useLayoutEffect(() => onRecoveryEntry?.(), [onRecoveryEntry]);
  useLayoutEffect(() => {
    setPassword(''); setConfirmPassword(''); setRecovery('');
  }, [mode, status.remoteKeyUpdate]);
  useEffect(() => () => systemRequest.current?.abort(), [status.remoteKeyUpdate]);
  useEffect(() => {
    if (!choosing) return;
    let live = true;
    const timer = setTimeout(() => void request<Strength>({ type: 'strength', password, hints: [] })
      .then(value => { if (live) setStrength(value); }).catch(() => undefined), 200);
    return () => { live = false; clearTimeout(timer); };
  }, [password, choosing]);

  async function submit() {
    setBusy(true); setError('');
    try {
      if (creating) {
        if (password !== confirmPassword) throw new Error('两次主密码输入不一致。');
        const output = await request<EmergencyKit>({ type: 'create', masterPassword: password, calibrate });
        setPassword(''); setConfirmPassword('');
        onCreated(output, setupPath === 'restore');
      } else {
        if (status.remoteKeyUpdate) {
          await request({ type: 'webdav-update-key', password });
        } else if (mode === 'recovery') {
          if (password !== confirmPassword) throw new Error('两次新主密码输入不一致。');
          await request({ type: 'recover', recoveryCode: recovery, newPassword: password });
        } else await request(mode === 'pin' ? { type: 'unlock-pin', pin: password, continuation: resume } : { type: 'unlock', password, continuation: resume });
        setPassword(''); setConfirmPassword(''); setRecovery('');
        await refresh();
      }
    } catch (e) {
      setError(errorText(e));
      if (mode === 'pin') { setPassword(''); await refresh().catch(() => undefined); }
    } finally { setBusy(false); }
  }
  function unlockWithSystem() {
    const prf = status.prf;
    if (!prf || status.remoteKeyUpdate || busy || systemRequest.current) return;
    const attempt = new AbortController();
    systemRequest.current = attempt;
    setBusy(true); setError('');
    void readPrf(prf.credentialId, prf.salt, attempt.signal).then(async output => {
      try {
        if (!attempt.signal.aborted) {
          await request({ type: 'unlock-prf', output, continuation: resume });
          await refresh();
        }
      } finally { output.fill(0); }
    }).catch(e => {
      if (!attempt.signal.aborted) setError(errorText(e));
    }).finally(() => {
      if (systemRequest.current === attempt) {
        systemRequest.current = null;
        setBusy(false);
      }
    });
  }
  function switchMode(next?: UnlockMode) {
    if (next === 'recovery') cancelContinuation();
    setModeOverride(next); setPassword(''); setConfirmPassword(''); setRecovery(''); setError('');
  }

  function goToSetup(next?: SetupPath) {
    setSetupPath(next); setPassword(''); setConfirmPassword(''); setError('');
  }

  if (creating && (!setupPath || setupPath === 'connect')) return <div className="door">
    <div className="band-top"><span className="wordmark">Vault</span><ShellActions onError={e => setError(errorText(e))} /></div>
    <div className="door-head">
      <h1 ref={setupTitle} tabIndex={-1}>{setupPath === 'connect' ? '连接已有网盘' : '开始使用 Vault'}</h1>
      {setupPath === 'connect' && <p>测试已有密码库所在的网盘目录。</p>}
    </div>
    <div className="door-panel">
      {error && <ErrorBanner text={error} />}
      {setupPath === 'connect' ? <WebDav onboarding refresh={refresh} onCreated={onCreated} onBack={() => goToSetup()} />
        : <>
          <div className="setup-paths">
            <button type="button" className="btn btn-primary btn-l" onClick={() => goToSetup('create')}>创建本地密码库</button>
            <button type="button" className="btn btn-l" onClick={() => goToSetup('connect')}>连接已有网盘</button>
          </div>
          <button type="button" className="btn btn-wide" onClick={() => goToSetup('restore')}>从本地备份恢复</button>
        </>}
    </div>
  </div>;

  const restoring = creating && setupPath === 'restore';
  const heading = creating ? (restoring ? '先设置新的主密码' : '先设一个主密码')
    : status.remoteKeyUpdate ? '验证新的主密码' : mode === 'recovery' ? '用恢复码重设主密码' : '解锁密码库';
  const lede = creating ? (restoring ? '恢复到新的本地密码库。备份文件密码不会成为这个库的主密码。'
    : '以后只用记住这一个密码，其余的账号和密码都交给 Vault 保管。')
    : status.remoteKeyUpdate ? '另一台设备已更新主密码。验证新密码后，需重新设置本机 PIN 和系统解锁。'
      : mode === 'recovery' ? '输入应急恢复包里的恢复码，再设一个新的主密码。'
        : undefined;

  return <div className="door">
    <div className="band-top">
      <span className="wordmark">Vault</span>
      {!creating && <span className="lamp" data-state="locked">已锁定</span>}
      <ShellActions onError={e => setError(errorText(e))} />
    </div>
    <div className="door-head">
      {creating && <SetupSteps restoreBackup={restoring} />}
      <h1>{heading}</h1>
      {lede && <p>{lede}</p>}
    </div>
    <div className="door-panel">
      {continuation && <div className="banner">
        <span className="grow" role="status">解锁后继续在原网页填充。</span>
        <button type="button" className="btn btn-s" onClick={cancelContinuation}>取消续填</button>
      </div>}
      <form onSubmit={event => { event.preventDefault(); void submit(); }}>
        {mode === 'recovery' && <AreaField label="应急恢复码" rows={3} mono required autoFocus autoComplete="off" spellCheck={false} value={recovery} onChange={setRecovery}
          hint="在 Vault-Emergency-Kit.txt 文件里，13 组字母和数字。" />}
        {mode === 'pin'
          ? <SecretField key="pin" label="本机 PIN" autoFocus required inputMode="numeric" autoComplete="off" value={password} onChange={setPassword} />
          : <SecretField key={status.remoteKeyUpdate ? 'new-remote-master' : mode} label={mode === 'recovery' ? '新主密码' : '主密码'} autoFocus={mode !== 'recovery'} required minLength={choosing ? 12 : undefined}
            autoComplete={choosing ? 'new-password' : 'current-password'} value={password} onChange={setPassword}
            hint={choosing ? '至少 12 个字符。一句只有你知道的话，比一串乱码更好记，也更安全。' : undefined} />}
        {choosing && <SecretField label="再次输入主密码" revealName="确认密码" required minLength={12} autoComplete="new-password" value={confirmPassword} onChange={setConfirmPassword} />}
        {choosing && password && strength && <StrengthMeter strength={strength} />}
        {creating && <details className="fold fold-plain">
          <summary>高级选项<Ico of={ChevronRight} /></summary>
          <div className="fold-body">
            <label className="check"><input type="checkbox" checked={calibrate} onChange={event => setCalibrate(event.target.checked)} />
              <span>按这台电脑的性能调整加密强度<small>建议保持勾选。创建时会多等几秒。</small></span></label>
          </div>
        </details>}
        {error && <ErrorBanner text={error} />}
        <button className="btn btn-primary btn-l btn-wide" disabled={busy}>
          {busy ? (creating ? '正在创建，请稍候…' : '正在验证…') : creating ? '创建本地密码库' : mode === 'recovery' ? '重设主密码' : '解锁'}
        </button>
        {creating && <button type="button" className="btn btn-l btn-wide" disabled={busy} onClick={() => goToSetup()}>返回设置入口</button>}
      </form>
      {!creating && !status.remoteKeyUpdate && mode !== 'recovery' && status.prf &&
        <button type="button" className="btn btn-wide" disabled={busy} onClick={unlockWithSystem}><Ico of={Fingerprint} />系统解锁</button>}
    </div>
    {!creating && !status.remoteKeyUpdate && <div className="door-alt">
      {canUsePin && mode !== 'recovery' && <button type="button" className="btn btn-door" disabled={busy} onClick={() => switchMode(mode === 'pin' ? 'master' : 'pin')}>
        <Ico of={mode === 'pin' ? KeyRound : Hash} />{mode === 'pin' ? '使用主密码' : '使用 PIN'}</button>}
      <button type="button" className="btn btn-door" disabled={busy} onClick={() => switchMode(mode === 'recovery' ? undefined : 'recovery')}>
        <Ico of={mode === 'recovery' ? Undo2 : LifeBuoy} />{mode === 'recovery' ? '返回解锁' : '使用应急恢复码'}</button>
    </div>}
    <p className="door-foot">{creating
      ? '密码库只保存在这台电脑上，不会上传。主密码没有“找回”功能，所以下一步会给你一份应急恢复包。'
      : '未配置网盘的密码库只保存在这台电脑上。'}</p>
  </div>;
}

function SetupSteps({ kit = false, restoreBackup = false }: { kit?: boolean; restoreBackup?: boolean }) {
  return <div className="steps"><span aria-current={kit ? undefined : 'step'}><i>1</i>设置主密码</span><hr />
    <span aria-current={kit ? 'step' : undefined}><i>2</i>保存恢复包</span>
    {restoreBackup && <><hr /><span><i>3</i>导入备份</span></>}
  </div>;
}

export function KitScreen({ kit, restoreBackup, onDone }: { kit: EmergencyKit; restoreBackup?: boolean; onDone(): void }) {
  const [downloaded, setDownloaded] = useState(false);
  const save = () => {
    download('Vault-Emergency-Kit.txt', 'Vault 应急恢复包\n密码库编号：' + kit.vaultId + '\n恢复码：' + kit.recoveryCode + '\n请离线保存；恢复码仅能恢复对应密码库，不能替代数据备份。\n', 'text/plain;charset=utf-8');
    setDownloaded(true);
  };
  return <div className="door">
    <div className="band-top"><span className="wordmark">Vault</span></div>
    <div className="door-head">
      <SetupSteps kit restoreBackup={restoreBackup} />
      <h1>保存应急恢复包</h1>
      <p>忘记主密码时，只有这串恢复码能帮你重设。请下载后存到 U 盘或打印出来，不要和这台电脑放在一起。</p>
    </div>
    <div className="door-panel">
      <div className="field">
        <span className="label" id="recovery-code-label">你的恢复码</span>
        <pre className="recovery-code" aria-labelledby="recovery-code-label">{kit.recoveryCode}</pre>
      </div>
      <button type="button" className="btn btn-primary btn-l btn-wide" onClick={save}><Ico of={Download} />下载应急恢复包</button>
      {downloaded && <div className="banner banner-ok" role="status"><Ico of={CircleCheck} /><span className="grow">已发起下载，文件名是 Vault-Emergency-Kit.txt。请确认它已经存到安全的地方。</span></div>}
      <button type="button" className="btn btn-l btn-wide" disabled={!downloaded} onClick={onDone}>
        {restoreBackup ? '我已保存，选择备份文件' : '我已保存，进入密码库'}</button>
      {!downloaded && <p className="hint">{restoreBackup ? '下载恢复包之后，再选择要导入的备份文件。' : '下载恢复包之后，才能进入密码库。'}</p>}
    </div>
    <p className="door-foot">恢复码不能代替数据备份。之后可以在“设置”里另存一份加密备份。</p>
  </div>;
}
