import { useEffect, useRef, useState } from 'react';
import { ArrowLeft, ArrowRightLeft, ChevronRight, Cloud, Download, FileUp, Fingerprint, GitCompareArrows, Globe, HardDrive, KeyRound, Lock, Upload } from 'lucide-react';
import { MAX_VAULTPACK_BYTES, request, type BackupExport, type BackupReceipt, type Proof, type VaultPackImportResult, type VaultPackPreview, type VaultStatus } from '../vault-messages';
import { registerPrf } from '../webauthn';
import { Ico, SecretField, SelectField, SwitchRow } from './components';
import { useDialogs } from './dialogs';
import { download, errorText } from './lib';
import { useOps } from './Main';
import BrowserCsv from './BrowserCsv';
import EnteAuth from './EnteAuth';
import { AreaField } from './components';
import type { AutofillSettings } from '../autofill-policy';
import type { DavConnectionStatus } from '../sync/connection';
import type { SyncResult } from '../sync/run';
import Migration from './Migration';
import WebDav from './WebDav';
import AuthMigration from './AuthMigration';
import PortableMigration from './PortableMigration';

export type SettingsPage = 'home' | 'security' | 'password' | 'backup' | 'backup-import' | 'csv' | 'ente' | 'browser' | 'domains' | 'bitwarden' | 'mapped-csv' | 'webdav' | 'auth-migration' | 'portable-migration';
const titles: Record<SettingsPage, string> = { home: '设置', security: '解锁与自动锁定', password: '更改主密码', backup: '备份与恢复', 'backup-import': '备份与恢复', csv: '导入浏览器密码', ente: 'Ente Auth 验证器迁移', browser: '浏览器设置', domains: '关联域名', bitwarden: 'Bitwarden 密码库迁移', 'mapped-csv': 'CSV 字段映射与导出', webdav: '网盘连接', 'auth-migration': '导入其他验证器', 'portable-migration': '其他密码库与 CXF' };
export default function Settings({ status, page, setPage, refresh, syncReview, onOpenMarkConflicts }: {
  status: VaultStatus; page: SettingsPage; setPage(page: SettingsPage): void; refresh(): Promise<void>;
  syncReview?: SyncResult; onOpenMarkConflicts(trigger: HTMLButtonElement): void;
}) {
  return <div className="view">
    {page === 'home' ? <><h1 className="page-title">设置</h1><p className="lede">密码库加密保存在这台电脑上。记得另存备份，换电脑时也能带走。</p>
      <div className="nav-rows">
        {([
          ['security', Lock, '解锁与自动锁定', `主密码${status.pinEnabled ? '、PIN' : ''}${status.prf ? '、系统解锁' : ''} · ${status.autoLockMinutes === null ? '仅关闭浏览器时锁定' : `${status.autoLockMinutes} 分钟后锁定`}`],
          ['password', KeyRound, '更改主密码', '用当前主密码设置一个新的主密码'],
          ['webdav', Cloud, '网盘连接', '测试 WebDAV 连接与时间偏差'],
          ['backup', HardDrive, '备份与恢复', '保存加密备份，或从备份恢复凭证'],
          ['csv', FileUp, '导入浏览器密码', '预览浏览器导出的 CSV，不覆盖已有凭证'],
          ['ente', ArrowRightLeft, 'Ente Auth 验证器迁移', '导入或导出验证码，可合并到已有登录项'],
          ['auth-migration', ArrowRightLeft, '导入其他验证器', 'Google Authenticator、2FAS、Aegis、FreeOTP+、WinAuth 等'],
          ['bitwarden', ArrowRightLeft, 'Bitwarden 密码库迁移', '支持明文或密码保护的 JSON 导入与导出'],
          ['portable-migration', ArrowRightLeft, '其他密码库与 CXF', 'FIDO CXF、KeePass、1Password、Proton Pass'],
          ['mapped-csv', FileUp, 'CSV 字段映射与导出', '选择对应列导入，或导出登录凭证'],
          ['domains', Globe, '关联域名', '允许指定网站共用登录凭证'],
          ['browser', Globe, '浏览器设置', '管理浏览器原生的保存密码提示'],
        ] as const).map(([id, icon, label, hint]) => <button type="button" className="nav-row" key={id} onClick={() => setPage(id)}>
          <Ico of={icon} /><span className="grow"><strong>{label}</strong><small>{hint}</small></span><Ico of={ChevronRight} /></button>)}
        <button type="button" className="nav-row" onClick={event => onOpenMarkConflicts(event.currentTarget)}>
          <Ico of={GitCompareArrows} /><span className="grow"><strong>登录框标记裁决</strong><small>查看同步和本机恢复带来的待裁决标记</small></span><Ico of={ChevronRight} />
        </button>
      </div><p className="meta">Vault · 本地密码库</p></>
      : <div className="view-head"><button type="button" className="icon-btn" aria-label="返回设置" onClick={() => setPage('home')}><Ico of={ArrowLeft} /></button><h1>{titles[page]}</h1></div>}
    {page === 'security' && <Security status={status} refresh={refresh} />}
    {page === 'password' && <ChangePassword refresh={refresh} />}
    {(page === 'backup' || page === 'backup-import') && <Backup key={page} refresh={refresh}
      onOpenMarkConflicts={onOpenMarkConflicts} initialMode={page === 'backup-import' ? 'import' : 'export'} />}
    {page === 'csv' && <BrowserCsv refresh={refresh} />}
    {page === 'ente' && <EnteAuth refresh={refresh} />}
    {page === 'auth-migration' && <AuthMigration refresh={refresh} />}
    {page === 'portable-migration' && <PortableMigration refresh={refresh} />}
    {page === 'bitwarden' && <Migration key="bitwarden" format="bitwarden" refresh={refresh} />}
    {page === 'mapped-csv' && <Migration key="csv" format="csv" refresh={refresh} />}
    {page === 'domains' && <EquivalentDomains />}
    {page === 'browser' && <BrowserSettings />}
    {page === 'webdav' && <WebDav refresh={refresh} initialSyncResult={syncReview} onOpenMarkConflicts={onOpenMarkConflicts} />}
  </div>;
}

function EquivalentDomains() {
  const { busy, work, notify, fail } = useOps();
  const [value, setValue] = useState('');
  useEffect(() => {
    void request<AutofillSettings>({ type: 'autofill-settings' }).then(settings =>
      setValue(settings.equivalentDomains.map((group: string[]) => group.join(', ')).join('\n'))).catch(fail);
  }, [fail]);
  return <form className="form" onSubmit={event => { event.preventDefault(); void work(async () => {
    const groups = value.split(/\r?\n/).map(line => line.trim()).filter(Boolean).map(line => line.split(/[,，\s]+/));
    await request({ type: 'set-equivalent-domains', groups }); notify('关联域名已保存。');
  }); }}>
    <p className="lede">同一账号体系的不同主域名可以共用凭证。每行一组，域名之间用逗号分隔。</p>
    <p className="banner banner-warn">只添加你信任的域名。设置后，这些网站会显示同组网站的登录凭证。</p>
    <AreaField label="自定义关联域名" value={value} onChange={setValue} rows={6} placeholder="example.com, example.net" />
    <p className="hint">已内置 Microsoft、Google 和阿里账号体系。公共后缀、内网地址与端口不会加入关联组。</p>
    <button className="btn btn-primary" disabled={busy}>保存关联域名</button>
  </form>;
}

function Security({ status, refresh }: { status: VaultStatus; refresh(): Promise<void> }) {
  const { busy, work, notify } = useOps();
  const dialogs = useDialogs();
  const [pin, setPin] = useState('');
  async function verified(action: (proof: Proof) => Promise<void>) {
    const proof = await dialogs.proof();
    try { await action(proof); } finally { proof.secret = ''; }
  }
  return <>
    <SelectField label="自动锁定" value={status.autoLockMinutes ?? 'browser'} onChange={value => void work(async () => {
      await request({ type: 'set-autolock', minutes: value === 'browser' ? null : Number(value) });
      await refresh();
      notify('已更新自动锁定设置。');
    })} disabled={busy} hint={status.autoLockMinutes === null
      ? '浏览器开着时，能使用这台电脑的人也可能使用你的密码。公用电脑请保留自动锁定。主动锁定和系统锁屏仍会立即锁定。'
      : '「仅关闭浏览器时锁定」会让密码库在浏览器打开期间保持解锁。公用电脑请保留无操作后锁定。'}>
      {[1, 5, 15, 30, 60, 240].map(minutes => <option key={minutes} value={minutes}>{minutes} 分钟无操作后</option>)}
      <option value="browser">仅关闭浏览器时锁定</option>
    </SelectField>
    <SwitchRow label="锁库时显示账号列表（快速回填）" hint="在这台设备上保留匹配网站的账号名称。填入前仍需解锁。"
      checked={status.lockedAccountListEnabled !== false} disabled={busy} onChange={enabled => void work(async () => {
        await request({ type: 'set-locked-account-list', enabled });
        await refresh();
      })} />
    <SwitchRow label="回填后自动复制时间验证码" hint="验证码约 30 秒后从剪贴板清除。"
      checked={status.autofillCopyOtpEnabled !== false} disabled={busy} onChange={enabled => void work(async () => {
        await request({ type: 'set-autofill-copy-otp', enabled });
        await refresh();
      })} />
    <form className="section" onSubmit={event => { event.preventDefault(); void work(() => verified(async proof => {
      await request({ type: 'create-pin', pin, proof }); setPin(''); await refresh(); notify('已设置本机 PIN。');
    })); }}>
      <h2>本机 PIN <span className="state-tag">{status.pinEnabled ? '已启用' : '未设置'}</span></h2>
      <p className="hint">只在这台电脑上使用。连续输错 5 次后，需改用主密码。</p>
      <SecretField label="6–12 位数字" inputMode="numeric" autoComplete="new-password" pattern="[0-9]{6,12}" required minLength={6} maxLength={12} value={pin} onChange={setPin} />
      <div className="actions"><button className="btn btn-primary" disabled={busy}>{status.pinEnabled ? '更换 PIN' : '设置 PIN'}</button>
        {status.pinEnabled && <button type="button" className="btn" disabled={busy} onClick={() => void work(async () => {
          await request({ type: 'remove-pin' }); await refresh(); notify('已移除本机 PIN，可以继续用主密码解锁。');
        })}>移除 PIN</button>}</div>
    </form>
    <section className="section"><h2>系统解锁 <span className="state-tag">{status.prf ? '已启用' : '未设置'}</span></h2>
      <p className="hint">使用 Windows Hello 或系统认证器。启用时会验证是否支持安全解锁；不支持时可以使用本机 PIN。</p>
      <button type="button" className="btn" disabled={busy} onClick={() => void work(async () => {
        if (status.prf) { await request({ type: 'remove-prf' }); await refresh(); notify('系统解锁已移除。'); return; }
        await verified(async proof => {
          let credential: Awaited<ReturnType<typeof registerPrf>> | undefined;
          try { credential = await registerPrf(); await request({ type: 'register-prf', ...credential, proof }); }
          catch (e) { throw new Error((e instanceof Error ? e.message : '系统解锁不可用。') + ' 可以改用本机 PIN。'); }
          finally { credential?.output.fill(0); }
        });
        await refresh(); notify('系统解锁自检通过，已启用。');
      })}><Ico of={Fingerprint} />{status.prf ? '移除系统解锁' : '设置系统解锁'}</button>
    </section>
  </>;
}

function ChangePassword({ refresh }: { refresh(): Promise<void> }) {
  const { busy, work, notify } = useOps();
  const [current, setCurrent] = useState('');
  const [next, setNext] = useState('');
  const [again, setAgain] = useState('');
  return <form className="form" onSubmit={event => { event.preventDefault(); void work(async () => {
    if (next !== again) throw new Error('两次新主密码输入不一致。');
    await request({ type: 'change-password', currentPassword: current, newPassword: next });
    setCurrent(''); setNext(''); setAgain(''); await refresh(); notify('主密码已更新，请重新设置 PIN 和系统解锁。');
  }); }}>
    <p className="lede">凭证和应急恢复码会保留。更改后，本机 PIN 和系统解锁需要重新设置。</p>
    <SecretField label="当前主密码" autoComplete="current-password" value={current} onChange={setCurrent} required autoFocus />
    <SecretField label="新主密码" autoComplete="new-password" minLength={12} maxLength={1024} value={next} onChange={setNext} required />
    <SecretField label="再次输入新主密码" autoComplete="new-password" minLength={12} maxLength={1024} value={again} onChange={setAgain} required />
    <button className="btn btn-primary" disabled={busy}>更新主密码</button>
  </form>;
}

function Backup({ refresh, initialMode, onOpenMarkConflicts }: {
  refresh(): Promise<void>; initialMode: 'export' | 'import'; onOpenMarkConflicts(trigger: HTMLButtonElement): void;
}) {
  const { busy, work, notify } = useOps();
  const dialogs = useDialogs();
  const [mode, setMode] = useState(initialMode);
  const [password, setPassword] = useState('');
  const [again, setAgain] = useState('');
  const [file, setFile] = useState<File>();
  const [inputVersion, setInputVersion] = useState(0);
  const [pendingBackup, setPendingBackup] = useState<BackupReceipt>();
  const [preview, setPreview] = useState<VaultPackPreview>();
  const [includeMarks, setIncludeMarks] = useState(false);
  const [result, setResult] = useState<{ count: number; loginMarks?: VaultPackImportResult['loginMarks'] }>();
  const receipt = mode === 'export' ? pendingBackup : undefined;
  const form = useRef<HTMLFormElement>(null);
  const confirmHeading = useRef<HTMLHeadingElement>(null);
  const previewHeading = useRef<HTMLHeadingElement>(null);
  const resultHeading = useRef<HTMLHeadingElement>(null);
  const submitButton = useRef<HTMLButtonElement>(null);
  const canImport = preview && (preview.added + preview.updated > 0 || includeMarks && preview.loginMarks?.changed);
  const stalePreview = useRef(false);
  useEffect(() => { if (receipt) confirmHeading.current?.focus(); }, [receipt]);
  useEffect(() => { if (preview) previewHeading.current?.focus(); }, [preview]);
  useEffect(() => { if (result) resultHeading.current?.focus(); }, [result]);
  useEffect(() => {
    if (busy || !stalePreview.current) return;
    stalePreview.current = false;
    submitButton.current?.focus();
  }, [busy]);

  function clearPreview() {
    setPreview(undefined);
    setIncludeMarks(false);
  }

  function switchMode(value: 'export' | 'import') {
    if (value === mode) return;
    setMode(value); setPassword(''); setAgain('');
    setFile(undefined); setResult(undefined); clearPreview();
  }

  return <>
    <div className="chips" role="group" aria-label="备份操作">
      <button type="button" className="chip" disabled={busy} aria-pressed={mode === 'export'} onClick={() => switchMode('export')}>导出备份</button>
      <button type="button" className="chip" disabled={busy} aria-pressed={mode === 'import'} onClick={() => switchMode('import')}>导入备份</button>
    </div>
    <p className="lede">{mode === 'export' ? '本地加密备份是独立文件。导出需验证当前主密码，恢复时使用文件密码。' : '已有密码和条目字段不会被备份覆盖。'}</p>
    <details className="fold">
      <summary>备份文件与应急恢复码<Ico of={ChevronRight} /></summary>
      <div className="fold-body">
        <p>云端密文副本在所选网盘。凭证和登录框标记可一起导出到本地加密备份。</p>
        <p>应急恢复码用于找回已有库的访问权，请离线保管。恢复凭证还需可用的密码库或加密备份。</p>
      </div>
    </details>
    {!receipt && <form ref={form} className="form" onSubmit={event => {
      event.preventDefault();
      if (busy || (mode === 'import' && preview && !canImport)) return;
      void work(async () => {
      if (mode === 'export') {
        if (password !== again) throw new Error('两次备份密码输入不一致。');
        const proof = await dialogs.proof({ masterOnly: true });
        try {
          const { bytes, receipt } = await request<BackupExport>({ type: 'export', password, proof });
          download('Vault-' + new Date().toISOString().slice(0, 10) + '.vaultpack', new Uint8Array(bytes), 'application/octet-stream');
          setPendingBackup(receipt);
        } finally { proof.secret = ''; }
      } else {
        if (!file) throw new Error('请先选择备份文件。');
        if (file.size > MAX_VAULTPACK_BYTES) throw new Error('备份不能超过 16 MiB。');
        const connection = await request<DavConnectionStatus>({ type: 'webdav-status' });
        const proof = await dialogs.backupImportProof(connection.linked === true);
        try {
          const bytes = Array.from(new Uint8Array(await file.arrayBuffer()));
          if (!preview) {
            setResult(undefined);
            setPreview(await request<VaultPackPreview>({ type: 'preview-vaultpack', bytes, password, proof }));
            return;
          }
          const stamp = includeMarks ? preview.marksStamp : preview.stamp;
          if (!stamp) throw new Error('状态已变化，请重新预览。');
          const imported = await request<number | VaultPackImportResult>({ type: 'import', bytes, password, proof, stamp, includeMarks });
          clearPreview();
          setFile(undefined); setInputVersion(value => value + 1);
          setResult(typeof imported === 'number' ? { count: imported } : imported);
        } catch (error) {
          if (preview && errorText(error).includes('重新预览')) {
            clearPreview();
            stalePreview.current = true;
            throw new Error('状态已变化，请重新预览。');
          }
          throw error;
        } finally { proof.secret = ''; }
      }
      setPassword(''); setAgain(''); await refresh();
    }); }}>
      {mode === 'import' && <label className="field">导入加密备份<input key={inputVersion} className="input" type="file" accept=".vaultpack" required disabled={busy}
        onChange={event => { setFile(event.target.files?.[0]); setResult(undefined); clearPreview(); }} /></label>}
      <SecretField label="备份密码" autoComplete="off" required minLength={mode === 'export' ? 12 : undefined} maxLength={1024} value={password}
        name="backup-password" disabled={busy} onChange={value => { setPassword(value); setResult(undefined); clearPreview(); }}
        hint={mode === 'export' ? '至少 12 个字符。请单独记好，恢复备份时会用到。' : '填写导出这个文件时设置的密码。'} />
      {mode === 'export' && <SecretField label="再次输入备份密码" autoComplete="off" required minLength={12} value={again} onChange={setAgain} />}
      {mode === 'import' && preview && <>
        <h2 ref={previewHeading} tabIndex={-1}>恢复预览</h2>
        <p className="banner banner-ok">凭证 · 新增 {preview.added} 条 · 更新验证码计数或通行密钥 {preview.updated} 条 · 跳过 {preview.skipped} 条</p>
        <section className="mark-restore form">
          <h3>登录框标记</h3>
          {!preview.loginMarks?.present ? <p className="hint">此备份没有登录框标记。</p> : <>
            <p>{preview.loginMarks.unavailable ? '这份标记无法合入当前密码库。可以单独恢复凭证。'
              : `可新增 ${preview.loginMarks.added} 条，相同 ${preview.loginMarks.identical} 条，需裁决 ${preview.loginMarks.conflicts} 组。`}
              {!preview.loginMarks.unavailable && preview.loginMarks.removed > 0 && ` 将恢复 ${preview.loginMarks.removed} 条标记的删除。`}
            </p>
            <label className="check">
              <input type="checkbox" checked={includeMarks} disabled={busy || preview.loginMarks.unavailable || !preview.marksStamp}
                onChange={event => setIncludeMarks(event.target.checked)} />
              <span>合入备份中的登录框标记</span>
            </label>
            {!preview.loginMarks.unavailable && <p className="hint">新增规则需在对应网站查看并采用。</p>}
          </>}
        </section>
        {!canImport && <p className="hint">当前选择没有需要合入的变更。</p>}
      </>}
      <div className="actions">
        <button className="btn btn-primary" ref={submitButton} aria-disabled={busy}
          disabled={mode === 'import' && (!file || !!preview && !canImport)}>
          <Ico of={mode === 'export' ? Download : Upload} />{mode === 'export' ? '导出加密备份' : preview ? '确认合入' : '验证并预览'}
        </button>
        {mode === 'import' && preview && <button type="button" className="btn" disabled={busy}
          onClick={() => { clearPreview(); setPassword(''); form.current?.querySelector<HTMLInputElement>('[name="backup-password"]')?.focus(); }}>
          取消
        </button>}
      </div>
    </form>}
    {mode === 'import' && result && <section className="mark-restore form">
      <h2 ref={resultHeading} tabIndex={-1}>合并结果</h2>
      <div role="status">
        <p>已合并 {result.count} 条凭证。</p>
        {result.loginMarks ? <p>登录框标记 · 新增 {result.loginMarks.added} 条 · 相同 {result.loginMarks.identical} 条
          {result.loginMarks.removed > 0 && ` · 已删除 ${result.loginMarks.removed} 条`}
          {result.loginMarks.conflicts > 0 && ` · ${result.loginMarks.conflicts} 组待裁决`}</p>
          : <p>保留了当前登录框标记。</p>}
      </div>
      {!!result.loginMarks?.added && <p className="hint">新增标记待采用。请打开对应网页，在「当前网站 → 网站设置」中查看并采用。</p>}
      {!!result.loginMarks?.conflicts && <button type="button" className="btn" onClick={event => onOpenMarkConflicts(event.currentTarget)}>
        前往裁决
      </button>}
    </section>}
    {receipt && <section className="section">
      <h2 ref={confirmHeading} tabIndex={-1}>确认备份已保存</h2>
      <p className="hint">请检查浏览器的下载记录，确认加密备份已保存。如果取消了下载，备份提醒会保留。</p>
      <div className="actions">
        <button type="button" className="btn btn-primary" disabled={busy} onClick={() => void work(async () => {
          await request({ type: 'backup-saved', receipt });
          setPendingBackup(undefined); await refresh(); notify('已记录这次备份。');
        })}>文件已保存</button>
        <button type="button" className="btn" disabled={busy} onClick={() => setPendingBackup(undefined)}>未保存</button>
      </div>
    </section>}
  </>;
}

const browserSettingsPermission = { permissions: ['privacy' as const] };
type NativeSavingState = 'ungranted' | 'available' | 'disabled' | 'policy' | 'other-extension' | 'unsupported';
const nativeSavingMessages: Partial<Record<NativeSavingState, string>> = {
  policy: '浏览器策略限制了原生保存提示设置。',
  'other-extension': '另一个扩展正在控制原生保存提示。',
  unsupported: '此浏览器未提供原生保存提示的设置接口。',
};

const nativePasswordSaving = () => browser.privacy?.services?.passwordSavingEnabled;
async function readNativeSaving(): Promise<NativeSavingState> {
  const preference = nativePasswordSaving();
  if (!preference) return 'unsupported';
  const { levelOfControl, value } = await preference.get({});
  if (levelOfControl === 'controlled_by_this_extension') return value ? 'available' : 'disabled';
  if (levelOfControl === 'controllable_by_this_extension') return 'available';
  if (levelOfControl === 'controlled_by_other_extensions') return 'other-extension';
  return 'policy';
}

function BrowserSettings() {
  const { busy, work, fail, notify } = useOps();
  const [state, setState] = useState<NativeSavingState>();
  useEffect(() => {
    let live = true;
    let revoked = false;
    const onRemoved: Parameters<typeof browser.permissions.onRemoved.addListener>[0] = ({ permissions }) => {
      if (permissions?.includes('privacy')) {
        revoked = true;
        setState('ungranted');
      }
    };
    browser.permissions.onRemoved.addListener(onRemoved);
    void browser.permissions.contains(browserSettingsPermission).then(async granted => {
      const latest = granted ? await readNativeSaving() : 'ungranted';
      if (live && !revoked) setState(latest);
    }).catch(error => { if (live && !revoked) fail(error); });
    return () => {
      live = false;
      browser.permissions.onRemoved.removeListener(onRemoved);
    };
  }, [fail]);
  const disable = () => void work(async () => {
    if (!await browser.permissions.request(browserSettingsPermission)) {
      setState('ungranted');
      notify('未授权，浏览器设置没有改变。');
      return;
    }
    const before = await readNativeSaving();
    if (before !== 'available') {
      setState(before);
      return;
    }
    await nativePasswordSaving()!.set({ value: false });
    const actual = await readNativeSaving();
    setState(actual);
    if (actual === 'disabled') notify('已关闭浏览器的保存密码提示。');
    if (actual === 'available') throw new Error('浏览器未应用保存提示设置。');
  });
  const revoke = () => void work(async () => {
    if (!await browser.permissions.contains(browserSettingsPermission)) {
      setState('ungranted');
      return;
    }
    // Clear our override while we still have permission to use the setting API.
    await nativePasswordSaving()?.clear({});
    const actual = await readNativeSaving();
    setState(actual);
    if (actual === 'disabled') throw new Error('浏览器未恢复保存提示设置。');
    await browser.permissions.remove(browserSettingsPermission);
    if (await browser.permissions.contains(browserSettingsPermission)) throw new Error('浏览器未撤回设置权限。');
    setState('ungranted');
    notify('已撤回浏览器设置权限。');
  });
  const message = state && nativeSavingMessages[state];
  return <section className="section">
    <h2>浏览器的保存密码提示</h2>
    {state === 'ungranted' && <p className="lede">关闭原生保存提示需要浏览器授权。</p>}
    {message && <p className="hint" role="status">{message}</p>}
    {(state === 'ungranted' || state === 'available') && <button type="button" className="btn" disabled={busy} onClick={disable}>
      <Ico of={ArrowRightLeft} />关闭原生保存提示
    </button>}
    {state && state !== 'ungranted' && <button type="button" className="btn" disabled={busy} onClick={revoke}>
      <Ico of={ArrowRightLeft} />{state === 'disabled' ? '恢复浏览器设置并撤回权限' : '撤回浏览器设置权限'}
    </button>}
  </section>;
}
