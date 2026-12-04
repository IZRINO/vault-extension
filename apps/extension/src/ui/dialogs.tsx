import { createContext, useContext, useEffect, useId, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { Fingerprint } from 'lucide-react';
import { clearItemProof, type BackupImportProof, type ItemProof, type Proof, type VaultStatus } from '../vault-messages';
import { readPrf } from '../webauthn';
import { Cancelled } from './lib';
import { ErrorBanner, Ico, SecretField, SelectField } from './components';

export interface ConfirmOptions {
  title: string;
  body?: ReactNode;
  confirmLabel: string;
  cancelLabel?: string;
  danger?: boolean;
}

export interface DialogApi {
  /** 请用户再输入一次主密码或 PIN；用户取消时以 Cancelled 拒绝。 */
  proof(options?: { masterOnly?: boolean }): Promise<Proof>;
  itemProof<T>(action: (proof: ItemProof) => Promise<T>): Promise<T>;
  backupImportProof(allowRecovery: boolean): Promise<BackupImportProof>;
  confirm(options: ConfirmOptions): Promise<boolean>;
}

type Pending =
  | { kind: 'proof'; masterOnly?: boolean; resolve(proof: Proof): void; reject(error: Error): void }
  | { kind: 'item-proof'; resolve(proof: ItemProof): void; reject(error: Error): void }
  | { kind: 'backup-import'; allowRecovery: boolean; resolve(proof: BackupImportProof): void; reject(error: Error): void }
  | { kind: 'confirm'; options: ConfirmOptions; resolve(value: boolean): void };

const DialogContext = createContext<DialogApi | undefined>(undefined);

export function useDialogs(): DialogApi {
  const api = useContext(DialogContext);
  if (!api) throw new Error('DialogHost is missing');
  return api;
}

function settle(pending: Pending | undefined, reason: string) {
  if (!pending) return;
  if (pending.kind === 'confirm') pending.resolve(false);
  else pending.reject(new Cancelled(reason));
}

export function DialogHost({ status, refresh, children }: {
  status: Pick<VaultStatus, 'pinEnabled' | 'prf' | 'remoteKeyUpdate'>; refresh(): Promise<void>; children: ReactNode;
}) {
  const [interaction, setInteraction] = useState<{ pending: Pending; revision: number }>();
  const current = useRef<Pending | undefined>(undefined);
  const revision = useRef(0);
  const api = useMemo<DialogApi>(() => {
    const show = (next: Pending) => {
      settle(current.current, '已取消验证。');
      current.current = next;
      setInteraction({ pending: next, revision: ++revision.current });
    };
    return {
      proof: options => new Promise<Proof>((resolve, reject) => show({ kind: 'proof', masterOnly: options?.masterOnly, resolve, reject })),
      itemProof: async action => {
        const proof = await new Promise<ItemProof>((resolve, reject) => show({ kind: 'item-proof', resolve, reject }));
        try { return await action(proof); }
        catch (error) {
          if (proof.method === 'pin') await refresh().catch(() => undefined);
          throw error;
        } finally { clearItemProof(proof); }
      },
      backupImportProof: allowRecovery => new Promise<BackupImportProof>((resolve, reject) => show({ kind: 'backup-import', allowRecovery, resolve, reject })),
      confirm: options => new Promise<boolean>(resolve => show({ kind: 'confirm', options, resolve })),
    };
  }, [refresh]);
  useEffect(() => () => {
    settle(current.current, '密码库已关闭。');
    current.current = undefined;
  }, []);
  const finish = (expected: Pending) => {
    if (current.current !== expected) return false;
    current.current = undefined;
    setInteraction(undefined);
    return true;
  };
  const cancel = (expected: Exclude<Pending, { kind: 'confirm' }>) => {
    if (finish(expected)) expected.reject(new Cancelled('已取消验证。'));
  };
  const pin = status.pinEnabled && !status.remoteKeyUpdate ? 'pin' : undefined;
  const prf = status.remoteKeyUpdate ? undefined : status.prf;
  const pending = interaction?.pending;
  const dialogKey = interaction?.revision;
  return <DialogContext.Provider value={api}>
    {children}
    {pending?.kind === 'proof' && <ProofDialog<'pin'> key={dialogKey} alternate={pending.masterOnly ? undefined : pin}
      onSubmit={proof => { if (finish(pending)) pending.resolve(proof); }}
      onCancel={() => cancel(pending)} />}
    {pending?.kind === 'item-proof' && <ProofDialog<'pin'> key={dialogKey} alternate={pin} system={prf && {
      credentials: prf,
      accept: output => {
        if (finish(pending)) pending.resolve({ method: 'prf', output });
        else output.fill(0);
      },
    }}
      onSubmit={proof => { if (finish(pending)) pending.resolve(proof); }}
      onCancel={() => cancel(pending)} />}
    {pending?.kind === 'backup-import' && <ProofDialog<'recovery'> key={dialogKey} alternate={pending.allowRecovery ? 'recovery' : undefined}
      onSubmit={proof => { if (finish(pending)) pending.resolve(proof); }}
      onCancel={() => cancel(pending)} />}
    {pending?.kind === 'confirm' && <ConfirmDialog key={dialogKey} options={pending.options} onResult={value => { if (finish(pending)) pending.resolve(value); }} />}
  </DialogContext.Provider>;
}

function Modal({ titleId, onCancel, children }: { titleId: string; onCancel(): void; children: ReactNode }) {
  const ref = useRef<HTMLDialogElement>(null);
  const pressedBackdrop = useRef(false);
  useEffect(() => {
    const dialog = ref.current;
    if (!dialog) return;
    if (!dialog.open) dialog.showModal();
    dialog.querySelector<HTMLElement>('[data-autofocus]')?.focus();
    return () => { if (dialog.open) dialog.close(); };
  }, []);
  return <dialog ref={ref} className="dialog" aria-labelledby={titleId}
    onCancel={event => { event.preventDefault(); onCancel(); }}
    onPointerDown={event => { pressedBackdrop.current = event.target === event.currentTarget; }}
    onClick={event => { if (pressedBackdrop.current && event.target === event.currentTarget) onCancel(); }}>
    {children}
  </dialog>;
}

function ProofDialog<Alternate extends 'pin' | 'recovery'>({ alternate, system, onSubmit, onCancel }: {
  alternate?: Alternate; onSubmit(proof: { method: 'master' | Alternate; secret: string }): void; onCancel(): void;
  system?: { credentials: NonNullable<VaultStatus['prf']>; accept(output: number[]): void };
}) {
  const titleId = useId();
  const [selected, setSelected] = useState<'master' | Alternate>();
  const [secret, setSecret] = useState('');
  const [systemError, setSystemError] = useState('');
  const [authenticating, setAuthenticating] = useState(false);
  const form = useRef<HTMLFormElement>(null);
  const systemRequest = useRef<AbortController | null>(null);
  const defaultMethod = alternate === 'pin' ? alternate : 'master';
  const method = selected === 'master' || selected === alternate ? selected ?? defaultMethod : defaultMethod;
  const label = alternate === 'pin' ? '本机 PIN' : '目标库应急恢复码';
  useLayoutEffect(() => {
    setSecret('');
  }, [method]);
  useLayoutEffect(() => {
    if (!authenticating) form.current?.querySelector<HTMLElement>('[data-autofocus]')?.focus();
  }, [method, authenticating]);
  useEffect(() => () => systemRequest.current?.abort(), []);

  async function verifyWithSystem() {
    if (!system || systemRequest.current) return;
    const attempt = new AbortController();
    systemRequest.current = attempt;
    setAuthenticating(true); setSystemError('');
    try {
      const { credentialId, salt } = system.credentials;
      const output = await readPrf(credentialId, salt, attempt.signal);
      if (attempt.signal.aborted) output.fill(0);
      else system.accept(output);
    } catch {
      if (!attempt.signal.aborted) setSystemError('系统验证未完成。可以改用本机 PIN 或主密码。');
    } finally {
      if (!attempt.signal.aborted) { systemRequest.current = null; setAuthenticating(false); }
    }
  }

  return <Modal titleId={titleId} onCancel={onCancel}>
    <form className="dialog-body" ref={form} onSubmit={event => {
      event.preventDefault();
      if (!systemRequest.current) onSubmit({ method, secret });
    }}>
      <h2 id={titleId}>再次验证身份</h2>
      {alternate === 'recovery' && <p>备份文件密码单独填写。</p>}
      {alternate && <SelectField label="验证方式" value={method} disabled={authenticating} onChange={value => {
        setSelected(value === alternate ? alternate : 'master'); setSystemError('');
      }}>
        <option value={alternate}>{label}</option>
        <option value="master">主密码</option>
      </SelectField>}
      <SecretField key={method} label={method === 'master' ? '主密码' : label} value={secret} onChange={setSecret} required autoComplete="off"
        inputMode={method === 'pin' ? 'numeric' : undefined} disabled={authenticating} data-autofocus />
      {systemError && <ErrorBanner text={systemError} />}
      {system && <button type="button" className="btn btn-wide" disabled={authenticating} onClick={() => void verifyWithSystem()}>
        <Ico of={Fingerprint} />{authenticating ? '等待系统验证…' : '系统解锁'}
      </button>}
      <div className="dialog-actions">
        <button type="button" className="btn" onClick={onCancel}>取消</button>
        <button className="btn btn-primary" disabled={authenticating}>验证</button>
      </div>
    </form>
  </Modal>;
}

function ConfirmDialog({ options, onResult }: { options: ConfirmOptions; onResult(value: boolean): void }) {
  const titleId = useId();
  return <Modal titleId={titleId} onCancel={() => onResult(false)}>
    <div className="dialog-body">
      <h2 id={titleId}>{options.title}</h2>
      {options.body && <p>{options.body}</p>}
      <div className="dialog-actions">
        <button type="button" className="btn" data-autofocus={options.danger ? '' : undefined} onClick={() => onResult(false)}>{options.cancelLabel ?? '取消'}</button>
        <button type="button" className={options.danger ? 'btn btn-danger-solid' : 'btn btn-primary'} data-autofocus={options.danger ? undefined : ''} onClick={() => onResult(true)}>{options.confirmLabel}</button>
      </div>
    </div>
  </Modal>;
}
