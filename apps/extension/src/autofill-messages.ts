import type { ItemProof } from './vault-messages';
import type { SiteFlags } from './autofill-policy';
import type { MarkDraft } from './login-marks';

export type FillKind = 'login' | 'username' | 'otp' | 'card' | 'identity';
export interface FillSource { tabId: number; frameId: number; documentId: string; url: string; topUrl: string }
export interface FillCandidate { id: string; title: string; account: string; requireReprompt: boolean; otpKind?: string; hasOtp?: boolean }
export interface FillPayload { values: Record<string, string>; custom?: Record<string, string> }
export type CaptureTarget = { kind: 'new' } | { kind: 'ambiguous' } | { kind: 'update'; id: string; requireReprompt: boolean };
export interface MenuState {
  site: string; topSite: string; crossOrigin: boolean; insecure: boolean; pinEnabled: boolean;
  kind: FillKind; candidates: FillCandidate[];
  locked?: true;
  systemUnlock?: { credentialId: number[]; salt: number[] };
  remoteKeyUpdate?: true;
  staged?: true;
  capture?: { account: string; updating: boolean; ambiguous: boolean; requireReprompt: boolean };
}
export interface LockedFillPrompt { token: string; expires: number }
export const LOCKED_FILL_PORT = 'vault-locked-fill';
export const INLINE_FILL_PORT = 'vault-inline-fill';
export type InlineAction =
  | { type: 'select'; id?: string; confirmCrossOrigin: boolean }
  | { type: 'unlock'; proof: ItemProof };
export type MenuKey = 'ArrowUp' | 'ArrowDown' | 'Enter';
export type FillOpening = { token: string } | { unlockToken: string; expires: number; panelOpened?: boolean };
export interface ContinuedLogin {
  id: string; url: string; kind: 'login' | 'username'; manual: boolean;
  vaultId: string; keyEpoch: number; frameId: number; markSet?: string;
}
export interface StagedLogin {
  id: string; url: string; account: string; manual: boolean;
  vaultId: string; keyEpoch: number; frameId: number; markSet?: string;
  proof?: ItemProof;
}
export const STAGED_LOGIN_MS = 5_000;
export interface MarkPage { tabId: number; windowId: number; url: string }
export interface FillDiagnosisPage { tabId: number; windowId: number; origin: string }
export interface FillDiagnosisProbe {
  fields: 'none' | 'username' | 'password';
  embedded: boolean;
  conflict?: string;
}
export type FillDiagnosis =
  | { state: 'disabled'; inherited: boolean }
  | { state: 'mark-conflict'; conflict: string }
  | { state: 'locked' | 'stale' | 'unavailable' | 'embedded' | 'no-match' | 'username-only' | 'no-form' | 'undetermined' };
export type MarkingMessage =
  | { type: 'mark-get' }
  | { type: 'mark-policy' }
  | { type: 'mark-manage'; page: MarkPage }
  | { type: 'mark-match'; page: MarkPage }
  | { type: 'mark-start'; key?: string; page: MarkPage }
  | { type: 'mark-enable'; page: MarkPage; key: string; enabled: boolean }
  | { type: 'mark-delete'; page: MarkPage; key: string }
  | { type: 'mark-ready'; token: string }
  | { type: 'mark-cancel'; token: string }
  | { type: 'mark-save'; token: string; draft: MarkDraft };
export type AutofillMessage =
  | MarkingMessage
  | { type: 'diagnose'; page: FillDiagnosisPage }
  | { type: 'begin'; kind: FillKind; manual?: true; inline?: true; automatic?: true; markId?: string; markSet?: string; generic?: true; staged?: true }
  | { type: 'locked-open' | 'locked-ready' | 'locked-ping'; token: string }
  | { type: 'locked-cancel'; token: string; windowId?: number }
  | { type: 'locked-current'; windowId?: number }
  | { type: 'flags' }
  | { type: 'pending' }
  | { type: 'capture'; username: string; password: string }
  | { type: 'menu'; token: string }
  | { type: 'menu-ready'; token: string; keyboard: boolean; expanded?: boolean }
  | { type: 'menu-key'; token: string; key: MenuKey }
  | { type: 'fill'; token: string; id: string; confirmCrossOrigin: boolean; proof?: ItemProof }
  | { type: 'save'; token: string; confirmCrossOrigin: boolean; proof?: ItemProof }
  | { type: 'close'; token: string }
  | { type: 'site'; origin: string; flags?: Partial<SiteFlags> }
  | { type: 'site-rules'; origin: string };

export async function autofillRequest<T>(message: AutofillMessage): Promise<T> {
  const reply = await browser.runtime.sendMessage({ target: 'vault-autofill', ...message });
  if (!reply?.ok) throw new Error(reply?.error ?? '填充服务未响应，请重试。');
  return reply.value;
}
