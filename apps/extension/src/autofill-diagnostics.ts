import type { FillDiagnosis, FillDiagnosisPage, FillDiagnosisProbe } from './autofill-messages';
import { resolveSiteFlags, siteRuleMatches, webUrl, type AutofillSettings } from './autofill-policy';
import { isVaultPage, type MessageSender } from './sender-policy';
import type { VaultController } from './vault-controller';
import type { VaultStatus } from './vault-messages';
import type { LoginMarkPolicy } from './login-marks';

function isProbe(value: unknown): value is FillDiagnosisProbe {
  return !!value && typeof value === 'object' && 'embedded' in value && typeof value.embedded === 'boolean' &&
    'fields' in value && (value.fields === 'none' || value.fields === 'username' || value.fields === 'password');
}

export async function diagnoseCurrentPage(
  vault: Pick<VaultController, 'handle'>, page: FillDiagnosisPage, sender: MessageSender,
  stillInspecting: () => boolean,
): Promise<FillDiagnosis> {
  if (!isVaultPage(sender, browser.runtime.id)) throw new Error('仅密码库界面可以检查当前网页。');
  const activeUrl = async () => {
    const [tab] = await browser.tabs.query({ active: true, lastFocusedWindow: true });
    if (!tab?.active || tab.id !== page?.tabId || tab.windowId !== page.windowId || tab.status === 'loading') return;
    try {
      const url = webUrl(tab.url);
      if (url.origin === page.origin) return url;
    } catch { /* Not an inspectable web page. */ }
  };
  const source = await activeUrl();
  if (!source || !stillInspecting()) return { state: 'stale' };
  const stillCurrent = async () => (await activeUrl())?.href === source.href && stillInspecting();
  const finish = async (result: FillDiagnosis): Promise<FillDiagnosis> =>
    await stillCurrent() ? result : { state: 'stale' };
  const status = await vault.handle({ type: 'status' }) as VaultStatus;
  if (!status.unlocked) return finish({ state: 'locked' });
  const settings = await vault.handle({ type: 'autofill-settings' }) as AutofillSettings;
  let disabled: FillDiagnosis | undefined;
  let policy: LoginMarkPolicy | undefined;
  if (resolveSiteFlags(settings.sites, source).inlineDisabled) {
    const inherited = Object.entries(settings.sites).some(([rule, flags]) =>
      rule !== source.origin && flags.inlineDisabled && siteRuleMatches(rule, source));
    disabled = { state: 'disabled', inherited };
    policy = await vault.handle({ type: 'login-mark-policy', url: source.href }) as LoginMarkPolicy;
    if (!policy.blocked.length) return finish(disabled);
  }
  if (!await stillCurrent()) return { state: 'stale' };
  const probe: unknown = await browser.tabs.sendMessage(page.tabId, { target: 'vault-fill', type: 'diagnose' },
    { frameId: 0 }).catch(() => undefined);
  if (!isProbe(probe)) return finish(disabled ?? { state: 'unavailable' });
  if (typeof probe.conflict === 'string') {
    policy = await vault.handle({ type: 'login-mark-policy', url: source.href }) as LoginMarkPolicy;
    if (policy.blocked.some(candidate => candidate.conflict === probe.conflict)) {
      return finish({ state: 'mark-conflict', conflict: probe.conflict });
    }
    return finish({ state: 'stale' });
  }
  if (disabled) return finish(disabled);
  if (probe.embedded && probe.fields !== 'password') return finish({ state: 'embedded' });
  if (!await stillCurrent()) return { state: 'stale' };
  const matches = await vault.handle({ type: 'autofill-has-login', url: source.href });
  if (matches === false) return finish({ state: 'no-match' });
  if (matches !== true) return finish({ state: 'unavailable' });
  if (probe.fields === 'username') return finish({ state: 'username-only' });
  if (probe.fields === 'none') return finish({ state: 'no-form' });
  return finish({ state: 'undetermined' });
}
