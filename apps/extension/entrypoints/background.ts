import { VaultController, DAV_LEGACY_ALARM, LOCK_ALARM, IDLE_DETECTION_SECONDS } from '../src/vault-controller';
import { loadVaultCore } from '../src/vault-core';
import { isVaultPage } from '../src/sender-policy';
import { CLIPBOARD_ALARM, clearExpiredClipboard, restoreClipboardAlarm } from '../src/clipboard';
import { clearItemProof, type DavScheduledReason, type VaultMessage, type VaultStatus } from '../src/vault-messages';
import { AutofillController } from '../src/autofill-controller';
import { INLINE_FILL_PORT, LOCKED_FILL_PORT, type AutofillMessage } from '../src/autofill-messages';
import type { SiteFlags } from '../src/autofill-settings';
import { restoreDavBadge } from '../src/sync/connection';
import { DavDiagnosticTrace, davDiagnosticMessage } from '../src/sync/dav-diagnostics';
import { PasskeyController } from '../src/passkeys/controller';
import { PASSKEY_PORT } from '../src/passkeys/protocol';
import { connectQrScan, QR_SCAN_PORT } from '../src/qr-scan';

const DAV_ALARM = 'vault-webdav';
const DAV_INTERVAL_MINUTES = 5;
const DAV_FOCUS_DEBOUNCE_MS = 300;

export default defineBackground(() => {
  performance.mark('vault:background-entry');
  const vault = new VaultController(() => {
    autofill.clear();
    passkeys.stop();
    notifyAutofill('settings-changed');
  }, () => {
    autofill.clear();
    passkeys.stop();
    notifyAutofill('vault-locked');
  }, () => {
    autofill.loginMarksChanged();
    notifyAutofill('mark-changed');
    void browser.runtime.sendMessage({ target: 'vault-event', type: 'login-marks-changed' }).catch(() => undefined);
  });
  const autofill = new AutofillController(vault);
  const passkeys = new PasskeyController(vault);
  if (import.meta.env.WXT_WAKE_PROFILE === '1') performance.mark('vault:wake:storage-access-start');
  const ready = Promise.all([
    browser.storage.session.setAccessLevel({ accessLevel: 'TRUSTED_CONTEXTS' }),
    browser.storage.local.setAccessLevel({ accessLevel: 'TRUSTED_CONTEXTS' }),
  ]);
  if (import.meta.env.WXT_WAKE_PROFILE === '1') {
    void ready.then(() => { performance.mark('vault:wake:storage-access-ready'); }, () => undefined);
  }
  void ready.then(restoreDavBadge).catch(() => undefined);
  void ready.then(restoreClipboardAlarm).catch(() => undefined);
  let focusRevision = 0;
  let focusTimer: ReturnType<typeof setTimeout> | undefined;
  let davSchedule = Promise.resolve();
  function updateDavSchedule(reason?: Extract<DavScheduledReason, 'startup' | 'focus' | 'interval'>) {
    if (reason === 'interval' && focusTimer !== undefined) return;
    davSchedule = davSchedule.then(async () => {
      await ready;
      const revision = focusRevision;
      const [windows, alarm] = await Promise.all([
        browser.windows.getAll({ windowTypes: ['normal', 'popup'] }),
        browser.alarms.get(DAV_ALARM),
      ]);
      if (revision !== focusRevision) return;
      if (!windows.some(window => window.focused)) {
        if (alarm) await browser.alarms.clear(DAV_ALARM);
        return;
      }
      if (alarm?.periodInMinutes !== DAV_INTERVAL_MINUTES) {
        await browser.alarms.create(DAV_ALARM, { periodInMinutes: DAV_INTERVAL_MINUTES });
      }
      if (reason && revision === focusRevision) {
        void vault.handle({ type: 'webdav-scheduled', reason }).catch(() => undefined);
      }
    }).catch(() => undefined);
  }
  browser.windows.onFocusChanged.addListener(windowId => {
    if (windowId >= 0) autofill.cancelWindow(windowId, true);
    focusRevision++;
    clearTimeout(focusTimer);
    focusTimer = setTimeout(() => {
      focusTimer = undefined;
      updateDavSchedule('focus');
    }, DAV_FOCUS_DEBOUNCE_MS);
  });
  // The browser can discard its alarms while the service worker is away.
  updateDavSchedule();
  const notifyAutofill = (type: 'settings-changed' | 'site-settings-changed' | 'mark-changed' | 'vault-locked') =>
    browser.tabs.query({}).then(tabs => Promise.allSettled(tabs.filter(tab => tab.id != null)
      .map(tab => browser.tabs.sendMessage(tab.id!, { target: 'vault-fill', type },
        type === 'mark-changed' ? { frameId: 0 } : undefined)))).catch(() => undefined);
  const siteChanged = (rule: string, flags: Partial<SiteFlags>) => {
    if (flags.passkeyDisabled === true) passkeys.stop(undefined, rule);
    autofill.siteChanged(rule, flags);
    if (flags.inlineDisabled !== undefined || flags.saveDisabled !== undefined) notifyAutofill('site-settings-changed');
  };
  browser.runtime.onConnect.addListener(port => {
    if (port.name === PASSKEY_PORT) passkeys.connect(port);
    if (port.name.startsWith(INLINE_FILL_PORT + ':')) {
      autofill.connectInline(port.name.slice(INLINE_FILL_PORT.length + 1), port, ready);
    }
    if (port.name.startsWith(LOCKED_FILL_PORT + ':')) {
      if (!port.sender || !isVaultPage(port.sender, browser.runtime.id)) { port.disconnect(); return; }
      const [, windowId, token] = port.name.split(':');
      if (token) autofill.watchLocked(token, Number(windowId), port.sender, port);
    }
    if (port.name === QR_SCAN_PORT) {
      if (!port.sender || !isVaultPage(port.sender, browser.runtime.id)) { port.disconnect(); return; }
      connectQrScan(port, ready, (source, signal) => vault.scanOtp(source, signal));
    }
  });
  browser.idle.setDetectionInterval(IDLE_DETECTION_SECONDS);
  browser.runtime.onMessage.addListener((message, sender, respond) => {
    if (message?.target === 'vault-autofill') {
      void autofill.handle(message as AutofillMessage, sender, ready).then(
        value => {
          if (message.type === 'site' && message.flags !== undefined) siteChanged(message.origin, message.flags);
          respond({ ok: true, value });
        },
        error => respond({ ok: false, error: error instanceof Error ? error.message : '填充失败，请重试。' }),
      );
      return true;
    }
    if (message?.target === 'vault-passkey-ui') {
      void ready.then(() => passkeys.handle(message, sender)).then(
        value => respond({ ok: true, value }), error => respond({ ok: false, error: error instanceof Error ? error.message : '请求失效。' }),
      );
      return true;
    }
    if (message?.target !== 'vault') return;
    if (['webdav-scheduled', 'autofill-save', 'autofill-save-target', 'autofill-has-login',
      'autofill-current', 'autofill-read', 'autofill-candidates', 'autofill-copy-otp', 'login-mark', 'login-mark-policy'].includes(message.type)) {
      respond({ ok: false, error: '无效的内部消息。' });
      return;
    }
    if (!isVaultPage(sender, browser.runtime.id)) {
      respond({ ok: false, error: '消息来源不允许访问密码库。' });
      return;
    }
    // The trusted open request can start compiling the static binary while storage access
    // levels are being applied. Vault/session reads still wait for that protection.
    if (message.type === 'open') {
      if (import.meta.env.WXT_WAKE_PROFILE === '1') performance.mark('vault:wake:open-received');
      void loadVaultCore().catch(() => undefined);
    }
    const diagnostic = message.type === 'webdav-create' ? new DavDiagnosticTrace('pack')
      : message.type === 'webdav-test' || message.type === 'webdav-enable-write' ? new DavDiagnosticTrace('unknown') : undefined;
    const handle = ready.then(() => vault.handle(message as VaultMessage, diagnostic));
    const isMigrationInput = message.type === 'preview-migration' || message.type === 'import-migration' || message.type === 'csv-headers'
      || message.type === 'preview-auth-backup' || message.type === 'import-auth-backup';
    // Chrome delivers an independent JSON copy to this listener.
    const isItemProof = ['get', 'get-edit', 'upsert', 'next-hotp', 'hibp'].includes(message.type) && message.proof?.method === 'prf';
    const completed = isMigrationInput || isItemProof ? handle.finally(() => {
      if (isMigrationInput && Array.isArray(message.bytes)) message.bytes.fill(0);
      if (isItemProof && Array.isArray(message.proof?.output)) clearItemProof(message.proof);
    }) : handle;
    void completed.then(
      value => {
        if (message.type === 'set-autofill-site') siteChanged(message.origin, message.flags);
        if (['unlock', 'unlock-pin', 'unlock-prf'].includes(message.type)) {
          autofill.clearGrants();
          const refreshed = notifyAutofill('settings-changed');
          const continuation = message.continuation;
          if (continuation && typeof continuation.token === 'string' && Number.isInteger(continuation.windowId)) {
            void refreshed.then(() => autofill.resumeAfterUnlock(continuation.token, sender, value as VaultStatus, continuation.windowId))
              .catch(() => undefined).finally(() => respond({ ok: true, value }));
            return;
          }
          autofill.clear();
        } else if (['recover', 'create', 'webdav-create', 'webdav-join', 'webdav-update-key', 'set-equivalent-domains'].includes(message.type)) {
          autofill.clear();
          notifyAutofill('settings-changed');
        }
        if (import.meta.env.WXT_WAKE_PROFILE === '1' && message.type === 'open') performance.mark('vault:wake:open-respond');
        const report = diagnostic?.report();
        respond({ ok: true, value, ...(report && { davDiagnostic: report }) });
      },
      error => {
        const report = diagnostic?.report(error);
        const message = typeof error === 'string' ? error : (error as { message?: string } | null)?.message;
        respond({ ok: false, error: (report && davDiagnosticMessage(report)) || message || '操作失败。',
          ...(report && { davDiagnostic: report }) });
      },
    );
    return true;
  });
  browser.idle.onStateChanged.addListener(state => {
    if (state === 'locked') void vault.lock().catch(() => undefined);
  });
  browser.tabs.onRemoved.addListener(tabId => { autofill.clear(tabId); passkeys.stop(tabId); });
  browser.tabs.onUpdated.addListener((tabId, update) => {
    if (update.url != null) autofill.navigated(tabId, update.url);
    if (update.status === 'loading') autofill.cancelLockedTab(tabId);
    if (update.status === 'loading' || update.url != null) { passkeys.stop(tabId); autofill.marking.clear(tabId); }
  });
  browser.tabs.onActivated.addListener(info => { autofill.selected(info.tabId, info.windowId); passkeys.selected(info.tabId, info.windowId); });
  browser.tabs.onDetached?.addListener(tabId => autofill.cancelLockedTab(tabId));
  browser.tabs.onReplaced?.addListener((_tabId, oldTabId) => autofill.cancelLockedTab(oldTabId));
  browser.sidePanel?.onClosed?.addListener(({ windowId }) => autofill.panelClosed(windowId));
  browser.windows.onRemoved.addListener(id => { autofill.cancelWindow(id); passkeys.closed(id); });
  browser.commands.onCommand.addListener(async (command, tab) => {
    if (command === 'fill-login') {
      const active = tab ?? (await browser.tabs.query({ active: true, currentWindow: true }))[0];
      if (active?.id != null) await browser.tabs.sendMessage(active.id, { target: 'vault-fill', type: 'open' }).catch(() => undefined);
    }
  });
  function registerMenu() {
    void browser.contextMenus.removeAll().then(() => {
      browser.contextMenus.create({ id: 'vault-fill', title: '使用 Vault 填充', contexts: ['editable'] });
      browser.contextMenus.create({
        id: 'vault-mark', title: '标记此登录框', contexts: ['editable'], documentUrlPatterns: ['http://*/*', 'https://*/*'],
      });
    }).catch(() => undefined);
  }
  browser.runtime.onInstalled.addListener(({ reason }) => {
    registerMenu();
    if (reason === 'install') void browser.tabs.create({ url: browser.runtime.getURL('/sidepanel.html?view=setup') }).catch(() => undefined);
  });
  browser.contextMenus.onClicked.addListener((info, tab) => {
    if (info.menuItemId === 'vault-fill' && tab?.id != null) void browser.tabs.sendMessage(tab.id,
      { target: 'vault-fill', type: 'open', reason: 'context-menu' }, { frameId: info.frameId ?? 0 }).catch(() => undefined);
    if (info.menuItemId !== 'vault-mark' || !info.editable || !info.pageUrl || tab?.id == null ||
        !tab.active || tab.url !== info.pageUrl) return;
    const tabId = tab.id, frameId = info.frameId ?? 0;
    if (frameId > 0) {
      void browser.tabs.get(tabId).then(current => {
        if (!current.active || current.windowId !== tab.windowId || current.url !== info.pageUrl) return;
        return browser.tabs.sendMessage(tabId, { target: 'vault-fill', type: 'notice',
          text: '内嵌页面暂不支持标记登录框。请打开 Vault，在「当前网站」查看「填充诊断」。' }, { frameId });
      }).catch(() => undefined);
    } else if (frameId === 0 && (info.frameUrl == null || info.frameUrl === info.pageUrl)) {
      void autofill.marking.startSelection(tabId, info.pageUrl, tab.windowId, undefined, ready).catch(() => undefined);
    }
  });
  browser.tabs.onActivated.addListener(({ tabId, windowId }) => autofill.marking.selected(tabId, windowId));
  browser.alarms.onAlarm.addListener(alarm => {
    if (alarm.name === DAV_ALARM) updateDavSchedule('interval');
    if (alarm.name === DAV_LEGACY_ALARM) {
      void ready.then(() => vault.handle({ type: 'webdav-scheduled', reason: 'legacy-interval' })).catch(() => undefined);
    }
    if (alarm.name === LOCK_ALARM) void ready.then(() => vault.lockExpiredSession()).catch(() => undefined);
    if (alarm.name === CLIPBOARD_ALARM) void clearExpiredClipboard().catch(() => undefined);
  });
  browser.runtime.onStartup.addListener(() => {
    registerMenu();
    passkeys.stop();
    void ready.then(() => vault.lock()).then(() => updateDavSchedule('startup')).catch(() => undefined);
  });
});
