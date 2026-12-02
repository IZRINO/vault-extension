import type { FillSource, MarkPage, MarkingMessage } from './autofill-messages';
import { webUrl } from './autofill-policy';
import { emptyLoginMarkPolicy, markKey, markScope, type LoginMark, type LoginMarkPolicy } from './login-marks';
import { isVaultPage } from './sender-policy';
import type { VaultController } from './vault-controller';

export type WebSender = { id?: string; url?: string; origin?: string; documentId?: string; frameId?: number; tab?: { id?: number; url?: string } };
type Selection = { token: string; url: string; windowId: number; documentId?: string; expires: number;
  replaceKey?: string; timer?: ReturnType<typeof setTimeout>; opening?: boolean };
const expiryMs = 120_000;

export class LoginMarkingController {
  private selections = new Map<number, Selection>();
  constructor(private vault: VaultController, private contentSource: (sender: WebSender) => Promise<FillSource>) {}

  private send(tabId: number, options: { frameId: number } | { documentId: string }, message: Record<string, unknown>) {
    return browser.tabs.sendMessage(tabId, { target: 'vault-fill', ...message }, options);
  }

  clear(tabId?: number) {
    for (const [id, selection] of this.selections) {
      if (tabId != null && id !== tabId) continue;
      this.selections.delete(id);
      clearTimeout(selection.timer);
      if (selection.documentId) void this.send(id, { documentId: selection.documentId },
        { type: 'mark-ended', token: selection.token }).catch(() => undefined);
    }
  }

  selected(tabId: number, windowId: number) {
    for (const [id, selection] of this.selections) {
      if (id !== tabId && selection.windowId === windowId) this.clear(id);
    }
  }

  read(url: string) { return this.vault.handle({ type: 'login-mark', url }) as Promise<LoginMark[]>; }
  policy(url: string) { return this.vault.handle({ type: 'login-mark-policy', url }) as Promise<LoginMarkPolicy>; }

  private async checkSelection(token: string, sender: WebSender, ready = false) {
    const source = await this.contentSource(sender);
    const tab = await browser.tabs.get(source.tabId);
    const selection = this.selections.get(source.tabId);
    if (source.frameId !== 0 || !tab.active || !selection?.opening || tab.windowId !== selection.windowId ||
        selection.token !== token || selection.url !== source.url || tab.url !== source.url ||
        selection.expires <= Date.now() || (!ready || selection.documentId) && selection.documentId !== source.documentId) {
      throw new Error('标记会话已结束，请从 Vault 重新打开。');
    }
    if (ready) selection.documentId = source.documentId;
    return { selection, source };
  }

  private async currentPage(page: MarkPage) {
    const [tab] = await browser.tabs.query({ active: true, lastFocusedWindow: true });
    if (tab?.id == null || !tab.active || page?.tabId !== tab.id || page.windowId !== tab.windowId || page.url !== tab.url) {
      throw new Error('网页已变化，请回到原网页后重试。');
    }
    return webUrl(tab.url);
  }

  async handle(message: MarkingMessage, sender: WebSender) {
    if (message.type === 'mark-get' || message.type === 'mark-policy') {
      const source = await this.contentSource(sender);
      const policy = source.frameId === 0 ? await this.policy(source.url) : emptyLoginMarkPolicy();
      return message.type === 'mark-get' ? policy.enabled : policy;
    }
    if (message.type === 'mark-ready' || message.type === 'mark-cancel' || message.type === 'mark-save') {
      const { selection, source } = await this.checkSelection(message.token, sender, message.type === 'mark-ready');
      if (message.type === 'mark-ready') return null;
      if (message.type === 'mark-cancel') { this.clear(source.tabId); return null; }
      const result = await this.vault.changeLoginMark({ type: 'login-mark', url: source.url,
        change: { action: 'replace', key: selection.replaceKey, draft: message.draft } }, async () => { await this.checkSelection(message.token, sender); }) as LoginMark[];
      if (this.selections.get(source.tabId) === selection) this.clear(source.tabId);
      return result.filter(mark => mark.enabled);
    }
    if (!isVaultPage(sender, browser.runtime.id)) throw new Error('仅密码库界面可以管理当前网页登录框。');
    const url = await this.currentPage(message.page);
    const tabId = message.page.tabId;
    if (message.type === 'mark-manage') return { origin: url.origin, marks: await this.read(url.href) };
    if (message.type === 'mark-match') return this.vault.handle({ type: 'autofill-has-login', url: url.href });
    if (message.type === 'mark-enable' || message.type === 'mark-delete') {
      const marks = await this.vault.changeLoginMark({ type: 'login-mark', url: url.href,
        change: message.type === 'mark-enable' ? { action: 'enable', key: message.key, enabled: message.enabled } :
          { action: 'delete', key: message.key } }, async () => { await this.currentPage(message.page); });
      await this.send(tabId, { frameId: 0 }, { type: 'mark-changed' }).catch(() => undefined);
      return { origin: url.origin, marks };
    }
    if (message.type !== 'mark-start') throw new Error('无效的标记操作。');
    return this.startSelection(tabId, url.href, message.page.windowId, message.key);
  }

  async startSelection(tabId: number, href: string, windowId: number, replaceKey?: string, ready?: Promise<unknown>) {
    const url = webUrl(href);
    this.clear(tabId);
    const selection: Selection = { token: crypto.randomUUID(), url: url.href, windowId, expires: Date.now() + expiryMs, replaceKey };
    this.selections.set(tabId, selection);
    selection.timer = setTimeout(() => { if (this.selections.get(tabId) === selection) this.clear(tabId); }, expiryMs);
    const current = () => this.selections.get(tabId) === selection && selection.expires > Date.now();
    try {
      await ready;
      if (!await markScope(url)) throw new Error('此页面的地址不适合保存长期标记。');
      const marks = await this.read(url.href); // Fails while locked.
      if (replaceKey !== undefined && !marks.some(mark => markKey(mark) === replaceKey)) {
        throw new Error('此标记已经变化，请重新打开网站设置。');
      }
      const tab = await browser.tabs.get(tabId);
      if (!current() || !tab.active || tab.windowId !== windowId || tab.url !== url.href) {
        throw new Error('网页已变化，请回到原网页后重新标记。');
      }
      selection.opening = true;
      const reply = await this.send(tabId, { frameId: 0 }, { type: 'mark-open', token: selection.token, url: url.href }).catch(() => undefined);
      if (!reply?.ready || !current()) throw new Error('此网页尚不能标记。请刷新网页后重试。');
    } catch (error) {
      if (this.selections.get(tabId) === selection) this.clear(tabId);
      throw error;
    }
    return null;
  }
}
