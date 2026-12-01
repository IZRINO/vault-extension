import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { expect, it, vi } from 'vitest';
import VaultList from './VaultList';

vi.mock('./Main', () => ({ useOps: () => ({ busy: false }) }));

function renderList(cloudThrough: number | undefined, backupThrough = 0, localChangeCount = 20) {
  const status = {
    configured: true, unlocked: true, pinEnabled: false, autoLockMinutes: 5,
    localChangeCount, changesSinceBackup: localChangeCount - backupThrough,
    ...(backupThrough > 0 && { localBackupConfirmed: true as const }),
  };
  const sync = { kind: 'waiting' as const, label: '等待同步', pending: cloudThrough !== localChangeCount,
    cloudCopyAt: 1, writableSyncAt: cloudThrough === undefined ? undefined : 1, writableSyncChangeCount: cloudThrough };
  const noop = () => undefined;
  return renderToStaticMarkup(createElement(VaultList, {
    items: [], query: '', filter: 'all', status, sync, setFilter: noop, clearQuery: noop, open: noop,
    quickCopy: async () => true, create: noop, restore: noop, remove: noop, emptyTrash: noop, backup: noop, importCsv: noop,
  }));
}

it('brings back the strong reminder for ten changes that neither copy covers', () => {
  const html = renderList(10, 5);
  expect(html).toContain('最近改动尚未备份');
  expect(html).toContain('已有 10 处改动');
});

it('does not count changes already covered by the current cloud copy or the local backup', () => {
  expect(renderList(11)).not.toContain('去备份');
  expect(renderList(10, 11)).not.toContain('去备份');
  expect(renderList(20)).not.toContain('去备份');
});

it('keeps the first read-only restore reminder even with no local changes', () => {
  expect(renderList(undefined, 0, 0)).toContain('尚未备份');
});
