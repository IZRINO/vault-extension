const assert = require('node:assert/strict');
const { expect } = require('@playwright/test');

async function checkColdSessionGuards({ context, workerUrl, stopWorker, fixtureMaster }) {
  const page = await context.newPage();
  const request = message => page.evaluate(async message => {
    const reply = await chrome.runtime.sendMessage({ target: 'vault', ...message });
    if (!reply?.ok) throw new Error(`Synthetic vault rejected ${message.type}`);
    const { configured, unlocked, autoLockMinutes } = reply.value ?? {};
    return { configured, unlocked, autoLockMinutes };
  }, message);

  async function checkLockedOpening(scenario, autoLockMinutes) {
    await stopWorker();
    const opening = await page.evaluate(async ({ scenario, autoLockMinutes }) => {
      if (scenario !== 'manualLock') {
        // The temporary profile holds a fresh session created by a normal unlock.
        const { active } = await chrome.storage.session.get('active');
        if (!active) throw new Error('No synthetic session to test');
        if (scenario === 'expiredSession') {
          const expiredAt = Date.now() - (autoLockMinutes + 1) * 60_000;
          active.unlockedAtMs = expiredAt;
          active.lastActivityMs = expiredAt;
        } else {
          const wrap = active.wrap;
          // Header: marker, ID length, ID, epoch. Wrapped key: nonce, tag, ciphertext.
          const headerSize = 3 + (wrap[1] | wrap[2] << 8) + 8;
          if (wrap[0] !== 0xA3 || wrap.length !== headerSize + 24 + 16 + 32) {
            throw new Error('Unexpected synthetic session wrapper format');
          }
          wrap[headerSize + 24] ^= 1;
        }
        await chrome.storage.session.set({ active });
      }
      const sentAt = performance.timeOrigin + performance.now();
      const reply = await chrome.runtime.sendMessage({ target: 'vault', type: 'open' });
      if (!reply?.ok) throw new Error('Synthetic cold open did not reply successfully');
      return {
        sentAt,
        configured: reply.value.status.configured,
        unlocked: reply.value.status.unlocked,
        hasItems: Object.hasOwn(reply.value, 'items'),
      };
    }, { scenario, autoLockMinutes });
    assert.equal(opening.configured, true, `${scenario}: cold open must find the fixture vault`);
    assert.equal(opening.unlocked, false, `${scenario}: cold open must stay locked`);
    assert.equal(opening.hasItems, false, `${scenario}: cold open must omit credentials`);
    const worker = context.serviceWorkers().find(candidate => candidate.url() === workerUrl);
    assert(worker, `${scenario}: cold open must start the Vault worker`);
    const state = await worker.evaluate(() => ({
      startedAt: performance.timeOrigin,
      restoreStarted: performance.getEntriesByName('vault:restore-compute-start', 'mark').length > 0,
      restoreCompleted: performance.getEntriesByName('vault:session-restored', 'mark').length > 0,
    }));
    assert(state.startedAt >= opening.sentAt, `${scenario}: Worker was already running before cold open`);
    assert.equal(state.restoreStarted, scenario === 'invalidWrapAuthentication', `${scenario}: unexpected authentication path`);
    assert.equal(state.restoreCompleted, false, `${scenario}: Worker must not mark authenticated restore`);
    assert.equal(await page.evaluate(async () => {
      const keys = await chrome.storage.session.get(['active', 'davSession']);
      return !Object.hasOwn(keys, 'active') && !Object.hasOwn(keys, 'davSession');
    }), true, `${scenario}: the session must be cleared`);
  }

  try {
    await page.goto(new URL('/sidepanel.html', workerUrl).href);
    await expect(page.locator('.row-main')).toHaveCount(1);
    await request({ type: 'lock' });
    await page.locator('.lamp[data-state="locked"]').waitFor();
    assert.equal((await request({ type: 'status' })).unlocked, false);
    await checkLockedOpening('manualLock');

    const expired = await request({ type: 'unlock', password: fixtureMaster });
    assert.equal(expired.unlocked, true);
    assert(Number.isInteger(expired.autoLockMinutes) && expired.autoLockMinutes > 0, 'Fixture needs a timed session');
    await checkLockedOpening('expiredSession', expired.autoLockMinutes);

    assert.equal((await request({ type: 'unlock', password: fixtureMaster })).unlocked, true);
    await checkLockedOpening('invalidWrapAuthentication');
    return { manualLock: true, expiredSession: true, invalidWrapAuthentication: true };
  } finally {
    await page.close();
  }
}

module.exports = { checkColdSessionGuards };
