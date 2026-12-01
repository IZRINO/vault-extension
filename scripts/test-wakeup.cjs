const { chromium, expect } = require('@playwright/test');
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const { setTimeout: delay } = require('node:timers/promises');
const { extensionBuildHash, evaluateNativePopup, waitForBuiltInFilters, waitForSetupTab } = require('./browser-fixtures.cjs');

const root = path.resolve(__dirname, '..');
const extension = path.resolve(root, process.env.VAULT_EXTENSION_PATH || 'apps/extension/.output/chrome-mv3');
const executables = {
  edge: 'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe',
  helium: 'C:/Program Files/imput/Helium/Application/chrome.exe',
};
const sampleCount = Number(process.env.VAULT_WAKE_SAMPLES ?? 10);
const fixtureCount = Number(process.env.VAULT_WAKE_ITEMS ?? 1);
const reportLabel = process.env.VAULT_WAKE_REPORT_LABEL ?? '';
const traceFirstRender = process.env.VAULT_WAKE_TRACE === '1';
const profileStages = process.env.VAULT_WAKE_PROFILE === '1';
const title = 'Vault Wake Fixture';
const tabUrl = 'about:blank#vault-wakeup';
const fixture = {
  id: '', title, data: { kind: 'login', username: 'fixture', password: 'Fixture-Only#2026', uris: [] },
  note: '', customFields: [], tags: [], pinned: true, requireReprompt: true, trashed: false,
};

const now = () => performance.timeOrigin + performance.now();
const ms = value => Math.round(value * 100) / 100;

function stats(values) {
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  return {
    min: ms(sorted[0]),
    median: ms(sorted.length % 2 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2),
    max: ms(sorted.at(-1)),
  };
}

function elapsed(start, end) {
  return Number.isFinite(start) && Number.isFinite(end) && end >= start ? end - start : null;
}

function overlap(firstStart, firstEnd, secondStart, secondEnd) {
  if (elapsed(firstStart, firstEnd) === null || elapsed(secondStart, secondEnd) === null) return null;
  return Math.max(0, Math.min(firstEnd, secondEnd) - Math.max(firstStart, secondStart));
}

function diagnoseStages(restored, popup, startedAt) {
  const { workerAt, backgroundEntryMs, prepareMs, wasmLoadedMs, restoreComputeStartMs, restoreMs, openResponseMs, marks, measures, rust } = restored;
  const { navigationAt, requestMs, replyMs, popupModuleMs, popupListenMs, popupApplyMs, readyAt, presentedAt } = popup;
  const [rustStart, sessionWrap, headKeys, snapshotAead, decompress, stateMac, decode, validated, installed] = rust;
  const inputEnds = ['session-storage', 'local-storage', 'indexeddb', 'idle'].map(name => measures[name][1]);
  const inputsReady = inputEnds.every(Number.isFinite) ? Math.max(...inputEnds) : null;
  const duration = name => elapsed(...measures[name]);
  const absolute = (origin, offset) => Number.isFinite(offset) ? origin + offset : null;
  return {
    toolbarToPopupNavigationMs: elapsed(startedAt, navigationAt),
    popupNavigationToRequestMs: elapsed(0, requestMs),
    popupNavigationToModuleMs: elapsed(0, popupModuleMs),
    popupModuleToFirstReactCommitMs: elapsed(popupModuleMs, popupListenMs),
    popupRequestToWorkerOpenMs: elapsed(absolute(navigationAt, requestMs), absolute(workerAt, marks.openReceived)),
    workerStartToBackgroundEntryMs: elapsed(0, backgroundEntryMs),
    storageAccessMs: elapsed(marks.storageAccessStart, marks.storageAccessReady),
    sessionStorageMs: duration('session-storage'),
    localStorageMs: duration('local-storage'),
    indexedDbMs: duration('indexeddb'),
    idleQueryMs: duration('idle'),
    prepareToStorageAndIdleReadyMs: elapsed(prepareMs, inputsReady),
    prepareToAllReadyMs: elapsed(prepareMs, marks.prepareJoined),
    remoteAnchorMs: duration('remote-anchor'),
    allReadyToRestoreMs: elapsed(marks.prepareJoined, restoreComputeStartMs),
    wasmRequestToHeadersMs: elapsed(marks.wasmFetchStart, marks.wasmHeaders),
    wasmRequestToBodyEndMs: elapsed(marks.wasmFetchStart, marks.wasmResponseEnd),
    wasmHeadersToCompileDoneMs: elapsed(marks.wasmHeaders, marks.wasmCompiled),
    wasmBodyEndToCompileDoneMs: elapsed(marks.wasmResponseEnd, marks.wasmCompiled),
    wasmInstantiateMs: elapsed(marks.wasmCompiled, wasmLoadedMs),
    wasmLoadOverlapWithStorageAccessMs: overlap(marks.wasmFetchStart, wasmLoadedMs, marks.storageAccessStart, marks.storageAccessReady),
    wasmLoadOverlapWithStorageAndIdleMs: overlap(marks.wasmFetchStart, wasmLoadedMs, prepareMs, inputsReady),
    restoreCallToRustStartMs: elapsed(restoreComputeStartMs, rustStart),
    rustSessionWrapMs: elapsed(rustStart, sessionWrap),
    rustHeadAndKeysMs: elapsed(sessionWrap, headKeys),
    rustSnapshotAeadMs: elapsed(headKeys, snapshotAead),
    rustZstdMs: elapsed(snapshotAead, decompress),
    rustStateMacMs: elapsed(decompress, stateMac),
    rustMessagePackMs: elapsed(stateMac, decode),
    rustValidateMs: elapsed(decode, validated),
    rustInstallMs: elapsed(validated, installed),
    rustInstallToRestoreMarkMs: elapsed(installed, restoreMs),
    restoreToResponseReadyMs: elapsed(restoreMs, openResponseMs),
    openTouchMs: duration('open-touch'),
    openSummariesMs: duration('open-summaries'),
    workerRespondToPopupReplyMs: elapsed(absolute(workerAt, marks.openRespond), absolute(navigationAt, replyMs)),
    popupReplyToApplyMs: elapsed(replyMs, popupApplyMs),
    popupApplyToListReactCommitMs: elapsed(absolute(navigationAt, popupApplyMs), readyAt),
    listReactCommitToPresentationMs: elapsed(readyAt, presentedAt),
  };
}

function summarizeStages(samples) {
  return {
    samples: samples.map(sample => Object.fromEntries(Object.entries(sample)
      .map(([name, value]) => [name, Number.isFinite(value) ? ms(value) : null]))),
    stages: Object.fromEntries(Object.keys(samples[0]).map(name => {
      const values = samples.map(sample => sample[name]).filter(Number.isFinite);
      return [name, values.length ? { samples: values.length, ...stats(values) } : null];
    })),
  };
}

async function addFixture(page) {
  await page.evaluate(async ({ item, count }) => {
    const send = async message => {
      const reply = await chrome.runtime.sendMessage({ target: 'vault', ...message });
      if (!reply?.ok) throw new Error(reply?.error || 'Vault did not reply');
      return reply.value;
    };
    const masterPassword = 'Wake-Fixture-Master#2026';
    await send({ type: 'create', masterPassword });
    if (count > 1) {
      const csv = 'url,username,password,name\r\n' + Array.from({ length: count - 1 }, (_, i) =>
        `https://w${i}.example.net,fixture${i},Test-Only-${i},Wake setup ${i}`).join('\r\n');
      const bytes = Array.from(new TextEncoder().encode(csv));
      const preview = await send({ type: 'preview-browser-csv', bytes });
      await send({ type: 'import-browser-csv', bytes, stamp: preview.stamp, proof: { method: 'master', secret: masterPassword } });
    }
    await send({ type: 'upsert', itemJson: JSON.stringify(item) });
    const opened = await send({ type: 'open' });
    if (opened.items.length !== count) throw new Error(`Fixture count mismatch: ${opened.items.length}`);
  }, { item: fixture, count: fixtureCount });
}

async function readPopup(cdp, targetId) {
  const popup = await evaluateNativePopup(cdp, targetId, `(() => {
      const ready = performance.getEntriesByName('vault:list-ready', 'mark')[0];
      const presented = performance.getEntriesByName('vault:list-presented', 'mark')[0];
      const row = [...document.querySelectorAll('.row-main')].find(button => button.textContent.includes(${JSON.stringify(title)}));
      const rect = row?.getBoundingClientRect();
      const hit = rect && document.elementFromPoint(rect.x + rect.width / 2, rect.y + rect.height / 2);
      const rowUsable = !!row && !row.disabled && row.contains(hit) && getComputedStyle(row).visibility === 'visible';
      const navigation = performance.getEntriesByType('navigation')[0];
      return {
        readyAt: ready && performance.timeOrigin + ready.startTime,
        presentedAt: presented && performance.timeOrigin + presented.startTime,
        navigationAt: performance.timeOrigin,
        requestMs: performance.getEntriesByName('vault:popup-request', 'mark')[0]?.startTime,
        replyMs: performance.getEntriesByName('vault:popup-reply', 'mark')[0]?.startTime,
        popupModuleMs: performance.getEntriesByName('vault:popup-module-entry', 'mark')[0]?.startTime,
        popupListenMs: performance.getEntriesByName('vault:popup-opening-listener', 'mark')[0]?.startTime,
        popupApplyMs: performance.getEntriesByName('vault:popup-opening-apply', 'mark')[0]?.startTime,
        documentResponseFromNavigationMs: navigation?.responseEnd,
        domInteractiveMs: navigation?.domInteractive,
        domContentLoadedMs: navigation?.domContentLoadedEventEnd,
        rowUsable, heading: document.querySelector('h1')?.textContent,
      };
    })()`);
  assert(popup?.rowUsable, `The native Popup must have a rendered, enabled fixture row: ${JSON.stringify(popup)}`);
  assert(Number.isFinite(popup.readyAt), 'Missing first-list render mark');
  return popup;
}

async function renderTrace(cdp) {
  let listener, timeout;
  const completed = new Promise((resolve, reject) => {
    listener = resolve;
    cdp.once('Tracing.tracingComplete', listener);
    timeout = setTimeout(() => reject(new Error('Chromium did not finish the diagnostic trace')), 6000);
  });
  let stream;
  try {
    [, { stream }] = await Promise.all([cdp.send('Tracing.end'), completed]);
  } finally {
    clearTimeout(timeout);
    cdp.off('Tracing.tracingComplete', listener);
  }
  assert(stream, 'Chromium did not return a trace stream');
  const fragments = [];
  try {
    for (;;) {
      const part = await cdp.send('IO.read', { handle: stream });
      fragments.push(part.base64Encoded ? Buffer.from(part.data, 'base64').toString('utf8') : part.data);
      if (part.eof) break;
    }
  } finally { await cdp.send('IO.close', { handle: stream }); }
  const events = JSON.parse(fragments.join('')).traceEvents;
  const start = events.find(event => event.name === 'vault:popup-opening-apply');
  const end = events.find(event => event.name === 'vault:list-ready' && event.pid === start?.pid && event.tid === start?.tid);
  assert(start && end && end.ts >= start.ts, 'Missing paired Popup render marks in trace');
  return {
    renderMs: ms((end.ts - start.ts) / 1000),
    longest: events.filter(event => event.pid === start.pid && event.tid === start.tid && event.ph === 'X' &&
      event.ts < end.ts && event.ts + event.dur > start.ts && event.dur >= 1000)
      .sort((a, b) => b.dur - a.dur).slice(0, 12)
      .map(event => ({ name: event.name, startMs: ms((event.ts - start.ts) / 1000), ms: ms(event.dur / 1000) })),
  };
}

async function run(name, artifact) {
  const executablePath = process.env.VAULT_BROWSER_PATH || executables[name];
  await fs.access(executablePath);
  const temp = path.resolve(os.tmpdir());
  const profile = await fs.mkdtemp(path.join(temp, 'vault-wakeup-'));
  let context;
  try {
    context = await chromium.launchPersistentContext(profile, {
      executablePath, headless: false, viewport: null,
      args: ['--disable-extensions-except=' + extension, '--load-extension=' + extension, '--enable-unsafe-extension-debugging'],
    });
    const worker = context.serviceWorkers()[0] || await context.waitForEvent('serviceworker', { timeout: 20000 });
    const id = new URL(worker.url()).host;
    await waitForBuiltInFilters(context, name);
    const setup = await waitForSetupTab(context, worker.url());
    await addFixture(setup);
    await setup.close();

    const monitorPage = context.pages()[0] || await context.newPage();
    await monitorPage.goto(tabUrl);
    const browserCdp = await context.browser().newBrowserCDPSession();
    const popupUrl = `chrome-extension://${id}/popup.html`;
    // A toolbar Popup may be listed without a matching page-only discovery event.
    const findNativePopup = async () => {
      const { targetInfos } = await browserCdp.send('Target.getTargets', { filter: [{ type: 'page' }] });
      return targetInfos.find(target => target.url === popupUrl);
    };
    const cdp = await context.newCDPSession(monitorPage);
    let version;
    cdp.on('ServiceWorker.workerVersionUpdated', ({ versions }) => {
      version = versions.find(entry => entry.scriptURL === worker.url()) ?? version;
    });
    await cdp.send('ServiceWorker.enable');
    await expect.poll(() => version?.runningStatus).toBe('running');

    const samples = [];
    const stages = [];
    let trace;
    for (let index = 0; index < sampleCount; index++) {
      const sample = `${name} cold sample ${index + 1}`;
      assert(!await findNativePopup(), `${sample}: previous Popup is still open`);
      // A fresh browser tab avoids reusing the previous toolbar action's UI state.
      const actionPage = await context.newPage();
      await actionPage.goto(`${tabUrl}-${index + 1}`);
      await actionPage.bringToFront();
      const { targetInfos } = await browserCdp.send('Target.getTargets', { filter: [{ type: 'tab' }] });
      const actionTab = targetInfos.find(target => target.url === actionPage.url());
      assert(actionTab, `${sample}: native action needs a real browser tab`);
      await expect.poll(() => actionPage.evaluate(() => document.hasFocus()), {
        message: `${sample}: action tab needs focus on the active desktop`,
      }).toBe(true);
      // The native toolbar can ignore the next action while its bubble is closing.
      // Let the window settle before stopping the worker, outside the timed sample.
      await delay(300);
      await cdp.send('ServiceWorker.stopWorker', { versionId: version.versionId });
      await expect.poll(() => version?.runningStatus).toBe('stopped');
      if (traceFirstRender && index === 0) await browserCdp.send('Tracing.start', {
        categories: 'devtools.timeline,blink.user_timing,loading,toplevel,disabled-by-default-devtools.timeline',
        transferMode: 'ReturnAsStream',
      });
      assert.equal(version.runningStatus, 'stopped', `${sample}: worker must still be stopped at the toolbar action`);
      const startedAt = now();
      await browserCdp.send('Extensions.triggerAction', { id, targetId: actionTab.targetId });
      // Read marks after the deadline; hidden Popup timers may be throttled by Chromium.
      await delay(1000);
      let popup;
      await expect.poll(async () => {
        popup = await findNativePopup();
        return Boolean(popup);
      }, { timeout: 2500, message: `${sample}: expected a fresh native toolbar Popup` }).toBe(true);
      const popupTiming = await readPopup(browserCdp, popup.targetId);
      const { readyAt, presentedAt, navigationAt, requestMs, replyMs, popupModuleMs, documentResponseFromNavigationMs,
        popupListenMs, popupApplyMs, domInteractiveMs, domContentLoadedMs } = popupTiming;
      if (traceFirstRender && index === 0) {
        trace = await renderTrace(browserCdp);
        console.log(JSON.stringify({ browser: name, diagnosticOnly: true, trace }));
      }
      const started = context.serviceWorkers().find(entry => entry.url() === worker.url());
      assert(started, 'Popup should wake the Vault service worker');
      const restored = await started.evaluate(profile => {
        const mark = name => performance.getEntriesByName(name, 'mark')[0]?.startTime;
        const timing = {
          workerAt: performance.timeOrigin, restoreMs: mark('vault:session-restored'),
          restoreComputeStartMs: mark('vault:restore-compute-start'), openResponseMs: mark('vault:open-response-ready'),
          backgroundEntryMs: mark('vault:background-entry'), prepareMs: mark('vault:prepare'), wasmLoadedMs: mark('vault:wasm-loaded'),
        };
        if (!profile) return timing;
        const wake = name => mark(`vault:wake:${name}`);
        const measureNames = ['session-storage', 'local-storage', 'indexeddb', 'idle', 'remote-anchor', 'open-touch', 'open-summaries'];
        const measures = Object.fromEntries(measureNames.map(name => {
          const entry = performance.getEntriesByName(`vault:wake:${name}`, 'measure')[0];
          return [name, entry ? [entry.startTime, entry.startTime + entry.duration] : [null, null]];
        }));
        const rustPhases = ['start', 'session-wrap-done', 'head-keys-done', 'snapshot-aead-done', 'snapshot-decompress-done',
          'snapshot-mac-done', 'snapshot-decode-done', 'session-validated', 'installed'];
        const rust = rustPhases.map(phase => performance.getEntriesByName(`vault:rust-restore-${phase}`, 'mark')
          .find(entry => entry.startTime >= timing.restoreComputeStartMs && entry.startTime <= timing.restoreMs)?.startTime);
        return { ...timing, measures, rust, marks: {
          storageAccessStart: wake('storage-access-start'), storageAccessReady: wake('storage-access-ready'),
          openReceived: wake('open-received'), openRespond: wake('open-respond'), prepareJoined: wake('prepare-joined'),
          wasmFetchStart: wake('wasm-fetch-start'), wasmHeaders: wake('wasm-headers'),
          wasmResponseEnd: wake('wasm-response-end'), wasmCompiled: wake('wasm-compiled'),
        } };
      }, profileStages);
      assert(Number.isFinite(restored.restoreMs), 'Missing WASM session restore mark');
      assert(restored.workerAt >= startedAt && readyAt >= restored.workerAt + restored.restoreMs,
        'Expected cold worker start and authenticated restore after the toolbar action and before the list');
      samples.push({ restoreMs: restored.restoreMs, popupMs: readyAt - startedAt,
        presentationMs: presentedAt - startedAt,
        workerStartMs: restored.workerAt - startedAt, popupNavigationMs: navigationAt - startedAt, popupRequestMs: requestMs,
        documentResponseFromNavigationMs, domInteractiveMs, domContentLoadedMs, popupReplyMs: replyMs, popupModuleMs, popupListenMs, popupApplyMs,
        restoreComputeMs: restored.restoreMs - restored.restoreComputeStartMs, workerOpenResponseMs: restored.openResponseMs,
        backgroundEntryMs: restored.backgroundEntryMs, prepareMs: restored.prepareMs, wasmLoadedMs: restored.wasmLoadedMs });
      if (profileStages) stages.push(diagnoseStages(restored, popupTiming, startedAt));
      await browserCdp.send('Target.closeTarget', { targetId: popup.targetId }).catch(error => {
        // Chromium already dismisses the toolbar Popup when it loses focus.
        if (!error.message.includes('No target with given id found')) throw error;
      });
      await expect.poll(async () => !await findNativePopup(), {
        message: `${sample}: Popup should close before the next action`,
      }).toBe(true);
      await actionPage.close();
    }
    if (fixtureCount > 32) {
      const list = await context.newPage();
      try {
        await list.goto(`chrome-extension://${id}/popup.html`);
        const search = list.getByRole('searchbox', { name: '搜索凭证' });
        await expect(search).toBeFocused();
        const rows = list.locator('.row-main');
        await expect(rows).toHaveCount(32);
        await list.getByRole('button', { name: /^显示更多/ }).click();
        await expect(rows).toHaveCount(Math.min(fixtureCount, 64));
        await rows.last().focus();
        await expect(rows.last()).toBeInViewport();
        await search.fill(`fixture${fixtureCount - 2}`);
        await expect(rows).toHaveCount(1);
        await expect(rows.first()).toContainText(`Wake setup ${fixtureCount - 2}`);
        await rows.first().focus();
        await rows.first().press('Enter');
        await expect(list.getByRole('heading', { name: `Wake setup ${fixtureCount - 2}`, exact: true })).toBeVisible();
      } finally { await list.close(); }
    }
    const restorePassed = samples.every(sample => sample.restoreMs < 5);
    const result = {
      browser: name, version: context.browser().version(), extension: path.relative(root, extension), artifact, fixtureCount,
      diagnosticTrace: trace,
      stageProfile: profileStages ? summarizeStages(stages) : undefined,
      listInteractions: fixtureCount > 32 ? { pages: true, offscreenFocus: true, fullSearch: true, enterOpens: true } : undefined,
      samples: samples.map(sample => Object.fromEntries(Object.entries(sample)
        .filter(([, value]) => Number.isFinite(value)).map(([key, value]) => [key, ms(value)]))),
      restoreMs: stats(samples.map(sample => sample.restoreMs)), popupMs: stats(samples.map(sample => sample.popupMs)),
      presentationMs: samples.every(sample => Number.isFinite(sample.presentationMs)) ? stats(samples.map(sample => sample.presentationMs)) : null,
      restorePassed, passed: traceFirstRender ? null : restorePassed,
    };
    console.log(JSON.stringify(result));
    return result;
  } finally {
    await context?.close();
    assert(path.dirname(path.resolve(profile)) === temp && path.basename(profile).startsWith('vault-wakeup-'));
    await fs.rm(profile, { recursive: true, maxRetries: 3, retryDelay: 200 });
  }
}

(async () => {
  assert(Number.isInteger(sampleCount) && sampleCount >= 2, 'At least two cold samples are required');
  assert(Number.isInteger(fixtureCount) && fixtureCount >= 1 && fixtureCount <= 5000, 'Fixture count must be 1–5000');
  assert(!reportLabel || /^[a-z0-9-]{1,36}$/.test(reportLabel), 'Report label must be 1–36 lowercase ASCII letters, digits or hyphens');
  assert(!traceFirstRender || reportLabel, 'A diagnostic trace requires a separate report label');
  assert(!profileStages || reportLabel, 'Stage profiling requires a separate report label');
  const names = process.argv.slice(2).length ? process.argv.slice(2) : ['edge', 'helium'];
  const artifact = await extensionBuildHash(extension);
  const results = [];
  for (const name of names) results.push(await run(name, artifact));
  assert.equal(await extensionBuildHash(extension), artifact, 'The production build changed during measurement');
  const output = path.join(root, 'test-results');
  await fs.mkdir(output, { recursive: true });
  const filename = `wakeup${fixtureCount === 1 ? '' : '-' + fixtureCount}${reportLabel ? '.' + reportLabel : ''}.json`;
  await fs.writeFile(path.join(output, filename), JSON.stringify(results, null, 2) + '\n');
  if (!traceFirstRender) assert(results.every(result => result.passed),
    'Cold-wake limits: WASM restore < 5 ms on every sample');
})().catch(error => { console.error(error); process.exitCode = 1; });
