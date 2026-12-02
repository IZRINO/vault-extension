const { chromium, expect } = require('@playwright/test');
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const { setTimeout: delay } = require('node:timers/promises');
const { wakeBudgets, minimumWakeSamples, wakeStats, assessWakeBudgets } = require('./wake-budgets.cjs');
const { BrowserTargetTimeout, callBrowserTarget, evaluateNativePopup, extensionBuildHash,
  waitForBuiltInFilters, waitForSetupTab } = require('./browser-fixtures.cjs');
const { checkColdSessionGuards } = require('./wake-session-checks.cjs');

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
const diagnosticOnly = traceFirstRender || profileStages;
const title = 'Vault Wake Fixture';
const fixtureMaster = 'Wake-Fixture-Master#2026';
const tabUrl = 'about:blank#vault-wakeup';
const fixture = {
  id: '', title, data: { kind: 'login', username: 'fixture', password: 'Fixture-Only#2026', uris: [] },
  note: '', customFields: [], tags: [], pinned: true, requireReprompt: true, trashed: false,
};

const now = () => performance.timeOrigin + performance.now();
const ms = value => Math.round(value * 100) / 100;

function stats(values) {
  return Object.fromEntries(Object.entries(wakeStats(values)).map(([name, value]) => [name, ms(value)]));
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
  await page.evaluate(async ({ item, count, masterPassword }) => {
    const send = async message => {
      const reply = await chrome.runtime.sendMessage({ target: 'vault', ...message });
      if (!reply?.ok) throw new Error(reply?.error || 'Vault did not reply');
      return reply.value;
    };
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
  }, { item: fixture, count: fixtureCount, masterPassword: fixtureMaster });
}

async function observePopup(cdp, targetId, deadline) {
  const { result } = await callBrowserTarget(cdp, targetId, 'Runtime.evaluate', {
    awaitPromise: true,
    returnByValue: true,
    expression: `(async () => {
      const remaining = () => Math.max(0, ${deadline} - performance.timeOrigin - performance.now());
      const mark = name => performance.getEntriesByName(name, 'mark')[0];
      const waitForMark = (name, timeout) => {
        if (mark(name) || timeout <= 0) return;
        return new Promise(resolve => {
          const finish = () => {
            observer.disconnect();
            clearTimeout(timer);
            resolve();
          };
          const observer = new PerformanceObserver(entries => {
            if (entries.getEntries().some(entry => entry.name === name)) finish();
          });
          const timer = setTimeout(finish, timeout);
          observer.observe({ type: 'mark', buffered: true });
        });
      };
      await waitForMark('vault:list-ready', Math.min(550, remaining()));
      const ready = mark('vault:list-ready');
      if (!ready) return null;
      // Give the existing double-frame mark a chance to arrive before reading layout.
      await waitForMark('vault:list-presented', Math.min(100, remaining()));
      const presented = mark('vault:list-presented');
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
    })()`,
  }, Math.max(1, Math.min(850, deadline - now() + 100)));
  return result.value;
}

async function readPopup(cdp, targetId, deadline) {
  let lastObservationFailure;
  do {
    try {
      const popup = await observePopup(cdp, targetId, deadline);
      if (popup) {
        assert(popup.rowUsable, `The native Popup must have a rendered, enabled fixture row: ${JSON.stringify(popup)}`);
        assert(Number.isFinite(popup.readyAt) && popup.readyAt <= deadline, 'First-list render mark missing or outside the sampling window');
        return popup;
      }
    } catch (error) {
      // Chromium may replace the initial context or detach the CDP session before a reply.
      if (!(error instanceof BrowserTargetTimeout) &&
        !/Execution context|Cannot find context|Browser target session detached/i.test(error.message)) throw error;
      lastObservationFailure = error;
    }
    const target = await cdp.send('Target.getTargetInfo', { targetId }).catch(() => undefined);
    if (!target?.targetInfo) throw new Error('Original native Popup target closed before it could be measured',
      { cause: lastObservationFailure });
    if (now() < deadline) await delay(25);
  } while (now() < deadline);
  throw new Error('Original native Popup has no usable first-list mark in the sampling window', { cause: lastObservationFailure });
}

async function checkNativeList(cdp, targetId) {
  const evaluate = expression => evaluateNativePopup(cdp, targetId, expression);
  const focus = async expression => {
    assert(await evaluate(`(() => {
      const node = ${expression};
      node?.focus();
      const rect = node?.getBoundingClientRect();
      return Boolean(node && document.activeElement === node && rect.bottom > 0 && rect.top < innerHeight);
    })()`), 'Expected the focused native Popup control in the viewport');
  };
  const enter = async () => {
    const event = { key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13 };
    await callBrowserTarget(cdp, targetId, 'Input.dispatchKeyEvent', { ...event, type: 'keyDown', text: '\r', unmodifiedText: '\r' });
    await callBrowserTarget(cdp, targetId, 'Input.dispatchKeyEvent', { ...event, type: 'keyUp' });
  };
  const rows = `document.querySelectorAll('.row-main')`;
  if (fixtureCount === 1) {
    await focus(`${rows}[0]`);
    await enter();
    await expect.poll(() => evaluate(`document.querySelector('dialog h2')?.textContent`),
      { message: 'Native Popup opens the protected row verification' }).toBe('再次验证身份');
    return { native: true, enterOpensProtectedRow: true };
  }
  assert.equal(await evaluate(`document.activeElement?.getAttribute('aria-label')`), '搜索凭证');
  assert.equal(await evaluate(`${rows}.length`), 32);
  await focus(`[...document.querySelectorAll('button')].find(button => button.textContent.includes('显示更多'))`);
  await enter();
  await expect.poll(() => evaluate(`${rows}.length`)).toBe(Math.min(fixtureCount, 64));
  await focus(`[...${rows}].at(-1)`);
  await focus(`document.querySelector('input[aria-label="搜索凭证"]')`);
  await callBrowserTarget(cdp, targetId, 'Input.insertText', { text: `fixture${fixtureCount - 2}` });
  await expect.poll(() => evaluate(`${rows}.length`)).toBe(1);
  const expected = `Wake setup ${fixtureCount - 2}`;
  assert((await evaluate(`${rows}[0].textContent`)).includes(expected));
  await focus(`${rows}[0]`);
  await enter();
  await expect.poll(() => evaluate(`[...document.querySelectorAll('h1,h2,h3')].some(node => node.textContent === ${JSON.stringify(expected)})`),
    { message: 'Native Popup search result opens on Enter' }).toBe(true);
  return { native: true, pages: true, offscreenFocus: true, fullSearch: true, enterOpens: true };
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

async function run(name, artifact, samples) {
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
    const destroyedTargets = new Set();
    browserCdp.on('Target.targetDestroyed', ({ targetId }) => destroyedTargets.add(targetId));
    await browserCdp.send('Target.setDiscoverTargets', { discover: true, filter: [{ type: 'page' }] });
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
    const stopWorker = async () => {
      await cdp.send('ServiceWorker.stopWorker', { versionId: version.versionId });
      await expect.poll(() => version?.runningStatus).toBe('stopped');
    };

    const stages = [];
    let trace, listInteractions;
    for (let index = 0; index < sampleCount; index++) {
      const sample = `${name} cold sample ${index + 1}`;
      assert(!await findNativePopup(), `${sample}: previous Popup is still open`);
      // A fresh browser tab avoids reusing the previous toolbar action's UI state.
      const actionPage = await context.newPage();
      await actionPage.goto(`${tabUrl}-${index + 1}`);
      // Settle the previous toolbar bubble before checking focus and stopping the worker.
      await delay(300);
      await actionPage.bringToFront();
      const { targetInfos } = await browserCdp.send('Target.getTargets', { filter: [{ type: 'tab' }] });
      const actionTab = targetInfos.find(target => target.url === actionPage.url());
      assert(actionTab, `${sample}: native action needs a real browser tab`);
      await expect.poll(() => actionPage.evaluate(() => document.hasFocus()), {
        message: `${sample}: action tab needs focus on the active desktop`,
      }).toBe(true);
      await stopWorker();
      if (traceFirstRender && index === 0) await browserCdp.send('Tracing.start', {
        categories: 'devtools.timeline,blink.user_timing,loading,toplevel,disabled-by-default-devtools.timeline',
        transferMode: 'ReturnAsStream',
      });
      assert.equal(version.runningStatus, 'stopped', `${sample}: worker must still be stopped at the toolbar action`);
      const startedAt = now();
      await browserCdp.send('Extensions.triggerAction', { id, targetId: actionTab.targetId });
      const deadline = now() + 3500;
      let popup;
      let popupTiming;
      try {
        await expect.poll(async () => {
          popup = await findNativePopup();
          return Boolean(popup);
        }, { timeout: 3500, intervals: [25, 50, 100], message: `${sample}: expected a fresh native toolbar Popup` }).toBe(true);
        popupTiming = await readPopup(browserCdp, popup.targetId, deadline);
      } catch (cause) {
        const sameTarget = popup && await browserCdp.send('Target.getTargetInfo', { targetId: popup.targetId }).catch(() => undefined);
        const popupState = !popup ? 'not discovered' : sameTarget ? 'present'
          : destroyedTargets.has(popup.targetId) ? 'destroyed' : 'unavailable';
        const tabState = await actionPage.evaluate(() => ({
          focused: document.hasFocus(), visibility: document.visibilityState,
        })).catch(() => null);
        throw new Error(`${sample}: original native Popup is ${popupState}, `
          + `action tab ${JSON.stringify(tabState)}, worker ${version?.runningStatus}`, { cause });
      }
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
          instrumented: performance.getEntriesByName('vault:wake:storage-access-start', 'mark').length > 0,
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
      if (!diagnosticOnly) assert(!restored.instrumented, `${sample}: instrumented build cannot qualify for ADR-0006`);
      assert(Number.isFinite(restored.restoreMs), 'Missing WASM session restore mark');
      assert(Number.isFinite(restored.restoreComputeStartMs) &&
        restored.restoreComputeStartMs >= 0 && restored.restoreComputeStartMs <= restored.restoreMs,
      `${sample}: missing or invalid WASM restore computation start`);
      assert(restored.workerAt >= startedAt && readyAt >= restored.workerAt + restored.restoreMs,
        'Expected cold worker start and authenticated restore after the toolbar action and before the list');
      samples.push({ restoreMs: restored.restoreMs, popupMs: readyAt - startedAt,
        presentationMs: presentedAt - startedAt,
        workerStartMs: restored.workerAt - startedAt, popupNavigationMs: navigationAt - startedAt, popupRequestMs: requestMs,
        documentResponseFromNavigationMs, domInteractiveMs, domContentLoadedMs, popupReplyMs: replyMs, popupModuleMs, popupListenMs, popupApplyMs,
        restoreComputeMs: restored.restoreMs - restored.restoreComputeStartMs, workerOpenResponseMs: restored.openResponseMs,
        backgroundEntryMs: restored.backgroundEntryMs, prepareMs: restored.prepareMs, wasmLoadedMs: restored.wasmLoadedMs });
      if (profileStages) stages.push(diagnoseStages(restored, popupTiming, startedAt));
      if (!diagnosticOnly && index === sampleCount - 1) listInteractions = await checkNativeList(browserCdp, popup.targetId);
      await browserCdp.send('Target.closeTarget', { targetId: popup.targetId }).catch(error => {
        // Chromium already dismisses the toolbar Popup when it loses focus.
        if (!error.message.includes('No target with given id found')) throw error;
      });
      await expect.poll(async () => !await findNativePopup(), {
        message: `${sample}: Popup should close before the next action`,
      }).toBe(true);
      await actionPage.close();
    }
    const budget = diagnosticOnly ? null : assessWakeBudgets(fixtureCount, samples);
    const sessionGuards = !diagnosticOnly && fixtureCount === 1
      ? await checkColdSessionGuards({ context, workerUrl: worker.url(), stopWorker, fixtureMaster })
      : undefined;
    const result = {
      browser: name, version: context.browser().version(), extension: path.relative(root, extension), artifact, fixtureCount,
      diagnosticTrace: trace,
      stageProfile: profileStages ? summarizeStages(stages) : undefined,
      listInteractions,
      sessionGuards,
      samples: samples.map(sample => Object.fromEntries(Object.entries(sample)
        .filter(([, value]) => Number.isFinite(value)).map(([key, value]) => [key, ms(value)]))),
      restoreMs: stats(samples.map(sample => sample.restoreMs)),
      restoreComputeMs: stats(samples.map(sample => sample.restoreComputeMs)),
      popupMs: stats(samples.map(sample => sample.popupMs)),
      presentationMs: samples.every(sample => Number.isFinite(sample.presentationMs)) ? stats(samples.map(sample => sample.presentationMs)) : null,
      budget, passed: budget?.passed ?? null,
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
  if (!diagnosticOnly) {
    assert(wakeBudgets[fixtureCount], 'Cold-wake gate requires a fixture size of 1 or 1000');
    assert(sampleCount >= minimumWakeSamples, `Cold-wake gate needs at least ${minimumWakeSamples} samples per browser`);
  }
  assert(!reportLabel || /^[a-z0-9-]{1,36}$/.test(reportLabel), 'Report label must be 1–36 lowercase ASCII letters, digits or hyphens');
  assert(!traceFirstRender || reportLabel, 'A diagnostic trace requires a separate report label');
  assert(!profileStages || reportLabel, 'Stage profiling requires a separate report label');
  const names = process.argv.slice(2).length ? process.argv.slice(2) : ['edge', 'helium'];
  const output = path.join(root, 'test-results');
  await fs.mkdir(output, { recursive: true });
  const filename = `wakeup${fixtureCount === 1 ? '' : '-' + fixtureCount}${reportLabel ? '.' + reportLabel : ''}.json`;
  const artifact = await extensionBuildHash(extension);
  const results = [];
  for (const name of names) {
    const samples = [];
    try {
      results.push(await run(name, artifact, samples));
    } catch (error) {
      const failures = [];
      for (let reason = error; reason && failures.length < 5; reason = reason.cause)
        failures.push(reason.message ?? String(reason));
      const incomplete = { artifact, fixtureCount, browser: name, samples, failures, completedBrowsers: results };
      await fs.writeFile(path.join(output, filename.replace(/\.json$/, '.incomplete.json')), JSON.stringify(incomplete, null, 2) + '\n');
      throw error;
    }
  }
  assert.equal(await extensionBuildHash(extension), artifact, 'The production build changed during measurement');
  await fs.writeFile(path.join(output, filename), JSON.stringify(results, null, 2) + '\n');
  if (!diagnosticOnly) {
    const failures = results.filter(result => !result.passed)
      .map(result => `${result.browser} (${result.budget.failures.join(', ')})`);
    assert(!failures.length, `ADR-0006 cold-wake budgets failed: ${failures.join('; ')}`);
  }
})().catch(error => { console.error(error); process.exitCode = 1; });
