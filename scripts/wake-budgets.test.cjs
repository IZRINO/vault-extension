const assert = require('node:assert/strict');
const { test } = require('node:test');
const { assessWakeBudgets } = require('./wake-budgets.cjs');

function batch(restoreMs, restoreComputeMs) {
  return Array.from({ length: 10 }, () => ({ restoreMs, restoreComputeMs }));
}

test('accepts timing at the single-entry and thousand-entry limits', () => {
  const one = batch(120, 6);
  one[9] = { restoreMs: 150, restoreComputeMs: 9 };
  const thousand = batch(130, 20);
  thousand[9] = { restoreMs: 300, restoreComputeMs: 29 };
  assert.equal(assessWakeBudgets(1, one).passed, true);
  assert.equal(assessWakeBudgets(1000, thousand).passed, true);
});

test('rejects a slower median even when the tail is inside budget', () => {
  const result = assessWakeBudgets(1, batch(120.01, 6.01));
  assert.equal(result.passed, false);
  assert.deepEqual(result.failures, ['worker.median', 'compute.median']);
});

test('keeps the slowest sample and checks unrounded timings', () => {
  const samples = batch(100, 17);
  samples[9] = { restoreMs: 300.001, restoreComputeMs: 29.001 };
  const result = assessWakeBudgets(1000, samples);
  assert.equal(result.passed, false);
  assert.deepEqual(result.failures, ['worker.max', 'compute.max']);
});

test('requires ten usable samples of a supported fixture size', () => {
  assert.throws(() => assessWakeBudgets(32, batch(100, 4)), /fixture size/);
  assert.throws(() => assessWakeBudgets(1, batch(100, 4).slice(1)), /at least 10/);
  const samples = batch(100, 4);
  samples[0].restoreComputeMs = Number.NaN;
  assert.throws(() => assessWakeBudgets(1, samples), /finite/);
});
