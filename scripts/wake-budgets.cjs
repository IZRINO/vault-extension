const assert = require('node:assert/strict');

// ADR-0006. Keep these fixed across candidate builds and both browsers.
const wakeBudgets = {
  1: { worker: { median: 120, max: 150 }, compute: { median: 6, max: 9 } },
  1000: { worker: { median: 130, max: 300 }, compute: { median: 20, max: 29 } },
};
const minimumWakeSamples = 10;

function wakeStats(values) {
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  return {
    min: sorted[0],
    median: sorted.length % 2 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2,
    p90: sorted[Math.ceil(sorted.length * 0.9) - 1],
    max: sorted.at(-1),
  };
}

function assessWakeBudgets(fixtureCount, samples) {
  const limits = wakeBudgets[fixtureCount];
  assert(limits, 'Cold-wake budgets require a fixture size of 1 or 1000');
  assert(samples.length >= minimumWakeSamples, `Cold-wake budgets require at least ${minimumWakeSamples} samples`);
  assert(samples.every(({ restoreMs, restoreComputeMs }) =>
    Number.isFinite(restoreMs) && Number.isFinite(restoreComputeMs) && restoreComputeMs >= 0 && restoreMs >= restoreComputeMs),
  'Cold-wake samples must contain finite, ordered worker and compute timings');
  const worker = wakeStats(samples.map(sample => sample.restoreMs));
  const compute = wakeStats(samples.map(sample => sample.restoreComputeMs));
  const failures = [];
  for (const [name, actual] of Object.entries({ worker, compute })) {
    for (const field of ['median', 'max']) {
      if (actual[field] > limits[name][field]) failures.push(`${name}.${field}`);
    }
  }
  return { passed: !failures.length, limits, failures };
}

module.exports = { wakeBudgets, minimumWakeSamples, wakeStats, assessWakeBudgets };
