// Wave 11 Track A: liquidation boundary finder. Fully offline —
// injectable probe + snapshot/revert hooks, no fork, no network.
// A probe error must never be classified safe/liquidatable, and
// non-monotonic data must never be reported as a single bracket.
import { test } from 'node:test';
import assert from 'node:assert/strict';

import {
  BOUNDARY_FIDELITY,
  BoundaryInputError,
  boundaryStampCap,
  findLiquidationBoundary,
  forkBoundaryHooks,
  formatBoundaryResult,
} from '../dist/exploit/boundary.js';

test('binary search: monotonic threshold, exact bracket at step 1', async () => {
  const seen = [];
  const r = await findLiquidationBoundary({
    min: 0,
    max: 100,
    step: 1,
    probe: async (v) => {
      seen.push(v);
      return { liquidatable: v >= 37, evidence: { health: 100 - v } };
    },
  });
  assert.equal(r.status, 'bracketed');
  assert.deepEqual(
    { lastSafe: r.bracket.lastSafe, first: r.bracket.firstLiquidatable, width: r.bracket.width },
    { lastSafe: 36, first: 37, width: 1 },
  );
  assert.equal(r.bracket.exact, true);
  assert.equal(r.bracket.withinTolerance, true);
  assert.equal(r.monotonicity.consistent, true);
  assert.equal(r.monotonicity.coverage, 'probed-points-only');
  assert.ok(r.probeCount < 12, `binary search probed ${r.probeCount}`);
  assert.equal(new Set(seen).size, seen.length, 'no value probed twice');
  // Per-probe evidence records preserved.
  const at37 = r.probes.find((p) => p.value === 37);
  assert.equal(at37.liquidatable, true);
  assert.deepEqual(at37.evidence, { health: 63 });
  assert.equal(r.failedProbes, 0);
});

test('binary search: decreasing direction (collateral price)', async () => {
  const r = await findLiquidationBoundary({
    min: 1,
    max: 5,
    step: 0.5,
    direction: 'decreasing',
    parameter: { name: 'SUI price', kind: 'oracle-price', phase: 'setup', manipulation: 'feeder-impersonation' },
    probe: async (price) => price <= 2.5,
  });
  assert.equal(r.status, 'bracketed');
  assert.equal(r.bracket.lastSafe, 3);
  assert.equal(r.bracket.firstLiquidatable, 2.5);
  assert.equal(r.bracket.width, 0.5);
  assert.equal(r.bracket.exact, true);
  assert.equal(r.stampCap.cap, 'YELLOW');
});

test('binary search: tolerance-only bracket straddles threshold', async () => {
  const r = await findLiquidationBoundary({
    min: 0,
    max: 10,
    tolerance: 0.01,
    probe: async (v) => ({ liquidatable: v >= Math.PI }),
  });
  assert.equal(r.status, 'bracketed');
  assert.ok(r.bracket.width <= 0.01);
  assert.ok(r.bracket.lastSafe < Math.PI);
  assert.ok(r.bracket.firstLiquidatable >= Math.PI);
  assert.equal(r.step, null);
});

test('linear scan: exact bracket, full-grid monotonicity coverage', async () => {
  const r = await findLiquidationBoundary({
    min: 0,
    max: 20,
    step: 2,
    mode: 'linear-scan',
    probe: async (v) => v >= 13,
  });
  assert.equal(r.status, 'bracketed');
  assert.equal(r.bracket.lastSafe, 12);
  assert.equal(r.bracket.firstLiquidatable, 14);
  assert.equal(r.probeCount, 11);
  assert.equal(r.monotonicity.coverage, 'linear-grid');
  assert.match(r.monotonicity.note, /every grid point/);
});

test('linear scan: far endpoint included when range is not a step multiple', async () => {
  const values = [];
  const r = await findLiquidationBoundary({
    min: 0,
    max: 100,
    step: 30,
    mode: 'linear-scan',
    probe: async (v) => {
      values.push(v);
      return v >= 95;
    },
  });
  assert.deepEqual(values, [0, 30, 60, 90, 100]);
  assert.equal(r.bracket.lastSafe, 90);
  assert.equal(r.bracket.firstLiquidatable, 100);
});

test('non-monotonic linear data: reported, no fake bracket', async () => {
  const r = await findLiquidationBoundary({
    min: 0,
    max: 100,
    step: 10,
    mode: 'linear-scan',
    // Liquidatable island, safe again, liquidatable again.
    probe: async (v) => (v >= 30 && v < 50) || v >= 80,
  });
  assert.equal(r.status, 'non-monotonic');
  assert.equal(r.bracket, null);
  assert.equal(r.monotonicity.consistent, false);
  assert.ok(r.monotonicity.violations.length >= 1);
  assert.equal(r.monotonicity.violations[0].liquidatableValue, 30);
  assert.equal(r.monotonicity.violations[0].safeValue, 50);
  assert.ok(r.transitions.length >= 3);
  assert.match(r.notes.join('\n'), /no single liquidation boundary/);
});

test('monotonicity samples catch an interior island binary search would miss', async () => {
  const probe = async (v) => v >= 40 && v <= 60;
  const blind = await findLiquidationBoundary({ min: 0, max: 100, step: 1, probe });
  // Endpoints safe: honest all-safe over probed points, with the
  // coverage caveat stated — not a claim about the interior.
  assert.equal(blind.status, 'all-safe');
  assert.match(blind.notes.join('\n'), /interior/);

  const sampled = await findLiquidationBoundary({
    min: 0,
    max: 100,
    step: 1,
    monotonicitySamples: 11,
    probe,
  });
  assert.equal(sampled.status, 'non-monotonic');
  assert.equal(sampled.bracket, null);
  assert.equal(sampled.monotonicity.coverage, 'sampled-grid');
  // Sampled endpoints are reused, never re-probed.
  const values = sampled.probes.map((p) => p.value);
  assert.equal(new Set(values).size, values.length);
});

test('edge cases: all-safe and all-liquidatable (binary + linear)', async () => {
  const safe = await findLiquidationBoundary({
    min: 0, max: 10, step: 1, probe: async () => false,
  });
  assert.equal(safe.status, 'all-safe');
  assert.equal(safe.bracket, null);
  assert.equal(safe.probeCount, 2);

  const liq = await findLiquidationBoundary({
    min: 0, max: 10, step: 1, probe: async () => true,
  });
  assert.equal(liq.status, 'all-liquidatable');
  assert.equal(liq.bracket, null);

  const liqLinear = await findLiquidationBoundary({
    min: 0, max: 4, step: 1, mode: 'linear-scan', probe: async () => true,
  });
  assert.equal(liqLinear.status, 'all-liquidatable');
  assert.equal(liqLinear.probeCount, 5);
  assert.match(liqLinear.notes.join('\n'), /every grid point/);
});

test('probe failure (binary, abort): error is unknown, never safe', async () => {
  const r = await findLiquidationBoundary({
    min: 0,
    max: 100,
    step: 1,
    probe: async (v) => {
      if (v === 50) throw new Error('abort 1502 invalid_price (stale oracle)');
      return v >= 60;
    },
  });
  assert.equal(r.status, 'probe-error');
  assert.equal(r.failedProbes, 1);
  const failed = r.probes.find((p) => p.status === 'error');
  assert.equal(failed.value, 50);
  assert.equal(failed.liquidatable, null);
  assert.match(failed.error, /1502/);
  // Endpoints still give a wide, honestly-labelled bracket.
  assert.equal(r.bracket.lastSafe, 0);
  assert.equal(r.bracket.firstLiquidatable, 100);
  assert.equal(r.bracket.withinTolerance, false);
  assert.equal(r.bracket.exact, false);
});

test('probe failure (linear, continue): gap disclosed, bracket widened', async () => {
  const r = await findLiquidationBoundary({
    min: 0,
    max: 20,
    step: 2,
    mode: 'linear-scan',
    onProbeError: 'continue',
    probe: async (v) => {
      if (v === 12) throw new Error('transient RPC failure');
      return v >= 13;
    },
  });
  assert.equal(r.status, 'bracketed');
  assert.equal(r.failedProbes, 1);
  assert.equal(r.bracket.lastSafe, 10);
  assert.equal(r.bracket.firstLiquidatable, 14);
  assert.equal(r.bracket.width, 4);
  assert.equal(r.bracket.exact, false);
  assert.match(r.notes.join('\n'), /unclassified gap/);
});

test('malformed probe return is a probe error, not a classification', async () => {
  const r = await findLiquidationBoundary({
    min: 0, max: 10, step: 1,
    probe: async () => ({ liquidatable: 'yes' }),
  });
  assert.equal(r.status, 'probe-error');
  assert.equal(r.probes[0].liquidatable, null);
  assert.match(r.probes[0].error, /liquidatable: boolean/);
});

test('max-probes guard stops the search and says so', async () => {
  const r = await findLiquidationBoundary({
    min: 0,
    max: 1_000_000,
    step: 1,
    maxProbes: 5,
    probe: async (v) => v >= 500_000,
  });
  assert.equal(r.status, 'max-probes-exceeded');
  assert.equal(r.probeCount, 5);
  assert.equal(r.bracket.withinTolerance, false);
  assert.match(r.notes.join('\n'), /maxProbes=5 guard/);
});

test('snapshot/revert hooks isolate probes and restore baseline', async () => {
  const log = [];
  let state = 0; // mutated by every probe; revert must reset it
  const r = await findLiquidationBoundary({
    min: 0,
    max: 16,
    step: 1,
    hooks: {
      snapshot: async () => {
        log.push('snapshot');
        return 'snap-1';
      },
      revert: async (id) => {
        log.push(`revert:${id}`);
        state = 0;
      },
    },
    probe: async (v, ctx) => {
      log.push(`probe:${v}:state=${state}:reverted=${ctx.revertedBefore}`);
      state += 1;
      // Only correct if every probe starts from clean baseline state.
      return { liquidatable: v >= 9 && state === 1, evidence: { ctxIndex: ctx.index, snapshotId: ctx.snapshotId } };
    },
  });
  assert.equal(r.status, 'bracketed');
  assert.equal(r.bracket.lastSafe, 8);
  assert.equal(r.bracket.firstLiquidatable, 9);
  assert.equal(r.snapshotId, 'snap-1');
  assert.equal(r.restored, true);
  assert.equal(log[0], 'snapshot');
  assert.equal(log.filter((l) => l === 'snapshot').length, 1);
  // Revert before every probe after the first, plus final restore.
  assert.equal(
    log.filter((l) => l.startsWith('revert:')).length,
    r.probeCount,
  );
  assert.ok(log.every((l) => !l.includes('state=') || l.includes('state=0')));
  assert.equal(r.probes[0].revertedBefore, false);
  assert.ok(r.probes.slice(1).every((p) => p.revertedBefore));
  assert.match(r.notes.join('\n'), /separately-reverted states/);
});

test('hook failures: snapshot failure probes nothing; revert failure stops', async () => {
  let probed = 0;
  const snapFail = await findLiquidationBoundary({
    min: 0, max: 10, step: 1,
    hooks: {
      snapshot: async () => { throw new Error('attach mode: no owned engine'); },
      revert: async () => {},
    },
    probe: async () => { probed += 1; return false; },
  });
  assert.equal(snapFail.status, 'hook-error');
  assert.equal(snapFail.probeCount, 0);
  assert.equal(probed, 0);
  assert.match(snapFail.hookError, /baseline snapshot failed/);

  const revertFail = await findLiquidationBoundary({
    min: 0, max: 10, step: 1,
    hooks: {
      snapshot: async () => 'snap-x',
      revert: async () => { throw new Error('engine restart failed'); },
    },
    probe: async (v) => v >= 5,
  });
  assert.equal(revertFail.status, 'hook-error');
  assert.equal(revertFail.probeCount, 1, 'no probe runs on unknown state');
  assert.match(revertFail.hookError, /revert to baseline/);
});

test('forkBoundaryHooks adapts a Fork-shaped object', async () => {
  const calls = [];
  const hooks = forkBoundaryHooks({
    snapshot: async () => { calls.push('snapshot'); return 'snap-42'; },
    revert: async (id) => { calls.push(`revert:${id}`); },
  });
  const r = await findLiquidationBoundary({
    min: 0, max: 4, step: 1, hooks, probe: async (v) => v >= 3,
  });
  assert.equal(r.bracket.firstLiquidatable, 3);
  assert.equal(calls[0], 'snapshot');
  assert.ok(calls.slice(1).every((c) => c === 'revert:snap-42'));
  assert.throws(() => forkBoundaryHooks({}), BoundaryInputError);
});

test('stamp cap: manipulated oracle/time caps honestly, never GREEN', () => {
  // Setup-phase feeder impersonation -> YELLOW.
  assert.equal(
    boundaryStampCap({ name: 'price', kind: 'oracle-price', manipulation: 'feeder-impersonation', phase: 'setup' }).cap,
    'YELLOW',
  );
  // Exploit-phase warp -> RED (stamp EXPLOIT_RED_KINDS).
  const red = boundaryStampCap({ name: 'clock', kind: 'time', manipulation: 'warp', phase: 'exploit' });
  assert.equal(red.cap, 'RED');
  assert.match(red.note, /labels alone never GREEN/);
  // Oracle price defaults to manipulated even when undeclared.
  const undeclared = boundaryStampCap({ name: 'price', kind: 'oracle-price' });
  assert.equal(undeclared.cap, 'YELLOW');
  assert.equal(undeclared.mayGradeWorse, true);
  // Declared permissionless/read-only -> no cap from the search itself.
  const none = boundaryStampCap({ name: 'borrow amount', kind: 'borrow-amount' });
  assert.equal(none.cap, null);
  assert.match(none.note, /computeStamp/);
});

test('invalid options throw BoundaryInputError', async () => {
  const probe = async () => false;
  await assert.rejects(findLiquidationBoundary({ min: 10, max: 10, probe }), BoundaryInputError);
  await assert.rejects(findLiquidationBoundary({ min: 0, max: 10, tolerance: 0, probe }), BoundaryInputError);
  await assert.rejects(findLiquidationBoundary({ min: 0, max: 10, step: -1, probe }), BoundaryInputError);
  await assert.rejects(findLiquidationBoundary({ min: 0, max: 10, maxProbes: 0, probe }), BoundaryInputError);
  await assert.rejects(
    findLiquidationBoundary({ min: 0, max: 10, hooks: { snapshot: async () => 'x' }, probe }),
    BoundaryInputError,
  );
  await assert.rejects(findLiquidationBoundary({ min: 0, max: 10 }), BoundaryInputError);
});

test('formatBoundaryResult carries bracket, cap and fidelity', async () => {
  const r = await findLiquidationBoundary({
    min: 0, max: 10, step: 1,
    parameter: { name: 'warp seconds', kind: 'time', manipulation: 'warp', phase: 'setup', unit: 's' },
    probe: async (v) => v >= 7,
  });
  const text = formatBoundaryResult(r);
  assert.match(text, /lastSafe=6 firstLiquidatable=7/);
  assert.match(text, /stamp cap: YELLOW/);
  assert.ok(text.includes(BOUNDARY_FIDELITY));
  assert.match(text, /not exact network, time, randomness, or economics/);
});
