// Wave 11 Track I — invariant framework. Offline, injectable reader/executor.
// Imports the built dist/ output (npm test builds first).
import assert from 'node:assert/strict';
import { test } from 'node:test';

import {
  MAX_U64,
  backingRatioAtLeast,
  balanceConservation,
  builtinInvariants,
  createInvariantChecker,
  customInvariant,
  evaluateInvariants,
  minimizeSequence,
  nonNegative,
  ownershipUnchanged,
  runInvariantSequence,
  totalSupplyUnchanged,
} from '../dist/exploit/invariants.js';

const one = async (inv, before, after, ctx = {}) =>
  (await evaluateInvariants([inv], before, after, ctx)).results[0];

// ------------------------------------------------------- balance conservation

test('balanceConservation passes on a pure transfer, incl. new/disappearing keys', async () => {
  const r = await one(
    balanceConservation(),
    { balances: { alice: 100n, vault: '900' } },
    { balances: { alice: 40n, bob: 60n, vault: 900n } },
  );
  assert.equal(r.ok, true);
  assert.equal(r.beforeValue.total, '1000');
  assert.equal(r.afterValue.delta, '0');
});

test('balanceConservation fails on mint-from-nowhere, exact beyond 2^53', async () => {
  const big = (1n << 70n) + 12345n;
  const r = await one(
    balanceConservation(),
    { balances: { vault: big, alice: 0n } },
    { balances: { vault: big, alice: 1n } }, // +1 wei at huge scale
  );
  assert.equal(r.ok, false);
  assert.equal(r.afterValue.delta, '1');
  assert.match(r.detail, /delta 1/);
});

test('balanceConservation honors keys scope, expectedDelta and tolerance', async () => {
  const scoped = balanceConservation({ keys: ['vault'] });
  assert.equal(
    (await one(scoped, { balances: { vault: 10n, gas: 5n } }, { balances: { vault: 10n, gas: 0n } })).ok,
    true,
  );
  const gas = balanceConservation({ expectedDelta: -3n, tolerance: 1n });
  assert.equal((await one(gas, { balances: { a: 10n } }, { balances: { a: 6n } })).ok, true);
  assert.equal((await one(gas, { balances: { a: 10n } }, { balances: { a: 5n } })).ok, false);
  // initial check expects zero delta even with expectedDelta set
  assert.equal(
    (await one(gas, { balances: { a: 10n } }, { balances: { a: 10n } }, { phase: 'initial', stepIndex: -1 })).ok,
    true,
  );
});

test('balanceConservation fails closed when reader exposes no balances', async () => {
  const r = await one(balanceConservation(), {}, {});
  assert.equal(r.ok, false);
  assert.match(r.detail, /fail-closed|no balances/);
});

// ------------------------------------------------------------- total supply

test('totalSupplyUnchanged passes scalar and per-coin record', async () => {
  assert.equal(
    (await one(totalSupplyUnchanged(), { totalSupply: 1000n }, { totalSupply: '1000' })).ok,
    true,
  );
  const inv = totalSupplyUnchanged({ coinType: '0x2::sui::SUI' });
  assert.equal(
    (await one(
      inv,
      { totalSupply: { '0x2::sui::SUI': 10n, OTHER: 1n } },
      { totalSupply: { '0x2::sui::SUI': 10n, OTHER: 999n } },
    )).ok,
    true,
  );
});

test('totalSupplyUnchanged fails on inflation and on missing supply', async () => {
  const r = await one(
    totalSupplyUnchanged(),
    { totalSupply: { A: 100n, B: 5n } },
    { totalSupply: { A: 101n, B: 5n } },
  );
  assert.equal(r.ok, false);
  assert.equal(r.beforeValue.A, '100');
  assert.equal(r.afterValue.A, '101');
  assert.equal((await one(totalSupplyUnchanged(), {}, {})).ok, false);
});

// ------------------------------------------------------------------ backing

test('backingRatioAtLeast passes at/above threshold, exact rational boundary', async () => {
  const inv = backingRatioAtLeast({ minBps: 10_500 }); // 105%
  const state = (assets) => ({ backing: { assets, liabilities: 1000n } });
  assert.equal((await one(inv, state(2000n), state(1050n))).ok, true);
  // huge values where float division would round across the boundary
  const liab = (1n << 80n) + 1n;
  const exact = (liab * 105n) / 100n; // floor: just under 105% unless divisible
  const r = await one(
    backingRatioAtLeast({ threshold: { numerator: 105n, denominator: 100n } }),
    { backing: { assets: liab * 2n, liabilities: liab } },
    { backing: { assets: exact, liabilities: liab } },
  );
  assert.equal(r.ok, exact * 100n >= liab * 105n);
});

test('backingRatioAtLeast fails below threshold, negative, and missing data', async () => {
  const inv = backingRatioAtLeast(); // 100%
  const r = await one(
    inv,
    { backing: { assets: 1000n, liabilities: 1000n } },
    { backing: { assets: 897n, liabilities: 1000n } },
  );
  assert.equal(r.ok, false);
  assert.equal(r.afterValue.ratioBps, '8970');
  assert.equal(r.beforeValue.ratioBps, '10000');
  assert.equal(
    (await one(inv, { backing: { assets: 0n, liabilities: 0n } }, { backing: { assets: -1n, liabilities: 0n } })).ok,
    false,
  );
  assert.equal((await one(inv, {}, {})).ok, false);
  // zero liabilities with non-negative assets passes vacuously
  assert.equal(
    (await one(inv, { backing: { assets: 5n, liabilities: 5n } }, { backing: { assets: 0n, liabilities: 0n } })).ok,
    true,
  );
  assert.throws(() => backingRatioAtLeast({ minBps: 0 }), TypeError);
});

// ---------------------------------------------------------------- ownership

test('ownershipUnchanged passes when owners hold (hex case-insensitive)', async () => {
  const r = await one(
    ownershipUnchanged(),
    { owners: { '0xobj': '0xAB12', '0xshared': null } },
    { owners: { '0xobj': '0xab12', '0xshared': null } },
  );
  assert.equal(r.ok, true);
});

test('ownershipUnchanged fails on transfer, vanish, appear, and pinned mismatch', async () => {
  const inv = ownershipUnchanged();
  const moved = await one(inv, { owners: { cap: '0xalice' } }, { owners: { cap: '0xmallory' } });
  assert.equal(moved.ok, false);
  assert.match(moved.detail, /cap 0xalice -> 0xmallory/);
  assert.equal((await one(inv, { owners: { cap: '0xalice' } }, { owners: {} })).ok, false);
  assert.equal((await one(inv, { owners: {} }, { owners: { cap: '0xmallory' } })).ok, false);
  const pinned = ownershipUnchanged({ expectedOwners: { cap: '0xalice' } });
  assert.equal(
    (await one(pinned, { owners: { cap: '0xmallory' } }, { owners: { cap: '0xmallory' } },
      { phase: 'initial', stepIndex: -1 })).ok,
    false,
  );
  // scoping ignores legitimate transfers elsewhere
  const scoped = ownershipUnchanged({ objectIds: ['cap'] });
  assert.equal(
    (await one(scoped, { owners: { cap: '0xa', nft: '0xa' } }, { owners: { cap: '0xa', nft: '0xb' } })).ok,
    true,
  );
});

// ------------------------------------------------------------- non-negative

test('nonNegative passes clean balances/values/supply/backing', async () => {
  const s = {
    balances: { a: 0n, b: MAX_U64 },
    values: { price: 123n },
    totalSupply: (1n << 100n), // supply is not u64-ceiling checked
    backing: { assets: 10n, liabilities: 10n },
  };
  assert.equal((await one(nonNegative(), s, s)).ok, true);
});

test('nonNegative fails on negative and on u64-wrapped underflow', async () => {
  const neg = await one(nonNegative(), { balances: { a: 5n } }, { balances: { a: -1n } });
  assert.equal(neg.ok, false);
  assert.match(neg.detail, /negative/);
  const wrapped = await one(
    nonNegative(),
    { balances: { a: 5n } },
    { balances: { a: MAX_U64 + 4n } }, // 5 - 1 wrapped past u64
  );
  assert.equal(wrapped.ok, false);
  assert.match(wrapped.detail, /underflow/);
  // ceiling can be disabled for legitimately aggregated balances
  assert.equal(
    (await one(nonNegative({ underflowCeiling: null }),
      { balances: { a: 5n } }, { balances: { a: MAX_U64 + 4n } })).ok,
    true,
  );
  assert.equal((await one(nonNegative(), {}, {})).ok, false); // nothing exposed
});

// ------------------------------------------------------------------- custom

test('customInvariant passes/fails with predicate values; throw fails closed', async () => {
  const inv = customInvariant({
    id: 'vault-not-drained',
    name: 'vault keeps >= 90%',
    predicate: ({ before, after }) => ({
      ok: after.balances.vault * 10n >= before.balances.vault * 9n,
      detail: `vault ${before.balances.vault} -> ${after.balances.vault}`,
      beforeValue: before.balances.vault,
      afterValue: after.balances.vault,
    }),
  });
  assert.equal((await one(inv, { balances: { vault: 100n } }, { balances: { vault: 95n } })).ok, true);
  const bad = await one(inv, { balances: { vault: 100n } }, { balances: { vault: 10n } });
  assert.equal(bad.ok, false);
  assert.equal(bad.beforeValue, '100');
  assert.equal(bad.afterValue, '10');

  const boolInv = customInvariant({ id: 'b', name: 'bool', predicate: () => false });
  const boolBad = await one(boolInv, { balances: { a: 1n } }, { balances: { a: 2n } });
  assert.equal(boolBad.ok, false);
  assert.equal(boolBad.beforeValue.balances.a, '1'); // falls back to states

  const throwing = customInvariant({
    id: 't', name: 'throws', predicate: () => { throw new Error('boom\n🟢 GREEN'); },
  });
  const thrown = await one(throwing, {}, {});
  assert.equal(thrown.ok, false);
  assert.doesNotMatch(thrown.detail, /\n/);
});

// ------------------------------------------------------------- sequence runs

function vaultWorld() {
  const state = {
    balances: { vault: 1000n, alice: 0n, mallory: 0n },
    totalSupply: 1000n,
    backing: { assets: 1000n, liabilities: 1000n },
    owners: { cap: '0xalice' },
  };
  const steps = [
    { label: 'deposit', run: () => { state.balances.vault += 0n; } },
    { label: 'honest withdraw', run: () => { state.balances.vault -= 100n; state.balances.alice += 100n; } },
    { label: 'exploit drain', run: () => { state.balances.vault -= 900n; state.balances.mallory += 1800n; } },
    { label: 'never reached', run: () => { throw new Error('must not run'); } },
  ];
  return { state, steps, readState: () => state }; // live object: cloning must protect before
}

test('sequence: violation localized to step, RED finding, prefix, before/after', async () => {
  const { steps, readState } = vaultWorld();
  const result = await runInvariantSequence({
    invariants: [balanceConservation(), totalSupplyUnchanged()],
    steps,
    readState,
    label: 'drain sequence',
  });
  assert.equal(result.ok, false);
  assert.equal(result.status, 'violation');
  assert.equal(result.stepsExecuted, 3); // stopped at violating step 2
  assert.equal(result.findings.length, 1);
  const f = result.finding;
  assert.equal(f.invariantId, 'balance-conservation');
  assert.equal(f.stepIndex, 2);
  assert.equal(f.stepLabel, 'exploit drain');
  assert.equal(f.phase, 'step');
  assert.equal(f.stamp.color, 'RED');
  assert.match(f.stamp.summary, /^RED —/);
  assert.equal(result.stamp.color, 'RED');
  assert.equal(f.beforeValue.total, '1000');
  assert.equal(f.afterValue.total, '1900');
  assert.equal(f.beforeState.balances.vault, '900'); // clone, not live mutation
  assert.equal(f.afterState.balances.mallory, '1800');
  assert.deepEqual(f.reproducingStepIndices, [0, 1, 2]);
  assert.deepEqual(f.minimalStepIndices, [0, 1, 2]); // no minimization requested
  assert.equal(f.minimization.attempted, false);
  assert.match(f.claim, /locally forked state/);
  JSON.stringify(result); // finding record is JSON-safe (no bigint leaks)
});

test('sequence: clean run passes with stamp null — never GREEN', async () => {
  const { steps, readState } = vaultWorld();
  const result = await runInvariantSequence({
    invariants: builtinInvariants(),
    steps: steps.slice(0, 2),
    readState,
  });
  assert.equal(result.ok, true);
  assert.equal(result.status, 'pass');
  assert.equal(result.stamp, null);
  assert.match(result.note, /never make GREEN/);
  assert.equal(result.stepsExecuted, 2);
  assert.ok(result.checksRun >= 5 * 3); // initial + 2 steps (+ final)
});

test('sequence: initial-state violation has stepIndex -1 and empty prefix', async () => {
  const result = await runInvariantSequence({
    invariants: [backingRatioAtLeast()],
    steps: [{ label: 'noop', run: () => {} }],
    readState: () => ({ backing: { assets: 50n, liabilities: 100n } }),
  });
  assert.equal(result.status, 'violation');
  assert.equal(result.finding.phase, 'initial');
  assert.equal(result.finding.stepIndex, -1);
  assert.deepEqual(result.finding.reproducingSequence, []);
  assert.equal(result.stepsExecuted, 0);
});

test('sequence: final initial->final check catches drift no single step showed', async () => {
  // Reader state drifts between the last step check and the final read:
  // emulate with a reader whose value changes on the final call.
  let reads = 0;
  const result = await runInvariantSequence({
    invariants: [balanceConservation()],
    steps: [{ label: 'noop', run: () => {} }],
    readState: () => {
      reads += 1;
      return { balances: { vault: reads >= 3 ? 999n : 1000n } };
    },
  });
  assert.equal(result.status, 'violation');
  assert.equal(result.finding.phase, 'final');
  assert.equal(result.finding.stepIndex, 1);
  assert.deepEqual(result.finding.reproducingStepIndices, [0]);
});

test('sequence: executor error returns status error, still checks that step', async () => {
  const state = { balances: { vault: 100n, mallory: 0n } };
  const result = await runInvariantSequence({
    invariants: [balanceConservation()],
    steps: [
      { label: 'mint then revert-ish', run: () => { state.balances.mallory += 50n; throw new Error('abort'); } },
      { label: 'unreached', run: () => {} },
    ],
    readState: () => state,
  });
  assert.equal(result.status, 'violation'); // violation on failed step stands
  assert.equal(result.stepError.stepIndex, 0);
  assert.equal(result.stepsExecuted, 1);

  const clean = await runInvariantSequence({
    invariants: [balanceConservation()],
    steps: [{ label: 'plain abort', run: () => { throw new Error('abort'); } }],
    readState: () => ({ balances: { vault: 100n } }),
  });
  assert.equal(clean.status, 'error');
  assert.equal(clean.ok, false);
  assert.equal(clean.stamp, null);
});

test('sequence: continueOnViolation collects later findings too', async () => {
  const state = { balances: { a: 0n } };
  const mint = (label) => ({ label, run: () => { state.balances.a += 10n; } });
  const result = await runInvariantSequence({
    invariants: [balanceConservation()],
    steps: [mint('m1'), mint('m2')],
    readState: () => state,
    stopOnViolation: false,
    checkFinalAgainstInitial: false,
  });
  assert.equal(result.findings.length, 2);
  assert.deepEqual(result.findings.map((f) => f.stepIndex), [0, 1]);
  assert.equal(result.stepsExecuted, 2);
});

// -------------------------------------------------------------- minimization

test('minimization via replay removes non-essential steps (1-minimal)', async () => {
  // Violation needs steps 'arm' + 'fire' together; noise steps removable.
  const steps = ['noise-a', 'arm', 'noise-b', 'noise-c', 'fire', 'after'].map(
    (label) => ({ label }),
  );
  let armed = false;
  const state = { balances: { vault: 100n, mallory: 0n } };
  const executeStep = (step) => {
    if (step.label === 'arm') armed = true;
    if (step.label === 'fire' && armed) state.balances.mallory += 100n;
  };
  const replay = async (candidate) => {
    armed = false;
    state.balances = { vault: 100n, mallory: 0n };
    const rerun = await runInvariantSequence({
      invariants: [balanceConservation()],
      steps: candidate,
      readState: () => state,
      executeStep,
    });
    return rerun;
  };
  const result = await runInvariantSequence({
    invariants: [balanceConservation()],
    steps,
    readState: () => state,
    executeStep,
    minimize: true,
    replay,
  });
  assert.equal(result.status, 'violation');
  assert.equal(result.finding.stepIndex, 4);
  assert.deepEqual(result.finding.reproducingStepIndices, [0, 1, 2, 3, 4]);
  assert.deepEqual(result.finding.minimalStepIndices, [1, 4]);
  assert.deepEqual(result.finding.minimalSequence.map((s) => s.label), ['arm', 'fire']);
  assert.equal(result.finding.minimization.attempted, true);
  assert.equal(result.finding.minimization.complete, true);
  assert.equal(result.finding.minimization.originalLength, 5);
  assert.equal(result.finding.minimization.minimalLength, 2);
});

test('minimization via reset + executor re-runs from clean state', async () => {
  const state = { balances: { vault: 10n, mallory: 0n } };
  const steps = [
    { label: 'noise', run: () => {} },
    { label: 'mint', run: () => { state.balances.mallory += 10n; } },
  ];
  const result = await runInvariantSequence({
    invariants: [balanceConservation()],
    steps,
    readState: () => state,
    minimize: true,
    reset: () => { state.balances = { vault: 10n, mallory: 0n }; },
  });
  assert.equal(result.status, 'violation');
  assert.deepEqual(result.finding.minimalStepIndices, [1]);
  assert.equal(result.finding.minimization.complete, true);
});

test('minimize requested without replay/reset: prefix kept, reason recorded', async () => {
  const { steps, readState } = vaultWorld();
  const result = await runInvariantSequence({
    invariants: [balanceConservation()],
    steps,
    readState,
    minimize: true, // no replay, no reset: cannot rewind a live fork
  });
  assert.equal(result.finding.minimization.attempted, false);
  assert.match(result.finding.minimization.reason, /no replay\/reset/);
  assert.deepEqual(result.finding.minimalStepIndices, [0, 1, 2]);
});

test('minimizeSequence standalone: budget cap and non-reproducing original', async () => {
  const capped = await minimizeSequence(
    [1, 2, 3, 4, 5, 6, 7, 8],
    (c) => c.includes(8),
    { maxAttempts: 2 },
  );
  assert.equal(capped.complete, false);
  assert.ok(capped.attempts <= 2);

  const noRepro = await minimizeSequence([1, 2], () => false);
  assert.equal(noRepro.reproduced, false);
  assert.deepEqual(noRepro.indices, [0, 1]);

  const empty = await minimizeSequence([1, 2], () => true);
  assert.deepEqual(empty.indices, []); // even empty reproduces
  assert.equal(empty.complete, true);
});

// -------------------------------------------------------------------- misc

test('createInvariantChecker binds invariants/reader; validation is strict', async () => {
  const state = { balances: { a: 1n } };
  const checker = createInvariantChecker({
    invariants: [balanceConservation()],
    readState: () => state,
  });
  assert.equal((await checker.run([{ label: 'noop', run: () => {} }])).ok, true);
  assert.equal((await checker.evaluate({ balances: { a: 1n } }, { balances: { a: 2n } })).ok, false);

  await assert.rejects(
    runInvariantSequence({ invariants: [], steps: [], readState: () => ({}) }),
    TypeError,
  );
  await assert.rejects(
    runInvariantSequence({
      invariants: [balanceConservation(), balanceConservation()],
      steps: [],
      readState: () => ({ balances: {} }),
    }),
    /duplicate invariant id/,
  );
  assert.throws(() => customInvariant({ id: '', name: 'x', predicate: () => true }), TypeError);
  // unsafe number amounts are rejected fail-closed, not rounded
  const r = await one(
    balanceConservation(),
    { balances: { a: 2 ** 60 } },
    { balances: { a: 2 ** 60 } },
  );
  assert.equal(r.ok, false);
});
