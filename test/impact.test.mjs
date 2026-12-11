// Impact assertion unit tests: pure functions + closure-based async helpers.
// Fully offline; no fork, no network. Imports the built module directly
// (src/sdk/index.ts re-export is builder B's file, not required here).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  ImpactAssertionError,
  balanceDelta,
  drainedPct,
  expectBalanceDelta,
  expectBalanceDeltaBy,
  expectBalanceGain,
  expectBalanceGainBy,
  expectBalanceLoss,
  expectBalanceLossBy,
  expectBricked,
  expectDrain,
  expectDrainBy,
  expectFrozen,
  expectWorks,
  measureDelta,
  toBalance,
  toSignedDelta,
} from '../dist/sdk/impact.js';

const abortResult = (code = 7, digest = 'AbortDigest111') => ({
  digest,
  effects: {
    status: {
      success: false,
      error: {
        description: 'MoveAbort in vault::withdraw',
        errorDetails: { oneofKind: 'abort', abort: { abortCode: BigInt(code) } },
      },
    },
  },
});

// --- balanceDelta / toBalance ---------------------------------------------

test('balanceDelta: gain, loss, unchanged, exact beyond 2^53', () => {
  assert.equal(balanceDelta(100n, 250n), 150n);
  assert.equal(balanceDelta(250n, 100n), -150n);
  assert.equal(balanceDelta(100n, 100n), 0n);
  const huge = 2n ** 70n + 12345n;
  assert.equal(balanceDelta(huge, huge - 1n), -1n);
  assert.equal(balanceDelta(0n, huge), huge);
});

test('balanceDelta: accepts safe-integer numbers and decimal strings', () => {
  assert.equal(balanceDelta(100, '250'), 150n);
  assert.equal(balanceDelta(' 100 ', 100), 0n);
  assert.equal(toBalance('00042'), 42n);
});

test('balanceDelta/toBalance: rejects lossy or invalid inputs', () => {
  assert.throws(() => balanceDelta(-1n, 0n), /before balance must be >= 0/);
  assert.throws(() => balanceDelta(0n, -5), /safe integer/);
  assert.throws(() => balanceDelta(1.5, 2n), /safe integer/);
  assert.throws(() => balanceDelta(Number.MAX_SAFE_INTEGER + 1, 0n), /safe integer/);
  assert.throws(() => balanceDelta('1.5', 2n), /decimal integer/);
  assert.throws(() => balanceDelta('0x10', 2n), /decimal integer/);
  assert.throws(() => balanceDelta('', 2n), /decimal integer/);
  assert.throws(() => balanceDelta(null, 2n), /must be a bigint/);
  assert.throws(() => balanceDelta(undefined, 2n), /must be a bigint/);
});

// --- expectDrain ------------------------------------------------------------

test('expectDrain: passes at and above the threshold, returns measurements', () => {
  const r = expectDrain(1_000_000n, 5_000n, 99);
  assert.equal(r.before, 1_000_000n);
  assert.equal(r.after, 5_000n);
  assert.equal(r.drained, 995_000n);
  assert.equal(r.drainedPct, 99.5);
  assert.equal(r.minPct, 99);
  // Inclusive boundary: exactly minPct drained passes.
  assert.equal(expectDrain(1000n, 10n, 99).drainedPct, 99);
  assert.equal(expectDrain(1000n, 0n, 100).drainedPct, 100);
  // Fractional percentages.
  expectDrain(2000n, 10n, 99.5);
  expectDrain(1_000_000n, 999_000n, 0.1);
  // minPct 0: no increase is enough.
  expectDrain(100n, 100n, 0);
  expectDrain(0n, 0n, 0);
});

test('expectDrain: exact boundary at huge magnitudes (no float rounding)', () => {
  const before = 10n ** 30n;
  // Exactly 99% drained passes; one unit short fails.
  expectDrain(before, before / 100n, 99);
  assert.throws(
    () => expectDrain(before, before / 100n + 1n, 99),
    (err) => err instanceof ImpactAssertionError && err.kind === 'drain',
  );
});

test('expectDrain: failure message carries label, numbers, and requirement', () => {
  assert.throws(
    () => expectDrain(1000n, 500n, 99, { label: 'vault drain' }),
    (err) => {
      assert.ok(err instanceof ImpactAssertionError);
      assert.equal(err.name, 'ImpactAssertionError');
      assert.match(err.message, /expectDrain \[vault drain\]/);
      assert.match(err.message, /at least 99% drained/);
      assert.match(err.message, /only 50% drained/);
      assert.match(err.message, /before=1000, after=500, drained=500/);
      assert.equal(err.details.before, 1000n);
      assert.equal(err.details.drainedPct, 50);
      return true;
    },
  );
});

test('expectDrain: increase, zero-before, and bad minPct all fail clearly', () => {
  assert.throws(() => expectDrain(100n, 150n, 1), /balance increased instead of draining/);
  assert.throws(() => expectDrain(100n, 101n, 0), /balance increased/);
  assert.throws(
    () => expectDrain(0n, 0n, 50),
    /before balance is 0, so no drain can be demonstrated/,
  );
  assert.throws(() => expectDrain(0n, 10n, 0), /before balance is 0/);
  for (const bad of [-1, 100.1, NaN, Infinity, '99']) {
    assert.throws(() => expectDrain(100n, 0n, bad), /minPct must be a finite number/);
  }
  assert.throws(() => expectDrain(-100n, 0n, 99), /before balance must be >= 0/);
});

// --- expectBricked ----------------------------------------------------------

test('expectBricked: throw, rejection, and abort-result all count; returns failure', async () => {
  const thrown = new Error('MoveAbort code 7');
  assert.equal(await expectBricked(() => { throw thrown; }), thrown);
  assert.equal(
    await expectBricked(async () => { throw thrown; }),
    thrown,
  );
  const aborted = abortResult(7);
  assert.equal(await expectBricked(async () => aborted), aborted);
  // Nested transaction.effects shape too.
  const nested = { transaction: abortResult(3) };
  assert.equal(await expectBricked(async () => nested), nested);
});

test('expectBricked: success fails the assertion, naming the digest', async () => {
  await assert.rejects(
    () => expectBricked(async () => ({ digest: 'OkDigest222' }), { label: 'withdraw' }),
    (err) => {
      assert.ok(err instanceof ImpactAssertionError);
      assert.equal(err.kind, 'bricked');
      assert.match(err.message, /expectBricked \[withdraw\]/);
      assert.match(err.message, /but it succeeded \(digest OkDigest222\)/);
      return true;
    },
  );
});

test('expectBricked: match pins abort code / substring / RegExp', async () => {
  await expectBricked(async () => abortResult(7), { match: 7 });
  await expectBricked(async () => { throw new Error('aborted with code 9'); }, { match: 9 });
  await expectBricked(async () => abortResult(7), { match: 'vault::withdraw' });
  await expectBricked(async () => abortResult(7), { match: /MoveAbort/ });

  await assert.rejects(
    () => expectBricked(async () => abortResult(7), { match: 8 }),
    /wanted abort code 8, got: transaction aborted with abort code 7/,
  );
  await assert.rejects(
    () => expectBricked(async () => { throw new Error('RPC timeout'); }, { match: 'MoveAbort' }),
    /wanted MoveAbort, got: RPC timeout/,
  );
  await assert.rejects(() => expectBricked('nope'), /fn must be a function/);
});

// --- expectFrozen -----------------------------------------------------------

test('expectFrozen pair form: control works, exploit-then-retry fails', async () => {
  const order = [];
  const r = await expectFrozen(
    async () => { order.push('control'); return { digest: 'ControlOk' }; },
    async () => { order.push('exploit'); throw new Error('MoveAbort code 7: frozen'); },
    { label: 'withdrawals frozen', match: 7 },
  );
  assert.deepEqual(order, ['control', 'exploit']); // strictly sequential
  assert.equal(r.control.digest, 'ControlOk');
  assert.match(r.exploit.message, /frozen/);
  assert.equal(r.probe, undefined);
});

test('expectFrozen: control failure is unproven and exploit never runs', async () => {
  let exploitRan = false;
  await assert.rejects(
    () =>
      expectFrozen(
        async () => abortResult(1),
        async () => { exploitRan = true; },
      ),
    (err) => {
      assert.ok(err instanceof ImpactAssertionError);
      assert.equal(err.kind, 'frozen');
      assert.match(err.message, /control operation failed, so a freeze cannot be proven/);
      assert.match(err.message, /exploit was not run/);
      assert.equal(err.details.phase, 'control');
      return true;
    },
  );
  assert.equal(exploitRan, false);
});

test('expectFrozen pair form: exploit-side success means not frozen', async () => {
  await assert.rejects(
    () =>
      expectFrozen(
        async () => ({ digest: 'ControlOk' }),
        async () => ({ digest: 'StillWorks' }),
      ),
    /exploit-side attempt also succeeded, so nothing is frozen \(digest StillWorks\)/,
  );
  // Wrong failure shape is also called out.
  await assert.rejects(
    () =>
      expectFrozen(
        async () => ({}),
        async () => { throw new Error('RPC timeout'); },
        { match: 'MoveAbort' },
      ),
    /failed, but not as expected: wanted MoveAbort, got: RPC timeout/,
  );
});

test('expectFrozen probe form: control ok, exploit lands, probe fails', async () => {
  const order = [];
  const r = await expectFrozen(
    async () => { order.push('control'); return 'c'; },
    async () => { order.push('exploit'); return { digest: 'FreezeTx' }; },
    {
      probeFn: async () => { order.push('probe'); return abortResult(7); },
      match: 7,
    },
  );
  assert.deepEqual(order, ['control', 'exploit', 'probe']);
  assert.equal(r.control, 'c');
  assert.equal(r.exploit.digest, 'FreezeTx');
  assert.equal(r.probe.digest, 'AbortDigest111');
});

test('expectFrozen probe form: exploit failure and probe success both fail', async () => {
  let probeRan = false;
  await assert.rejects(
    () =>
      expectFrozen(
        async () => ({}),
        async () => { throw new Error('attack reverted'); },
        { probeFn: async () => { probeRan = true; } },
      ),
    /exploit itself failed, so a freeze cannot be proven; probe was not run/,
  );
  assert.equal(probeRan, false);

  await assert.rejects(
    () =>
      expectFrozen(
        async () => ({}),
        async () => ({ digest: 'FreezeTx' }),
        { probe: async () => ({ digest: 'StillWorks' }) }, // alias works
      ),
    /legitimate operation still succeeded afterwards, so nothing is frozen/,
  );

  await assert.rejects(() => expectFrozen(null, async () => {}), /must both be functions/);
  await assert.rejects(
    () => expectFrozen(async () => {}, async () => {}, { probeFn: 42 }),
    /probeFn must be a function/,
  );
});

// --- Async balance helpers --------------------------------------------------

test('measureDelta: reads around the action, exact delta, returns result', async () => {
  let balance = 1_000n;
  const reads = [];
  const r = await measureDelta(
    async () => { reads.push(balance); return balance; },
    async () => { balance = 1_750n; return { digest: 'ExploitTx' }; },
  );
  assert.deepEqual(reads, [1_000n, 1_750n]);
  assert.equal(r.before, 1_000n);
  assert.equal(r.after, 1_750n);
  assert.equal(r.delta, 750n);
  assert.equal(r.result.digest, 'ExploitTx');
});

test('measureDelta: action error propagates, no delta invented', async () => {
  let balance = 500n;
  await assert.rejects(
    () =>
      measureDelta(
        async () => balance,
        async () => { balance = 0n; throw new Error('exploit reverted'); },
      ),
    /exploit reverted/,
  );
});

test('expectDrainBy: drains around the exploit; failure carries numbers', async () => {
  let vault = 2_000_000n;
  const r = await expectDrainBy(
    async () => vault,
    async () => { vault = 1_000n; return 'done'; },
    99,
    { label: 'vault drain' },
  );
  assert.equal(r.drained, 1_999_000n);
  assert.equal(r.drainedPct, 99.95);
  assert.equal(r.result, 'done');

  vault = 2_000_000n;
  await assert.rejects(
    () =>
      expectDrainBy(
        async () => vault,
        async () => { vault = 1_500_000n; },
        99,
        { label: 'vault drain' },
      ),
    /expectDrain \[vault drain\]: expected at least 99% drained, but only 25% drained \(before=2000000, after=1500000, drained=500000, shortfall=1480000; needed drained >= 1980000 \(remaining <= 20000\)\)/,
  );

  // Bad minPct is rejected before the exploit runs.
  let ran = false;
  await assert.rejects(
    () => expectDrainBy(async () => 100n, async () => { ran = true; }, 101),
    /minPct must be a finite number/,
  );
  assert.equal(ran, false);
});

// --- drainedPct / drain floors ----------------------------------------------

test('drainedPct: exact, negative on growth, zero-before rules', () => {
  assert.equal(drainedPct(1000n, 5n), 99.5);
  assert.equal(drainedPct(3n, 2n), 33.333333); // floored at 6dp, not rounded up
  assert.equal(drainedPct(100n, 150n), -50);
  assert.equal(drainedPct(0n, 0n), 0);
  assert.throws(() => drainedPct(0n, 1n), /drained percentage is undefined/);
});

test('expectDrain: minDrained floor and maxRemaining cap, shortfall named', () => {
  const r = expectDrain(1_000_000n, 5_000n, 99, {
    minDrained: 900_000n,
    maxRemaining: 10_000n,
  });
  assert.equal(r.remaining, 5_000n);
  assert.equal(r.requiredDrained, 990_000n); // pct binds hardest here
  assert.equal(r.shortfall, 0n);

  // 99% of dust passes the pct but not the absolute floor.
  assert.throws(
    () => expectDrain(100n, 1n, 99, { minDrained: 1_000_000n, label: 'vault' }),
    (err) => {
      assert.match(err.message, /below the absolute floor 1000000/);
      assert.match(err.message, /shortfall=999901/);
      assert.match(err.message, /exceeds the before balance/);
      assert.equal(err.details.requiredDrained, 1_000_000n);
      return true;
    },
  );
  // Pct met, remaining cap missed.
  assert.throws(
    () => expectDrain(10_000n, 100n, 99, { maxRemaining: 50n }),
    /remaining 100 exceeds the cap 50 \(before=10000, after=100, drained=9900, shortfall=50; needed drained >= 9950 \(remaining <= 50\)\)/,
  );
  assert.throws(
    () => expectDrain(100n, 0n, 99, { minDrained: -1n }),
    /minDrained must be >= 0/,
  );
});

// --- Balance delta assertions ------------------------------------------------

test('expectBalanceDelta: exact signed, tolerance, clear failure', () => {
  const r = expectBalanceDelta(100n, 1_100n, 1_000n);
  assert.equal(r.delta, 1_000n);
  assert.equal(r.difference, 0n);
  expectBalanceDelta(1_100n, 100n, '-1000'); // signed string
  expectBalanceDelta(100n, 1_095n, 1_000n, { tolerance: 5n }); // gas noise
  assert.equal(toSignedDelta('+42'), 42n);
  assert.throws(() => toSignedDelta(1.5), /safe integer/);
  assert.throws(() => toSignedDelta('0x10'), /signed decimal integer/);

  assert.throws(
    () => expectBalanceDelta(100n, 600n, 1_000n, { label: 'attacker profit' }),
    (err) => {
      assert.ok(err instanceof ImpactAssertionError);
      assert.equal(err.kind, 'delta');
      assert.match(
        err.message,
        /expectBalanceDelta \[attacker profit\]: expected balance delta of \+1000, but delta was \+500 \(before=100, after=600, difference=-500\)/,
      );
      assert.equal(err.details.difference, -500n);
      return true;
    },
  );
  assert.throws(
    () => expectBalanceDelta(100n, 1_090n, 1_000n, { tolerance: 5n }),
    /expected balance delta of \+1000 \(±5\), but delta was \+990/,
  );
});

test('expectBalanceGain/Loss: floors, direction-aware failure messages', () => {
  assert.equal(expectBalanceGain(100n, 350n, 250n).excess, 0n);
  assert.equal(expectBalanceLoss(350n, 100n, 250n).loss, 250n);
  expectBalanceGain(100n, 100n, 0n); // 0 floor = did not lose, documented
  expectBalanceLoss(100n, 100n, 0n);

  assert.throws(
    () => expectBalanceGain(100n, 40n, 10n, { label: 'attacker' }),
    /expectBalanceGain \[attacker\]: expected a gain of at least 10, but balance fell by 60 instead of gaining \(before=100, after=40, delta=-60, shortfall=70\)/,
  );
  assert.throws(
    () => expectBalanceGain(100n, 100n, 10n),
    /balance was unchanged/,
  );
  assert.throws(
    () => expectBalanceLoss(100n, 160n, 10n, { label: 'victim' }),
    /expectBalanceLoss \[victim\]: expected a loss of at least 10, but balance gained 60 instead of losing/,
  );
  assert.throws(() => expectBalanceGain(100n, 200n, -1n), /minGain must be >= 0/);
  assert.throws(() => expectBalanceLoss(100n, 0n, 'x'), /minLoss as a string/);
});

// --- expectBricked match hardening / expectWorks -----------------------------

test('expectBricked: bad match rejected before fn runs', async () => {
  let ran = false;
  for (const bad of [-1, 1.5, '', {}, null]) {
    await assert.rejects(
      () => expectBricked(async () => { ran = true; }, { match: bad }),
      /match/,
    );
  }
  assert.equal(ran, false);
});

test('expectBricked: abort code from cause chain and message spellings', async () => {
  const wrapped = new Error('execute failed', {
    cause: Object.assign(new Error('inner'), { abortCode: '7' }),
  });
  await expectBricked(async () => { throw wrapped; }, { match: 7 });
  await expectBricked(
    async () => { throw new Error('MoveAbort(0x2::vault, 7) in withdraw'); },
    { match: 7 },
  );
  await expectBricked(
    async () => { throw new Error('abort_code=7'); },
    { match: 7 },
  );
  await expectBricked(
    async () => { throw new Error('aborted with code: 7'); },
    { match: 7 },
  );
  // A generic transport/RPC code is not a Move abort code.
  const rpc = Object.assign(new Error('RPC error'), { code: 7 });
  await assert.rejects(
    () => expectBricked(async () => { throw rpc; }, { match: 7 }),
    /wanted abort code 7, got: RPC error/,
  );
  // A global RegExp must match on every use, not alternate via lastIndex.
  const global = /MoveAbort/g;
  await expectBricked(async () => abortResult(7), { match: global });
  await expectBricked(async () => abortResult(7), { match: global });
  assert.equal(global.lastIndex, 0); // caller's RegExp untouched
});

test('expectWorks: selectivity control passes and fails clearly', async () => {
  assert.deepEqual(
    await expectWorks(async () => ({ digest: 'OkDigest' })),
    { digest: 'OkDigest' },
  );
  await assert.rejects(
    () => expectWorks(async () => abortResult(7), { label: 'unaffected user' }),
    (err) => {
      assert.ok(err instanceof ImpactAssertionError);
      assert.equal(err.kind, 'works');
      assert.match(err.message, /expectWorks \[unaffected user\]/);
      assert.match(err.message, /but it failed: transaction aborted with abort code 7/);
      assert.equal(err.details.abortCode, 7n);
      return true;
    },
  );
  await assert.rejects(() => expectWorks('nope'), /fn must be a function/);
});

// --- expectFrozen multi-probe -------------------------------------------------

test('expectFrozen probes: all legitimate ops frozen, structured failures', async () => {
  const order = [];
  const r = await expectFrozen(
    async () => { order.push('control'); return 'c'; },
    async () => { order.push('exploit'); return { digest: 'FreezeTx' }; },
    {
      label: 'market frozen',
      match: 7,
      probes: [
        async () => { order.push('withdraw'); return abortResult(7); },
        async () => { order.push('deposit'); throw new Error('MoveAbort code 7'); },
        async () => { order.push('liquidate'); return abortResult(7); },
      ],
    },
  );
  assert.deepEqual(order, ['control', 'exploit', 'withdraw', 'deposit', 'liquidate']);
  assert.equal(r.probes.length, 3);
  assert.equal(r.probe, r.probes[0]);
  assert.deepEqual(
    r.failures.map((f) => [f.phase, f.probeIndex, f.abortCode]),
    [['probe', 1, 7n], ['probe', 2, 7n], ['probe', 3, 7n]],
  );
});

test('expectFrozen probes: succeeding or wrong-failing probe is named', async () => {
  await assert.rejects(
    () =>
      expectFrozen(async () => ({}), async () => ({}), {
        probes: [
          async () => abortResult(7),
          async () => ({ digest: 'DepositStillWorks' }),
        ],
      }),
    /but probe 2 of 2 still succeeded afterwards, so nothing is frozen \(digest DepositStillWorks\)/,
  );
  await assert.rejects(
    () =>
      expectFrozen(async () => ({}), async () => ({}), {
        match: 7,
        probes: [
          async () => abortResult(7),
          async () => abortResult(9),
        ],
      }),
    /probe 2 of 2 failed after the exploit, but not as expected: wanted abort code 7, got: transaction aborted with abort code 9/,
  );
});

test('expectFrozen: claim validated before control runs', async () => {
  let controlRan = false;
  const control = async () => { controlRan = true; };
  await assert.rejects(
    () => expectFrozen(control, async () => {}, { probes: [] }),
    /probes must be a non-empty array of functions/,
  );
  await assert.rejects(
    () =>
      expectFrozen(control, async () => {}, {
        probeFn: async () => {},
        probes: [async () => {}],
      }),
    /pass either probeFn or probes, not both/,
  );
  await assert.rejects(
    () => expectFrozen(control, async () => {}, { match: -1 }),
    /match as a number must be a non-negative safe integer/,
  );
  assert.equal(controlRan, false);
});

// --- Async delta wrappers ------------------------------------------------------

test('expectBalanceDeltaBy/GainBy/LossBy: around the action, claim pre-validated', async () => {
  let attacker = 100n;
  const gained = await expectBalanceGainBy(
    async () => attacker,
    async () => { attacker = 1_100n; return 'done'; },
    1_000n,
    { label: 'attacker profit' },
  );
  assert.equal(gained.delta, 1_000n);
  assert.equal(gained.result, 'done');

  let victim = 1_100n;
  const lost = await expectBalanceLossBy(
    async () => victim,
    async () => { victim = 100n; },
    1_000n,
  );
  assert.equal(lost.loss, 1_000n);

  let account = 500n;
  const exact = await expectBalanceDeltaBy(
    async () => account,
    async () => { account = 450n; },
    -50n,
  );
  assert.equal(exact.delta, -50n);

  // Bad claims are rejected before the action runs.
  let ran = false;
  const action = async () => { ran = true; };
  await assert.rejects(
    () => expectBalanceDeltaBy(async () => 0n, action, 'junk'),
    /signed decimal integer/,
  );
  await assert.rejects(
    () => expectBalanceGainBy(async () => 0n, action, -1n),
    /minGain must be >= 0/,
  );
  await assert.rejects(
    () => expectDrainBy(async () => 100n, action, 99, { minDrained: -1n }),
    /minDrained must be >= 0/,
  );
  assert.equal(ran, false);

  // Failure around the action carries the numbers.
  account = 500n;
  await assert.rejects(
    () =>
      expectBalanceGainBy(
        async () => account,
        async () => { account = 510n; },
        1_000n,
        { label: 'attacker profit' },
      ),
    /expected a gain of at least 1000, but only gained 10 \(before=500, after=510, delta=\+10, shortfall=990\)/,
  );
});
