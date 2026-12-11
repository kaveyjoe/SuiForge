// Impact assertion unit tests: pure functions + closure-based async helpers.
// Fully offline; no fork, no network. Imports the built module directly
// (src/sdk/index.ts re-export is builder B's file, not required here).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  ImpactAssertionError,
  balanceDelta,
  expectBricked,
  expectDrain,
  expectDrainBy,
  expectFrozen,
  measureDelta,
  toBalance,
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
    /expectDrain \[vault drain\]: expected at least 99% drained, but only 25% drained \(before=2000000, after=1500000, drained=500000\)/,
  );

  // Bad minPct is rejected before the exploit runs.
  let ran = false;
  await assert.rejects(
    () => expectDrainBy(async () => 100n, async () => { ran = true; }, 101),
    /minPct must be a finite number/,
  );
  assert.equal(ran, false);
});
