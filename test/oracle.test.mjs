// Oracle-refresh hardening tests (engineer #20). Fully offline: staleness
// math, abort recognition, planning, PTB construction via tx.getData(),
// and seed-closure validation. No network, no fork, no invented prices.
import { test } from 'node:test';
import assert from 'node:assert/strict';

import { Transaction } from '@mysten/sui/transactions';

import {
  DEFAULT_ORACLE_VALIDITY_MS,
  NAVI_STALE_ORACLE_ABORT_CODE,
  ORACLE_SEED_CLOSURE_CHECKLIST,
  OracleInputError,
  StaleOracleError,
  addOracleRefreshCalls,
  assertOracleRefreshed,
  assertPricesFresh,
  assertVerdictsFresh,
  buildOracleRefreshTx,
  checkStaleness,
  explainStaleOracleAbort,
  extractMoveAbortCode,
  formatDuration,
  formatOracleRefreshChecklist,
  formatStalenessReport,
  isStaleOracleAbort,
  normalizeTimestampMs,
  oracleRefreshCall,
  oracleSeedClosureChecklist,
  planOracleRefresh,
  summarizeStaleness,
  validateOracleSeedClosure,
  verifyOracleRefresh,
} from '../dist/oracle/index.js';
import { clock, objectId, u64, u256 } from '../dist/move/ptb-helpers.js';

const PKG = `0x${'aa'.repeat(32)}`;
const SENDER = `0x${'11'.repeat(32)}`;
const ORACLE_OBJ = `0x${'bb'.repeat(32)}`;
// Realistic pin: epoch-ms fork time; Navi asset 33 price 6,137s old.
const PIN_MS = 1_769_000_000_000;

// --- original Gate 0 behaviour (back-compat) --------------------------------

test('staleness: Navi Gate0 shape (6137s old, 15s validity) is stale', () => {
  const v = checkStaleness([{ asset: '33', price: '1', updatedAtMs: 0 }], 6_137_000, 15_000);
  assert.equal(v[0].stale, true);
  assert.equal(v[0].ageMs, 6_137_000);
});

test('fresh price not stale; abort detection', () => {
  assert.equal(checkStaleness([{ asset: 'a', price: '1', updatedAtMs: 1000 }], 5000)[0].stale, false);
  assert.equal(isStaleOracleAbort(new Error('MoveAbort code 1502 invalid_price')), true);
  assert.equal(isStaleOracleAbort(new Error('other')), false);
});

test('plan: repin default, feeder yellow, none-needed', () => {
  const stale = checkStaleness([{ asset: '33', price: '1', updatedAtMs: 0 }], 9_999_999);
  assert.equal(planOracleRefresh(stale).strategy, 'repin-fresh');
  assert.match(planOracleRefresh(stale, { feederCapAvailable: true }).stampImpact, /YELLOW/);
  assert.equal(planOracleRefresh([]).strategy, 'none-needed');
});

// --- staleness detection -----------------------------------------------------

test('verdict carries status, expiry, remaining/overdue, and reason', () => {
  const [v] = checkStaleness(
    [{ asset: '33', price: '123', updatedAtMs: PIN_MS - 6_137_000, source: 'PriceOracle 0x…' }],
    PIN_MS,
  );
  assert.equal(v.status, 'stale');
  assert.equal(v.usable, false);
  assert.equal(v.validityMs, DEFAULT_ORACLE_VALIDITY_MS);
  assert.equal(v.expiresAtMs, PIN_MS - 6_137_000 + 15_000);
  assert.equal(v.overdueMs, 6_137_000 - 15_000);
  assert.equal(v.remainingMs, 15_000 - 6_137_000);
  assert.match(v.reason, /6,137s old/);
  assert.equal(v.source, 'PriceOracle 0x…');
});

test('boundary: age == validity is usable, 1ms later is stale', () => {
  const at = checkStaleness([{ asset: 'a', price: '1', updatedAtMs: 0 }], 15_000)[0];
  assert.equal(at.status, 'fresh');
  assert.equal(at.remainingMs, 0);
  const past = checkStaleness([{ asset: 'a', price: '1', updatedAtMs: 0 }], 15_001)[0];
  assert.equal(past.status, 'stale');
  assert.equal(past.overdueMs, 1);
});

test('per-asset validity: reading override beats map beats default', () => {
  const verdicts = checkStaleness(
    [
      { asset: 'fast', price: '1', updatedAtMs: PIN_MS - 20_000 },
      { asset: 'slow', price: '1', updatedAtMs: PIN_MS - 20_000 },
      { asset: 'own', price: '1', updatedAtMs: PIN_MS - 20_000, validityMs: 60_000 },
    ],
    PIN_MS,
    { validityMsByAsset: { slow: 30_000 } },
  );
  assert.deepEqual(verdicts.map((v) => v.status), ['stale', 'fresh', 'fresh']);
  assert.deepEqual(verdicts.map((v) => v.validityMs), [15_000, 30_000, 60_000]);
});

test('epoch-seconds timestamps are inferred against an epoch-ms pin', () => {
  const updatedSec = Math.floor(PIN_MS / 1000) - 5; // 5s old, in seconds
  const [v] = checkStaleness([{ asset: 'pyth', price: '1', updatedAtMs: updatedSec }], PIN_MS);
  assert.equal(v.status, 'fresh');
  assert.equal(v.ageMs, 5000);
  assert.equal(v.timestampUnitInferred, 's');
  assert.match(v.reason, /inferred as epoch-seconds/);
  // Explicit unit: same result, no inference flag.
  const [explicit] = checkStaleness(
    [{ asset: 'pyth', price: '1', updatedAtMs: updatedSec, timestampUnit: 's' }],
    PIN_MS,
  );
  assert.equal(explicit.ageMs, 5000);
  assert.equal(explicit.timestampUnitInferred, undefined);
  // Opting out takes the value literally as ms: ancient, therefore stale.
  const [literal] = checkStaleness(
    [{ asset: 'pyth', price: '1', updatedAtMs: updatedSec }],
    PIN_MS,
    { inferTimestampUnit: false },
  );
  assert.equal(literal.status, 'stale');
});

test('bigint and string chain timestamps normalize', () => {
  const [v] = checkStaleness(
    [{ asset: 'a', price: 42n, updatedAtMs: BigInt(PIN_MS - 1000) }],
    String(PIN_MS),
  );
  assert.equal(v.ageMs, 1000);
  assert.equal(v.price, '42');
  assert.equal(normalizeTimestampMs('1769000000', { unit: 's' }), 1_769_000_000_000);
  assert.throws(() => normalizeTimestampMs('soon'), OracleInputError);
  assert.throws(() => normalizeTimestampMs(-1), OracleInputError);
  assert.throws(() => normalizeTimestampMs(Number.NaN), OracleInputError);
});

test('zero / invalid price is invalid-price even when fresh', () => {
  for (const price of ['0', '0.0', '-5', '', 'abc']) {
    const [v] = checkStaleness([{ asset: 'a', price, updatedAtMs: PIN_MS }], PIN_MS);
    assert.equal(v.status, 'invalid-price', `price ${JSON.stringify(price)}`);
    assert.equal(v.stale, true);
    assert.equal(v.usable, false);
  }
  // Big scaled-integer prices stay exact (no float rounding to zero).
  const [big] = checkStaleness(
    [{ asset: 'a', price: '100000000000000000000000000001', updatedAtMs: PIN_MS }],
    PIN_MS,
  );
  assert.equal(big.status, 'fresh');
  const [allowed] = checkStaleness(
    [{ asset: 'a', price: '0', updatedAtMs: PIN_MS }],
    PIN_MS,
    { requirePositivePrice: false },
  );
  assert.equal(allowed.status, 'fresh');
});

test('future-dated prices are flagged; skew allowance is explicit', () => {
  const [v] = checkStaleness([{ asset: 'a', price: '1', updatedAtMs: PIN_MS + 60_000 }], PIN_MS);
  assert.equal(v.status, 'future-dated');
  assert.equal(v.ageMs, -60_000);
  assert.match(v.reason, /seconds-vs-ms/);
  const [skewed] = checkStaleness(
    [{ asset: 'a', price: '1', updatedAtMs: PIN_MS + 2000 }],
    PIN_MS,
    { futureSkewMs: 5000 },
  );
  assert.equal(skewed.status, 'fresh');
});

test('malformed inputs throw clear OracleInputErrors, never silent verdicts', () => {
  const fresh = [{ asset: 'a', price: '1', updatedAtMs: PIN_MS }];
  assert.throws(() => checkStaleness('nope', PIN_MS), OracleInputError);
  assert.throws(() => checkStaleness([{ price: '1', updatedAtMs: PIN_MS }], PIN_MS), /no asset id/);
  assert.throws(
    () => checkStaleness([...fresh, { asset: 'a', price: '2', updatedAtMs: PIN_MS }], PIN_MS),
    /duplicate reading for asset "a"/,
  );
  assert.throws(() => checkStaleness(fresh, PIN_MS, 0), /validityMs must be a positive/);
  assert.throws(() => checkStaleness(fresh, PIN_MS, Number.NaN), OracleInputError);
  assert.throws(
    () => checkStaleness([{ asset: 'a', price: '1', updatedAtMs: PIN_MS, validityMs: -1 }], PIN_MS),
    /validityMs for asset a/,
  );
  assert.throws(() => checkStaleness(fresh, 'not-a-time'), OracleInputError);
  assert.throws(() => checkStaleness(fresh, PIN_MS, { futureSkewMs: -1 }), OracleInputError);
});

test('summary + report name the fence precisely', () => {
  const verdicts = checkStaleness(
    [
      { asset: '33', price: '1', updatedAtMs: PIN_MS - 6_137_000 },
      { asset: '34', price: '1', updatedAtMs: PIN_MS - 1000 },
      { asset: '35', price: '0', updatedAtMs: PIN_MS },
    ],
    PIN_MS,
  );
  const summary = summarizeStaleness(verdicts);
  assert.equal(summary.total, 3);
  assert.equal(summary.fresh, 1);
  assert.equal(summary.stale, 1);
  assert.equal(summary.invalidPrice, 1);
  assert.equal(summary.allUsable, false);
  assert.deepEqual(summary.unusableAssets, ['33', '35']);
  assert.equal(summary.worstAsset, '33');
  const report = formatStalenessReport(verdicts);
  assert.match(report, /1\/3 prices usable/);
  assert.match(report, /\[stale\] asset 33: age 6,137s \/ validity 15s/);
  assert.equal(formatDuration(250), '250ms');
  assert.equal(formatDuration(90_000), '90s');
  assert.equal(formatDuration(3_600_000), '3,600s');
});

// --- abort recognition --------------------------------------------------------

test('abort code extraction: structured, MoveAbort, cause chains', () => {
  assert.equal(NAVI_STALE_ORACLE_ABORT_CODE, 1502);
  assert.equal(extractMoveAbortCode(new Error('MoveAbort(MoveLocation { .. }, 1502) in command 0')), 1502);
  assert.equal(extractMoveAbortCode({ abortCode: 1502 }), 1502);
  assert.equal(extractMoveAbortCode({ abort_code: '1502' }), 1502);
  assert.equal(
    extractMoveAbortCode(new Error('tx failed', { cause: new Error('abort code 1502 invalid_price') })),
    1502,
  );
  assert.equal(
    extractMoveAbortCode({ message: 'MoveAbort in calculator::calculate_value', code: 1502 }),
    1502,
  );
  assert.equal(isStaleOracleAbort('invalid_price'), true);
  assert.equal(isStaleOracleAbort(new Error('stale price for asset 33')), true);
  assert.equal(isStaleOracleAbort({ abortCode: 1502 }, { codes: [1502] }), true);
  assert.equal(isStaleOracleAbort({ abortCode: 999 }, { codes: [999] }), true);
});

test('abort detection does not false-positive on 1502 substrings', () => {
  // Gas amounts, digests, addresses, other codes: not a stale oracle.
  assert.equal(isStaleOracleAbort(new Error('gas budget 150200000 exceeded')), false);
  assert.equal(isStaleOracleAbort(new Error('object 0x1502abcdef not found')), false);
  assert.equal(isStaleOracleAbort(new Error('abort code 15021')), false);
  assert.equal(isStaleOracleAbort({ code: 1502, message: 'HTTP 1502 from gateway' }), false);
  assert.equal(extractMoveAbortCode(new Error('digest 9xgFy4t2TxA8SR3TcQTSjm2ZqNAdhFF9revgU1yrcPFB')), null);
  assert.equal(isStaleOracleAbort(null), false);
  assert.equal(isStaleOracleAbort(undefined), false);
});

test('explainStaleOracleAbort fences honestly and returns null otherwise', () => {
  assert.equal(explainStaleOracleAbort(new Error('insufficient balance')), null);
  const verdicts = checkStaleness([{ asset: '33', price: '1', updatedAtMs: PIN_MS - 6_137_000 }], PIN_MS);
  const explanation = explainStaleOracleAbort(
    new Error('MoveAbort(MoveLocation { .. }, 1502) invalid_price'),
    verdicts,
    { keeperPtbKnown: true },
  );
  assert.equal(explanation.code, 1502);
  assert.match(explanation.message, /stale-oracle fence/);
  assert.match(explanation.message, /not by itself a protocol bug/);
  assert.match(explanation.message, /keeper-ptb-replication/);
  assert.equal(explanation.plan.strategy, 'keeper-ptb-replication');
  const bare = explainStaleOracleAbort('invalid_price');
  assert.match(bare.remediation.join(' '), /checkStaleness/);
});

// --- planning + assertions ----------------------------------------------------

test('plan precedence: keeper beats feeder beats repin; permissionless stamp', () => {
  const stale = checkStaleness([{ asset: '33', price: '1', updatedAtMs: PIN_MS - 60_000 }], PIN_MS);
  assert.equal(
    planOracleRefresh(stale, { keeperPtbKnown: true, feederCapAvailable: true }).strategy,
    'keeper-ptb-replication',
  );
  assert.match(
    planOracleRefresh(stale, { keeperPtbKnown: true, keeperPermissionless: true }).stampImpact,
    /^GREEN/,
  );
  assert.equal(planOracleRefresh(stale, { feederCapAvailable: true }).strategy, 'feeder-impersonation');
  // Deduped stale assets, warnings for warp + invalid price.
  const mixed = checkStaleness(
    [
      { asset: '33', price: '0', updatedAtMs: PIN_MS - 60_000 },
      { asset: '34', price: '1', updatedAtMs: PIN_MS - 60_000 },
    ],
    PIN_MS,
  );
  const plan = planOracleRefresh(mixed, { warpPlannedMs: 3_600_000 });
  assert.deepEqual(plan.staleAssets, ['33', '34']);
  assert.match(plan.warnings.join(' '), /warp of 3,600s ages prices further/);
  assert.match(plan.warnings.join(' '), /zero\/invalid/);
});

test('future-dated-only verdicts plan investigate-clock, not a refresh', () => {
  const verdicts = checkStaleness([{ asset: 'a', price: '1', updatedAtMs: PIN_MS + 3_600_000 }], PIN_MS);
  const plan = planOracleRefresh(verdicts, { keeperPtbKnown: true, feederCapAvailable: true });
  assert.equal(plan.strategy, 'investigate-clock');
  assert.match(plan.steps.join(' '), /seconds-vs-ms/);
});

test('assertPricesFresh throws StaleOracleError with verdicts + plan attached', () => {
  const fresh = assertPricesFresh([{ asset: 'a', price: '1', updatedAtMs: PIN_MS }], PIN_MS);
  assert.equal(fresh[0].usable, true);
  assert.throws(
    () => assertPricesFresh([{ asset: '33', price: '1', updatedAtMs: PIN_MS - 6_137_000 }], PIN_MS),
    (err) => {
      assert.ok(err instanceof StaleOracleError);
      assert.equal(err.verdicts[0].asset, '33');
      assert.equal(err.plan.strategy, 'repin-fresh');
      assert.match(err.message, /stale-oracle fence \(Navi abort 1502/);
      assert.match(err.message, /Do not warp/);
      return true;
    },
  );
  assert.throws(() => assertVerdictsFresh(checkStaleness([], PIN_MS).concat(
    checkStaleness([{ asset: 'x', price: '1', updatedAtMs: 0 }], PIN_MS),
  )), StaleOracleError);
});

// --- refresh PTB helpers --------------------------------------------------------

function refreshCall(asset, price) {
  return {
    packageId: PKG,
    module: 'oracle_pro',
    function: 'update_price',
    asset,
    priceSource: `keeper capture at pin ${PIN_MS}`,
    args: [clock(), objectId(ORACLE_OBJ), u256(price), u64(PIN_MS)],
  };
}

test('buildOracleRefreshTx batches validated calls with manifest + checklist', () => {
  const result = buildOracleRefreshTx({
    calls: [refreshCall('33', 123n), refreshCall('34', 456n)],
    sender: SENDER,
    strategy: 'keeper-ptb-replication',
  });
  assert.ok(result.tx instanceof Transaction);
  assert.equal(result.callCount, 2);
  assert.deepEqual(result.assets, ['33', '34']);
  assert.deepEqual(result.targets, [`${PKG}::oracle_pro::update_price`, `${PKG}::oracle_pro::update_price`]);
  assert.match(result.stampImpact, /YELLOW if the keeper is impersonated/);
  assert.deepEqual(result.warnings, []);
  assert.match(result.checklist.join('\n'), /setup phase/);
  assert.match(result.checklist.join('\n'), /assertPricesFresh/);
  const commands = result.tx.getData().commands;
  assert.equal(commands.length, 2);
  assert.equal(commands[0].MoveCall.module, 'oracle_pro');
  assert.equal(commands[0].MoveCall.arguments.length, 4);
});

test('refresh PTB fences: empty, exploit phase, bad target, no partial mutation', () => {
  assert.throws(() => buildOracleRefreshTx({ calls: [] }), /at least one call/);
  assert.throws(
    () => buildOracleRefreshTx({ calls: [refreshCall('33', 1n)], phase: 'exploit' }),
    /phase must be "setup"/,
  );
  assert.throws(
    () => oracleRefreshCall({ packageId: 'not-an-address', module: 'm', function: 'f' }),
    /invalid packageId/,
  );
  // A malformed second call must not leave the first in the caller's tx.
  const tx = new Transaction();
  assert.throws(
    () => addOracleRefreshCalls(tx, [refreshCall('33', 1n), { packageId: PKG, module: 'bad module', function: 'f' }]),
    /invalid Move module/,
  );
  assert.equal(tx.getData().commands.length, 0);
  // Appending to an existing tx works and returns result handles.
  const results = addOracleRefreshCalls(tx, [refreshCall('33', 1n)]);
  assert.equal(results.length, 1);
  assert.equal(tx.getData().commands.length, 1);
});

test('refresh warnings: missing price source, test-only target, duplicates', () => {
  const result = buildOracleRefreshTx({
    calls: [
      { packageId: PKG, module: 'oracle_pro', function: 'update_single_price_for_testing', asset: '33', args: [clock()] },
      { packageId: PKG, module: 'oracle_pro', function: 'update_price', asset: '33', priceSource: 'pin capture', args: [clock()] },
    ],
  });
  const warnings = result.warnings.join('\n');
  assert.match(warnings, /no priceSource recorded/);
  assert.match(warnings, /test-only entry point/);
  assert.match(warnings, /FunctionNotFound/);
  assert.match(warnings, /duplicate refresh calls for asset\(s\) 33/);
  assert.deepEqual(result.assets, ['33']);
});

test('verifyOracleRefresh requires fresh AND advanced timestamps', () => {
  const before = checkStaleness([{ asset: '33', price: '1', updatedAtMs: PIN_MS - 6_137_000 }], PIN_MS);
  const ok = verifyOracleRefresh(before, [{ asset: '33', price: '2', updatedAtMs: PIN_MS }], PIN_MS);
  assert.equal(ok.ok, true);
  assert.match(ok.message, /refresh verified/);
  // Same stale timestamp rewritten: silent no-op, caught.
  const noop = verifyOracleRefresh(
    before,
    [{ asset: '33', price: '2', updatedAtMs: PIN_MS - 6_137_000 }],
    PIN_MS,
  );
  assert.equal(noop.ok, false);
  assert.deepEqual(noop.stillUnusable, ['33']);
  assert.deepEqual(noop.notAdvanced, ['33']);
  // Missing asset after refresh.
  const missing = verifyOracleRefresh(before, [], PIN_MS);
  assert.equal(missing.ok, false);
  assert.throws(
    () => assertOracleRefreshed(before, [{ asset: '33', price: '2', updatedAtMs: PIN_MS - 6_137_000 }], PIN_MS),
    StaleOracleError,
  );
  assert.equal(
    assertOracleRefreshed(before, [{ asset: '33', price: '2', updatedAtMs: PIN_MS }], PIN_MS).ok,
    true,
  );
});

// --- seed-closure checklist ------------------------------------------------------

test('seed-closure checklist: legacy constant intact, structured items complete', () => {
  assert.equal(ORACLE_SEED_CLOSURE_CHECKLIST.length, 6);
  assert.match(ORACLE_SEED_CLOSURE_CHECKLIST[0], /live version/);
  const items = oracleSeedClosureChecklist();
  assert.ok(items.length >= ORACLE_SEED_CLOSURE_CHECKLIST.length);
  for (const item of items) {
    assert.ok(item.id && item.label && item.why && item.verify, item.id);
  }
  // Copies are safe to annotate.
  items[0].label = 'mutated';
  assert.notEqual(oracleSeedClosureChecklist()[0].label, 'mutated');
  const rendered = formatOracleRefreshChecklist(
    planOracleRefresh(checkStaleness([{ asset: '33', price: '1', updatedAtMs: 0 }], PIN_MS)),
  );
  assert.match(rendered, /seed-closure \/ refresh checklist/);
  assert.match(rendered, /Plan \(repin-fresh\)/);
});

test('validateOracleSeedClosure reports missing required vs optional', () => {
  const empty = validateOracleSeedClosure({});
  assert.equal(empty.complete, false);
  assert.ok(empty.missing.includes('oracle-package'));
  assert.ok(empty.missing.includes('validity-windows'));
  assert.ok(empty.missingOptional.includes('feeder-cap'));
  const full = validateOracleSeedClosure({
    'oracle-package': PKG,
    'price-oracle-objects': [ORACLE_OBJ],
    'clock-object': '0x6',
    'validity-windows': { 33: 15_000 },
    'asset-mapping': { 33: '0x2::sui::SUI' },
    'price-source': 'keeper capture',
    'timestamp-units': 'ms',
  });
  assert.equal(full.complete, true);
  assert.deepEqual(full.missing, []);
  // Labels work too, falsy values do not count as seeded.
  const byLabel = validateOracleSeedClosure(['oracle package (live version, not pinned-old)']);
  assert.deepEqual(byLabel.present, ['oracle-package']);
  assert.equal(validateOracleSeedClosure({ 'oracle-package': '' }).complete, false);
  assert.throws(() => validateOracleSeedClosure(null), OracleInputError);
});
