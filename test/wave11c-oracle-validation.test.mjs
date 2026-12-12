// SuiForge Wave 11C Track C — oracle record validation suite.
// By SuiZero. Defensive validation testing of SuiForge's own records:
// construction must never mint a self-invalid record, and validation
// must reject forged / non-canonical / placeholder-evidence records
// even when the attacker recomputes the (public, deterministic) id.
// Fully offline: no fork, no network, no invented mainnet claims.
// Manufactured oracle inputs cap the stamp YELLOW (setup) / RED
// (exploit); nothing here can carry GREEN.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';

import {
  OracleManipulationError,
  assertStampCapRespected,
  buildOracleSetterCall,
  buildSetterArgs,
  combineStampCaps,
  confidenceMetrics,
  executePythFieldMutation,
  planConfidenceManipulation,
  planPriceOverride,
  planPythFieldMutation,
  planStalenessManipulation,
  priceDeltaBps,
  scaledPriceToDecimalString,
  stampCapForManipulation,
  summarizeManipulations,
  validateManipulationRecord,
} from '../dist/exploit/oracle-manipulation.js';

const AT = '2026-12-12T00:00:00.000Z';
const OBJ = `0x${'bb'.repeat(32)}`;
const PKG = `0x${'aa'.repeat(32)}`;
const FEED = `0x${'ab'.repeat(32)}`;
// Base58 of exactly 32 bytes (a real-shaped Sui tx digest).
const DIGEST = 'BbvPhyEDGsJaKDdbiHStukGoMWvNnB5kfRumDTCKvQ6K';
const PIN_MS = 1_769_000_000_000;

function priceRecord(overrides = {}) {
  return planPriceOverride({
    asset: 'SUI',
    before: { raw: '100', exponent: -2 },
    after: { raw: '50', exponent: -2 },
    beforeSource: 'price-object@checkpoint-100',
    phase: 'setup',
    mechanism: 'impersonated-setter',
    at: AT,
    ...overrides,
  }).record;
}

// The record id is a public SHA-256 over canonical content — anyone
// can recompute it. These tests prove validation does not rely on id
// secrecy: non-canonical/forged records fail even with a fixed-up id.
function reid(record) {
  const parts = [
    record.kind, record.mechanism, record.phase,
    record.target, record.before, record.after,
  ];
  const digest = createHash('sha256')
    .update(`suiforge:oracle-manipulation-record:v1\0${JSON.stringify(parts)}`, 'utf8')
    .digest('hex');
  return { ...record, id: `oracle-manipulation:sha256:${digest}` };
}

function rejects(record, pattern) {
  assert.throws(
    () => validateManipulationRecord(record),
    (err) =>
      err instanceof OracleManipulationError &&
      (pattern === undefined || pattern.test(err.message)),
  );
}

// --- Bug 1: zero price rendering -------------------------------------------

test('zero price renders "0" at every exponent and sign (never "0000")', () => {
  for (const exponent of [-30, -5, -2, 0, 1, 3, 30]) {
    assert.equal(scaledPriceToDecimalString({ raw: '0', exponent }), '0');
    assert.equal(scaledPriceToDecimalString({ raw: '-0', exponent }), '0');
    assert.equal(scaledPriceToDecimalString({ raw: 0n, exponent }), '0');
  }
});

test('zero after-price record stores price "0" and validates; forged "0000" fails even re-id-ed', () => {
  const record = priceRecord({ after: { raw: '0', exponent: 3 } });
  assert.equal(record.after.price, '0');
  assert.equal(validateManipulationRecord(record), record);
  rejects(
    reid({ ...record, after: { ...record.after, price: '0000' } }),
    /not mutually consistent/,
  );
});

test('canonical decimal rendering: exact, trimmed, no exponent spelling', () => {
  const cases = [
    [{ raw: '12345', exponent: -2 }, '123.45'],
    [{ raw: '100', exponent: -2 }, '1'],
    [{ raw: '150', exponent: -2 }, '1.5'],
    [{ raw: '1', exponent: -3 }, '0.001'],
    [{ raw: '12', exponent: 2 }, '1200'],
    [{ raw: '-150', exponent: -2 }, '-1.5'],
    [{ raw: '-1', exponent: -2 }, '-0.01'],
    [{ raw: '1000000', exponent: -6 }, '1'],
  ];
  for (const [input, expected] of cases) {
    assert.equal(scaledPriceToDecimalString(input), expected);
  }
});

// --- Bug 2: non-finite bps --------------------------------------------------

test('priceDeltaBps: exact values, zero-before is null, truncation at 2dp', () => {
  assert.equal(priceDeltaBps({ raw: '100' }, { raw: '50' }), -5000);
  assert.equal(priceDeltaBps({ raw: '100' }, { raw: '150' }), 5000);
  assert.equal(priceDeltaBps({ raw: '-100' }, { raw: '-50' }), 5000);
  assert.equal(priceDeltaBps({ raw: '0' }, { raw: '50' }), null);
  assert.equal(priceDeltaBps({ raw: '3' }, { raw: '4' }), 3333.33);
  assert.equal(
    priceDeltaBps({ raw: '100', exponent: -2 }, { raw: '1', exponent: 0 }),
    0,
  );
});

test('non-finite deltaBps is rejected at construction, never minted', () => {
  const huge = `1${'0'.repeat(400)}`;
  assert.throws(
    () => priceDeltaBps({ raw: '1' }, { raw: huge }),
    /deltaBps is not finite/,
  );
  assert.throws(
    () => priceRecord({ before: { raw: '1' }, after: { raw: huge } }),
    /not finite/,
  );
  assert.throws(
    () => priceDeltaBps({ raw: '1' }, { raw: `-${huge}` }),
    /not finite/,
  );
});

test('non-finite / non-number deltaBps never validates', () => {
  const record = priceRecord();
  for (const deltaBps of [Infinity, -Infinity, NaN, '-5000', -0, undefined]) {
    rejects({ ...record, deltaBps }, /deltaBps/);
  }
});

test('non-finite confidenceBps is rejected at construction, never minted', () => {
  const huge = `1${'0'.repeat(400)}`;
  assert.throws(
    () => confidenceMetrics({ price: { raw: '1' }, confidenceRaw: huge }),
    /confidenceBps is not finite/,
  );
  assert.throws(
    () =>
      planConfidenceManipulation({
        asset: 'SUI',
        before: { price: { raw: '100' }, confidenceRaw: '1' },
        after: { price: { raw: '100' }, confidenceRaw: huge },
        beforeSource: 'price-object@checkpoint-100',
        phase: 'setup',
        mechanism: 'direct-object-write',
        at: AT,
      }),
    /not finite/,
  );
});

test('forged confidenceBps "Infinity" fails even re-id-ed', () => {
  const { record } = planConfidenceManipulation({
    asset: 'SUI',
    before: { price: { raw: '100' }, confidenceRaw: '1' },
    after: { price: { raw: '100' }, confidenceRaw: '2' },
    beforeSource: 'price-object@checkpoint-100',
    phase: 'setup',
    mechanism: 'direct-object-write',
    at: AT,
  });
  rejects(
    reid({
      ...record,
      after: { ...record.after, confidenceBps: 'Infinity' },
    }),
  );
});

test('huge but finite confidenceBps uses canonical plain-decimal text and validates', () => {
  const { record, afterMetrics } = planConfidenceManipulation({
    asset: 'SUI',
    before: { price: { raw: '1' }, confidenceRaw: '1' },
    after: { price: { raw: '1' }, confidenceRaw: `1${'0'.repeat(25)}` },
    beforeSource: 'price-object@checkpoint-100',
    phase: 'setup',
    mechanism: 'direct-object-write',
    at: AT,
  });
  assert.ok(Number.isFinite(afterMetrics.confidenceBps));
  // 10^25 / 1 * 10^4 bps, spelled out — never "1e+29".
  assert.equal(record.after.confidenceBps, `1${'0'.repeat(29)}`);
  assert.equal(validateManipulationRecord(record), record);
  assert.equal(
    validateManipulationRecord(JSON.parse(JSON.stringify(record))).id,
    record.id,
  );
});

// --- Record construction: all kinds, round-trip, id binding -----------------

function allKindRecords() {
  const price = priceRecord();
  const staleness = planStalenessManipulation({
    asset: 'SUI', price: '1', forkTimestampMs: PIN_MS,
    beforeUpdatedAtMs: PIN_MS - 1_000, targetAgeMs: 60_000,
    beforeSource: 'price-object@checkpoint-100', phase: 'setup', at: AT,
  }).record;
  const confidence = planConfidenceManipulation({
    asset: 'SUI',
    before: { price: { raw: '150', exponent: -2 }, confidenceRaw: '3' },
    after: { price: { raw: '150', exponent: -2 }, confidenceRaw: '30' },
    beforeSource: 'price-object@checkpoint-100',
    phase: 'setup', mechanism: 'direct-object-write', at: AT,
  }).record;
  const pyth = planPythFieldMutation({
    asset: 'SUI', objectId: OBJ, feedId: FEED,
    before: { price: '100', conf: '1', expo: -2, publishTime: '1769000000' },
    after: { price: '50' },
    beforeSource: 'price-object@checkpoint-100', phase: 'setup', at: AT,
  }).record;
  const setter = buildOracleSetterCall({
    asset: 'SUI', objectId: OBJ, packageId: PKG, module: 'oracle',
    function: 'set_price',
    args: buildSetterArgs('object+price-u256', { objectId: OBJ, priceRaw: '50' }),
    before: { raw: '100', exponent: -2 }, after: { raw: '50', exponent: -2 },
    beforeSource: 'price-object@checkpoint-100',
    phase: 'exploit', mechanism: 'impersonated-setter',
    impersonatedAddress: OBJ, at: AT,
  }).record;
  return { price, staleness, confidence, pyth, setter };
}

test('every kind constructs a self-valid record that survives JSON round-trip', () => {
  for (const [name, record] of Object.entries(allKindRecords())) {
    assert.equal(validateManipulationRecord(record), record, name);
    const roundTripped = JSON.parse(JSON.stringify(record));
    assert.equal(validateManipulationRecord(roundTripped).id, record.id, name);
    assert.equal(record.manufactured, true, name);
    assert.equal(record.status, 'planned', name);
  }
});

test('record id is deterministic content binding (at/status excluded, content included)', () => {
  const a = priceRecord();
  const b = priceRecord({ at: '2026-12-13T00:00:00.000Z' });
  assert.equal(a.id, b.id);
  const c = priceRecord({ after: { raw: '51', exponent: -2 } });
  assert.notEqual(a.id, c.id);
  rejects({ ...a, id: 'oracle-manipulation:deadbeef' }, /does not match its content/);
});

test('canonical serialization: exact record/target/before key order', () => {
  const record = priceRecord();
  assert.deepEqual(Object.keys(record), [
    'id', 'kind', 'mechanism', 'phase', 'target', 'before', 'after',
    'beforeSource', 'deltaBps', 'stampCap', 'stampCapReason',
    'manufactured', 'permissionlessClaimed', 'status', 'warnings', 'at',
  ]);
  const { at, warnings, ...rest } = record;
  rejects({ ...rest, at, warnings }, /in that order/);
  rejects(
    reid({
      ...record,
      before: { raw: '100', price: '1', exponent: '-2' },
    }),
    /in that order/,
  );
  rejects({ ...record, extraField: 'x' }, /exactly the field/);
});

test('no-op, unsourced, and mislabelled constructions are refused', () => {
  assert.throws(
    () => priceRecord({ after: { raw: '100', exponent: -2 } }),
    /no-op/,
  );
  assert.throws(() => priceRecord({ beforeSource: '  ' }), /beforeSource/);
  assert.throws(() => priceRecord({ phase: 'mainnet' }), /phase/);
  assert.throws(() => priceRecord({ mechanism: 'magic' }), /mechanism/);
  assert.throws(() => priceRecord({ asset: '' }), /asset/);
});

// --- Stamp caps --------------------------------------------------------------

test('stamp cap matrix: manufactured oracle state never carries GREEN', () => {
  const mechanisms = [
    'impersonated-setter', 'permissionless-setter-claimed',
    'direct-object-write', 'warp', 'descriptor-only',
  ];
  for (const mechanism of mechanisms) {
    assert.equal(
      stampCapForManipulation({ phase: 'setup', mechanism }).cap,
      'YELLOW',
      `setup/${mechanism}`,
    );
    assert.equal(
      stampCapForManipulation({ phase: 'exploit', mechanism }).cap,
      mechanism === 'permissionless-setter-claimed' ? 'YELLOW' : 'RED',
      `exploit/${mechanism}`,
    );
  }
});

test('stamp cap enforcement: GREEN over any record throws; worst cap wins', () => {
  const setup = priceRecord();
  const exploit = priceRecord({ phase: 'exploit' });
  assert.equal(combineStampCaps([setup, exploit]), 'RED');
  assert.equal(combineStampCaps([]), null);
  assert.throws(() => assertStampCapRespected('GREEN', [setup]), /violates/);
  assert.throws(() => assertStampCapRespected('YELLOW', [exploit]), /violates/);
  assertStampCapRespected('YELLOW', [setup]);
  assertStampCapRespected('RED', [setup, exploit]);
  const summary = summarizeManipulations([setup, exploit]);
  assert.equal(summary.worstCap, 'RED');
  assert.equal(summary.greenEligible, false);
});

test('forged stamp cap / reason / manufactured / permissionless flag fail', () => {
  const record = priceRecord();
  rejects({ ...record, stampCap: 'GREEN' }, /stampCap/);
  rejects(
    { ...record, stampCap: 'RED', stampCapReason: 'because I said so' },
    /stampCap/,
  );
  rejects({ ...record, stampCapReason: 'trust me' }, /stampCap/);
  rejects({ ...record, manufactured: false }, /manufactured/);
  rejects({ ...record, permissionlessClaimed: true }, /permissionlessClaimed/);
});

// --- Bug 3 (G12 residuals): forged fields, warnings, spellings --------------

test('G12: delta/id/permissionless/status/evidence lies validate nowhere', () => {
  const record = priceRecord();
  rejects({
    ...record,
    deltaBps: 999999,
    id: 'oracle-manipulation:deadbeef',
    permissionlessClaimed: true,
    status: 'executed',
    evidence: { digest: 'FAKE' },
    warnings: [],
  });
  rejects({ ...record, deltaBps: 999999 }, /does not recompute/);
});

test('warnings are recomputed: stripped or invented warnings fail', () => {
  const zeroAfter = priceRecord({ after: { raw: '0', exponent: -2 } });
  assert.ok(zeroAfter.warnings.some((w) => /after price is zero/.test(w)));
  rejects({ ...zeroAfter, warnings: [] }, /warnings do not recompute/);
  rejects(
    { ...zeroAfter, warnings: [...zeroAfter.warnings, 'all good'] },
    /warnings do not recompute/,
  );
});

test('non-canonical spellings fail: padded asset/source, feed/object forms, at', () => {
  const record = priceRecord({ objectId: OBJ, feedId: FEED });
  rejects({ ...record, target: { ...record.target, asset: ' SUI ' } }, /canonical/);
  rejects({ ...record, beforeSource: '  price-object@checkpoint-100  ' }, /canonical/);
  rejects(
    { ...record, target: { ...record.target, feedId: `0x${'AB'.repeat(32)}` } },
    /canonical/,
  );
  rejects(
    { ...record, target: { ...record.target, objectId: '0xbb' } },
    /canonical/,
  );
  rejects({ ...record, at: 'Dec 12 2026' }, /canonical ISO/);
  rejects({ ...record, at: '2026-12-12T05:45:00+05:45' }, /canonical ISO/);
  rejects({ ...record, at: '2026-12-12' }, /canonical ISO/);
});

test('non-canonical before/after spellings fail even re-id-ed', () => {
  const record = priceRecord();
  rejects(
    reid({ ...record, before: { price: '1.00', raw: '100', exponent: '-2' } }),
    /not mutually consistent/,
  );
  rejects(
    reid({ ...record, before: { price: '1', raw: '0100', exponent: '-2' } }),
    /not mutually consistent/,
  );
  rejects(
    reid({ ...record, before: { price: '1', raw: '100', exponent: '-02' } }),
    /not mutually consistent/,
  );
  const { confidence } = allKindRecords();
  rejects(
    reid({ ...confidence, before: { ...confidence.before, price: '1.50' } }),
    /canonical decimal/,
  );
  rejects(
    reid({ ...confidence, before: { ...confidence.before, confidence: '0.030' } }),
    /canonical decimal/,
  );
  rejects(
    reid({ ...confidence, before: { ...confidence.before, confidenceBps: '200.0' } }),
    /confidenceBps does not match/,
  );
  rejects(
    reid({ ...confidence, before: { ...confidence.before, band: '[1.47,1.53]' } }),
    /band does not match/,
  );
});

// --- Staleness bounds ---------------------------------------------------------

function stalenessPlan(overrides = {}) {
  return planStalenessManipulation({
    asset: 'SUI', price: '1', forkTimestampMs: PIN_MS,
    beforeUpdatedAtMs: PIN_MS - 1_000, targetAgeMs: 60_000,
    beforeSource: 'price-object@checkpoint-100', phase: 'setup', at: AT,
    ...overrides,
  });
}

test('staleness boundary: age == validity is fresh, validity + 1ms is stale', () => {
  const atBoundary = stalenessPlan({ targetAgeMs: 15_000 });
  assert.equal(atBoundary.afterVerdict.status, 'fresh');
  assert.equal(atBoundary.record.after.status, 'fresh');
  assert.equal(atBoundary.record.after.validityMs, '15000');
  const past = stalenessPlan({ targetAgeMs: 15_001 });
  assert.equal(past.afterVerdict.status, 'stale');
  assert.equal(past.direction, 'make-stale');
  validateManipulationRecord(past.record);
});

test('staleness status lie fails: status recomputes from age + stored validity', () => {
  const { record } = stalenessPlan();
  assert.equal(record.after.status, 'stale');
  rejects(
    reid({ ...record, after: { ...record.after, status: 'fresh' } }),
    /does not recompute/,
  );
  // Inflating the validity window to excuse the age also fails:
  // the stored status no longer recomputes against it.
  rejects(
    reid({
      ...record,
      before: { ...record.before, validityMs: '999999' },
      after: { ...record.after, validityMs: '999999' },
    }),
    /does not recompute/,
  );
  rejects(
    reid({
      ...record,
      before: { ...record.before, updatedAtMs: `0${record.before.updatedAtMs}` },
    }),
    /canonical integer/,
  );
});

test('staleness directions: future-date, make-fresh, warp arithmetic, invalid price', () => {
  const future = stalenessPlan({ targetAgeMs: -5_000 });
  assert.equal(future.direction, 'future-date');
  assert.equal(future.record.after.status, 'future-dated');
  validateManipulationRecord(future.record);

  const freshen = planStalenessManipulation({
    asset: 'SUI', price: '1', forkTimestampMs: PIN_MS,
    beforeUpdatedAtMs: PIN_MS - 60_000, targetAgeMs: 1_000,
    beforeSource: 'price-object@checkpoint-100', phase: 'setup', at: AT,
  });
  assert.equal(freshen.direction, 'make-fresh');
  assert.ok(freshen.record.warnings.some((w) => /manufactures freshness/.test(w)));
  rejects({ ...freshen.record, warnings: [] }, /warnings do not recompute/);

  const warp = planStalenessManipulation({
    asset: 'SUI', price: '1', forkTimestampMs: PIN_MS,
    beforeUpdatedAtMs: PIN_MS - 1_000, warpSeconds: 60,
    beforeSource: 'price-object@checkpoint-100', phase: 'setup', at: AT,
  });
  assert.equal(warp.record.after.warpSeconds, '60');
  assert.equal(warp.record.after.ageMs, '61000');
  validateManipulationRecord(warp.record);
  rejects(
    reid({ ...warp.record, after: { ...warp.record.after, warpSeconds: '6e1' } }),
    /warpSeconds/,
  );

  const invalid = stalenessPlan({ price: '0' });
  assert.equal(invalid.record.before.status, 'invalid-price');
  assert.equal(invalid.record.after.status, 'invalid-price');
  validateManipulationRecord(invalid.record);
  rejects(
    reid({
      ...invalid.record,
      after: { ...invalid.record.after, status: 'epoch-mismatch' },
    }),
    /epoch-mismatch|invalid-price/,
  );
});

test('staleness construction rejects fractional/sub-ms/exponent-form inputs', () => {
  assert.throws(() => stalenessPlan({ targetAgeMs: 1.5 }), /targetAgeMs/);
  assert.throws(
    () =>
      planStalenessManipulation({
        asset: 'SUI', price: '1', forkTimestampMs: PIN_MS,
        beforeUpdatedAtMs: PIN_MS - 1_000, warpSeconds: 0.0000001,
        beforeSource: 'x@1', phase: 'setup', at: AT,
      }),
    /warpSeconds/,
  );
  assert.throws(
    () =>
      planStalenessManipulation({
        asset: 'SUI', price: '1', forkTimestampMs: PIN_MS,
        beforeUpdatedAtMs: PIN_MS - 1_000, warpSeconds: 1e21,
        beforeSource: 'x@1', phase: 'setup', at: AT,
      }),
    /warpSeconds/,
  );
});

// --- Confidence bounds --------------------------------------------------------

test('confidence bounds: zero price bps null, crosses-zero, widen/narrow, band', () => {
  const zero = planConfidenceManipulation({
    asset: 'SUI',
    before: { price: { raw: '0', exponent: 3 }, confidenceRaw: '5' },
    after: { price: { raw: '0', exponent: 3 }, confidenceRaw: '50' },
    beforeSource: 'price-object@checkpoint-100',
    phase: 'setup', mechanism: 'direct-object-write', at: AT,
  });
  assert.equal(zero.record.before.price, '0');
  assert.equal(zero.record.before.confidenceBps, 'null');
  assert.equal(zero.record.deltaBps, null);
  validateManipulationRecord(zero.record);

  const widen = planConfidenceManipulation({
    asset: 'SUI',
    before: { price: { raw: '100' }, confidenceRaw: '1' },
    after: { price: { raw: '100' }, confidenceRaw: '150' },
    beforeSource: 'price-object@checkpoint-100',
    phase: 'exploit', mechanism: 'direct-object-write', at: AT,
  });
  assert.equal(widen.direction, 'widen');
  assert.equal(widen.record.after.band, '[-50, 250]');
  assert.ok(widen.record.warnings.some((w) => /crosses zero/.test(w)));
  assert.equal(widen.record.stampCap, 'RED');

  const metrics = confidenceMetrics({
    price: { raw: '150', exponent: -2 }, confidenceRaw: '3',
  });
  assert.equal(metrics.confidenceBps, 200);
  assert.equal(metrics.bandLow, '1.47');
  assert.equal(metrics.bandHigh, '1.53');
  assert.throws(
    () => confidenceMetrics({ price: { raw: '1' }, confidenceRaw: '-1' }),
    /confidenceRaw must be >= 0/,
  );
});

// --- Evidence / digest binding ------------------------------------------------

test('fake evidence digest does not validate; well-formed digest is unverified-only', () => {
  const record = priceRecord();
  rejects(
    { ...record, status: 'executed', evidence: { digest: 'FAKE' } },
    /not the 32 bytes|verifiedFields/,
  );
  rejects(
    { ...record, status: 'executed-unverified', evidence: { digest: 'FAKE' } },
    /not the 32 bytes/,
  );
  rejects(
    { ...record, status: 'executed-unverified', evidence: { digest: 'not base58!' } },
    /not base58/,
  );
  // A digest alone never proves the after state landed.
  rejects(
    { ...record, status: 'executed', evidence: { digest: DIGEST } },
    /executed-unverified/,
  );
  const unverified = {
    ...record, status: 'executed-unverified', evidence: { digest: DIGEST },
  };
  assert.equal(validateManipulationRecord(unverified), unverified);
  // Status never lifts the cap.
  assert.equal(unverified.stampCap, 'YELLOW');
});

test('executed requires verifiedFields naming exactly the changed fields', () => {
  const record = priceRecord();
  const executed = {
    ...record,
    status: 'executed',
    evidence: { digest: DIGEST, verifiedFields: 'price,raw' },
  };
  assert.equal(validateManipulationRecord(executed), executed);
  rejects(
    { ...record, status: 'executed', evidence: { verifiedFields: 'price' } },
    /exactly the changed/,
  );
  rejects(
    { ...record, status: 'executed', evidence: { verifiedFields: 'raw,price' } },
    /exactly the changed/,
  );
  rejects(
    { ...record, status: 'executed', evidence: { verifiedFields: 'price,raw,price' } },
    /exactly the changed/,
  );
  rejects(
    {
      ...record, status: 'executed-unverified',
      evidence: { digest: DIGEST, verifiedFields: 'price,raw' },
    },
    /must not carry verifiedFields/,
  );
});

test('evidence shape: unknown keys, fake versions, adapter-only, planned+evidence', () => {
  const record = priceRecord();
  rejects(
    {
      ...record, status: 'executed-unverified',
      evidence: { digest: DIGEST, evil: 'yes' },
    },
    /evidence must have/,
  );
  for (const objectVersionAfter of ['FAKE', '007', '-1', '1.5', `${2n ** 64n}`]) {
    rejects(
      { ...record, status: 'executed-unverified', evidence: { objectVersionAfter } },
      /object version/,
    );
  }
  const versioned = {
    ...record, status: 'executed-unverified',
    evidence: { objectVersionAfter: '42' },
  };
  assert.equal(validateManipulationRecord(versioned), versioned);
  rejects(
    { ...record, status: 'executed-unverified', evidence: { adapter: 'x' } },
    /requires execution evidence/,
  );
  rejects(
    { ...record, evidence: { digest: DIGEST } },
    /planned record must not carry/,
  );
  const descriptor = priceRecord({ mechanism: 'descriptor-only' });
  rejects(
    { ...descriptor, status: 'executed-unverified', evidence: { digest: DIGEST } },
    /descriptor-only/,
  );
});

// --- Pyth fields + adapter execution ------------------------------------------

function pythPlan(overrides = {}) {
  return planPythFieldMutation({
    asset: 'SUI', objectId: OBJ, feedId: FEED,
    before: { price: '100', conf: '1', expo: -2, publishTime: '1769000000' },
    after: { price: '50' },
    beforeSource: 'price-object@checkpoint-100', phase: 'setup', at: AT,
    ...overrides,
  });
}

test('pyth field widths and record shape are bound', () => {
  assert.throws(
    () => pythPlan({ after: { price: `${2n ** 63n}` } }),
    /outside/,
  );
  assert.throws(() => pythPlan({ after: { conf: '-1' } }), /outside/);
  assert.throws(() => pythPlan({ after: { expo: 2 ** 31 } }), /expo/);
  const { record } = pythPlan();
  rejects({ ...record, mechanism: 'impersonated-setter' }, /direct-object-write/);
  rejects(
    reid({ ...record, before: { ...record.before, emaPrice: '100' } }),
    /exactly the field/,
  );
  rejects(
    reid({ ...record, before: { ...record.before, price: '0100' } }),
    /canonical field value/,
  );
});

test('adapter execution: verified lands executed; digest-only lands unverified', async () => {
  const adapter = (result) => ({
    name: ' test-double ',
    capabilities: { directFieldWrite: true },
    writeFields: async () => result,
  });
  const verified = await executePythFieldMutation(
    adapter({ digest: DIGEST, verifiedAfter: { price: '50' } }),
    pythPlan(),
  );
  assert.equal(verified.record.status, 'executed');
  assert.equal(verified.record.evidence.adapter, 'test-double');
  assert.equal(verified.record.evidence.verifiedFields, 'price');
  validateManipulationRecord(verified.record);

  const unverified = await executePythFieldMutation(
    adapter({ digest: DIGEST }),
    pythPlan(),
  );
  assert.equal(unverified.record.status, 'executed-unverified');
  assert.ok(
    unverified.record.warnings.some((w) => /no verifiedAfter re-read/.test(w)),
  );
  validateManipulationRecord(unverified.record);
});

test('adapter execution refuses fake digest, mismatched re-read, incapable adapter, forged diffs', async () => {
  const adapter = (result, directFieldWrite = true) => ({
    name: 'test-double',
    capabilities: { directFieldWrite },
    writeFields: async () => result,
  });
  await assert.rejects(
    executePythFieldMutation(
      adapter({ digest: 'FAKE', verifiedAfter: { price: '50' } }),
      pythPlan(),
    ),
    /not the 32 bytes/,
  );
  await assert.rejects(
    executePythFieldMutation(
      adapter({ digest: DIGEST, verifiedAfter: { price: '51' } }),
      pythPlan(),
    ),
    /disagrees with the plan/,
  );
  await assert.rejects(
    executePythFieldMutation(
      adapter({ digest: DIGEST, verifiedAfter: { price: '50', conf: '1' } }),
      pythPlan(),
    ),
    /exactly the written fields/,
  );
  await assert.rejects(
    executePythFieldMutation(
      adapter({ digest: DIGEST, verifiedAfter: { price: 50 } }),
      pythPlan(),
    ),
    /disagrees with the plan/,
  );
  await assert.rejects(
    executePythFieldMutation(adapter({ digest: DIGEST }, false), pythPlan()),
    /directFieldWrite=false/,
  );
  const plan = pythPlan();
  await assert.rejects(
    executePythFieldMutation(adapter({ digest: DIGEST, verifiedAfter: { price: '51' } }), {
      ...plan,
      diffs: [{ field: 'price', before: '100', after: '51' }],
    }),
    /diffs do not recompute/,
  );
});

// --- Setter-call records -------------------------------------------------------

test('setter-call record: canonical target, test-only warning bound, mechanism bound', () => {
  const plan = buildOracleSetterCall({
    asset: 'SUI', objectId: OBJ, packageId: '0xaa', module: 'oracle',
    function: 'set_price_for_testing',
    args: buildSetterArgs('object+price-u256', { objectId: OBJ, priceRaw: '50' }),
    before: { raw: '100', exponent: -2 }, after: { raw: '50', exponent: -2 },
    beforeSource: 'price-object@checkpoint-100',
    phase: 'exploit', mechanism: 'permissionless-setter-claimed', at: AT,
  });
  assert.equal(
    plan.record.target.setterTarget,
    `0x${'0'.repeat(62)}aa::oracle::set_price_for_testing`,
  );
  assert.equal(plan.record.stampCap, 'YELLOW');
  assert.equal(plan.record.permissionlessClaimed, true);
  assert.ok(plan.record.warnings.some((w) => /test-only entry point/.test(w)));
  validateManipulationRecord(plan.record);
  rejects(
    { ...plan.record, warnings: plan.record.warnings.slice(1) },
    /warnings do not recompute/,
  );
  rejects(
    reid({
      ...plan.record,
      target: { ...plan.record.target, setterTarget: 'not a target!!' },
    }),
    /setterTarget|canonical/,
  );
  rejects({ ...plan.record, mechanism: 'warp' }, /setter-call mechanism/);
});

test('__proto__ smuggled keys fail and do not pollute', () => {
  const record = priceRecord();
  const smuggled = JSON.parse(
    JSON.stringify(record).replace(
      '"before":{',
      '"before":{"__proto__":{"polluted":true},',
    ),
  );
  rejects(smuggled);
  assert.equal({}.polluted, undefined);
});
