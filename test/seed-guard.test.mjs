// Seed guardrail tests — offline, pure functions.
// Imports the built dist/ output (npm test builds first).
import assert from 'node:assert/strict';
import { test } from 'node:test';

import {
  SEED_COST_MODEL,
  SEED_ERROR_THRESHOLD,
  SEED_WARN_THRESHOLD,
  estimateSeedCost,
  normalizeSeedId,
  pickWhaleCoin,
  validateSeedManifest,
} from '../dist/engine/seed-guard.js';

const id = (n) => '0x' + n.toString(16).padStart(64, '0');
const ids = (count, start = 1) =>
  Array.from({ length: count }, (_, i) => id(start + i));

// ------------------------------------------------------------ normalizeSeedId

test('normalizeSeedId: canonical padding/lowercase, short forms valid', () => {
  assert.equal(normalizeSeedId('0x2'), id(2));
  assert.equal(normalizeSeedId('0x6'), id(6)); // Clock
  assert.equal(normalizeSeedId('  0xAB  '), id(0xab));
  assert.equal(normalizeSeedId(id(0xdead)), id(0xdead));
});

test('normalizeSeedId: rejects non-hex, missing prefix, >32 bytes, non-strings', () => {
  for (const bad of [
    '',
    '0x',
    '2',
    '0xzz',
    '0x12g4',
    '0X12', // prefix is lowercase-only, matching engine validation
    '0x' + 'a'.repeat(65),
    '0x12 34',
    null,
    undefined,
    42,
    {},
    ['0x2'],
  ]) {
    assert.equal(normalizeSeedId(bad), null, JSON.stringify(bad));
  }
});

// ------------------------------------------------------- validateSeedManifest

test('validate: small clean manifest is ok with no warnings', () => {
  const r = validateSeedManifest({ addresses: [id(0xa11ce)], objects: [id(6)] });
  assert.equal(r.ok, true);
  assert.deepEqual(r.warnings, []);
  assert.deepEqual(r.errors, []);
  assert.deepEqual(r.counts, { addresses: 1, objects: 1, total: 2 });
});

test('validate: empty / missing manifest warns about seed-bounded reads, still ok', () => {
  for (const input of [{}, { addresses: [], objects: [] }, undefined, null]) {
    const r = validateSeedManifest(input);
    assert.equal(r.ok, true);
    assert.equal(r.warnings.length, 1);
    assert.match(r.warnings[0], /seed-bounded/);
    assert.deepEqual(r.counts, { addresses: 0, objects: 0, total: 0 });
  }
});

test('validate: seedAddresses/seedObjects aliases accepted', () => {
  const r = validateSeedManifest({ seedAddresses: [id(1)], seedObjects: [id(2)] });
  assert.equal(r.ok, true);
  assert.deepEqual(r.counts, { addresses: 1, objects: 1, total: 2 });
});

test('validate: invalid hex is an error naming the entries, per list', () => {
  const r = validateSeedManifest({
    addresses: [id(1), 'not-hex', '0x' + 'f'.repeat(65)],
    objects: ['0xzz', 42, null],
  });
  assert.equal(r.ok, false);
  assert.equal(r.errors.length, 2);
  assert.match(r.errors[0], /invalid seed address ids/);
  assert.match(r.errors[0], /"not-hex"/);
  assert.match(r.errors[1], /invalid seed object ids/);
  assert.match(r.errors[1], /42/);
  // Invalid entries still count toward size.
  assert.deepEqual(r.counts, { addresses: 3, objects: 3, total: 6 });
});

test('validate: malformed manifest shapes are errors, never throws', () => {
  assert.equal(validateSeedManifest('0x2').ok, false);
  const r = validateSeedManifest({ addresses: '0x2', objects: [id(1)] });
  assert.equal(r.ok, false);
  assert.match(r.errors[0], /must be an array/);
  assert.deepEqual(r.counts, { addresses: 0, objects: 1, total: 1 });
  // BigInt / circular entries must not make the validator itself throw.
  const circular = {};
  circular.self = circular;
  const weird = validateSeedManifest({ addresses: [{ amount: 1n }, circular] });
  assert.equal(weird.ok, false);
  assert.match(weird.errors[0], /invalid seed address ids/);
});

test('validate: duplicates warn (canonical: 0x2 == padded, case-insensitive), still ok', () => {
  const r = validateSeedManifest({
    addresses: ['0x2', id(2), '0xAB', '0xab', id(3)],
    objects: [id(9), id(9), id(9)],
  });
  assert.equal(r.ok, true);
  assert.deepEqual(r.errors, []);
  assert.equal(r.warnings.length, 2);
  assert.match(r.warnings[0], /duplicate seed address ids/);
  assert.ok(r.warnings[0].includes(id(2)));
  assert.ok(r.warnings[0].includes(id(0xab)));
  // Triple occurrence reported once.
  assert.match(r.warnings[1], /duplicate seed object id \(/);
});

test('validate: same id as address AND object is not a duplicate', () => {
  const r = validateSeedManifest({ addresses: [id(0xbeef)], objects: [id(0xbeef)] });
  assert.equal(r.ok, true);
  assert.deepEqual(r.warnings, []);
});

test('validate: zero address/object warns', () => {
  const r = validateSeedManifest({ addresses: ['0x0'], objects: [id(0)] });
  assert.equal(r.ok, true);
  assert.equal(r.warnings.length, 2);
  assert.match(r.warnings[0], /zero address/);
  assert.match(r.warnings[1], /zero object id/);
});

test('validate: warn threshold is strict >1000 total (addresses + objects)', () => {
  assert.equal(SEED_WARN_THRESHOLD, 1000);
  const atLimit = validateSeedManifest({ addresses: ids(600), objects: ids(400, 100_000) });
  assert.equal(atLimit.ok, true);
  assert.deepEqual(atLimit.warnings, []);

  const over = validateSeedManifest({ addresses: ids(600), objects: ids(401, 100_000) });
  assert.equal(over.ok, true); // warning only
  assert.equal(over.warnings.length, 1);
  assert.match(over.warnings[0], /large seed manifest: 1001 total/);
});

test('validate: error threshold is strict >10000 total; error supersedes warning', () => {
  assert.equal(SEED_ERROR_THRESHOLD, 10000);
  const atLimit = validateSeedManifest({ objects: ids(10_000) });
  assert.equal(atLimit.ok, true);
  assert.equal(atLimit.warnings.length, 1); // still warns
  assert.deepEqual(atLimit.errors, []);

  const over = validateSeedManifest({ addresses: ids(5_000), objects: ids(5_001, 100_000) });
  assert.equal(over.ok, false);
  assert.equal(over.errors.length, 1);
  assert.match(over.errors[0], /too many seeds: 10001 total/);
  assert.deepEqual(over.warnings, []); // no duplicate warn+error for size
});

test('validate: many invalid entries are capped with "and N more"', () => {
  const r = validateSeedManifest({ addresses: Array.from({ length: 25 }, (_, i) => `bad-${i}`) });
  assert.equal(r.ok, false);
  assert.match(r.errors[0], /and 15 more/);
  assert.ok(!r.errors[0].includes('bad-24'));
});

// -------------------------------------------------------------- pickWhaleCoin

test('pickWhaleCoin: largest single coin wins, not total/dust count', () => {
  const dust = Array.from({ length: 100 }, (_, i) => ({
    objectId: id(i + 1),
    balance: 1_000_000n,
  }));
  const whale = { objectId: id(0xbeef), version: '7', digest: 'd', balance: 10_000_000_000n };
  const picked = pickWhaleCoin([...dust, whale]);
  assert.equal(picked, whale); // original object, version/digest ride along
});

test('pickWhaleCoin: empty/nullish/all-zero -> null', () => {
  assert.equal(pickWhaleCoin([]), null);
  assert.equal(pickWhaleCoin(undefined), null);
  assert.equal(pickWhaleCoin(null), null);
  assert.equal(pickWhaleCoin([{ objectId: id(1), balance: 0n }]), null);
});

test('pickWhaleCoin: bigint precision beyond 2^53', () => {
  const a = { objectId: id(1), balance: 9_007_199_254_740_993n };
  const b = { objectId: id(2), balance: 9_007_199_254_740_992n };
  assert.equal(pickWhaleCoin([b, a]), a);
});

test('pickWhaleCoin: string/number balances and amount field (RPC shapes)', () => {
  const rpc = { coinObjectId: id(1), balance: '5000000000' };
  const num = { objectId: id(2), balance: 42 };
  const amt = { id: id(3), amount: '6000000000' };
  assert.equal(pickWhaleCoin([num, rpc]), rpc);
  assert.equal(pickWhaleCoin([rpc, amt]), amt);
});

test('pickWhaleCoin: ties break deterministically by ascending object id', () => {
  const hi = { objectId: id(0xff), balance: 100n };
  const lo = { objectId: id(0x01), balance: 100n };
  assert.equal(pickWhaleCoin([hi, lo]), lo);
  assert.equal(pickWhaleCoin([lo, hi]), lo); // input order independent
});

test('pickWhaleCoin: does not mutate input', () => {
  const coins = [
    { objectId: id(2), balance: 5n },
    { objectId: id(1), balance: 9n },
  ];
  const snapshot = [...coins];
  pickWhaleCoin(coins);
  assert.deepEqual(coins, snapshot);
});

test('pickWhaleCoin: malformed balances throw instead of being skipped', () => {
  const cases = [
    [{ objectId: id(1), balance: -1n }],
    [{ objectId: id(1), balance: 1.5 }],
    [{ objectId: id(1), balance: Number.MAX_SAFE_INTEGER + 1 }],
    [{ objectId: id(1), balance: '1.5' }],
    [{ objectId: id(1), balance: '0x10' }],
    [{ objectId: id(1) }],
    [{ objectId: id(1), balance: null }],
    // A malformed entry throws even when a valid whale precedes it:
    // silently skipping could quietly pick the wrong coin.
    [
      { objectId: id(1), balance: 10n },
      { objectId: id(2), balance: 'garbage' },
    ],
  ];
  cases.forEach((bad, i) => {
    assert.throws(() => pickWhaleCoin(bad), TypeError, `case ${i}`);
  });
});

// ------------------------------------------------------------ estimateSeedCost

test('estimateSeedCost: zero seeds cost zero, level ok, summary explains', () => {
  const c = estimateSeedCost({ addresses: 0, objects: 0 });
  assert.deepEqual(
    { ...c, summary: undefined },
    {
      addresses: 0,
      objects: 0,
      total: 0,
      estimatedSeconds: 0,
      estimatedBytes: 0,
      level: 'ok',
      summary: undefined,
    },
  );
  assert.match(c.summary, /seed-bounded/);
  assert.equal(estimateSeedCost().total, 0);
  assert.equal(estimateSeedCost(null).total, 0);
});

test('estimateSeedCost: linear model from exported constants', () => {
  const c = estimateSeedCost({ addresses: 10, objects: 100 });
  const m = SEED_COST_MODEL;
  assert.equal(c.total, 110);
  assert.equal(
    c.estimatedSeconds,
    Math.round((m.baseSeconds + 10 * m.secondsPerAddress + 100 * m.secondsPerObject) * 100) / 100,
  );
  assert.equal(c.estimatedBytes, 10 * m.bytesPerAddress + 100 * m.bytesPerObject);
  assert.equal(c.level, 'ok');
  assert.match(c.summary, /heuristic/);
  // Addresses cost more than objects (they expand to owned objects).
  assert.ok(
    estimateSeedCost({ addresses: 100 }).estimatedSeconds >
      estimateSeedCost({ objects: 100 }).estimatedSeconds,
  );
});

test('estimateSeedCost: accepts arrays and aliases', () => {
  const c = estimateSeedCost({ seedAddresses: ids(3), objects: ids(4) });
  assert.deepEqual([c.addresses, c.objects, c.total], [3, 4, 7]);
});

test('estimateSeedCost: levels match validate thresholds (strict >)', () => {
  assert.equal(estimateSeedCost({ objects: 1000 }).level, 'ok');
  assert.equal(estimateSeedCost({ objects: 1001 }).level, 'warn');
  assert.equal(estimateSeedCost({ objects: 10_000 }).level, 'warn');
  assert.equal(estimateSeedCost({ objects: 10_001 }).level, 'error');
  // Consistency with the validator at the same totals.
  for (const n of [1000, 1001, 10_000, 10_001]) {
    const v = validateSeedManifest({ objects: ids(n) });
    const level = estimateSeedCost({ objects: n }).level;
    assert.equal(v.ok, level !== 'error', `n=${n}`);
    assert.equal(v.warnings.length > 0, level === 'warn', `n=${n}`);
  }
});

test('estimateSeedCost: bad counts throw', () => {
  for (const bad of [
    { addresses: -1 },
    { objects: 1.5 },
    { addresses: Number.NaN },
    { objects: '10' },
    'lots',
  ]) {
    assert.throws(() => estimateSeedCost(bad), TypeError, JSON.stringify(bad));
  }
});

// ------------------------------------------------- guardrails (engineer 21)

import {
  SEED_ARGV_BYTES,
  SeedGuardError,
  assertSeedManifest,
  assertSeededId,
  assertWhaleCoin,
  estimateSeedArgvBytes,
  isSeeded,
  summarizeWhaleCoins,
} from '../dist/engine/seed-guard.js';

test('validate: both spellings merge instead of silently dropping one', () => {
  const r = validateSeedManifest({
    addresses: [id(1)],
    seedAddresses: [id(2)],
    objects: [id(3)],
    seedObjects: [id(4)],
  });
  assert.equal(r.ok, true);
  assert.deepEqual(r.counts, { addresses: 2, objects: 2, total: 4 });
  // Malformed alias list still surfaces as an error.
  const bad = validateSeedManifest({ addresses: [id(1)], seedAddresses: '0x2' });
  assert.equal(bad.ok, false);
  assert.match(bad.errors[0], /must be an array/);
  // estimateSeedCost sums both spellings too.
  assert.equal(
    estimateSeedCost({ addresses: 1, seedAddresses: 2, objects: [id(1)] }).total,
    4,
  );
});

test('validate: custom thresholds + per-kind caps + allowEmpty', () => {
  const over = validateSeedManifest(
    { objects: ids(11) },
    { warnThreshold: 5, errorThreshold: 10 },
  );
  assert.equal(over.ok, false);
  assert.match(over.errors[0], /too many seeds: 11 total/);
  assert.match(over.errors[0], /bytes of engine argv/);
  const warned = validateSeedManifest(
    { objects: ids(6) },
    { warnThreshold: 5, errorThreshold: 10 },
  );
  assert.equal(warned.ok, true);
  assert.match(warned.warnings[0], /large seed manifest: 6 total/);
  assert.equal(
    estimateSeedCost({ objects: 6 }, { warnThreshold: 5, errorThreshold: 10 }).level,
    'warn',
  );

  const capped = validateSeedManifest(
    { addresses: ids(3), objects: ids(3, 100) },
    { maxAddresses: 2, maxObjects: 2 },
  );
  assert.equal(capped.ok, false);
  assert.match(capped.errors[0], /too many seed addresses: 3 exceeds the 2 cap/);
  assert.match(capped.errors[1], /too many seed objects: 3 exceeds the 2 cap/);

  assert.deepEqual(validateSeedManifest({}, { allowEmpty: true }).warnings, []);
  // Programmer errors in options throw, bad manifests do not.
  assert.throws(
    () => validateSeedManifest({}, { warnThreshold: 10, errorThreshold: 10 }),
    TypeError,
  );
  assert.throws(() => validateSeedManifest({}, { maxAddresses: -1 }), TypeError);
});

test('assertSeedManifest: ok passes, errors throw loud SeedGuardError', () => {
  assert.equal(assertSeedManifest({ objects: [id(6)] }).ok, true);
  assert.throws(
    () => assertSeedManifest({ addresses: ['nope'] }),
    (err) => {
      assert.ok(err instanceof SeedGuardError);
      assert.equal(err.code, 'SEED_GUARD');
      assert.match(err.message, /INVALID SEED MANIFEST/);
      assert.match(err.message, /invalid seed address/);
      assert.deepEqual(err.counts, { addresses: 1, objects: 0, total: 1 });
      return true;
    },
  );
});

test('estimateSeedArgvBytes: worst-case flag + full id per seed', () => {
  assert.equal(SEED_ARGV_BYTES.perAddress, '--address '.length + 66);
  assert.equal(SEED_ARGV_BYTES.perObject, '--object '.length + 66);
  assert.equal(estimateSeedArgvBytes({ addresses: 1, objects: 1 }), 76 + 75);
  assert.equal(estimateSeedArgvBytes({ seedObjects: ids(10) }), 750);
  assert.equal(estimateSeedArgvBytes(), 0);
  // 10k seeds is ~760 KB of argv — the guardrail fires before the OS.
  assert.ok(estimateSeedArgvBytes({ objects: 10_000 }) > 700_000);
});

test('isSeeded/assertSeededId: canonical, kind-exact, loud cross-kind', () => {
  const manifest = { seedAddresses: [id(0xbeef)], seedObjects: ['0x6'] };
  assert.equal(isSeeded(manifest, 'address', '0xBEEF'), true);
  assert.equal(isSeeded(manifest, 'object', id(6)), true);
  assert.equal(isSeeded(manifest, 'object', id(0xbeef)), false); // kind-exact
  assert.equal(isSeeded(manifest, 'address', '0x6'), false);
  assert.equal(isSeeded(null, 'address', id(1)), false);
  assert.throws(() => isSeeded(manifest, 'address', 'nope'), TypeError);

  assert.equal(assertSeededId(manifest, 'object', '0x6'), id(6));
  assert.throws(
    () => assertSeededId(manifest, 'address', '0x6', 'balance read'),
    (err) => {
      assert.ok(err instanceof SeedGuardError);
      assert.match(err.message, /NOT SEEDED/);
      assert.match(err.message, /balance read/);
      assert.match(err.message, /IS seeded as an object/);
      assert.match(err.message, /seed_addresses/);
      assert.match(err.message, /silently/);
      return true;
    },
  );
  assert.throws(
    () => assertSeededId({}, 'object', id(0xabc)),
    /seed_objects/,
  );
});

test('summarizeWhaleCoins/assertWhaleCoin: total vs largest, loud traps', () => {
  const dust = Array.from({ length: 10 }, (_, i) => ({
    objectId: id(i + 1),
    balance: 100n,
  }));
  const summary = summarizeWhaleCoins(dust);
  assert.equal(summary.count, 10);
  assert.equal(summary.totalBalance, 1000n);
  assert.equal(summary.largestBalance, 100n);
  assert.deepEqual(summarizeWhaleCoins([]), {
    count: 0,
    totalBalance: 0n,
    largest: null,
    largestBalance: 0n,
  });

  const whale = { objectId: id(0xbeef), balance: 5_000n };
  assert.equal(assertWhaleCoin([...dust, whale], { minBalance: 1_000n }), whale);

  // Empty enumeration = probably unseeded whale, said loudly.
  assert.throws(
    () => assertWhaleCoin([], { whaleAddress: id(0xbeef) }),
    (err) => {
      assert.ok(err instanceof SeedGuardError);
      assert.match(err.message, /NO USABLE WHALE COIN/);
      assert.match(err.message, /not seeded at boot/);
      return true;
    },
  );
  // Dust fragmentation: total covers it, no single coin does.
  assert.throws(
    () => assertWhaleCoin(dust, { minBalance: 500n }),
    /dust-fragmented|only a single coin counts/,
  );
  assert.throws(
    () => assertWhaleCoin([{ objectId: id(1), balance: 0n }]),
    /every balance is zero/,
  );
});
