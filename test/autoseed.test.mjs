import assert from 'node:assert/strict';
import { test } from 'node:test';

import {
  InvalidSeedError,
  SEED_OBJECTS_OVER_ADDRESSES_WARNING,
  classifyMissingSeedError,
  formatSeedTomlSnippet,
  isValidSeedId,
  normalizeSeedId,
  preflightSeedCheck,
  suggestSeeds,
} from '../dist/engine/autoseed.js';
import { parseConfig } from '../dist/cli/config.js';

const WHALE =
  '0xc69be1643c03894535d653664282da5ef18ecce0c996c634d2cf012f0c66eb6f';
const COIN = '0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef';
const POOL = '0xabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcd';

// --- normalizeSeedId / isValidSeedId -------------------------------------

test('normalizeSeedId canonicalises case, whitespace, leading zeros', () => {
  assert.equal(normalizeSeedId(' 0xABC '), '0xabc');
  assert.equal(normalizeSeedId('0x0006'), '0x6');
  assert.equal(normalizeSeedId('0x0'), '0x0');
  assert.equal(normalizeSeedId('0x000'), '0x0');
  assert.equal(normalizeSeedId(WHALE.toUpperCase().replace('0X', '0x')), WHALE);
});

test('normalizeSeedId rejects non-hex, missing 0x, oversize, non-strings', () => {
  for (const bad of [
    'abc',
    '0x',
    '0xzz',
    `0x${'a'.repeat(65)}`,
    '',
    42,
    null,
    undefined,
    {},
  ]) {
    assert.throws(() => normalizeSeedId(bad), InvalidSeedError, String(bad));
    assert.equal(isValidSeedId(bad), false, String(bad));
  }
  assert.equal(isValidSeedId('0x6'), true);
  assert.equal(isValidSeedId(WHALE), true);
});

// --- suggestSeeds --------------------------------------------------------

test('suggestSeeds dedupes equivalent spellings and merges PTB object ids', () => {
  const s = suggestSeeds({
    addresses: [WHALE, WHALE.toUpperCase().replace('0X', '0x'), ` ${WHALE} `],
    objects: [COIN, '0x0006'],
    ptbObjectIds: [POOL, COIN, '0x6'],
  });
  assert.equal(s.ok, true);
  assert.deepEqual(s.seedAddresses, [WHALE]);
  assert.deepEqual(s.seedObjects, [COIN, '0x6', POOL]);
  assert.equal(s.duplicatesRemoved, 4); // 2 whale + COIN + 0x6 repeats
  assert.deepEqual(s.invalid, []);
});

test('suggestSeeds collects invalid entries without losing valid ones', () => {
  const s = suggestSeeds({
    addresses: ['not-hex', WHALE],
    objects: ['0xzz', 42, COIN],
    ptbObjectIds: [`0x${'f'.repeat(65)}`],
  });
  assert.equal(s.ok, false);
  assert.deepEqual(s.seedAddresses, [WHALE]);
  assert.deepEqual(s.seedObjects, [COIN]);
  assert.equal(s.invalid.length, 4);
  assert.deepEqual(
    s.invalid.map((i) => i.field),
    ['addresses', 'objects', 'objects', 'ptbObjectIds'],
  );
  assert.ok(s.invalid.every((i) => i.reason.includes('invalid')));
  assert.ok(s.warnings.some((w) => w.includes('4 invalid seed entries')));
});

test('suggestSeeds warns seed-objects-over-addresses only when addresses present', () => {
  const withAddress = suggestSeeds({ addresses: [WHALE] });
  assert.ok(withAddress.warnings.includes(SEED_OBJECTS_OVER_ADDRESSES_WARNING));
  assert.match(SEED_OBJECTS_OVER_ADDRESSES_WARNING, /object IDs over addresses/);

  const objectsOnly = suggestSeeds({ objects: [COIN] });
  assert.ok(!objectsOnly.warnings.includes(SEED_OBJECTS_OVER_ADDRESSES_WARNING));
  assert.deepEqual(objectsOnly.warnings, []);
});

test('suggestSeeds warns on address/object overlap and explains PTB merge', () => {
  const s = suggestSeeds({ addresses: [COIN], ptbObjectIds: [COIN] });
  assert.deepEqual(s.seedAddresses, [COIN]);
  assert.deepEqual(s.seedObjects, [COIN]);
  assert.ok(s.warnings.some((w) => w.includes('both address and object')));
  assert.ok(s.warnings.some((w) => w.includes('PTB object IDs merged')));
});

test('suggestSeeds accepts single strings, Sets, and empty input', () => {
  assert.deepEqual(suggestSeeds({ addresses: WHALE }).seedAddresses, [WHALE]);
  assert.deepEqual(suggestSeeds({ objects: new Set([COIN]) }).seedObjects, [COIN]);
  const empty = suggestSeeds();
  assert.deepEqual(empty, {
    ok: true,
    seedAddresses: [],
    seedObjects: [],
    invalid: [],
    warnings: [],
    duplicatesRemoved: 0,
  });
});

// --- preflightSeedCheck --------------------------------------------------

test('preflight ok when manifest covers required, across spellings', () => {
  const r = preflightSeedCheck(
    { seedAddresses: [WHALE], seed_objects: ['0x0006', COIN] },
    { addresses: [WHALE.toUpperCase().replace('0X', '0x')], ptbObjectIds: ['0x6'] },
  );
  assert.equal(r.ok, true);
  assert.deepEqual(r.missing, []);
  assert.deepEqual(r.missingAddresses, []);
  assert.deepEqual(r.missingObjects, []);
  assert.equal(r.fixSnippet, '');
});

test('preflight reports missing structured + per-kind, snippet has only missing', () => {
  const r = preflightSeedCheck(
    { addresses: [WHALE], objects: [COIN] },
    { addresses: [WHALE, POOL], objects: [COIN], ptbObjectIds: ['0x6'] },
  );
  assert.equal(r.ok, false);
  assert.deepEqual(r.missingAddresses, [POOL]);
  assert.deepEqual(r.missingObjects, ['0x6']);
  assert.deepEqual(r.missing, [
    { kind: 'address', id: POOL },
    { kind: 'object', id: '0x6' },
  ]);
  assert.ok(r.fixSnippet.includes(`seed_addresses = ["${POOL}"]`));
  assert.ok(r.fixSnippet.includes('seed_objects = ["0x6"]'));
  assert.ok(!r.fixSnippet.includes(WHALE));
  assert.ok(!r.fixSnippet.includes(COIN));
  // Operational gotchas ride along: merge (no duplicate keys), fresh data dir.
  assert.match(r.fixSnippet, /merge into existing/);
  assert.match(r.fixSnippet, /fresh data dir/);
  assert.ok(r.warnings.includes(SEED_OBJECTS_OVER_ADDRESSES_WARNING));
});

test('preflight fixSnippet parses as forksui.toml', () => {
  const r = preflightSeedCheck(null, {
    addresses: [WHALE],
    objects: [COIN, '0x6'],
  });
  const cfg = parseConfig(r.fixSnippet);
  assert.deepEqual(cfg.seedAddresses, [WHALE]);
  assert.deepEqual(cfg.seedObjects, [COIN, '0x6']);
});

test('preflight null manifest = empty manifest, everything missing', () => {
  const r = preflightSeedCheck(undefined, { objects: [COIN] });
  assert.equal(r.ok, false);
  assert.deepEqual(r.missing, [{ kind: 'object', id: COIN }]);
  assert.ok(r.warnings.some((w) => w.includes('empty manifest')));
  // No address missing -> no objects-over-addresses warning.
  assert.ok(!r.warnings.includes(SEED_OBJECTS_OVER_ADDRESSES_WARNING));
});

test('preflight accepts seedAddresses/seedObjects required spelling', () => {
  const r = preflightSeedCheck(
    { seed_addresses: [WHALE], seed_objects: [COIN] },
    { seedAddresses: [WHALE], seedObjects: [COIN] },
  );
  assert.equal(r.ok, true);
});

test('preflight throws on invalid ids in manifest or required (no silent pass)', () => {
  assert.throws(
    () => preflightSeedCheck({ seedAddresses: ['0xzz'] }, {}),
    InvalidSeedError,
  );
  assert.throws(
    () => preflightSeedCheck({}, { ptbObjectIds: ['nope'] }),
    /invalid required\.ptbObjectIds entry/,
  );
});

// --- formatSeedTomlSnippet ----------------------------------------------

test('formatSeedTomlSnippet omits empty kinds, empty set -> empty string', () => {
  assert.equal(formatSeedTomlSnippet({}), '');
  assert.equal(formatSeedTomlSnippet({ seedAddresses: [], seedObjects: [] }), '');
  const onlyObjects = formatSeedTomlSnippet({ seedObjects: [COIN] });
  assert.ok(onlyObjects.includes(`seed_objects = ["${COIN}"]`));
  assert.ok(!onlyObjects.includes('seed_addresses ='));
  assert.deepEqual(parseConfig(onlyObjects).seedObjects, [COIN]);
});

// --- classifyMissingSeedError -------------------------------------------

test('classify: explicit unseeded address error -> high, address snippet', () => {
  const c = classifyMissingSeedError(
    new Error(
      `no SUI coin objects for ${WHALE} (enumeration/balances are seed-bounded: an unseeded address reads empty)`,
    ),
  );
  assert.equal(c.kind, 'missing-seed');
  assert.equal(c.confidence, 'high');
  assert.equal(c.seedKind, 'address');
  assert.equal(c.id, WHALE);
  assert.ok(c.fixSnippet.includes(`seed_addresses = ["${WHALE}"]`));
});

test('classify: must-be-seeded whale -> address fix', () => {
  const c = classifyMissingSeedError(
    `whale ${WHALE} must be seeded at fork start`,
  );
  assert.equal(c.confidence, 'high');
  assert.equal(c.seedKind, 'address');
  assert.ok(c.fixSnippet.includes('seed_addresses'));
});

test('classify: object-not-found symptom -> medium, object snippet, caveat', () => {
  const c = classifyMissingSeedError(
    new Error(`ObjectNotFound: object ${COIN} does not exist`),
  );
  assert.equal(c.kind, 'missing-seed');
  assert.equal(c.confidence, 'medium');
  assert.equal(c.seedKind, 'object');
  assert.equal(c.id, COIN);
  assert.ok(c.fixSnippet.includes(`seed_objects = ["${COIN}"]`));
  assert.match(c.hint, /suspect seeding first/i);
  assert.match(c.hint, /lazy-fetches/);
});

test('classify: explicit seed error without id -> unknown kind, no snippet', () => {
  const c = classifyMissingSeedError('missing seed: seed the pool first');
  assert.equal(c.confidence, 'high');
  assert.equal(c.seedKind, 'unknown');
  assert.equal(c.id, undefined);
  assert.equal(c.fixSnippet, '');
  assert.match(c.hint, /forksui\.toml/);
});

test('classify: seed_manifest.json mismatch -> fresh-data-dir hint', () => {
  const c = classifyMissingSeedError(
    new Error(
      'seed_manifest.json already exists in the dataDir; to fork the same ' +
        'checkpoint with different seeds, use a different --data-dir',
    ),
  );
  assert.equal(c.kind, 'seed-manifest-mismatch');
  assert.equal(c.confidence, 'high');
  assert.match(c.hint, /fresh data dir/);
  assert.equal(c.fixSnippet, '');
});

test('classify: non-seed errors and junk input -> null', () => {
  for (const err of [
    new Error('MoveAbort: abort code 7 in module pool'),
    new Error('connection refused 127.0.0.1:9000'),
    'insufficient gas',
    '',
    null,
    undefined,
    42,
    {},
  ]) {
    assert.equal(classifyMissingSeedError(err), null, String(err));
  }
});

test('classify: plain {name, code, message} objects are read', () => {
  const c = classifyMissingSeedError({
    name: 'ForkError',
    code: 'UNSEEDED',
    message: `address ${WHALE} is not seeded`,
  });
  assert.equal(c.kind, 'missing-seed');
  assert.equal(c.confidence, 'high');
  assert.equal(c.id, WHALE);
  assert.equal(c.seedKind, 'address');
});
