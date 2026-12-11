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

test('preflight fixSnippet parses as suiforge.toml', () => {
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
  assert.match(c.hint, /suiforge\.toml/);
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

// --- PTB seed closure (engineer 21) ---------------------------------------

import { Transaction } from '@mysten/sui/transactions';
import {
  SYSTEM_SEED_IDS,
  UnseededError,
  assertSeeded,
  explainMissingSeedError,
  extractPtbObjectRefs,
  suggestSeedClosure,
  toLoudUnseededError,
} from '../dist/engine/autoseed.js';

const SENDER = '0x' + 'aa'.repeat(32);
const PKG = '0x' + 'ef'.repeat(32);
const GAS = '0x' + '11'.repeat(32);
const RECIPIENT = '0x' + '99'.repeat(32);

function sampleTx({ gasPayment = false } = {}) {
  const tx = new Transaction();
  tx.setSender(SENDER);
  tx.moveCall({
    target: `${PKG}::pool::swap`,
    typeArguments: [`${POOL}::coin::COIN`],
    arguments: [
      tx.object(COIN),
      tx.sharedObjectRef({
        objectId: '0x6',
        initialSharedVersion: 1,
        mutable: false,
      }),
      tx.receivingRef({
        objectId: POOL,
        version: 3,
        digest: '11111111111111111111111111111111',
      }),
      tx.pure.address(RECIPIENT),
      tx.pure.u64(5),
    ],
  });
  if (gasPayment) {
    tx.setGasPayment([
      { objectId: GAS, version: 1, digest: '11111111111111111111111111111111' },
    ]);
  }
  return tx;
}

test('closure: real SDK Transaction refs (object/shared/receiving/package/type-arg)', () => {
  const c = suggestSeedClosure({ ptb: sampleTx() });
  assert.equal(c.ok, true);
  // Sender seeded as address (no explicit gas payment -> gas enumerates).
  assert.deepEqual(c.seedAddresses, [SENDER]);
  for (const id of [COIN, '0x6', POOL, PKG]) {
    assert.ok(c.seedObjects.includes(id), id);
  }
  // Pure address argument is data, not a seed.
  assert.ok(!c.seedAddresses.includes(RECIPIENT));
  assert.ok(!c.seedObjects.includes(RECIPIENT));
  assert.equal(c.pureInputsIgnored, 2);
  const byId = new Map(c.refs.map((r) => [`${r.kind}:${r.id}`, r]));
  assert.deepEqual(byId.get(`object:${COIN}`).roles, ['object']);
  assert.deepEqual(byId.get('object:0x6').roles, ['shared-object']);
  assert.equal(byId.get('object:0x6').system, true);
  assert.equal(byId.get('object:0x6').mutable, false);
  assert.ok(byId.get(`object:${POOL}`).roles.includes('receiving'));
  assert.ok(byId.get(`object:${POOL}`).roles.includes('type-argument-package'));
  assert.deepEqual(byId.get(`object:${PKG}`).roles, ['package']);
  assert.ok(c.warnings.some((w) => w.includes('static only')));
  assert.ok(c.warnings.some((w) => w.includes('System id')));
  // No manifest: everything is missing, fix = full snippet, parses.
  assert.deepEqual(c.missingAddresses, [SENDER]);
  assert.equal(c.fixSnippet, c.tomlSnippet);
  const cfg = parseConfig(c.tomlSnippet);
  assert.deepEqual(cfg.seedAddresses, [SENDER]);
  assert.deepEqual(new Set(cfg.seedObjects), new Set(c.seedObjects));
});

test('closure: explicit gas payment pins gas coin, sender not seeded', () => {
  const c = suggestSeedClosure({ ptb: sampleTx({ gasPayment: true }) });
  assert.deepEqual(c.seedAddresses, []);
  assert.ok(c.seedObjects.includes(GAS));
  assert.ok(c.warnings.some((w) => w.includes('explicit gas')));
  // Opt back in / out explicitly.
  const forced = suggestSeedClosure({
    ptb: sampleTx({ gasPayment: true }),
    includeSenderAddress: true,
  });
  assert.deepEqual(forced.seedAddresses, [SENDER]);
  const noGas = suggestSeedClosure({
    ptb: sampleTx({ gasPayment: true }),
    includeGasPayment: false,
  });
  assert.ok(!noGas.seedObjects.includes(GAS));
  const noPkg = suggestSeedClosure({
    ptb: sampleTx(),
    includePackages: false,
  });
  assert.ok(!noPkg.seedObjects.includes(PKG));
  assert.ok(noPkg.seedObjects.includes(COIN)); // real objects stay
});

test('closure: manifest delta — fixSnippet carries only missing seeds', () => {
  const c = suggestSeedClosure({
    ptb: sampleTx(),
    manifest: { seedAddresses: [SENDER], seedObjects: [COIN, '0x6'] },
  });
  assert.deepEqual(c.missingAddresses, []);
  assert.deepEqual(new Set(c.missingObjects), new Set([POOL, PKG]));
  assert.ok(!c.fixSnippet.includes('seed_addresses ='));
  assert.ok(!c.fixSnippet.includes(COIN));
  assert.deepEqual(
    new Set(parseConfig(c.fixSnippet).seedObjects),
    new Set([POOL, PKG]),
  );
  const covered = suggestSeedClosure({
    ptb: sampleTx(),
    manifest: {
      seedAddresses: [SENDER],
      seedObjects: [COIN, '0x6', POOL, PKG],
    },
  });
  assert.deepEqual(covered.missing, []);
  assert.equal(covered.fixSnippet, '');
});

test('closure: legacy JSON-RPC PTB + ptb-helpers shapes + JSON string', () => {
  const legacy = {
    sender: SENDER,
    inputs: [
      { type: 'object', objectType: 'sharedObject', objectId: POOL, mutable: true },
      { type: 'object', objectType: 'receiving', objectId: COIN },
      { type: 'pure', valueType: 'address', value: RECIPIENT },
    ],
    transactions: [
      {
        MoveCall: {
          package: PKG,
          module: 'm',
          function: 'f',
          typeArguments: [],
          arguments: [
            { kind: 'Input', index: 0 },
            { kind: 'Input', index: 1 },
          ],
        },
      },
    ],
  };
  const fromLegacy = extractPtbObjectRefs(legacy);
  const roles = new Map(fromLegacy.refs.map((r) => [r.id, r.roles]));
  assert.deepEqual(roles.get(POOL), ['shared-object']);
  assert.deepEqual(roles.get(COIN), ['receiving']);
  assert.deepEqual(roles.get(PKG), ['package']);
  assert.equal(fromLegacy.pureInputsIgnored, 1);

  const helpers = extractPtbObjectRefs({
    inputs: [
      { kind: 'object', objectId: COIN },
      { kind: 'object', objectId: '0x6', ref: { initialSharedVersion: 1, mutable: false } },
      { kind: 'pure', value: RECIPIENT },
    ],
    commands: [],
  });
  assert.deepEqual(
    helpers.refs.map((r) => r.roles[0]),
    ['object', 'shared-object'],
  );

  const fromString = suggestSeedClosure({ ptb: JSON.stringify(legacy) });
  assert.ok(fromString.seedObjects.includes(POOL));
  assert.deepEqual(fromString.seedAddresses, [SENDER]);
});

test('closure: publish/upgrade dependencies are package refs', () => {
  const { refs } = extractPtbObjectRefs({
    inputs: [],
    commands: [
      { Publish: { modules: [], dependencies: [PKG, '0x2'] } },
      { Upgrade: { modules: [], dependencies: [POOL], package: COIN } },
    ],
  });
  const pkgs = refs.filter((r) => r.roles.includes('package')).map((r) => r.id);
  assert.deepEqual(new Set(pkgs), new Set([PKG, '0x2', POOL, COIN]));
  assert.ok(SYSTEM_SEED_IDS.has('0x2'));
  assert.ok(SYSTEM_SEED_IDS.has('0x6'));
});

test('closure: unused inputs flagged but still seeded; malformed refs collected', () => {
  const c = suggestSeedClosure({
    ptb: {
      sender: SENDER,
      inputs: [
        { UnresolvedObject: { objectId: COIN }, $kind: 'UnresolvedObject' },
        { UnresolvedObject: { objectId: POOL }, $kind: 'UnresolvedObject' },
        { UnresolvedObject: { objectId: '0xzz' }, $kind: 'UnresolvedObject' },
      ],
      commands: [
        {
          MoveCall: {
            package: PKG,
            module: 'm',
            function: 'f',
            typeArguments: [],
            arguments: [{ Input: 0, type: 'object', $kind: 'Input' }],
          },
          $kind: 'MoveCall',
        },
      ],
    },
  });
  assert.equal(c.ok, false);
  assert.equal(c.invalid.length, 1);
  assert.equal(c.invalid[0].field, 'ptb.inputs');
  assert.ok(c.seedObjects.includes(COIN));
  assert.ok(c.seedObjects.includes(POOL)); // unused, still suggested
  assert.ok(c.warnings.some((w) => w.includes('never referenced')));
  assert.ok(c.warnings.some((w) => w.includes('malformed PTB ref')));
  const used = new Map(c.refs.map((r) => [r.id, r.used]));
  assert.equal(used.get(COIN), true);
  assert.equal(used.get(POOL), false);
});

test('closure: multiple PTBs merge and dedupe; explicit seeds merge in', () => {
  const c = suggestSeedClosure({
    ptbs: [sampleTx(), sampleTx()],
    objects: [GAS],
    addresses: [RECIPIENT],
  });
  assert.deepEqual(new Set(c.seedAddresses), new Set([RECIPIENT, SENDER]));
  assert.ok(c.seedObjects.includes(GAS));
  assert.equal(
    c.seedObjects.filter((id) => id === COIN).length,
    1,
    'deduped across PTBs',
  );
});

test('closure: junk PTB input is invalid, never throws', () => {
  for (const ptb of ['not json', 42, { getData: () => { throw new Error('boom'); } }]) {
    const c = suggestSeedClosure({ ptb });
    assert.equal(c.ok, false, String(ptb));
    assert.ok(c.invalid.length >= 1);
  }
  assert.deepEqual(extractPtbObjectRefs(null).refs, []);
  assert.deepEqual(extractPtbObjectRefs(undefined).refs, []);
});

// --- loud unseeded errors --------------------------------------------------

test('assertSeeded: ok returns preflight; missing throws loud UnseededError', () => {
  const ok = assertSeeded({ seedObjects: [COIN] }, { objects: [COIN] });
  assert.equal(ok.ok, true);
  assert.throws(
    () =>
      assertSeeded(
        { seedObjects: [COIN] },
        { addresses: [WHALE], objects: [COIN, POOL] },
      ),
    (err) => {
      assert.ok(err instanceof UnseededError);
      assert.equal(err.code, 'UNSEEDED');
      assert.deepEqual(err.missingAddresses, [WHALE]);
      assert.deepEqual(err.missingObjects, [POOL]);
      assert.match(err.message, /NOT SEEDED/);
      assert.match(err.message, /silently empty/);
      assert.ok(err.message.includes(`seed_addresses = ["${WHALE}"]`));
      assert.equal(err.fixSnippet.includes(POOL), true);
      return true;
    },
  );
});

test('preflight: cross-kind near-miss warnings (object vs address)', () => {
  const r = preflightSeedCheck(
    { seedObjects: [WHALE], seedAddresses: [POOL] },
    { addresses: [WHALE], objects: [POOL] },
  );
  assert.equal(r.ok, false);
  assert.ok(r.warnings.some((w) => w.includes('seeded as object(s) but required as address')));
  assert.ok(r.warnings.some((w) => w.includes('seeded as address(es) but required as object')));
});

test('classify: proxy loud error — seeded list excluded from fix', () => {
  const c = classifyMissingSeedError(
    new Error(
      `SuiForge BalanceProxy: refusing balance read for unseeded address ${WHALE}. ` +
        `Seeded addresses: ${COIN}, ${POOL}`,
    ),
  );
  assert.equal(c.confidence, 'high');
  assert.equal(c.seedKind, 'address');
  assert.deepEqual(c.ids, [WHALE]);
  assert.ok(c.fixSnippet.includes(WHALE));
  assert.ok(!c.fixSnippet.includes(COIN));
});

test('classify: multiple named ids all seeded in fix, primary first', () => {
  const c = classifyMissingSeedError(
    `object ${COIN} does not exist; object ${POOL} does not exist`,
  );
  assert.equal(c.id, COIN);
  assert.deepEqual(c.ids, [COIN, POOL]);
  assert.ok(c.fixSnippet.includes(COIN) && c.fixSnippet.includes(POOL));
});

test('explain/toLoud: loud text with fix; non-seed errors pass through', () => {
  const original = new Error(`address ${WHALE} is not seeded`);
  const loud = toLoudUnseededError(original);
  assert.ok(loud instanceof UnseededError);
  assert.equal(loud.cause, original);
  assert.deepEqual(loud.missingAddresses, [WHALE]);
  assert.match(loud.message, /NOT SEEDED/);
  assert.ok(loud.message.includes('seed_addresses'));
  assert.match(explainMissingSeedError(original), /Original error:/);

  const abort = new Error('MoveAbort: abort code 7');
  assert.equal(toLoudUnseededError(abort), abort); // never relabelled
  assert.equal(explainMissingSeedError(abort), null);

  const mismatch = toLoudUnseededError(
    new Error('seed_manifest.json already exists; use a different --data-dir'),
  );
  assert.ok(mismatch instanceof UnseededError);
  assert.equal(mismatch.code, 'SEED_MANIFEST_MISMATCH');
  assert.match(mismatch.message, /SEED MANIFEST MISMATCH/);
});

test('formatSeedTomlSnippet validates, canonicalises, dedupes', () => {
  const snippet = formatSeedTomlSnippet({
    seedObjects: ['0x0006', '0x6', COIN],
  });
  assert.ok(snippet.includes(`seed_objects = ["0x6", "${COIN}"]`));
  assert.throws(
    () => formatSeedTomlSnippet({ seedObjects: ['0xzz'] }),
    InvalidSeedError,
  );
});
