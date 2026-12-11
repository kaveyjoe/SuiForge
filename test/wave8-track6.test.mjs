// Wave 8 Track 6: seeding/state completeness — partial results anywhere
// are bugs. Every pagination/enumeration path must throw or flag
// truncation instead of returning a silently partial/wrong set.
import assert from 'node:assert/strict';
import { test } from 'node:test';

import {
  dynamicFieldClosure,
  fetchBalance,
  fetchObjects,
  listDynamicFields,
  selectCoinObjects,
} from '../dist/sdk/index.js';
import { createTestHelpers } from '../dist/runner/index.js';
import { BalanceProxy } from '../dist/proxy/index.js';
import {
  extractPtbObjectRefs,
  suggestSeedClosure,
} from '../dist/engine/autoseed.js';
import { seedManifestsEqual } from '../dist/cli/seed-manifest.js';
import { validateOracleSeedClosure } from '../dist/oracle/index.js';

const A = '0x' + 'a'.repeat(64);
const SUI = '0x2::sui::SUI';
const coin = (id, bal, extra = {}) => {
  const c = new Uint8Array(40);
  c.set(Buffer.from(id.slice(2).padStart(64, '0'), 'hex'));
  new DataView(c.buffer).setBigUint64(32, bal, true);
  return {
    id, type: '0x2::coin::Coin<0x2::sui::SUI>',
    version: '1', digest: 'd', content: c, ...extra,
  };
};
const owned = (objects) => ({
  core: { getOwnedObjects: async () => ({ objects, hasNextPage: false, cursor: null }) },
});

// --- runner expectBalance fallback (unfixed twin of fetchBalance) ---

test('runner fallback: hasNextPage without cursor throws, never partial', async () => {
  const h = createTestHelpers({ client: { core: {
    listBalances: async () => ({
      balances: [{ coinType: SUI, balance: '5' }], hasNextPage: true, cursor: null,
    }),
  } } });
  await assert.rejects(h.expectBalance(A, SUI, 5n), /no usable cursor.*partial/);
});

test('runner fallback: cursor loop, 20-page cap, malformed page, missing balance throw', async () => {
  const loop = createTestHelpers({ client: { core: {
    listBalances: async () => ({ balances: [], hasNextPage: true, cursor: 'x' }),
  } } });
  await assert.rejects(loop.expectBalance(A, SUI, 0n), /cursor loop/);

  let n = 0;
  const cap = createTestHelpers({ client: { core: {
    listBalances: async () => ({ balances: [], hasNextPage: true, cursor: 'c' + (++n) }),
  } } });
  await assert.rejects(cap.expectBalance(A, SUI, 0n), /truncated at 20 pages/);

  const malformed = createTestHelpers({ client: { core: {
    listBalances: async () => ({ nope: 1 }),
  } } });
  await assert.rejects(malformed.expectBalance(A, SUI, 0n), /balances\/data/);

  const missingBal = createTestHelpers({ client: { core: {
    listBalances: async () => ({ balances: [{ coinType: SUI }], hasNextPage: false }),
  } } });
  await assert.rejects(missingBal.expectBalance(A, SUI, 0n), /no balance field/);
});

test('runner expectObject: wrong-object slot refused', async () => {
  const h = createTestHelpers({ client: { core: {
    getObject: async () => ({ object: { id: '0xbbb', ok: true } }),
  } } });
  await assert.rejects(h.expectObject('0xaaa', () => true), /wrong object/);
});

// --- sdk fetchBalance / selectCoinObjects ---

test('fetchBalance: malformed page / typeless entry / missing balance throw', async () => {
  const fork = (res) => ({ client: { core: { getAllBalances: async () => res } } });
  await assert.rejects(fetchBalance(fork({ nope: 1 }), A, SUI), /balances\/data/);
  await assert.rejects(
    fetchBalance(fork({ balances: [{ balance: '5' }], hasNextPage: false }), A, SUI),
    /no coin type/,
  );
  await assert.rejects(
    fetchBalance(fork({ balances: [{ coinType: SUI }], hasNextPage: false }), A, SUI),
    /no balance field/,
  );
});

test('selectCoinObjects: malformed page, typeless, foreign, conflicting dup, unreadable, bad limit throw', async () => {
  await assert.rejects(
    selectCoinObjects({ core: { getOwnedObjects: async () => ({ objects: null }) } }, A, SUI),
    /not an array.*partial/,
  );
  await assert.rejects(
    selectCoinObjects(owned([{ id: '0xaaa', version: '1', digest: 'd' }]), A, SUI),
    /no type/,
  );
  await assert.rejects(
    selectCoinObjects(owned([coin('0xaaa', 5n, {
      owner: { AddressOwner: '0x' + 'b'.repeat(64) },
    })]), A, SUI),
    /refusing to count it/,
  );
  await assert.rejects(
    selectCoinObjects(owned([coin('0xaaa', 5n), coin('0xaaa', 999n)]), A, SUI),
    /twice with different/,
  );
  await assert.rejects(
    selectCoinObjects(owned([{
      id: '0xaaa', type: '0x2::coin::Coin<0x2::sui::SUI>', version: '1', digest: 'd',
    }]), A, SUI),
    /refusing to report its balance as 0/,
  );
  await assert.rejects(
    selectCoinObjects(owned([coin('0xaaa', 5n)]), A, SUI, { limit: -1 }),
    /positive integer/,
  );
  // Identical repeat counts once; explicit balance field is honoured.
  const coins = await selectCoinObjects(
    owned([coin('0xaaa', 5n), coin('0xaaa', 5n),
      { id: '0xbbb', type: '0x2::coin::Coin<0x2::sui::SUI>', version: '1', digest: 'd', balance: '7' }]),
    A, SUI,
  );
  assert.deepEqual(coins.map((c) => [c.objectId, c.balance]),
    [['0xbbb', 7n], ['0xaaa', 5n]]);
});

// --- fetchObjects identity ---

test('fetchObjects: wrong-id slot, error shape, no version/digest are missing; extra entries throw', async () => {
  const client = (objects) => ({ client: { core: { getObjects: async () => ({ objects }) } } });
  const wrong = await fetchObjects(
    client([{ id: '0x' + 'b'.repeat(64), version: '9', digest: 'x' }]), ['0xaaa']);
  assert.equal(wrong.objects.size, 0);
  assert.match(wrong.missing[0].error, /mismatched/);

  const err = await fetchObjects(client([{ error: { message: 'boom' } }]), ['0xaaa']);
  assert.equal(err.objects.size, 0);
  assert.equal(err.missing[0].error, 'boom');

  const noVer = await fetchObjects(client([{ id: '0xaaa' }]), ['0xaaa']);
  assert.equal(noVer.objects.size, 0);
  assert.match(noVer.missing[0].error, /version\/digest/);

  await assert.rejects(
    fetchObjects(client([
      { id: '0xaaa', version: '1', digest: 'd' },
      { id: '0xbbb', version: '1', digest: 'd' },
    ]), ['0xaaa']),
    /positional mapping/,
  );
  await assert.rejects(
    fetchObjects({ client: { core: { getObjects: async () => ({}) } } }, ['0xaaa']),
    /no objects array/,
  );
});

// --- dynamic fields ---

test('listDynamicFields core: hasNextPage without cursor throws; over-limit page throws', async () => {
  const entry = (i) => ({ id: '0x11' + i, name: { type: 'u64', bcs: new Uint8Array([i]) } });
  await assert.rejects(
    listDynamicFields({ client: { core: {
      getDynamicFields: async () => ({ dynamicFields: [entry(1)], hasNextPage: true, cursor: null }),
    } } }, '0xabc'),
    /no cursor.*partial/,
  );
  await assert.rejects(
    listDynamicFields({ client: { core: {
      getDynamicFields: async () => ({
        dynamicFields: [entry(1), entry(2), entry(3)], hasNextPage: false, cursor: null,
      }),
    } } }, '0xabc', { limit: 2 }),
    /silently drop/,
  );
  await assert.rejects(
    listDynamicFields({ client: { stateService: {
      listDynamicFields: async () => ({ dynamicFields: 'nope' }),
    } } }, '0xabc'),
    /no dynamicFields array/,
  );
});

test('dynamicFieldClosure: roots over maxObjects truncate honestly', async () => {
  const fork = { client: { stateService: {
    listDynamicFields: async () => ({ dynamicFields: [] }),
  } } };
  const r = await dynamicFieldClosure(fork, ['0x1', '0x2', '0x3'], { maxObjects: 2 });
  assert.equal(r.seedObjects.length, 2);
  assert.equal(r.truncated, true);
  assert.ok(r.warnings.some((w) => /root set exceeds/.test(w)));
});

// --- proxy getCoins paging + conflicting dup balance ---

test('proxy getCoins honours limit/cursor; conflicting dup balance refused', async () => {
  const objects = [coin('0x01', 5n), coin('0x02', 6n), coin('0x03', 7n)]
    .map((c) => ({ ...c, owner: { AddressOwner: A } }));
  const proxy = new BalanceProxy(
    { core: { getOwnedObjects: async () => ({ objects, hasNextPage: false, cursor: null }) } },
    [A],
  );
  const page1 = await proxy.getCoins({ address: A, limit: 2 });
  assert.equal(page1.objects.length, 2);
  assert.equal(page1.hasNextPage, true);
  const page2 = await proxy.getCoins({ address: A, limit: 2, cursor: page1.cursor });
  assert.equal(page2.objects.length, 1);
  assert.equal(page2.hasNextPage, false);
  await assert.rejects(proxy.getCoins({ address: A, limit: 0 }), /limit/);

  const conflict = [
    { id: '0x01', type: '0x2::coin::Coin<0x2::sui::SUI>', version: '1', digest: 'd', balance: '5', owner: { AddressOwner: A } },
    { id: '0x01', type: '0x2::coin::Coin<0x2::sui::SUI>', version: '1', digest: 'd', balance: '999', owner: { AddressOwner: A } },
  ];
  await assert.rejects(
    new BalanceProxy(
      { core: { getOwnedObjects: async () => ({ objects: conflict, hasNextPage: false }) } },
      [A],
    ).getBalance(A),
    /twice with different/,
  );
});

// --- autoseed closure completeness ---

test('suggestSeedClosure: gas-pinned PTB does not unseed another PTB sender', () => {
  const r = suggestSeedClosure({ ptbs: [
    { sender: '0xaaa', gasData: { payment: [{ objectId: '0x111' }] }, inputs: [], commands: [] },
    { sender: '0xbbb', inputs: [], commands: [] },
  ] });
  assert.deepEqual(r.seedAddresses, ['0xbbb']);
  assert.deepEqual(r.seedObjects, ['0x111']);
});

test('extractPtbObjectRefs: legacy MoveCall target package; malformed refs collected', () => {
  const legacy = extractPtbObjectRefs({
    inputs: [], commands: [{ kind: 'MoveCall', target: '0xabc::m::f', typeArguments: [] }],
  });
  assert.ok(legacy.refs.some((r) => r.id === '0xabc' && r.roles.includes('package')));

  const bad = extractPtbObjectRefs({
    sender: '0xaaa',
    gasData: { payment: ['0x111', { version: '1' }] },
    inputs: [{ type: 'object' }, { Object: { SomethingElse: { objectId: '0x222' } } }],
    commands: [],
  });
  assert.ok(bad.refs.some((r) => r.id === '0x111' && r.roles.includes('gas-payment')));
  assert.equal(bad.invalid.length, 3);
});

// --- seed manifest canonical equality + oracle closure exactness ---

test('seedManifestsEqual: 0x6 == padded spelling; different id still unequal', () => {
  assert.equal(seedManifestsEqual(
    { seedAddresses: [], seedObjects: ['0x6'] },
    { seedAddresses: [], seedObjects: ['0x' + '0'.repeat(63) + '6'] },
  ), true);
  assert.equal(seedManifestsEqual(
    { seedAddresses: ['0x6'], seedObjects: [] },
    { seedAddresses: ['0x7'], seedObjects: [] },
  ), false);
});

test('validateOracleSeedClosure: vague substring keys do not mark items seeded', () => {
  const r = validateOracleSeedClosure(['price', 'asset', 'oracle']);
  assert.deepEqual(r.present, []);
  assert.equal(r.complete, false);
});

test('suggestSeeds generator input not double-consumed; classify excludes seeded list', async () => {
  const { suggestSeeds, classifyMissingSeedError } =
    await import('../dist/engine/autoseed.js');
  function* gen() { yield '0x111'; }
  const r = suggestSeeds({ ptbObjectIds: gen() });
  assert.deepEqual(r.seedObjects, ['0x111']);
  assert.ok(r.warnings.some((w) => /PTB object IDs merged/.test(w)));
  const c = classifyMissingSeedError(
    'unseeded address 0xaaa enumerates empty. Seeded objects: 0xbbb, 0xccc',
  );
  assert.deepEqual(c.ids, ['0xaaa']);
});
