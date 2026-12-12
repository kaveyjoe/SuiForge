// Wave 10 SFR-01 — raw client bypass.
//
// Pre-fix repro (0.1.2, verified before the fix): a stock Fork handed
// out its live RPC client via `fork.client`; executing through
// `fork.client.core.executeTransaction(...)` added 0 journal entries,
// 0 taint, customClientUsed stayed false, and beside one clean
// journalled exploit execute the stamp was clean GREEN with only the
// clean digest counted. The raw exploit step was invisible.
//
// Post-fix contract asserted here:
//  - `fork.client` read is undefined (write-only setter); no own
//    property/symbol on the Fork reaches the client (#private field).
//  - The only raw access, fork.rawClient(), journals kind
//    'raw-client' (customClient:true), latches rawClientUsed +
//    customClientUsed, and caps the stamp at YELLOW — a raw execute
//    can never sit beside a clean GREEN.
//  - Custom-client injection (opts.client / fork.client = x) keeps
//    working, disclosed, YELLOW-capped.
//  - Instrumented reads researchers legitimately need work without
//    raw access and without journal/stamp effects: balance, balances,
//    getObject, getObjects, ownedObjects, coins, gasCoins,
//    listDynamicFields, balanceProxy; helpers selectGasCoins /
//    selectCoinObjects / fetchObjects / listDynamicFields accept the
//    Fork itself.
// Offline/mock only; no engine, no network beyond loopback URL parsing.
import assert from 'node:assert/strict';
import test from 'node:test';

import {
  Fork,
  SUI_COIN_TYPE,
  fetchAllBalances,
  fetchObjects,
  listDynamicFields,
  selectCoinObjects,
  selectGasCoins,
} from '../dist/sdk/index.js';
import { computeStamp } from '../dist/stamp/index.js';
import { createTestHelpers } from '../dist/runner/index.js';
import { generateReport } from '../dist/report/index.js';

const FRESH = { checkpointAgeMs: 0, forkedAtCheckpoint: 100 };
const ACTOR = '0x' + 'aa'.repeat(32);
const OBJ = '0x' + 'bb'.repeat(32);
const stampOf = (fork) =>
  computeStamp(fork.taint, {
    ...FRESH,
    journal: fork.journal,
    customClientUsed: fork.customClientUsed,
  });

function cleanExploitExecute(fork, digest = 'CLEAN-DIGEST') {
  fork.logJournal('execute', 'sender=0xattacker', digest, undefined, {
    phase: 'exploit',
    impersonated: false,
    status: 'success',
  });
}

function coinObject(id, balance) {
  const content = Buffer.alloc(40); // UID(32) || balance u64 LE
  content.writeBigUInt64LE(BigInt(balance), 32);
  return {
    id,
    version: '7',
    digest: 'BbvPhyEDGsJaKDdbiHStukGoMWvNnB5kfRumDTCKvQ6K',
    type: `0x2::coin::Coin<${SUI_COIN_TYPE}>`,
    owner: { AddressOwner: ACTOR },
    content: Promise.resolve(new Uint8Array(content)),
  };
}

function mockClient() {
  const coin = coinObject('0x' + 'cc'.repeat(32), 5_000_000n);
  return {
    core: {
      listBalances: async () => ({
        balances: [
          { coinType: SUI_COIN_TYPE, balance: '5000000' },
          { coinType: '0x2::other::OTHER', balance: '42' },
        ],
        hasNextPage: false,
        cursor: null,
      }),
      getObjects: async ({ objectIds }) => ({
        objects: objectIds.map((id) =>
          id === OBJ
            ? {
                id: OBJ,
                version: '9',
                digest: 'BbvPhyEDGsJaKDdbiHStukGoMWvNnB5kfRumDTCKvQ6K',
                type: '0xabc::vault::Vault',
                owner: { Shared: { initialSharedVersion: '3' } },
                content: Promise.resolve(new Uint8Array([1, 2, 3])),
              }
            : { error: { message: 'not found' } },
        ),
      }),
      getOwnedObjects: async ({ address }) => ({
        objects: [{ ...coin, owner: { AddressOwner: address } }],
        hasNextPage: false,
        cursor: null,
      }),
      getDynamicFields: async () => ({
        dynamicFields: [],
        hasNextPage: false,
        cursor: null,
      }),
      executeTransaction: async () => ({ digest: 'RAW-DIGEST' }),
    },
  };
}

test('SFR-01 exact repro: raw-client execute attempt cannot produce clean GREEN', async () => {
  const fork = new Fork({ rpcUrl: 'http://127.0.0.1:19000' }); // stock
  fork.phase('exploit');

  // The pre-fix attack surface is gone: no readable client anywhere.
  assert.equal(fork.client, undefined, 'fork.client read must be undefined');
  assert.equal(fork._client, undefined, 'no TS-private backing field leak');
  assert.ok(!Object.keys(fork).includes('client'));
  assert.ok(!Object.keys(fork).includes('_client'));
  for (const value of Object.values(fork)) {
    assert.ok(
      !(value && typeof value === 'object' && value.core?.executeTransaction),
      'no own property reaches a raw client',
    );
  }
  assert.throws(
    () => fork.client.core.executeTransaction({ transaction: new Uint8Array([1]), signatures: [] }),
    TypeError,
    'raw execute via fork.client is impossible',
  );
  assert.throws(() => { fork.client = fork.client; }, /write-only/);
  assert.equal(fork.customClientUsed, false);
  assert.equal(fork.rawClientUsed, false);
  assert.ok(!fork.journal.some((j) => j.kind === 'raw-client' || j.kind === 'custom-client'));

  // Instrumented path unaffected: a clean journalled exploit execute
  // still stamps GREEN (the fix must not yellow honest runs).
  cleanExploitExecute(fork);
  const stamp = stampOf(fork);
  assert.equal(stamp.color, 'GREEN');
  assert.deepEqual(stamp.counts.exploitDigests, ['CLEAN-DIGEST']);
});

test('SFR-01: fork.rawClient() is journalled, latched and caps stamp at YELLOW', async () => {
  const fork = new Fork({ rpcUrl: 'http://127.0.0.1:19000' }); // stock client
  fork.phase('exploit');
  const journalBefore = fork.journal.length;

  const raw = fork.rawClient('simulate lookup');
  assert.ok(raw?.core?.executeTransaction, 'rawClient returns the live client');
  assert.equal(fork.rawClientUsed, true);
  assert.equal(fork.customClientUsed, true, 'record-level latch caps even without journal');
  const entry = fork.journal.at(-1);
  assert.equal(fork.journal.length, journalBefore + 1);
  assert.equal(entry.kind, 'raw-client');
  assert.equal(entry.customClient, true);
  assert.match(entry.detail, /RAW RPC CLIENT/);
  assert.match(entry.detail, /simulate lookup/);
  assert.match(entry.detail, /capped at YELLOW/);

  // Even a successful raw execute beside a clean journalled execute
  // can no longer look like clean GREEN. (Stub the transport on the
  // handed-out client to simulate the engine answering offline.)
  raw.core.executeTransaction = async () => ({ digest: 'RAW-DIGEST' });
  const res = await raw.core.executeTransaction({ transaction: new Uint8Array([1]), signatures: [] });
  assert.equal(res.digest, 'RAW-DIGEST');
  cleanExploitExecute(fork);
  const stamp = stampOf(fork);
  assert.equal(stamp.color, 'YELLOW', 'raw-client run is YELLOW, never GREEN');
  assert.ok(stamp.reasons.some((r) => /raw RPC client/.test(r)));

  // Journal evidence alone (record flag forged false) still caps.
  const journalOnly = computeStamp(fork.taint, {
    ...FRESH,
    journal: fork.journal,
    customClientUsed: false,
  });
  assert.equal(journalOnly.color, 'YELLOW');

  // Report discloses raw access and regenerates YELLOW, even with a
  // forged customClientUsed:false (journal evidence wins).
  const md = generateReport({
    schemaVersion: 1,
    id: 'run-sfr01',
    startedAt: '2026-12-12T00:00:00.000Z',
    network: 'mainnet',
    checkpoint: 100,
    forkedAtCheckpoint: 100,
    pinTimestampMs: Date.parse('2026-12-12T00:00:00.000Z'),
    seedAddresses: [],
    seedObjects: [],
    seedManifestVerified: true,
    customClientUsed: false,
    journal: fork.journal,
    taint: fork.taint,
    tests: [{ name: 'poc', ok: true }],
    command: 'suiforge test',
  });
  assert.match(md, /CUSTOM RPC CLIENT USED/);
  assert.match(md, /fork\.rawClient\(\)/);
  assert.match(md, /🟡 YELLOW/);
  assert.doesNotMatch(md, /🟢 GREEN/);
});

test('SFR-01: custom-client injection still works, disclosed and YELLOW-capped', async () => {
  // opts.client
  const a = new Fork({ rpcUrl: 'http://127.0.0.1:19000', client: mockClient() });
  assert.equal(a.customClientUsed, true);
  assert.ok(a.journal.some((j) => j.kind === 'custom-client' && j.customClient === true));
  a.phase('exploit');
  cleanExploitExecute(a);
  assert.equal(stampOf(a).color, 'YELLOW');

  // fork.client = x assignment (setter-only)
  const b = new Fork({ rpcUrl: 'http://127.0.0.1:19000' });
  assert.equal(b.customClientUsed, false);
  b.client = mockClient();
  assert.equal(b.customClientUsed, true);
  assert.equal(b.client, undefined, 'still no read-back after assignment');
  assert.ok(b.journal.some((j) => j.kind === 'custom-client'));
  // Instrumented reads go through the assigned client.
  assert.equal(await b.balance(ACTOR), 5_000_000n);
  b.phase('exploit');
  cleanExploitExecute(b);
  assert.equal(stampOf(b).color, 'YELLOW');
});

test('SFR-01: instrumented reads work without raw access or stamp effects', async () => {
  const fork = new Fork({ rpcUrl: 'http://127.0.0.1:19000', client: mockClient() });
  const journalBefore = fork.journal.length;

  assert.equal(await fork.balance(ACTOR), 5_000_000n);
  assert.deepEqual(await fork.balances(ACTOR), [
    {
      coinType:
        '0x0000000000000000000000000000000000000000000000000000000000000002::other::OTHER',
      balance: 42n,
    },
    { coinType: SUI_COIN_TYPE, balance: 5_000_000n },
  ]);
  assert.deepEqual(await fetchAllBalances(fork, ACTOR), await fork.balances(ACTOR));

  const obj = await fork.getObject(OBJ);
  assert.equal(obj.objectId, OBJ);
  assert.equal(obj.version, '9');
  assert.equal(obj.type, '0xabc::vault::Vault');
  assert.ok(obj.raw, 'raw client-shaped object available for BCS decoding');
  await assert.rejects(() => fork.getObject('0x' + 'dd'.repeat(32)), /not found on fork/);

  const { objects, missing } = await fork.getObjects([OBJ, '0x' + 'dd'.repeat(32)]);
  assert.equal(objects.size, 1);
  assert.equal(missing.length, 1);
  assert.equal((await fetchObjects(fork, [OBJ])).objects.size, 1, 'helper accepts Fork');

  const owned = await fork.ownedObjects(ACTOR);
  assert.equal(owned.objects.length, 1);
  const gas = await fork.gasCoins(ACTOR);
  assert.equal(gas.length, 1);
  assert.equal(gas[0].balance, 5_000_000n);
  assert.equal((await fork.coins(ACTOR, SUI_COIN_TYPE)).length, 1);
  assert.equal((await selectGasCoins(fork, ACTOR)).length, 1, 'helper accepts Fork');
  assert.equal((await selectCoinObjects(fork, ACTOR, SUI_COIN_TYPE)).length, 1);

  const fields = await fork.listDynamicFields(OBJ);
  assert.deepEqual(fields.fields, []);
  assert.deepEqual((await listDynamicFields(fork, OBJ)).fields, [], 'helper accepts Fork');

  const proxy = fork.balanceProxy([ACTOR]);
  const bal = await proxy.getBalance(ACTOR, SUI_COIN_TYPE);
  assert.equal(bal.totalBalance, '5000000');

  // Pure reads: no journal/taint entries, no raw/custom latch beyond
  // the disclosed opts.client injection at construction.
  assert.equal(fork.journal.length, journalBefore);
  assert.equal(fork.taint.length, 0);
  assert.equal(fork.rawClientUsed, false);
});

test('SFR-01: runner helpers read through instrumented fork methods', async () => {
  const fork = new Fork({ rpcUrl: 'http://127.0.0.1:19000', client: mockClient() });
  const t = createTestHelpers(fork);
  await t.expectBalance(ACTOR, SUI_COIN_TYPE, 5_000_000n);
  await t.expectBalance(fork, ACTOR, SUI_COIN_TYPE, '5000000');
  const obj = await t.expectObject(OBJ, { type: '0xabc::vault::Vault' });
  assert.equal(obj.id, OBJ);
  const obj2 = await t.expectObject(fork, OBJ, (o) => o.version === '9');
  assert.equal(obj2.id, OBJ);
});
