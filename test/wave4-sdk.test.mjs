// Wave 4 SDK tests (gaps 3, 1, 2): bare tx.object resolution,
// dealCoin executor, dynamic-field helpers. Offline mocks; the live
// dynamic-field probe is guarded separately by SUIFORGE_E2E=1.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Transaction } from '@mysten/sui/transactions';
import {
  DealError,
  Fork,
  createFork,
  SUI_COIN_TYPE,
  dynamicFieldClosure,
  getDynamicField,
  listDynamicFields,
  normalizeAddress,
  resolveUnresolvedObjects,
} from '../dist/sdk/index.js';
import { moveCallTx, objectId, u64 } from '../dist/move/index.js';

const ACTOR = '0x' + 'a1'.repeat(32);
const WHALE = '0x' + 'b2'.repeat(32);
const RECIP = '0x' + 'c3'.repeat(32);
const CAP_OWNER = '0x' + 'd4'.repeat(32);
const USDC = '0x' + 'e5'.repeat(32) + '::usdc::USDC';
const USDC_COIN =
  '0x0000000000000000000000000000000000000000000000000000000000000002::coin::Coin<' +
  USDC +
  '>';
const SUI_COIN =
  '0x0000000000000000000000000000000000000000000000000000000000000002::coin::Coin<' +
  SUI_COIN_TYPE +
  '>';
const DIGEST = 'BbvPhyEDGsJaKDdbiHStukGoMWvNnB5kfRumDTCKvQ6K';
const id = (n) => '0x' + n.toString(16).padStart(64, '0');

function coinObject(objectId, balance, type = SUI_COIN, owner = WHALE) {
  const content = Buffer.alloc(40);
  content.writeBigUInt64LE(BigInt(balance), 32);
  return {
    id: objectId,
    version: '7',
    digest: DIGEST,
    type,
    owner: { $kind: 'AddressOwner', AddressOwner: owner },
    content: Promise.resolve(new Uint8Array(content)),
  };
}

function gasCoins(owner) {
  return [coinObject(id(0x9001), 1_000_000_000n, SUI_COIN, owner)];
}

function mockClient({
  ownedByAddress = {},
  objectsById = {},
  balances = [],
  executeError = null,
  stateService = null,
  coreDynamic = null,
  ledgerService = null,
} = {}) {
  const calls = { execute: [], getObjects: [], owned: [] };
  let digestSeq = 0;
  const client = {
    core: {
      async getOwnedObjects({ address }) {
        calls.owned.push(address);
        return {
          objects: ownedByAddress[address] ?? [],
          hasNextPage: false,
          cursor: null,
        };
      },
      async getAllBalances() {
        return { balances, hasNextPage: false, cursor: null };
      },
      async getObjects({ objectIds }) {
        calls.getObjects.push([...objectIds]);
        return {
          objects: objectIds.map(
            (objectId) =>
              objectsById[normalizeAddress(objectId)] ??
              new Error(`object ${objectId} not found`),
          ),
        };
      },
      ...(coreDynamic ?? {}),
    },
    ...(stateService ? { stateService } : {}),
    ...(ledgerService ? { ledgerService } : {}),
    transactionExecutionService: {
      async executeTransaction(request) {
        calls.execute.push(request);
        if (executeError) throw executeError;
        digestSeq += 1;
        return {
          response: {
            transaction: {
              digest: `Digest${digestSeq}1111111111111111111111111111111111`,
              effects: { status: { success: true } },
              balanceChanges: [],
            },
          },
        };
      },
    },
  };
  return { client, calls };
}

function mockFork(clientOpts, forkOpts = {}) {
  const { client, calls } = mockClient(clientOpts);
  const fork = new Fork({ rpcUrl: 'http://127.0.0.1:19000', client, ...forkOpts });
  return { fork, calls, client };
}

function executedTx(calls, index = 0) {
  return Transaction.from(calls.execute[index].transaction.bcs.value).getData();
}

// ---------------------------------------------------------------------------
// Gap 3: bare tx.object(id)
// ---------------------------------------------------------------------------

const SHARED_ID = id(0x5101);
const OWNED_ID = id(0x5102);
const OBJECT_OWNED_ID = id(0x5103);
const CONSENSUS_ID = id(0x5104);
const IMMUTABLE_ID = id(0x5105);

function gap3Fork() {
  return mockFork({
    ownedByAddress: { [ACTOR]: gasCoins(ACTOR) },
    objectsById: {
      [SHARED_ID]: {
        id: SHARED_ID, version: '9', digest: DIGEST, type: '0xabc::pool::Pool',
        owner: { $kind: 'Shared', Shared: { initialSharedVersion: '5' } },
        content: Promise.resolve(new Uint8Array(40)),
      },
      [OWNED_ID]: {
        id: OWNED_ID, version: '11', digest: DIGEST, type: '0xabc::thing::Thing',
        owner: { $kind: 'AddressOwner', AddressOwner: ACTOR },
        content: Promise.resolve(new Uint8Array(40)),
      },
      [OBJECT_OWNED_ID]: {
        id: OBJECT_OWNED_ID, version: '3', digest: DIGEST, type: '0xabc::child::Child',
        owner: { $kind: 'ObjectOwner', ObjectOwner: SHARED_ID },
        content: Promise.resolve(new Uint8Array(40)),
      },
      [CONSENSUS_ID]: {
        id: CONSENSUS_ID, version: '8', digest: DIGEST, type: '0xabc::thing::Thing',
        owner: {
          $kind: 'ConsensusAddressOwner',
          ConsensusAddressOwner: { owner: ACTOR, startVersion: '4' },
        },
        content: Promise.resolve(new Uint8Array(40)),
      },
      [IMMUTABLE_ID]: {
        id: IMMUTABLE_ID, version: '1', digest: DIGEST, type: '0xabc::pkg::Pkg',
        owner: { $kind: 'Immutable', Immutable: true },
        content: Promise.resolve(new Uint8Array(40)),
      },
    },
  });
}

function callTx(objectIds) {
  const tx = new Transaction();
  tx.moveCall({
    target: '0xabc::pool::poke',
    arguments: objectIds.map((objectId) => tx.object(objectId)),
  });
  return tx;
}

test('gap3: bare tx.object(shared) resolves to SharedObject mutable=true', async () => {
  const { fork, calls } = gap3Fork();
  await fork.as(ACTOR).execute(callTx([SHARED_ID]));
  const data = executedTx(calls);
  assert.deepEqual(data.inputs[0].Object.SharedObject, {
    objectId: SHARED_ID,
    initialSharedVersion: '5',
    mutable: true,
  });
  assert.equal(calls.getObjects.length, 1);
  assert.ok(fork.journal.some((j) => j.kind === 'resolve-objects'));
});

test('gap3: owned + immutable resolve to ImmOrOwnedObject with version/digest', async () => {
  const { fork, calls } = gap3Fork();
  await fork.as(ACTOR).execute(callTx([OWNED_ID, IMMUTABLE_ID]));
  const data = executedTx(calls);
  assert.equal(data.inputs[0].Object.$kind, 'ImmOrOwnedObject');
  assert.equal(data.inputs[0].Object.ImmOrOwnedObject.version, '11');
  assert.equal(data.inputs[1].Object.$kind, 'ImmOrOwnedObject');
  assert.equal(data.inputs[1].Object.ImmOrOwnedObject.version, '1');
});

test('gap3: object-owned becomes Receiving; consensus becomes SharedObject(startVersion)', async () => {
  const { fork, calls } = gap3Fork();
  await fork.as(ACTOR).execute(callTx([OBJECT_OWNED_ID, CONSENSUS_ID]));
  const data = executedTx(calls);
  assert.equal(data.inputs[0].Object.$kind, 'Receiving');
  assert.equal(data.inputs[0].Object.Receiving.version, '3');
  assert.deepEqual(data.inputs[1].Object.SharedObject, {
    objectId: CONSENSUS_ID,
    initialSharedVersion: '4',
    mutable: true,
  });
});

test('gap3: duplicate tx.object(id) dedupes to one input, one fetch', async () => {
  const { fork, calls } = gap3Fork();
  await fork.as(ACTOR).execute(callTx([SHARED_ID, SHARED_ID]));
  assert.equal(calls.getObjects.length, 1);
  assert.deepEqual(calls.getObjects[0], [SHARED_ID]);
});

test('gap3: already-resolved PTB triggers zero getObjects RPC', async () => {
  const { fork, calls } = gap3Fork();
  const tx = new Transaction();
  tx.moveCall({
    target: '0xabc::pool::poke',
    arguments: [
      tx.sharedObjectRef({ objectId: SHARED_ID, initialSharedVersion: '5', mutable: false }),
      tx.object.clock(),
    ],
  });
  await fork.as(ACTOR).execute(tx);
  assert.equal(calls.getObjects.length, 0);
});

test('gap3: missing object throws listing id + seed hint, nothing executed', async () => {
  const { fork, calls } = gap3Fork();
  const missing = id(0x5999);
  await assert.rejects(
    fork.as(ACTOR).execute(callTx([missing])),
    (err) => /not found on fork/.test(err.message) && err.message.includes(missing),
  );
  assert.equal(calls.execute.length, 0);
});

test('gap3: preset mutable=false honored (tx.object.random shape)', async () => {
  const randomId = id(0x8);
  const { fork, calls } = mockFork({
    ownedByAddress: { [ACTOR]: gasCoins(ACTOR) },
    objectsById: {
      [randomId]: {
        id: randomId, version: '1', digest: DIGEST, type: '0x2::random::Random',
        owner: { $kind: 'Shared', Shared: { initialSharedVersion: '1' } },
        content: Promise.resolve(new Uint8Array(40)),
      },
    },
  });
  const tx = new Transaction();
  tx.moveCall({ target: '0xabc::pool::poke', arguments: [tx.object.random()] });
  await fork.as(ACTOR).execute(tx);
  assert.equal(executedTx(calls).inputs[0].Object.SharedObject.mutable, false);
});

test('gap3: preset version / initialSharedVersion mismatch refuses substitution', async () => {
  const { fork, calls } = gap3Fork();
  const tx = new Transaction();
  tx.moveCall({
    target: '0xabc::pool::poke',
    arguments: [
      tx.object({
        $kind: 'UnresolvedObject',
        UnresolvedObject: { objectId: OWNED_ID, version: '999' },
      }),
    ],
  });
  await assert.rejects(
    fork.as(ACTOR).execute(tx),
    /preset version=999 does not match fork state 11/,
  );
  assert.equal(calls.execute.length, 0);

  const tx2 = new Transaction();
  tx2.moveCall({
    target: '0xabc::pool::poke',
    arguments: [
      tx2.object({
        $kind: 'UnresolvedObject',
        UnresolvedObject: { objectId: SHARED_ID, initialSharedVersion: '999' },
      }),
    ],
  });
  await assert.rejects(
    fork.as(ACTOR).execute(tx2),
    /preset initialSharedVersion=999 does not match fork state 5/,
  );
  assert.equal(calls.execute.length, 0);
});

test('gap3: resolveObjects:false restores offline-build failure', async () => {
  const { fork, calls } = gap3Fork();
  await assert.rejects(
    fork.as(ACTOR).execute(callTx([SHARED_ID]), { resolveObjects: false }),
    /not sufficient to build offline|No sui client/i,
  );
  assert.equal(calls.execute.length, 0);
  assert.equal(calls.getObjects.length, 0);
});

test('gap3: mutability derived from MoveCall params (&T immutable, &mut mutable)', async () => {
  const { fork, calls, client } = gap3Fork();
  client.core.getMoveFunction = async ({ name }) => ({
    function: {
      parameters: [
        { reference: name === 'poke' ? 'immutable' : 'mutable', body: { $kind: 'datatype', datatype: { typeName: '0xabc::pool::Pool', typeParameters: [] } } },
        { reference: 'mutable', body: { $kind: 'datatype', datatype: { typeName: '0x2::tx_context::TxContext', typeParameters: [] } } },
      ],
    },
  });
  await fork.as(ACTOR).execute(callTx([SHARED_ID]));
  assert.equal(executedTx(calls).inputs[0].Object.SharedObject.mutable, false);
});

test('gap3: mutableObjects:false makes shared inputs read-only', async () => {
  const { fork, calls } = gap3Fork();
  await fork.as(ACTOR).execute(callTx([SHARED_ID]), { mutableObjects: false });
  assert.equal(executedTx(calls).inputs[0].Object.SharedObject.mutable, false);
});

test('gap3: same tx executed twice resolves once (plugin idempotent)', async () => {
  const { fork, calls } = gap3Fork();
  const tx = callTx([SHARED_ID]);
  await fork.as(ACTOR).execute(tx);
  await fork.as(ACTOR).execute(tx);
  assert.equal(calls.getObjects.length, 1);
  assert.equal(calls.execute.length, 2);
});

test('gap3: gas selection excludes coins used as PTB inputs', async () => {
  const inputCoin = id(0x9101);
  const otherCoin = id(0x9102);
  const { fork, calls } = mockFork({
    ownedByAddress: {
      [ACTOR]: [
        coinObject(inputCoin, 5_000_000_000n, SUI_COIN, ACTOR),
        coinObject(otherCoin, 5_000_000_000n, SUI_COIN, ACTOR),
      ],
    },
    objectsById: {
      [inputCoin]: coinObject(inputCoin, 5_000_000_000n, SUI_COIN, ACTOR),
    },
  });
  await fork.as(ACTOR).execute(callTx([inputCoin]));
  const data = executedTx(calls);
  const paymentIds = data.gasData.payment.map((p) => normalizeAddress(p.objectId));
  assert.ok(!paymentIds.includes(inputCoin), 'input coin must not pay gas');
  assert.ok(paymentIds.includes(otherCoin));
});

test('gap3: ptb-helpers objectId(id) descriptor executes end-to-end', async () => {
  const { fork, calls } = gap3Fork();
  const tx = moveCallTx({
    packageId: '0xabc',
    module: 'pool',
    function: 'poke2',
    args: [objectId(SHARED_ID), u64(41)],
  });
  await fork.as(ACTOR).execute(tx);
  assert.equal(executedTx(calls).inputs[0].Object.$kind, 'SharedObject');
});

test('gap3: standalone resolveUnresolvedObjects + manual build', async () => {
  const { fork } = gap3Fork();
  const tx = callTx([OWNED_ID]);
  resolveUnresolvedObjects(fork, tx);
  tx.setSender(ACTOR);
  tx.setGasPrice(100);
  tx.setGasBudget(1_000_000);
  tx.setGasPayment([{ objectId: id(0x9001), version: '7', digest: DIGEST }]);
  const bytes = await tx.build();
  assert.ok(bytes.length > 0);
  assert.equal(tx.getData().inputs[0].Object.$kind, 'ImmOrOwnedObject');
});

// ---------------------------------------------------------------------------
// Gap 1: dealCoin executor
// ---------------------------------------------------------------------------

function dealFork({ whaleObjects = [], cap = null, forkOpts = {}, executeError = null } = {}) {
  const objectsById = {};
  if (cap) objectsById[normalizeAddress(cap.id)] = cap;
  return mockFork(
    {
      ownedByAddress: {
        [WHALE]: [...gasCoins(WHALE), ...whaleObjects],
        [CAP_OWNER]: gasCoins(CAP_OWNER),
      },
      objectsById,
      executeError,
    },
    { whale: WHALE, ...forkOpts },
  );
}

function capObject({ supply = 1_000_000n, owner = CAP_OWNER, type = null } = {}) {
  const content = Buffer.alloc(40);
  content.writeBigUInt64LE(BigInt(supply), 32);
  return {
    id: id(0xca01),
    version: '4',
    digest: DIGEST,
    type:
      type ??
      '0x0000000000000000000000000000000000000000000000000000000000000002::coin::TreasuryCap<' +
        USDC +
        '>',
    owner:
      owner === 'shared'
        ? { $kind: 'Shared', Shared: { initialSharedVersion: '1' } }
        : { $kind: 'AddressOwner', AddressOwner: owner },
    content: Promise.resolve(new Uint8Array(content)),
  };
}

test('gap1: whale-transfer happy path, single deal taint via whale-transfer', async () => {
  const { fork, calls } = dealFork({
    whaleObjects: [coinObject(id(0xa001), 5_000_000n, USDC_COIN)],
  });
  const result = await fork.dealCoin(RECIP, USDC, 1_000_000n);
  assert.equal(result.strategy, 'whale-transfer');
  assert.equal(result.amount, 1_000_000n);
  assert.equal(fork.taint.length, 1);
  assert.equal(fork.taint[0].kind, 'deal');
  assert.equal(fork.taint[0].phase, 'setup');
  assert.match(fork.taint[0].detail, /via whale-transfer/);
  const data = executedTx(calls);
  assert.deepEqual(
    data.commands.map((c) => c.$kind),
    ['SplitCoins', 'TransferObjects'],
  );
});

test('gap1: whale coin balance parsed from prefixed fork content (UID offset)', async () => {
  // Real fork content: type-tag prefix + UID + balance + owner trailer.
  // Last-8-bytes would read the trailer; UID-located read is exact.
  const coinId = id(0xa099);
  const prefix = Buffer.from([0, 1, 1, 30, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 40, 0, 0, 0]);
  const balance = Buffer.alloc(8);
  balance.writeBigUInt64LE(5_000_000n, 0);
  const trailer = Buffer.alloc(74, 0xee);
  const prefixed = {
    id: coinId, version: '7', digest: DIGEST, type: USDC_COIN,
    owner: { $kind: 'AddressOwner', AddressOwner: WHALE },
    content: Promise.resolve(
      new Uint8Array(Buffer.concat([prefix, Buffer.from(coinId.slice(2), 'hex'), balance, trailer])),
    ),
  };
  const { fork } = dealFork({ whaleObjects: [prefixed] });
  const result = await fork.dealCoin(RECIP, USDC, 1_000_000n);
  assert.equal(result.strategy, 'whale-transfer');
});

test('gap1: multi-coin merge path; exact-balance whole-coin transfer', async () => {
  const merged = dealFork({
    whaleObjects: [
      coinObject(id(0xa011), 600_000n, USDC_COIN),
      coinObject(id(0xa012), 600_000n, USDC_COIN),
    ],
  });
  await merged.fork.dealCoin(RECIP, USDC, 1_000_000n);
  assert.deepEqual(
    executedTx(merged.calls).commands.map((c) => c.$kind),
    ['MergeCoins', 'SplitCoins', 'TransferObjects'],
  );

  const exact = dealFork({
    whaleObjects: [coinObject(id(0xa013), 1_000_000n, USDC_COIN)],
  });
  await exact.fork.dealCoin(RECIP, USDC, 1_000_000n);
  assert.deepEqual(
    executedTx(exact.calls).commands.map((c) => c.$kind),
    ['TransferObjects'],
  );
});

test('gap1: same-symbol wrong-package coins ignored; short whale falls to mint', async () => {
  const wrongType =
    '0x0000000000000000000000000000000000000000000000000000000000000002::coin::Coin<0x' +
    'f6'.repeat(32) +
    '::usdc::USDC>';
  const cap = capObject();
  const { fork } = dealFork({
    whaleObjects: [coinObject(id(0xa021), 9_000_000n, wrongType)],
    cap,
    forkOpts: { treasuryCapId: cap.id },
  });
  const result = await fork.dealCoin(RECIP, USDC, 1_000_000n);
  assert.equal(result.strategy, 'treasurycap-mint');
});

test('gap1: mint happy path verifies cap, taint says new supply minted', async () => {
  const cap = capObject();
  const { fork, calls } = dealFork({
    whaleObjects: [],
    cap,
    forkOpts: { treasuryCapId: cap.id },
  });
  const result = await fork.dealCoin(RECIP, USDC, 2_000_000n);
  assert.equal(result.strategy, 'treasurycap-mint');
  assert.match(fork.taint[0].detail, /cap=.*\(new supply minted\)/);
  const data = executedTx(calls);
  assert.equal(data.commands[0].$kind, 'MoveCall');
  assert.equal(data.commands[0].MoveCall.module, 'coin');
  assert.equal(data.commands[0].MoveCall.function, 'mint');
});

test('gap1: mint refusals — wrong type, shared cap, owner mismatch, missing cap', async () => {
  const wrong = capObject({ type: '0xabc::coin::TreasuryCap<' + USDC + '>' });
  // wrong package for TreasuryCap itself:
  wrong.type =
    '0x' + 'f6'.repeat(32) + '::coin::TreasuryCap<' + USDC + '>';
  for (const [cap, opts, pattern] of [
    [wrong, {}, /not exactly/],
    [capObject({ owner: 'shared' }), {}, /not.*address-owned/],
    [capObject(), { treasuryCapOwner: RECIP }, /not the configured/],
  ]) {
    const { fork } = dealFork({
      whaleObjects: [],
      cap,
      forkOpts: { treasuryCapId: cap.id },
    });
    await assert.rejects(
      fork.dealCoin(RECIP, USDC, 100n, opts),
      (err) => err instanceof DealError && err.code === 'execution-failed' && pattern.test(err.message),
    );
    assert.equal(fork.taint.length, 0);
  }
  const missing = dealFork({ whaleObjects: [], forkOpts: { treasuryCapId: id(0xca99) } });
  await assert.rejects(
    missing.fork.dealCoin(RECIP, USDC, 100n),
    /not found on fork/,
  );
});

test('gap1: supply-overflow pre-check refuses before execute', async () => {
  const cap = capObject({ supply: (1n << 64n) - 10n });
  const { fork, calls } = dealFork({
    whaleObjects: [],
    cap,
    forkOpts: { treasuryCapId: cap.id },
  });
  await assert.rejects(fork.dealCoin(RECIP, USDC, 100n), /overflow u64/);
  assert.equal(calls.execute.length, 0);
});

test('gap1: no whale + no cap => DealError no-viable-strategy with plan', async () => {
  const { fork } = mockFork({ ownedByAddress: {} });
  await assert.rejects(
    fork.dealCoin(RECIP, USDC, 100n),
    (err) =>
      err instanceof DealError &&
      err.code === 'no-viable-strategy' &&
      Array.isArray(err.strategies),
  );
});

test('gap1: ambiguous submission failure => execution-failed, deal tainted (Wave 8)', async () => {
  // 'rpc exploded' at submission is ambiguous: the transfer may have
  // executed. Wave 8 Track 3: taint fail-closed and stop the chain
  // (previously: taint unchanged, and a mint fallback would
  // double-fund). Definite pre-send/abort failures stay untainted.
  const { fork } = dealFork({
    whaleObjects: [coinObject(id(0xa031), 5_000_000n, USDC_COIN)],
    executeError: new Error('rpc exploded'),
  });
  await assert.rejects(
    fork.dealCoin(RECIP, USDC, 1_000_000n),
    (err) => err instanceof DealError && err.code === 'execution-failed',
  );
  assert.equal(fork.taint.length, 1);
  assert.equal(fork.taint[0].kind, 'deal');
});

test('gap1: SUI dealCoin delegates to deal(); forced SUI mint is planner error', async () => {
  const { fork, calls } = dealFork({});
  const result = await fork.dealCoin(RECIP, '0x2::sui::SUI', 100_000n);
  assert.equal(result.strategy, 'whale-transfer');
  assert.equal(result.coinType, SUI_COIN_TYPE);
  assert.match(fork.taint[0].detail, /MIST/);
  assert.equal(calls.execute.length, 1);
  await assert.rejects(
    fork.dealCoin(RECIP, '0x2::sui::SUI', 100n, { strategy: 'treasurycap-mint' }),
    (err) => err instanceof DealError && /SUI has no TreasuryCap/.test(err.message),
  );
});

test('gap1: exploit-phase dealCoin stamps phase=exploit (no laundering)', async () => {
  const { fork } = dealFork({
    whaleObjects: [coinObject(id(0xa041), 5_000_000n, USDC_COIN)],
  });
  fork.phase('exploit');
  await fork.dealCoin(RECIP, USDC, 1_000_000n);
  assert.equal(fork.taint.length, 1);
  assert.equal(fork.taint[0].kind, 'deal');
  assert.equal(fork.taint[0].phase, 'exploit');
});

test('gap1: setup-phase mint also records current phase', async () => {
  const cap = capObject();
  const { fork } = dealFork({
    whaleObjects: [],
    cap,
    forkOpts: { treasuryCapId: cap.id },
  });
  fork.phase('exploit');
  await fork.dealCoin(RECIP, USDC, 100n, { strategy: 'treasurycap-mint' });
  assert.equal(fork.taint[0].phase, 'exploit');
});

test('gap1: forced mint skips viable whale; forced unavailable quotes reason', async () => {
  const cap = capObject();
  const { fork } = dealFork({
    whaleObjects: [coinObject(id(0xa051), 5_000_000n, USDC_COIN)],
    cap,
    forkOpts: { treasuryCapId: cap.id },
  });
  const result = await fork.dealCoin(RECIP, USDC, 100n, {
    strategy: 'treasurycap-mint',
  });
  assert.equal(result.strategy, 'treasurycap-mint');

  const noCap = dealFork({
    whaleObjects: [coinObject(id(0xa052), 5_000_000n, USDC_COIN)],
  });
  await assert.rejects(
    noCap.fork.dealCoin(RECIP, USDC, 100n, { strategy: 'treasurycap-mint' }),
    /no treasuryCapId configured/,
  );
});

test('gap1: invalid inputs propagate planner DealError codes', async () => {
  const { fork } = dealFork({});
  await assert.rejects(
    fork.dealCoin(RECIP, 'not-a-type', 100n),
    (err) => err instanceof DealError && err.code === 'invalid-coin-type',
  );
  await assert.rejects(
    fork.dealCoin(RECIP, USDC, 0n),
    (err) => err instanceof DealError && err.code === 'invalid-amount',
  );
  await assert.rejects(
    fork.dealCoin(WHALE, USDC, 100n),
    (err) => err instanceof DealError && err.code === 'no-viable-strategy',
  );
});

// ---------------------------------------------------------------------------
// Gap 2: dynamic fields
// ---------------------------------------------------------------------------

const PARENT = id(0xd001);
const FIELD1 = id(0xd101);
const FIELD2 = id(0xd102);
const CHILD = id(0xd201);

function rawStateService(pages) {
  const calls = [];
  let page = 0;
  return {
    calls,
    async listDynamicFields(request) {
      calls.push(request);
      const body = pages[Math.min(page, pages.length - 1)];
      page += 1;
      return { response: body };
    },
  };
}

test('gap2: raw stateService list maps kind/childId/valueType, passes readMask', async () => {
  const stateService = rawStateService([
    {
      dynamicFields: [
        {
          kind: 2, parent: PARENT, fieldId: FIELD1,
          name: { name: 'u64', value: new Uint8Array([1, 0, 0, 0, 0, 0, 0, 0]) },
          valueType: '0xabc::thing::Thing', childId: CHILD,
        },
        {
          kind: 1, parent: PARENT, fieldId: FIELD2,
          name: { name: '0x1::string::String', value: new Uint8Array([3, 107, 101, 121]) },
          value: { name: 'u64', value: new Uint8Array([42, 0, 0, 0, 0, 0, 0, 0]) },
          valueType: 'u64',
        },
      ],
      nextPageToken: undefined,
    },
  ]);
  const { fork } = mockFork({ stateService });
  const result = await fork.listDynamicFields(PARENT);
  assert.equal(result.fields.length, 2);
  assert.equal(result.fields[0].kind, 'object');
  assert.equal(result.fields[0].childId, CHILD);
  assert.equal(result.fields[0].valueType, '0xabc::thing::Thing');
  assert.equal(result.fields[1].kind, 'field');
  assert.equal(result.hasNextPage, false);
  assert.ok(result.warnings.some((w) => /local-writes-only/.test(w)));
  assert.deepEqual(stateService.calls[0].readMask.paths, [
    'parent', 'field_id', 'kind', 'name', 'value', 'value_type', 'child_id',
  ]);
});

test('gap2: core fallback drops garbage synthesized type, kind unknown', async () => {
  const { fork } = mockFork({
    coreDynamic: {
      async getDynamicFields() {
        return {
          hasNextPage: false,
          cursor: null,
          dynamicFields: [
            {
              id: FIELD1,
              type: '0x2::dynamic_field::Field<1,0,0,0,u64>',
              name: { type: 'u64', bcs: new Uint8Array([1, 0, 0, 0, 0, 0, 0, 0]) },
            },
          ],
        };
      },
    },
  });
  const result = await fork.listDynamicFields(PARENT);
  assert.equal(result.fields[0].kind, 'unknown');
  assert.equal(result.fields[0].valueType, undefined);
  assert.equal(result.fields[0].childId, undefined);
});

test('gap2: pagination follows cursor; limit respected; loop guard throws', async () => {
  const entry = (fieldId) => ({
    kind: 1, parent: PARENT, fieldId,
    name: { name: 'u64', value: new Uint8Array(8) }, valueType: 'u64',
  });
  const paged = rawStateService([
    { dynamicFields: [entry(FIELD1)], nextPageToken: new Uint8Array([9]) },
    { dynamicFields: [entry(FIELD2)], nextPageToken: undefined },
  ]);
  const { fork } = mockFork({ stateService: paged });
  const all = await fork.listDynamicFields(PARENT);
  assert.equal(all.fields.length, 2);
  assert.equal(paged.calls.length, 2);

  const limitedSvc = rawStateService([
    { dynamicFields: [entry(FIELD1)], nextPageToken: new Uint8Array([9]) },
    { dynamicFields: [entry(FIELD2)], nextPageToken: undefined },
  ]);
  const limited = await mockFork({ stateService: limitedSvc }).fork.listDynamicFields(
    PARENT,
    { limit: 1 },
  );
  assert.equal(limited.fields.length, 1);
  assert.equal(limited.hasNextPage, true);

  const loopSvc = rawStateService([
    { dynamicFields: [entry(FIELD1)], nextPageToken: new Uint8Array([9]) },
    { dynamicFields: [entry(FIELD2)], nextPageToken: new Uint8Array([9]) },
  ]);
  await assert.rejects(
    mockFork({ stateService: loopSvc }).fork.listDynamicFields(PARENT),
    /pagination loop/,
  );
});

test('gap2: getDynamicField via ledger contents; childId for object field', async () => {
  const { deriveDynamicFieldID } = await import('@mysten/sui/utils');
  const nameBcs = new Uint8Array(8);
  const fieldId = normalizeAddress(deriveDynamicFieldID(PARENT, 'u64', nameBcs));
  const contents = Buffer.concat([
    Buffer.from(fieldId.slice(2), 'hex'),
    Buffer.from(nameBcs),
    Buffer.from(CHILD.slice(2), 'hex'),
  ]);
  const { fork } = mockFork({
    ledgerService: {
      async getObject({ objectId, readMask }) {
        assert.equal(normalizeAddress(objectId), fieldId);
        assert.ok(readMask.paths.includes('contents'));
        return {
          response: {
            object: {
              objectId: fieldId, version: '6', digest: DIGEST,
              objectType: '0x2::dynamic_field::Field<u64,0x2::object::ID>',
              contents: {
                name: '0x0000000000000000000000000000000000000000000000000000000000000002::dynamic_field::Field<u64,0x0000000000000000000000000000000000000000000000000000000000000002::object::ID>',
                value: new Uint8Array(contents),
              },
              owner: { kind: 2, address: PARENT },
            },
          },
        };
      },
    },
  });
  const result = await fork.getDynamicField(PARENT, { type: 'u64', bcs: nameBcs });
  assert.equal(result.childId, CHILD);
  assert.equal(result.fieldId, fieldId);
  assert.equal(result.value.bcs.length, 32);
});

test('gap2: getDynamicField fallback derives id, slices value BCS, not-found names id', async () => {
  const { deriveDynamicFieldID } = await import('@mysten/sui/utils');
  const nameBcs = new Uint8Array([7, 0, 0, 0, 0, 0, 0, 0]);
  const fieldId = normalizeAddress(deriveDynamicFieldID(PARENT, 'u64', nameBcs));
  const content = Buffer.alloc(32 + 8 + 8);
  content.writeBigUInt64LE(7n, 32);
  content.writeBigUInt64LE(1234n, 40);
  const { fork } = mockFork({
    objectsById: {
      [fieldId]: {
        id: fieldId, version: '2', digest: DIGEST,
        type: '0x0000000000000000000000000000000000000000000000000000000000000002::dynamic_field::Field<u64,u64>',
        owner: { $kind: 'ObjectOwner', ObjectOwner: PARENT },
        content: Promise.resolve(new Uint8Array(content)),
      },
    },
  });
  const result = await getDynamicField(fork, PARENT, { type: 'u64', bcs: nameBcs });
  assert.equal(result.fieldId, fieldId);
  assert.equal(Buffer.from(result.value.bcs).readBigUInt64LE(0), 1234n);
  assert.equal(result.value.type, 'u64');

  const empty = mockFork({});
  await assert.rejects(
    getDynamicField(empty.fork, PARENT, { type: 'u64', bcs: nameBcs }),
    (err) => err.message.includes(fieldId) && /seed/.test(err.message),
  );
});

function closureService() {
  const entry = (parent, fieldId, kind, childId) => ({
    kind, parent, fieldId,
    name: { name: 'u64', value: new Uint8Array(8) },
    valueType: 'u64',
    ...(childId ? { childId } : {}),
  });
  const byParent = {
    [PARENT]: [entry(PARENT, FIELD1, 2, CHILD), entry(PARENT, FIELD2, 1)],
    [CHILD]: [entry(CHILD, id(0xd103), 1)],
    [FIELD1]: [],
    [FIELD2]: [],
    [id(0xd103)]: [],
  };
  return {
    async listDynamicFields({ parent }) {
      return {
        response: {
          dynamicFields: byParent[normalizeAddress(parent)] ?? [],
          nextPageToken: undefined,
        },
      };
    },
  };
}

test('gap2: closure BFS collects fields+children, dedupes, roots included, no taint', async () => {
  const { fork } = mockFork({ stateService: closureService() });
  const result = await fork.dynamicFieldClosure([PARENT]);
  assert.equal(result.truncated, false);
  for (const expected of [PARENT, FIELD1, FIELD2, CHILD, id(0xd103)]) {
    assert.ok(result.seedObjects.includes(expected), `missing ${expected}`);
  }
  assert.equal(new Set(result.seedObjects).size, result.seedObjects.length);
  assert.equal(fork.taint.length, 0);
  assert.ok(fork.journal.some((j) => j.kind === 'dynamic-field-closure'));
});

test('gap2: closure truncation by maxObjects and maxDepth is explicit', async () => {
  const { fork } = mockFork({ stateService: closureService() });
  const capped = await dynamicFieldClosure(fork, [PARENT], { maxObjects: 2 });
  assert.equal(capped.truncated, true);
  assert.ok(capped.warnings.some((w) => /maxObjects/.test(w)));

  const shallow = await dynamicFieldClosure(fork, [PARENT], { maxDepth: 1 });
  assert.equal(shallow.truncated, true);
  assert.ok(shallow.warnings.some((w) => /maxDepth/.test(w)));
});

test('gap2: closure cycle-safe (child points back to ancestor)', async () => {
  const entry = (parent, fieldId, childId) => ({
    kind: 2, parent, fieldId,
    name: { name: 'u64', value: new Uint8Array(8) },
    valueType: '0xabc::thing::Thing', childId,
  });
  const stateService = {
    async listDynamicFields({ parent }) {
      const p = normalizeAddress(parent);
      const map = {
        [PARENT]: [entry(PARENT, FIELD1, CHILD)],
        [CHILD]: [entry(CHILD, FIELD2, PARENT)],
        [FIELD1]: [],
        [FIELD2]: [],
      };
      return { response: { dynamicFields: map[p] ?? [], nextPageToken: undefined } };
    },
  };
  const { fork } = mockFork({ stateService });
  const result = await fork.dynamicFieldClosure([PARENT]);
  assert.ok(result.seedObjects.includes(CHILD));
});

test('gap2: invalid parent / unavailable client errors; empty list warns N8', async () => {
  const { fork } = mockFork({});
  await assert.rejects(fork.listDynamicFields('nope'), /invalid Sui address/);
  await assert.rejects(listDynamicFields(fork, PARENT), /unavailable/);

  const emptySvc = rawStateService([{ dynamicFields: [], nextPageToken: undefined }]);
  const empty = await mockFork({ stateService: emptySvc }).fork.listDynamicFields(PARENT);
  assert.equal(empty.fields.length, 0);
  assert.ok(empty.warnings.some((w) => /local-writes-only/.test(w)));
});

// ---------------------------------------------------------------------------
// E2E (real sui-fork): guarded by SUIFORGE_E2E=1 + SUIFORGE_ENGINE.
// ---------------------------------------------------------------------------
const e2e = process.env.SUIFORGE_E2E === '1';
test(
  'e2e wave4: bare tx.object executes, dealCoin SUI, dynamic-field read 0x5',
  { skip: e2e ? false : 'set SUIFORGE_E2E=1 (and SUIFORGE_ENGINE) to run', timeout: 300_000 },
  async () => {
    const E2E_ACTOR =
      '0xc69be1643c03894535d653664282da5ef18ecce0c996c634d2cf012f0c66eb6f';
    const seedCoin =
      '0x0000000020119106c5b3975355506a23a10162c37ffc21060b4674a15ee2bc08';
    const root = await mkdtemp(join(tmpdir(), 'suiforge-wave4-e2e-'));
    const fork = await createFork({
      checkpoint: 354795672,
      port: Number(process.env.SUIFORGE_E2E_PORT ?? 19199),
      dataDir: join(root, 'data'),
      seedAddresses: [E2E_ACTOR],
      seedObjects: [seedCoin],
      whale: E2E_ACTOR,
      binaryPath: process.env.SUIFORGE_ENGINE,
    });
    try {
      // Bare tx.object(clock) + bare owned coin input, auto-resolved.
      const tx = new Transaction();
      tx.moveCall({
        target: '0x2::clock::timestamp_ms',
        arguments: [tx.object('0x6')],
      });
      const result = await fork.as(E2E_ACTOR).execute(tx);
      assert.equal(result.effects.status.success, true);
      console.log('e2e wave4 bare-object digest', result.digest);

      const dealt = await fork.dealCoin(RECIP, '0x2::sui::SUI', 100_000n);
      assert.equal(dealt.strategy, 'whale-transfer');
      console.log('e2e wave4 dealCoin digest', dealt.digest);

      // Dynamic-field singular read by name (lazy fetch by derived id)
      // and seed-bounded enumeration surface.
      const nameBcs = new Uint8Array([2, 0, 0, 0, 0, 0, 0, 0]);
      const field = await fork.getDynamicField('0x5', { type: 'u64', bcs: nameBcs });
      assert.match(field.value.type, /SuiSystemStateInner/);
      assert.equal(field.value.bcs.length, 116112);
      console.log('e2e wave4 dynamic field', field.fieldId, field.value.type);
      const listed = await fork.listDynamicFields('0x5');
      assert.ok(Array.isArray(listed.fields));
      assert.ok(listed.warnings.some((w) => /local-writes-only/.test(w)));
      console.log('e2e wave4 listed 0x5 fields', listed.fields.length);
    } finally {
      await fork.close();
    }
  },
);
