// Wave 9 cluster 14 — adversarial campaign B regressions.
// Object resolution, TreasuryCap deal accounting, Move publish/upgrade
// provenance, snapshot/revert state restoration, oracle epoch/fork-time
// consistency, balance-proxy alias conflicts. Offline mocks only.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Transaction } from '@mysten/sui/transactions';
import {
  Fork, parseObjectOwner, fetchObjects, normalizeAddress, SUI_COIN_TYPE,
} from '../dist/sdk/index.js';
import {
  parsePublishEffects, parseUpgradeEffects, resolveObjectArg,
  inspectUpgradeCap, parseUpgradeCapObject, syncHandleFromCap,
  createPackageHandle, upgradePackage,
} from '../dist/move/index.js';
import {
  checkStaleness, summarizeStaleness, planOracleRefresh,
  assertVerdictsFresh, assertPricesFresh,
} from '../dist/oracle/index.js';
import { BalanceProxy } from '../dist/proxy/index.js';

const ACTOR = '0x' + 'a1'.repeat(32);
const WHALE = '0x' + 'b2'.repeat(32);
const RECIP = '0x' + 'c3'.repeat(32);
const CAP_OWNER = '0x' + 'd4'.repeat(32);
const USDC = '0x' + 'e5'.repeat(32) + '::usdc::USDC';
const USDC_COIN =
  '0x0000000000000000000000000000000000000000000000000000000000000002::coin::Coin<' +
  USDC + '>';
const SUI_COIN =
  '0x0000000000000000000000000000000000000000000000000000000000000002::coin::Coin<' +
  SUI_COIN_TYPE + '>';
const DIGEST = 'BbvPhyEDGsJaKDdbiHStukGoMWvNnB5kfRumDTCKvQ6K';
const id = (n) => '0x' + n.toString(16).padStart(64, '0');

function coinObject(objectId, balance, type = SUI_COIN, owner = WHALE, extra = {}) {
  const content = Buffer.alloc(40);
  content.writeBigUInt64LE(BigInt(balance), 32);
  return {
    id: objectId, version: '7', digest: DIGEST, type,
    owner: { $kind: 'AddressOwner', AddressOwner: owner },
    content: Promise.resolve(new Uint8Array(content)),
    ...extra,
  };
}
const gasCoins = (owner) => [coinObject(id(0x9001), 1_000_000_000n, SUI_COIN, owner)];

function mockFork({ ownedByAddress = {}, objectsById = {}, balanceChanges = [], forkOpts = {} } = {}) {
  const calls = { execute: [], getObjects: [] };
  let seq = 0;
  const client = {
    core: {
      async getOwnedObjects({ address }) {
        return { objects: ownedByAddress[address] ?? [], hasNextPage: false, cursor: null };
      },
      async getAllBalances() { return { balances: [], hasNextPage: false, cursor: null }; },
      async getObjects({ objectIds }) {
        calls.getObjects.push([...objectIds]);
        return {
          objects: objectIds.map(
            (oid) => objectsById[normalizeAddress(oid)] ?? new Error('not found'),
          ),
        };
      },
    },
    transactionExecutionService: {
      async executeTransaction(request) {
        calls.execute.push(request);
        seq += 1;
        return {
          response: {
            transaction: {
              digest: `Digest${seq}1111111111111111111111111111111111`,
              effects: { status: { success: true } },
              balanceChanges,
            },
          },
        };
      },
    },
  };
  return { fork: new Fork({ rpcUrl: 'http://127.0.0.1:19000', client, ...forkOpts }), calls, client };
}
const executedTx = (calls, i = 0) =>
  Transaction.from(calls.execute[i].transaction.bcs.value).getData();

// --- Object resolution: owner spellings ------------------------------------

test('c14 owner: numeric gRPC kinds resolve shared/receiving/consensus, not owned', () => {
  assert.deepEqual(parseObjectOwner({ kind: 3, version: '5' }),
    { kind: 'shared', initialSharedVersion: '5' });
  assert.deepEqual(parseObjectOwner({ kind: 2, address: ACTOR }),
    { kind: 'object', address: ACTOR });
  assert.deepEqual(parseObjectOwner({ kind: 5, address: ACTOR, version: '4' }),
    { kind: 'consensus', address: ACTOR, startVersion: '4' });
  assert.deepEqual(parseObjectOwner({ kind: 1, address: ACTOR }),
    { kind: 'address', address: ACTOR });
  assert.deepEqual(parseObjectOwner({ Shared: { initial_shared_version: '1' } }),
    { kind: 'shared', initialSharedVersion: '1' });
});

test('c14 owner: contradictory spellings are unknown, never precedence-guessed', () => {
  for (const owner of [
    { $kind: 'AddressOwner', AddressOwner: ACTOR, Shared: { initialSharedVersion: '5' } },
    { $kind: 'Shared', Shared: {}, AddressOwner: ACTOR },
    { $kind: 'Immutable', Immutable: true, AddressOwner: ACTOR },
    { $kind: 'ObjectOwner', ObjectOwner: ACTOR, AddressOwner: WHALE },
    { $kind: 'ConsensusAddressOwner', ConsensusAddressOwner: { startVersion: '4' } },
    { $kind: 'Shared', Shared: { initialSharedVersion: '5' }, version: '9', kind: 1, address: ACTOR },
    { AddressOwner: ACTOR, address: WHALE },
  ]) {
    assert.equal(parseObjectOwner(owner).kind, 'unknown', JSON.stringify(owner));
  }
});

test('c14 resolve: unknown-owner object refuses instead of owned substitution', async () => {
  const sharedId = id(0x5101);
  const { fork, calls } = mockFork({
    ownedByAddress: { [ACTOR]: gasCoins(ACTOR) },
    objectsById: {
      [sharedId]: {
        id: sharedId, version: '9', digest: DIGEST, type: '0xabc::pool::Pool',
        owner: { $kind: 'AddressOwner', AddressOwner: ACTOR, Shared: { initialSharedVersion: '5' } },
        content: Promise.resolve(new Uint8Array(40)),
      },
    },
  });
  const tx = new Transaction();
  tx.moveCall({ target: '0xabc::pool::poke', arguments: [tx.object(sharedId)] });
  await assert.rejects(fork.as(ACTOR).execute(tx), /unknown\/contradictory owner/);
  assert.equal(calls.execute.length, 0);
  // resolveObjectArg refuses too, and mutable on owned refuses.
  await assert.rejects(resolveObjectArg(fork, new Transaction(), sharedId), /unknown\/contradictory/);
});

test('c14 resolve: numeric-kind shared/receiving build the right input kinds', async () => {
  const sharedId = id(0x5102);
  const childId = id(0x5103);
  const { fork, calls } = mockFork({
    ownedByAddress: { [ACTOR]: gasCoins(ACTOR) },
    objectsById: {
      [sharedId]: {
        id: sharedId, version: '9', digest: DIGEST, type: '0xabc::pool::Pool',
        owner: { kind: 3, version: '5' }, content: Promise.resolve(new Uint8Array(40)),
      },
      [childId]: {
        id: childId, version: '3', digest: DIGEST, type: '0xabc::child::Child',
        owner: { kind: 2, address: sharedId }, content: Promise.resolve(new Uint8Array(40)),
      },
    },
  });
  const tx = new Transaction();
  tx.moveCall({
    target: '0xabc::pool::poke',
    arguments: [tx.object(sharedId), tx.object(childId)],
  });
  await fork.as(ACTOR).execute(tx);
  const data = executedTx(calls);
  assert.equal(data.inputs[0].Object.$kind, 'SharedObject');
  assert.equal(data.inputs[0].Object.SharedObject.initialSharedVersion, '5');
  assert.equal(data.inputs[1].Object.$kind, 'Receiving');
});

test('c14 resolve: preset cross-kind fields and non-boolean mutable refuse', async () => {
  const sharedId = id(0x5104);
  const ownedId = id(0x5105);
  const mk = () => mockFork({
    ownedByAddress: { [ACTOR]: gasCoins(ACTOR) },
    objectsById: {
      [sharedId]: {
        id: sharedId, version: '9', digest: DIGEST, type: '0xabc::pool::Pool',
        owner: { $kind: 'Shared', Shared: { initialSharedVersion: '5' } },
        content: Promise.resolve(new Uint8Array(40)),
      },
      [ownedId]: {
        id: ownedId, version: '11', digest: DIGEST, type: '0xabc::thing::Thing',
        owner: { $kind: 'AddressOwner', AddressOwner: ACTOR },
        content: Promise.resolve(new Uint8Array(40)),
      },
    },
  });
  const presetTx = (preset) => {
    const tx = new Transaction();
    tx.moveCall({
      target: '0xabc::pool::poke',
      arguments: [tx.object({ $kind: 'UnresolvedObject', UnresolvedObject: preset })],
    });
    return tx;
  };
  // Preset owned ref (version) for a shared object: was silently dropped.
  await assert.rejects(
    mk().fork.as(ACTOR).execute(presetTx({ objectId: sharedId, version: '9' })),
    /preset version\/digest but the object is shared/,
  );
  // Preset mutable for an owned object: cannot be honored.
  await assert.rejects(
    mk().fork.as(ACTOR).execute(presetTx({ objectId: ownedId, mutable: false })),
    /preset mutable=false but the object is not shared/,
  );
  // Non-boolean mutable: was silently replaced by the default.
  await assert.rejects(
    mk().fork.as(ACTOR).execute(presetTx({ objectId: sharedId, mutable: 'false' })),
    /preset mutable="false" is not a boolean/,
  );
  // Null preset fields mean absent (SDK schema) and resolve fine.
  const { fork, calls } = mk();
  await fork.as(ACTOR).execute(
    presetTx({ objectId: ownedId, version: null, digest: null, mutable: null }),
  );
  assert.equal(calls.execute.length, 1);
});

test('c14 resolve: preset mutable contradicting derived &T/&mut refuses pre-send', async () => {
  const sharedId = id(0x5106);
  const { fork, calls, client } = mockFork({
    ownedByAddress: { [ACTOR]: gasCoins(ACTOR) },
    objectsById: {
      [sharedId]: {
        id: sharedId, version: '9', digest: DIGEST, type: '0xabc::pool::Pool',
        owner: { $kind: 'Shared', Shared: { initialSharedVersion: '5' } },
        content: Promise.resolve(new Uint8Array(40)),
      },
    },
  });
  client.core.getMoveFunction = async () => ({
    function: {
      parameters: [
        { reference: 'immutable', body: { $kind: 'datatype', datatype: { typeName: '0xabc::pool::Pool', typeParameters: [] } } },
        { reference: 'mutable', body: { $kind: 'datatype', datatype: { typeName: '0x2::tx_context::TxContext', typeParameters: [] } } },
      ],
    },
  });
  const tx = new Transaction();
  tx.moveCall({
    target: '0xabc::pool::poke',
    arguments: [tx.object({
      $kind: 'UnresolvedObject',
      UnresolvedObject: { objectId: sharedId, mutable: true },
    })],
  });
  await assert.rejects(fork.as(ACTOR).execute(tx), /preset mutable=true contradicts/);
  assert.equal(calls.execute.length, 0);
});

test('c14 fetchObjects: conflicting id/objectId aliases are missing, not served', async () => {
  const oid = id(0x5107);
  const fork = {
    client: {
      core: {
        getObjects: async () => ({
          objects: [{ id: oid, objectId: id(0x5108), version: '1', digest: DIGEST }],
        }),
      },
    },
  };
  const { objects, missing } = await fetchObjects(fork, [oid]);
  assert.equal(objects.size, 0);
  assert.match(missing[0].error, /conflicting id\/objectId/);
});

// --- Deal: TreasuryCap accounting ------------------------------------------

function capObject({ supply = 1_000_000n, extra = {} } = {}) {
  const content = Buffer.alloc(40);
  content.writeBigUInt64LE(BigInt(supply), 32);
  return {
    id: id(0xca01), version: '4', digest: DIGEST,
    type: '0x0000000000000000000000000000000000000000000000000000000000000002::coin::TreasuryCap<' + USDC + '>',
    owner: { $kind: 'AddressOwner', AddressOwner: CAP_OWNER },
    content: Promise.resolve(new Uint8Array(content)),
    ...extra,
  };
}
function dealFork({ whaleObjects = [], cap = null, balanceChanges = [] } = {}) {
  const objectsById = {};
  if (cap) objectsById[normalizeAddress(cap.id)] = cap;
  return mockFork({
    ownedByAddress: {
      [WHALE]: [...gasCoins(WHALE), ...whaleObjects],
      [CAP_OWNER]: gasCoins(CAP_OWNER),
    },
    objectsById,
    balanceChanges,
    forkOpts: { whale: WHALE, ...(cap ? { treasuryCapId: cap.id } : {}) },
  });
}

test('c14 deal: cap balance field contradicting BCS supply refuses (overflow bypass)', async () => {
  // balance field says 0, BCS total_supply near u64 max: the supply
  // pre-check previously read the field and waved the mint through.
  const cap = capObject({ supply: (1n << 64n) - 10n, extra: { balance: '0' } });
  const { fork, calls } = dealFork({ cap });
  await assert.rejects(
    fork.dealCoin(RECIP, USDC, 100n, { strategy: 'treasurycap-mint' }),
    /contradicts its BCS/,
  );
  assert.equal(calls.execute.length, 0);
});

test('c14 deal: TreasuryCap total_supply field shape is read for overflow', async () => {
  const cap = capObject({ supply: 0n });
  delete cap.content;
  cap.content = {
    fields: {
      id: { id: cap.id },
      total_supply: { type: '0x2::balance::Supply', fields: { value: String((1n << 64n) - 10n) } },
    },
  };
  const { fork, calls } = dealFork({ cap });
  await assert.rejects(
    fork.dealCoin(RECIP, USDC, 100n, { strategy: 'treasurycap-mint' }),
    /overflow u64/,
  );
  assert.equal(calls.execute.length, 0);
});

test('c14 deal: mint landing on the wrong recipient is not claimed funded', async () => {
  const cap = capObject();
  const { fork } = dealFork({
    cap,
    balanceChanges: [
      { address: WHALE, coinType: USDC, amount: '100' },
      { address: CAP_OWNER, coinType: SUI_COIN_TYPE, amount: '-1000' },
    ],
  });
  await assert.rejects(
    fork.dealCoin(RECIP, USDC, 100n, { strategy: 'treasurycap-mint' }),
    /recipient .* net 0 .* not \+100/,
  );
  // Executed-but-wrong: tainted, no fallback double-fund.
  assert.equal(fork.taint.filter((t) => t.kind === 'deal').length, 1);
});

test('c14 deal: whale transfer with exact balanceChanges verifies; wrong amount refuses', async () => {
  const whaleCoin = coinObject(id(0xa001), 5_000_000n, USDC_COIN);
  const ok = dealFork({
    whaleObjects: [whaleCoin],
    balanceChanges: [
      { owner: { AddressOwner: RECIP }, coinType: USDC, amount: '1000000' },
      { owner: { AddressOwner: WHALE }, coinType: USDC, amount: '-1000000' },
      { owner: { AddressOwner: WHALE }, coinType: SUI_COIN_TYPE, amount: '-5000' },
    ],
  });
  const result = await ok.fork.dealCoin(RECIP, USDC, 1_000_000n);
  assert.equal(result.strategy, 'whale-transfer');

  const bad = dealFork({
    whaleObjects: [coinObject(id(0xa002), 5_000_000n, USDC_COIN)],
    balanceChanges: [
      { address: RECIP, coinType: USDC, amount: '999999' },
      { address: WHALE, coinType: USDC, amount: '-999999' },
    ],
  });
  await assert.rejects(bad.fork.dealCoin(RECIP, USDC, 1_000_000n), /net 999999/);
});

// --- Move publish/upgrade provenance ----------------------------------------

const PKG = id(0x1111);
const CAP = id(0x2222);
const CAP2 = id(0x3333);

test('c14 publish: cap owned by someone else is not returned as the cap', async () => {
  const parsed = await parsePublishEffects(
    {
      effects: {
        changedObjects: [
          { objectId: PKG, inputState: 1, outputState: 3, idOperation: 2 },
          {
            objectId: CAP, inputState: 1, idOperation: 2,
            objectType: '0x2::package::UpgradeCap',
            outputOwner: { kind: 1, address: WHALE },
          },
        ],
      },
    },
    { actorAddress: ACTOR },
  );
  assert.equal(parsed.packageId, PKG);
  assert.equal(parsed.upgradeCapId, undefined);
  assert.deepEqual(parsed.capCandidates, [CAP]);
});

test('c14 publish: multiple actor-owned caps are ambiguous, not first-picked', async () => {
  const capEntry = (capId) => ({
    objectId: capId, inputState: 1, idOperation: 2,
    objectType: '0x2::package::UpgradeCap',
    outputOwner: { AddressOwner: ACTOR },
  });
  const parsed = await parsePublishEffects(
    {
      effects: {
        changedObjects: [
          { objectId: PKG, inputState: 1, outputState: 3, idOperation: 2 },
          capEntry(CAP), capEntry(CAP2),
        ],
      },
    },
    { actorAddress: ACTOR },
  );
  assert.equal(parsed.upgradeCapId, undefined);
  assert.deepEqual(parsed.capCandidates, [CAP, CAP2]);
});

test('c14 publish: positively pre-existing PACKAGE_WRITE entry is not the package', async () => {
  const parsed = await parsePublishEffects(
    {
      effects: {
        changedObjects: [
          // Mutated pre-existing object claiming PACKAGE_WRITE.
          { objectId: CAP2, inputState: 2, outputState: 3, idOperation: 1 },
          { objectId: PKG, inputState: 1, outputState: 3, idOperation: 2 },
        ],
      },
    },
    { actorAddress: ACTOR },
  );
  assert.equal(parsed.packageId, PKG);
  assert.equal(parsed.candidates, undefined);
  // Upgrade effects mirror.
  const handle = createPackageHandle(PKG, CAP);
  const up = parseUpgradeEffects(
    {
      effects: {
        changedObjects: [
          { objectId: CAP2, inputState: 2, outputState: 3, idOperation: 1 },
          { objectId: id(0x4444), inputState: 1, outputState: 3, idOperation: 2 },
        ],
      },
    },
    handle,
  );
  assert.equal(up.packageId, id(0x4444));
});

test('c14 publish: type lookup entry naming another id cannot donate cap type', async () => {
  const fork = {
    client: {
      core: {
        getObjects: async ({ objectIds }) => ({
          // Slot for CAP returns a different object's entry.
          objects: objectIds.map(() => ({
            id: CAP2, type: '0x2::package::UpgradeCap',
          })),
        }),
      },
    },
  };
  const parsed = await parsePublishEffects(
    {
      effects: {
        changedObjects: [
          { objectId: PKG, inputState: 1, outputState: 3, idOperation: 2 },
          {
            objectId: CAP, inputState: 1, idOperation: 2,
            outputOwner: { kind: 1, address: ACTOR },
          },
        ],
      },
    },
    { fork, actorAddress: ACTOR },
  );
  assert.equal(parsed.upgradeCapId, undefined);
});

test('c14 upgrade cap: inspect refuses wrong-id entry; NaN fields unreadable', async () => {
  const wrong = await inspectUpgradeCap(
    {
      client: {
        core: {
          getObjects: async () => ({
            objects: [{
              id: CAP2, type: '0x2::package::UpgradeCap',
              owner: { AddressOwner: ACTOR },
              content: { fields: { package: PKG, version: 1, policy: 0 } },
            }],
          }),
        },
      },
    },
    CAP,
  );
  assert.equal(wrong, null);

  const info = await parseUpgradeCapObject(
    {
      id: CAP, type: '0x2::package::UpgradeCap',
      owner: { ConsensusAddressOwner: { owner: WHALE, startVersion: '1' } },
      content: { fields: { package: PKG, version: 'x', policy: 'y' } },
    },
    CAP,
  );
  assert.equal(info.owner, WHALE);
  assert.equal(info.ownerKind, 'consensus');
  assert.equal(info.version, undefined);
  assert.equal(info.policy, undefined);
});

test('c14 upgrade: shared-owner cap preflight refuses; sync to cap/zero refuses', async () => {
  const handle = createPackageHandle(PKG, CAP);
  assert.throws(
    () => syncHandleFromCap(handle, { capId: CAP, packageId: CAP, version: NaN }),
    /not a package id/,
  );
  assert.equal(handle.latestId, PKG);
  assert.throws(
    () => syncHandleFromCap(handle, { capId: CAP, packageId: id(0) }),
    /not a package id/,
  );

  const fork = {
    rpcUrl: 'http://127.0.0.1:19000',
    currentPhase: 'setup',
    logJournal() {}, logTaint() {},
    client: {
      core: {
        getObjects: async () => ({
          objects: [{
            id: CAP, type: '0x2::package::UpgradeCap',
            owner: { $kind: 'Shared', Shared: { initialSharedVersion: '1' } },
            content: { fields: { package: PKG, version: 1, policy: 0 } },
          }],
        }),
        getOwnedObjects: async () => ({ objects: [], hasNextPage: false, cursor: null }),
        getAllBalances: async () => ({ balances: [], hasNextPage: false, cursor: null }),
      },
    },
  };
  const actor = { address: ACTOR, impersonated: true, execute: async () => { throw new Error('must not execute'); } };
  await assert.rejects(
    upgradePackage(fork, actor, '/tmp/pkg', createPackageHandle(PKG, CAP), {
      built: {
        modules: ['AA=='], dependencies: [id(1), id(2)],
        digest: Array(32).fill(7), dir: '/tmp/pkg',
      },
      recordPath: null,
    }),
    /owner kind is shared/,
  );
});

// --- Snapshot/revert state restoration --------------------------------------

async function mockEngineFork({ failStartOnCall = -1 } = {}) {
  const root = await mkdtemp(join(tmpdir(), 'suiforge-c14-'));
  const dataDir = join(root, 'data');
  await mkdir(dataDir, { recursive: true });
  await writeFile(join(dataDir, 'state.txt'), 'before');
  let starts = 0;
  const engine = {
    config: { dataDir }, rpcUrl: 'http://127.0.0.1:19000',
    async stop() {},
    async start() {
      starts += 1;
      if (starts === failStartOnCall) throw new Error('engine restart boom');
      return { epoch: 1, checkpoint: 10, timestampMs: 1, forkedAtCheckpoint: 10, rpcUrl: this.rpcUrl };
    },
  };
  const { fork } = mockFork({ forkOpts: { engine } });
  return { fork, dataDir, root, starts: () => starts };
}

test('c14 snapshot: closed fork refuses snapshot/revert (no resurrection)', async () => {
  const { fork, starts } = await mockEngineFork();
  const snap = await fork.snapshot();
  await fork.close();
  const startsAtClose = starts();
  await assert.rejects(fork.snapshot(), /closed fork/);
  await assert.rejects(fork.revert(snap), /closed fork/);
  assert.equal(starts(), startsAtClose, 'engine never restarted after close');
});

test('c14 snapshot: restart failure names the snapshot id that landed', async () => {
  const { fork, dataDir } = await mockEngineFork({ failStartOnCall: 1 });
  await assert.rejects(fork.snapshot(), /snapshot (snap-[\d-]+[0-9a-f]+) was taken/);
  // State intact and taint/journal recorded the snapshot.
  assert.equal(await readFile(join(dataDir, 'state.txt'), 'utf8'), 'before');
  assert.deepEqual(fork.taint.map((t) => t.kind), ['snapshot']);
});

test('c14 snapshot/revert: revert restores state, journal/taint only grow', async () => {
  const { fork, dataDir } = await mockEngineFork();
  const snap = await fork.snapshot();
  await writeFile(join(dataDir, 'state.txt'), 'after');
  await writeFile(join(dataDir, 'extra.txt'), 'new');
  await fork.revert(snap);
  assert.equal(await readFile(join(dataDir, 'state.txt'), 'utf8'), 'before');
  await assert.rejects(readFile(join(dataDir, 'extra.txt'), 'utf8'), /ENOENT/);
  // Reverting again to the same id works (snapshot kept).
  await writeFile(join(dataDir, 'state.txt'), 'again');
  await fork.revert(snap);
  assert.equal(await readFile(join(dataDir, 'state.txt'), 'utf8'), 'before');
  assert.deepEqual(fork.taint.map((t) => t.kind), ['snapshot', 'revert', 'revert']);
});

// --- Oracle epoch / fork-time consistency -----------------------------------

const PIN_MS = 1_700_000_000_000;

test('c14 oracle: fresh-by-time price from another epoch is epoch-mismatch', () => {
  const verdicts = checkStaleness(
    [{ asset: '33', price: '1', updatedAtMs: PIN_MS - 1000, epoch: 900 }],
    PIN_MS,
    { forkEpoch: 901 },
  );
  assert.equal(verdicts[0].status, 'epoch-mismatch');
  assert.equal(verdicts[0].usable, false);
  assert.equal(summarizeStaleness(verdicts).epochMismatch, 1);
  assert.equal(planOracleRefresh(verdicts).strategy, 'investigate-clock');
  assert.throws(
    () => assertPricesFresh(
      [{ asset: '33', price: '1', updatedAtMs: PIN_MS - 1000, epoch: 900 }],
      PIN_MS, { forkEpoch: 901 },
    ),
    /epoch-mismatch|different epoch|epoch 900/,
  );
  // Same epoch, and no-epoch readings, judge by timestamp as before.
  assert.equal(
    checkStaleness(
      [{ asset: '33', price: '1', updatedAtMs: PIN_MS - 1000, epoch: 901 }],
      PIN_MS, { forkEpoch: 901 },
    )[0].status,
    'fresh',
  );
  assert.equal(
    checkStaleness(
      [{ asset: '33', price: '1', updatedAtMs: PIN_MS - 1000 }],
      PIN_MS, { forkEpoch: 901 },
    )[0].status,
    'fresh',
  );
  assert.throws(
    () => checkStaleness(
      [{ asset: '33', price: '1', updatedAtMs: PIN_MS, epoch: 'x' }],
      PIN_MS, { forkEpoch: 901 },
    ),
    /epoch/,
  );
});

test('c14 oracle: forged inconsistent verdict cannot pass assert/plan', () => {
  const [fresh] = checkStaleness(
    [{ asset: '33', price: '1', updatedAtMs: PIN_MS }], PIN_MS,
  );
  const forged = [{ ...fresh, status: 'stale', usable: true, stale: false }];
  assert.throws(() => assertVerdictsFresh(forged), /inconsistent/);
  assert.throws(() => planOracleRefresh(forged), /inconsistent/);
  assert.throws(() => summarizeStaleness(forged), /inconsistent/);
});

// --- Balance proxy alias conflicts (distinct from duplicate/pagination) -----

test('c14 proxy: conflicting balance-entry aliases and foreign owner refuse', async () => {
  const mkProxy = (entry) => new BalanceProxy(
    {
      core: {
        listBalances: async () => ({
          balances: [entry], hasNextPage: false, cursor: null,
        }),
      },
    },
    [ACTOR],
  );
  await assert.rejects(
    mkProxy({ coinType: '0x2::sui::SUI', coin_type: USDC, balance: '5' }).listBalances(ACTOR),
    /conflicting coin type aliases/,
  );
  await assert.rejects(
    mkProxy({ coinType: '0x2::sui::SUI', balance: '5', totalBalance: '999' }).listBalances(ACTOR),
    /conflicting balance\/totalBalance\/amount/,
  );
  await assert.rejects(
    mkProxy({ coinType: '0x2::sui::SUI', balance: '5', owner: WHALE }).listBalances(ACTOR),
    /names owner/,
  );
  // Agreeing aliases still work.
  const ok = await mkProxy({
    coinType: '0x2::sui::SUI', coin_type: SUI_COIN_TYPE, balance: '5', totalBalance: '5',
  }).listBalances(ACTOR);
  assert.equal(ok.balances[0].balance, '5');
});

test('c14 proxy: contradictory object owner and balance fields refuse', async () => {
  const coin = (extra) => ({
    id: id(0x6001), version: '1', digest: DIGEST, type: SUI_COIN,
    owner: { AddressOwner: ACTOR }, ...extra,
  });
  const mkProxy = (objects) => new BalanceProxy(
    {
      core: {
        getOwnedObjects: async () => ({ objects, hasNextPage: false, cursor: null }),
      },
    },
    [ACTOR],
  );
  await assert.rejects(
    mkProxy([coin({
      balance: '5',
      owner: { AddressOwner: ACTOR, Shared: { initialSharedVersion: '1' } },
    })]).listBalances(ACTOR),
    /refusing to count it/,
  );
  await assert.rejects(
    mkProxy([coin({ balance: '5', content: { fields: { balance: '999' } } })])
      .listBalances(ACTOR),
    /conflicting balance fields/,
  );
  const bcs = Buffer.alloc(40);
  bcs.writeBigUInt64LE(999n, 32);
  await assert.rejects(
    mkProxy([coin({ balance: '5', content: new Uint8Array(bcs) })]).listBalances(ACTOR),
    /contradicts its BCS balance/,
  );
});
