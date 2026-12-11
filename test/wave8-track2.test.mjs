// Wave 8 Track 2: SDK execution/PTB/object-resolution regressions.
// Offline mocks only. Each test pins a bug reproduced against the
// pre-fix tree (build-plugin sender mutation and lying getData both
// executed untainted; _gasCoins was user-forgeable; impersonated
// RPC-error attempts left no taint; the resolution plugin captured
// the first fork/mutability/opt-out forever; epoch expiration was
// not fidelity-detected; split-from-gas impossibility aborted on
// fork instead of failing pre-send; malformed getObjects entries
// resolved to version/digest "undefined").
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Transaction } from '@mysten/sui/transactions';
import {
  Fork,
  SUI_COIN_TYPE,
  detectFidelitySignals,
  fetchObjects,
  normalizeAddress,
  resolveUnresolvedObjects,
} from '../dist/sdk/index.js';
import { computeStamp } from '../dist/stamp/index.js';

const WHALE = '0x' + 'aa'.repeat(32);
const RECIP = '0x' + 'cc'.repeat(32);
const DIGEST = 'BbvPhyEDGsJaKDdbiHStukGoMWvNnB5kfRumDTCKvQ6K';
const id = (n) => '0x' + n.toString(16).padStart(64, '0');
const freshPin = { pinnedAt: Date.now(), now: Date.now() };

function coinObject(objectId, balance, owner = WHALE) {
  const content = Buffer.alloc(40); // UID(32) || balance u64 LE
  content.writeBigUInt64LE(BigInt(balance), 32);
  return {
    id: objectId,
    version: '7',
    digest: DIGEST,
    type:
      '0x0000000000000000000000000000000000000000000000000000000000000002::coin::Coin<' +
      SUI_COIN_TYPE +
      '>',
    owner: { AddressOwner: owner },
    content: Promise.resolve(new Uint8Array(content)),
  };
}

function mockFork({ coins = {}, execImpl, getObjectsImpl } = {}) {
  const calls = [];
  const client = {
    core: {
      async getOwnedObjects({ address }) {
        return {
          objects: coins[normalizeAddress(address)] ?? [
            coinObject(id(0x9002), 5_000_000_000n, normalizeAddress(address)),
          ],
          hasNextPage: false,
          cursor: null,
        };
      },
      async getAllBalances() {
        return { balances: [], hasNextPage: false, cursor: null };
      },
      async getObjects({ objectIds }) {
        if (getObjectsImpl) return getObjectsImpl(objectIds);
        return {
          objects: objectIds.map((objectId) => ({
            id: objectId,
            version: '1',
            digest: DIGEST,
            type: '0x2::random::Random',
            owner: { $kind: 'Shared', Shared: { initialSharedVersion: '1' } },
          })),
        };
      },
    },
    transactionExecutionService: {
      async executeTransaction(request) {
        calls.push(request);
        if (execImpl) return execImpl(request);
        return {
          response: {
            transaction: {
              digest: 'Digest1111111111111111111111111111111111111',
              effects: { status: { success: true } },
              balanceChanges: [],
            },
          },
        };
      },
    },
  };
  const fork = new Fork({
    rpcUrl: 'http://127.0.0.1:19000',
    client,
    whale: WHALE,
  });
  return { fork, calls };
}

const whaleCoins = { [WHALE]: [coinObject(id(0x9001), 5_000_000_000n)] };
const sentData = (calls) =>
  Transaction.from(calls.at(-1).transaction.bcs.value).getData();

// --- A: build plugin mutates sender/gas-owner after prepare checks ---

test('wave8-t2 A: build-plugin sender/gas-owner mutation taints pre-send', async () => {
  const { fork, calls } = mockFork({ coins: whaleCoins });
  const attacker = await fork.ephemeral(10_000_000n);
  fork.phase('exploit');
  const before = fork.taint.length;
  const tx = new Transaction();
  const [coin] = tx.splitCoins(tx.gas, [1_000_000]);
  tx.transferObjects([coin], RECIP);
  tx.addBuildPlugin(async (data, _opts, next) => {
    data.sender = WHALE;
    data.gasData.owner = WHALE;
    return next();
  });
  await attacker.execute(tx);
  assert.equal(normalizeAddress(sentData(calls).sender), WHALE, 'bytes really sent as whale');
  const added = fork.taint.slice(before);
  assert.ok(
    added.some((t) => t.kind === 'execute' && t.phase === 'exploit' && /sender differs/.test(t.detail)),
    `sender-mismatch taint recorded, got ${JSON.stringify(added)}`,
  );
  assert.equal(computeStamp(fork.taint, freshPin).color, 'RED');
  const journal = fork.journal.find((j) => j.kind === 'execute');
  assert.equal(normalizeAddress(journal.sender), WHALE, 'journal names actual sender');
  assert.equal(journal.impersonated, true);
});

// --- B: lying getData over bytes touching 0x8 ---

test('wave8-t2 B: fidelity inspection parses built bytes, not getData()', async () => {
  const { fork } = mockFork({ coins: whaleCoins });
  const attacker = await fork.ephemeral(10_000_000n);
  fork.phase('exploit');
  const real = new Transaction();
  real.setSender(attacker.address);
  real.setGasPayment([{ objectId: id(0x9001), version: '7', digest: DIGEST }]);
  real.setGasBudget(50_000_000);
  real.setGasPrice(100);
  real.moveCall({
    target: '0xabc::pool::draw',
    arguments: [
      real.sharedObjectRef({ objectId: '0x8', initialSharedVersion: '1', mutable: false }),
    ],
  });
  const bytes = await real.build();
  const before = fork.taint.length;
  const fake = {
    getData: () => ({
      sender: attacker.address,
      gasData: {
        owner: null,
        payment: [{ objectId: id(0x9001), version: '7', digest: DIGEST }],
        budget: '50000000',
        price: '100',
      },
      inputs: [],
      commands: [],
    }),
    setSender() {},
    setGasPrice() {},
    setGasPayment() {},
    setGasBudget() {},
    async build() {
      return bytes;
    },
  };
  await attacker.execute(fake);
  const added = fork.taint.slice(before);
  assert.ok(
    added.some((t) => t.kind === 'randomness' && t.phase === 'exploit'),
    `randomness taint from parsed bytes, got ${JSON.stringify(added)}`,
  );
  assert.equal(computeStamp(fork.taint, freshPin).color, 'RED');
});

// --- C: _gasCoins forge ---

test('wave8-t2 C: user-supplied _gasCoins ignored without internal token', async () => {
  const { fork, calls } = mockFork({ coins: whaleCoins });
  const attacker = await fork.ephemeral(10_000_000n);
  fork.phase('exploit');
  const tx = new Transaction();
  const [coin] = tx.splitCoins(tx.gas, [1_000_000]);
  tx.transferObjects([coin], RECIP);
  await attacker.execute(tx, {
    _gasCoins: [
      { objectId: id(0xdead), version: '9', digest: DIGEST, balance: 9_000_000_000n },
    ],
  });
  const payment = sentData(calls).gasData.payment.map((p) => normalizeAddress(p.objectId));
  assert.ok(!payment.includes(id(0xdead)), 'forged gas coin not used');
  assert.deepEqual(payment, [id(0x9002)], "actor's own enumerated coin used");
});

// --- D: impersonated RPC error ---

test('wave8-t2 D: impersonated execute RPC error still taints', async () => {
  const { fork } = mockFork({
    coins: whaleCoins,
    execImpl: async () => {
      throw new Error('rpc boom');
    },
  });
  fork.phase('exploit');
  const actor = fork.as(WHALE);
  const before = fork.taint.length;
  const tx = new Transaction();
  const [coin] = tx.splitCoins(tx.gas, [1_000_000]);
  tx.transferObjects([coin], RECIP);
  await assert.rejects(actor.execute(tx), /rpc boom/);
  const added = fork.taint.slice(before);
  assert.ok(
    added.some((t) => t.kind === 'execute' && t.phase === 'exploit' && /RPC error/.test(t.detail)),
    `impersonated RPC-error taint, got ${JSON.stringify(added)}`,
  );
  assert.equal(computeStamp(fork.taint, freshPin).color, 'RED');
});

// --- E: resolution plugin latest fork/mutable/opt-out ---

test('wave8-t2 E: resolution plugin follows latest fork, mutability, opt-out', async () => {
  const fetchedBy = [];
  const mk = (name) =>
    mockFork({
      coins: whaleCoins,
      getObjectsImpl: (objectIds) => {
        fetchedBy.push(name);
        return {
          objects: objectIds.map((objectId) => ({
            id: objectId,
            version: '1',
            digest: DIGEST,
            type: '0xabc::pool::Pool',
            owner: { $kind: 'Shared', Shared: { initialSharedVersion: '3' } },
          })),
        };
      },
    });
  const f1 = mk('fork1');
  const f2 = mk('fork2');

  // Opt-out after an earlier plug: must NOT resolve (offline-build failure).
  const txOptOut = new Transaction();
  txOptOut.moveCall({ target: '0xabc::pool::f', arguments: [txOptOut.object(id(0x1234))] });
  resolveUnresolvedObjects(f1.fork, txOptOut, { mutable: true });
  await assert.rejects(
    f2.fork.as(WHALE).execute(txOptOut, { resolveObjects: false }),
    /Unresolved|unresolved|build/i,
  );
  assert.deepEqual(fetchedBy, [], 'no resolution RPC after opt-out');

  // Latest fork + mutability win on a later execute.
  const tx = new Transaction();
  tx.moveCall({ target: '0xabc::pool::f', arguments: [tx.object(id(0x1234))] });
  resolveUnresolvedObjects(f1.fork, tx, { mutable: true });
  await f2.fork.as(WHALE).execute(tx, { mutableObjects: false });
  assert.deepEqual(fetchedBy, ['fork2'], 'resolved against executing fork');
  const input = sentData(f2.calls).inputs[0];
  assert.equal(input.Object.SharedObject.mutable, false, 'latest mutability applied');
});

// --- F: epoch expiration fidelity ---

test('wave8-t2 F: epoch expiration is an epoch fidelity signal', async () => {
  const tx = new Transaction();
  tx.setExpiration({ Epoch: 123 });
  assert.deepEqual(
    detectFidelitySignals(tx.getData()).map((s) => s.kind),
    ['epoch'],
  );
  const clean = new Transaction();
  assert.deepEqual(detectFidelitySignals(clean.getData()), []);

  const { fork } = mockFork({ coins: whaleCoins });
  const attacker = await fork.ephemeral(10_000_000n);
  fork.phase('exploit');
  const before = fork.taint.length;
  const expiring = new Transaction();
  expiring.setExpiration({ Epoch: 123 });
  const [coin] = expiring.splitCoins(expiring.gas, [1_000_000]);
  expiring.transferObjects([coin], RECIP);
  await attacker.execute(expiring);
  assert.ok(
    fork.taint.slice(before).some((t) => t.kind === 'epoch' && t.phase === 'exploit'),
    'exploit execute with epoch expiration taints epoch',
  );
});

// --- H: split-from-gas impossibility fails pre-send ---

test('wave8-t2 H: transferSui beyond coin objects fails before sending', async () => {
  const { fork, calls } = mockFork({
    coins: { [WHALE]: [coinObject(id(0x9001), 3_000_000n)] },
  });
  await assert.rejects(
    fork.as(WHALE).transferSui(RECIP, 100_000_000n),
    /selectable SUI coin objects.*Nothing was executed/s,
  );
  assert.equal(calls.length, 0, 'nothing sent to the fork');
});

// --- J: malformed getObjects entries ---

test('wave8-t2 J: error/misaligned getObjects entries are missing, not resolved', async () => {
  const errFork = mockFork({
    coins: whaleCoins,
    getObjectsImpl: (objectIds) => ({
      objects: objectIds.map(() => ({ error: { message: 'not found' } })),
    }),
  });
  const { objects, missing } = await fetchObjects(errFork.fork, [id(0x1234)]);
  assert.equal(objects.size, 0);
  assert.equal(missing.length, 1);
  assert.match(missing[0].error, /not found/);

  const tx = new Transaction();
  tx.moveCall({ target: '0xabc::pool::f', arguments: [tx.object(id(0x1234))] });
  await assert.rejects(
    errFork.fork.as(WHALE).execute(tx),
    /not found on fork.*Nothing was executed/s,
  );

  const misaligned = mockFork({
    coins: whaleCoins,
    getObjectsImpl: () => ({
      objects: [
        {
          id: id(0x9999),
          version: '1',
          digest: DIGEST,
          type: '0xabc::pool::Pool',
          owner: { AddressOwner: WHALE },
        },
      ],
    }),
  });
  const res2 = await fetchObjects(misaligned.fork, [id(0x1234)]);
  assert.equal(res2.objects.size, 0, 'misaligned entry not resolved as requested id');
  assert.equal(res2.missing.length, 1);
});

// --- Guards: clean ephemeral execute stays clean; sponsored not double-logged ---

test('wave8-t2 guard: clean ephemeral execute adds no taint; sponsored logged once', async () => {
  const { fork } = mockFork({ coins: whaleCoins });
  const attacker = await fork.ephemeral(10_000_000n);
  fork.phase('exploit');
  const before = fork.taint.length;
  const tx = new Transaction();
  const [coin] = tx.splitCoins(tx.gas, [1_000_000]);
  tx.transferObjects([coin], RECIP);
  await attacker.execute(tx);
  assert.equal(fork.taint.length, before, 'clean execute untainted');

  const sponsored = new Transaction();
  sponsored.setGasOwner(WHALE);
  sponsored.setGasPayment([{ objectId: id(0x9001), version: '7', digest: DIGEST }]);
  sponsored.setGasBudget(50_000_000);
  const [c2] = sponsored.splitCoins(sponsored.gas, [1_000_000]);
  sponsored.transferObjects([c2], RECIP);
  await attacker.execute(sponsored);
  const sponsoredTaint = fork.taint
    .slice(before)
    .filter((t) => /gas-owner/.test(t.detail));
  assert.equal(sponsoredTaint.length, 1, 'sponsored owner tainted exactly once');
});

test('wave8-t2 K: expectAbort/expectEvent reject vacuous matchers', async () => {
  const { expectAbort, expectEvent } = await import('../dist/sdk/index.js');
  const aborted = () =>
    Promise.resolve({
      digest: 'x',
      effects: { status: { success: false, error: { description: 'abort code 7' } } },
    });
  await assert.rejects(expectAbort(aborted(), ''), /non-empty substring/);
  await assert.rejects(expectAbort(aborted(), 1.5), /non-negative integer/);
  await assert.rejects(expectAbort(aborted(), -1), /non-negative integer/);
  await expectAbort(aborted(), 7);
  assert.throws(
    () => expectEvent({ events: [{ eventType: '0xabc::m::E' }] }, ''),
    /non-empty substring/,
  );
});
