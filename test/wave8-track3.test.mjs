// Wave 8 Track 3 (cheatcodes): phase-binding completeness
// (snapshot/revert/publish/upgrade/deal-merge) + ambiguous-submission
// taint (execute/deal/dealCoin/warp/advance). Offline mocks.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Fork, normalizeAddress, SUI_COIN_TYPE } from '../dist/sdk/index.js';
import { publishPackage } from '../dist/move/index.js';
import { upgradePackage, handleFromPublish } from '../dist/move/upgrade.js';
import { computeStamp } from '../dist/stamp/index.js';

const WHALE = '0xc69be1643c03894535d653664282da5ef18ecce0c996c634d2cf012f0c66eb6f';
const RECIP = '0x' + '1'.repeat(64);
const DIGEST = 'BbvPhyEDGsJaKDdbiHStukGoMWvNnB5kfRumDTCKvQ6K';
const USDC = '0xabc::usdc::USDC';
const id = (n) => '0x' + n.toString(16).padStart(64, '0');
const freshPin = { pinnedAt: Date.now(), now: Date.now() };

function coinObject(cid, balance, coinType = SUI_COIN_TYPE) {
  const content = Buffer.alloc(40);
  content.writeBigUInt64LE(BigInt(balance), 32);
  const padded = coinType.replace(/0x[0-9a-fA-F]+(?=::)/, (m) =>
    '0x' + m.slice(2).toLowerCase().padStart(64, '0'));
  return {
    id: cid, version: '7', digest: DIGEST,
    type: '0x0000000000000000000000000000000000000000000000000000000000000002::coin::Coin<' + padded + '>',
    owner: { AddressOwner: WHALE },
    content: Promise.resolve(new Uint8Array(content)),
  };
}
const publishEffects = {
  digest: DIGEST,
  effects: { status: { success: true }, changedObjects: [
    { objectId: id(0x999), outputState: 'PACKAGE_WRITE', outputOwner: { kind: 'IMMUTABLE' } },
    { objectId: id(0x888), objectType: '0x2::package::UpgradeCap', outputOwner: { AddressOwner: WHALE } },
  ] },
  balanceChanges: [], events: { events: [] },
};
function mockFork({ coins = {}, onExecute, onOwned, forkOpts = {} } = {}) {
  const calls = { execute: 0 };
  const client = {
    core: {
      async getOwnedObjects(a) {
        if (onOwned) return onOwned(a);
        return { objects: coins[normalizeAddress(a.address)] ?? [], hasNextPage: false, cursor: null };
      },
      async getAllBalances() { return { balances: [], hasNextPage: false, cursor: null }; },
      async getObjects({ objectIds }) {
        return { objects: objectIds.map((oid) => ({
          id: oid, version: '7', digest: DIGEST,
          type: '0x0000000000000000000000000000000000000000000000000000000000000002::coin::TreasuryCap<0x0000000000000000000000000000000000000000000000000000000000000abc::usdc::USDC>',
          owner: { AddressOwner: WHALE }, content: new Uint8Array(Buffer.alloc(40)),
        })) };
      },
    },
    transactionExecutionService: {
      async executeTransaction(req) {
        calls.execute++;
        if (onExecute) return onExecute(req, calls.execute);
        return { response: { transaction: publishEffects } };
      },
    },
  };
  return { fork: new Fork({ rpcUrl: 'http://127.0.0.1:19000', client, ...forkOpts }), calls };
}
const whaleSui = { [WHALE]: [coinObject(id(0x9001), 5_000_000_000n)] };
const BUILT = {
  modules: ['AA=='], dependencies: [id(1), id(2)], digest: Array(32).fill(7),
  digestHex: '0x0707', dir: '/tmp/pkg', suiBin: 'sui', suiVersion: '1.0',
  usedBuildEnv: true, stderr: '',
};
const tick = (ms = 30) => new Promise((r) => setTimeout(r, ms));

// --- phase binding: snapshot/revert ---------------------------------------

test('snapshot/revert: phase bound at submission, flip during stop cannot downgrade', async () => {
  const root = await mkdtemp(join(tmpdir(), 'suiforge-w8t3-'));
  const dataDir = join(root, 'data');
  await mkdir(dataDir, { recursive: true });
  await writeFile(join(dataDir, 's.txt'), 'x');
  let releaseStop; let stopGate = null;
  const engine = {
    config: { dataDir }, rpcUrl: 'http://127.0.0.1:19000',
    async stop() { if (stopGate) await stopGate; },
    async start() { return { epoch: 1, checkpoint: 10, timestampMs: 1, forkedAtCheckpoint: 10, rpcUrl: this.rpcUrl }; },
  };
  const { fork } = mockFork({ forkOpts: { engine } });
  fork.phase('exploit');
  stopGate = new Promise((r) => { releaseStop = r; });
  const pending = fork.snapshot();
  await tick(50);
  fork.phase('setup'); releaseStop();
  const snap = await pending;
  assert.equal(fork.taint.find((t) => t.kind === 'snapshot').phase, 'exploit');
  assert.equal(fork.journal.find((j) => j.kind === 'snapshot').phase, 'exploit');

  fork.phase('exploit');
  stopGate = new Promise((r) => { releaseStop = r; });
  const reverting = fork.revert(snap);
  await tick(50);
  fork.phase('setup'); releaseStop();
  await reverting;
  assert.equal(fork.taint.find((t) => t.kind === 'revert').phase, 'exploit');
  assert.equal(fork.journal.find((j) => j.kind === 'revert').phase, 'exploit');
});

// --- phase binding: publish/upgrade ----------------------------------------

test('publishPackage: phase bound at entry (flip during gas select / execute)', async () => {
  let releaseOwned;
  const { fork } = mockFork({ onOwned: () => new Promise((res) => {
    releaseOwned = () => res({ objects: whaleSui[WHALE], hasNextPage: false, cursor: null });
  }) });
  fork.phase('exploit');
  const pending = publishPackage(fork, fork.as(WHALE), '/tmp/pkg', { built: BUILT, recordPath: null });
  await tick(20);
  fork.phase('setup'); releaseOwned();
  await pending;
  assert.deepEqual(fork.taint.filter((t) => t.kind === 'execute').map((t) => t.phase), ['exploit']);
  assert.deepEqual(fork.journal.filter((j) => j.kind === 'move-publish').map((j) => j.phase), ['exploit', 'exploit']);
  assert.deepEqual(fork.journal.filter((j) => j.kind === 'execute').map((j) => j.phase), ['exploit']);
  assert.equal(computeStamp(fork.taint, { ...freshPin, journal: fork.journal }).color, 'RED');
});

test('upgradePackage: phase bound at entry (flip during gas select)', async () => {
  let releaseOwned;
  const { fork } = mockFork({ onOwned: () => new Promise((res) => {
    releaseOwned = () => res({ objects: whaleSui[WHALE], hasNextPage: false, cursor: null });
  }) });
  fork.phase('exploit');
  const handle = handleFromPublish({ packageId: id(0x777), upgradeCapId: id(0x888) });
  const pending = upgradePackage(fork, fork.as(WHALE), '/tmp/pkg', handle,
    { built: BUILT, recordPath: null, preflight: false });
  await tick(20);
  fork.phase('setup'); releaseOwned();
  await pending;
  assert.deepEqual(fork.taint.filter((t) => t.kind === 'execute').map((t) => t.phase), ['exploit']);
  assert.deepEqual(fork.journal.filter((j) => j.kind === 'move-upgrade').map((j) => j.phase), ['exploit', 'exploit']);
});

test('dealCoin merge journal: phase bound at dealCoin submission', async () => {
  const many = [coinObject(id(0x9001), 5_000_000_000n),
    coinObject(id(0x9002), 600_000n, USDC), coinObject(id(0x9003), 600_000n, USDC)];
  let releaseOwned; let first = true;
  const { fork } = mockFork({ forkOpts: { whale: WHALE }, onOwned: () => {
    if (first) {
      first = false;
      return new Promise((res) => { releaseOwned = () => res({ objects: many, hasNextPage: false, cursor: null }); });
    }
    return Promise.resolve({ objects: many, hasNextPage: false, cursor: null });
  } });
  fork.phase('exploit');
  const pending = fork.dealCoin(RECIP, USDC, 1_000_000n);
  await tick(20);
  fork.phase('setup'); releaseOwned();
  await pending;
  assert.equal(fork.journal.find((j) => j.kind === 'deal-merge').phase, 'exploit');
  assert.equal(fork.taint.find((t) => t.kind === 'deal').phase, 'exploit');
});

// --- ambiguous submission failures taint fail-closed ------------------------

test('impersonated execute submission error: tainted, stamp RED', async () => {
  const { fork } = mockFork({ coins: whaleSui,
    onExecute: async () => { throw new Error('connection reset after submit'); } });
  const actor = fork.as(WHALE); // setup impersonate
  fork.phase('exploit');
  await assert.rejects(actor.transferSui(RECIP, 1000n), /connection reset/);
  const entry = fork.taint.find((t) => t.kind === 'execute');
  assert.ok(entry, 'possibly-executed impersonated tx is tainted');
  assert.equal(entry.phase, 'exploit');
  assert.match(entry.detail, /may have executed/);
  assert.equal(computeStamp(fork.taint, { ...freshPin, journal: fork.journal }).color, 'RED');
});

test('deal submission error: deal taint recorded before rethrow', async () => {
  const { fork } = mockFork({ coins: whaleSui, forkOpts: { whale: WHALE },
    onExecute: async () => { throw new Error('connection reset after submit'); } });
  fork.phase('exploit');
  await assert.rejects(fork.deal(RECIP, 1000n), /connection reset/);
  assert.deepEqual(fork.taint.map((t) => `${t.kind}:${t.phase}:${t.strategy}`),
    ['deal:exploit:whale-transfer']);
  assert.match(fork.taint[0].detail, /digest=unknown.*may have executed/);
});

test('dealCoin ambiguous whale failure: tainted, NO mint fallback (no double-fund)', async () => {
  const coins = { [WHALE]: [coinObject(id(0x9001), 5_000_000_000n), coinObject(id(0x9002), 5_000_000n, USDC)] };
  const { fork, calls } = mockFork({ coins, forkOpts: { whale: WHALE, treasuryCapId: id(0xca9) },
    onExecute: async () => { throw new Error('connection reset after submit'); } });
  fork.phase('exploit');
  await assert.rejects(fork.dealCoin(RECIP, USDC, 1_000_000n), /no fallback strategy/);
  assert.equal(calls.execute, 1, 'exactly one execution');
  assert.deepEqual(fork.taint.map((t) => `${t.kind}:${t.phase}:${t.strategy}`),
    ['deal:exploit:whale-transfer']);
});

test('dealCoin definite abort still falls back to mint (transfer rolled back)', async () => {
  const coins = { [WHALE]: [coinObject(id(0x9001), 5_000_000_000n), coinObject(id(0x9002), 5_000_000n, USDC)] };
  const { fork, calls } = mockFork({ coins, forkOpts: { whale: WHALE, treasuryCapId: id(0xca9) },
    onExecute: async (req, n) => ({ response: { transaction: n === 1
      ? { digest: DIGEST, effects: { status: { success: false, error: { description: 'abort code 1' } } } }
      : { digest: DIGEST, effects: { status: { success: true } } } } }) });
  const res = await fork.dealCoin(RECIP, USDC, 1_000_000n);
  assert.equal(res.strategy, 'treasurycap-mint');
  assert.equal(calls.execute, 2);
  assert.deepEqual(fork.taint.map((t) => t.strategy), ['treasurycap-mint']);
});

test('warp/advance ambiguous failure taints; definite pre-exec refusal does not', async () => {
  const { fork } = mockFork({});
  fork.engine = {
    warp: async () => { throw new Error('cli timeout after advance'); },
    advanceCheckpoint: async () => { throw new Error('cli timeout'); },
  };
  fork.phase('exploit');
  await assert.rejects(fork.warp(60), /cli timeout/);
  await assert.rejects(fork.advanceCheckpoint(), /cli timeout/);
  assert.deepEqual(fork.taint.map((t) => `${t.kind}:${t.phase}`), ['warp:exploit', 'advance:exploit']);
  assert.match(fork.taint[0].detail, /may have advanced/);

  const { fork: fork2 } = mockFork({});
  fork2.engine = null;
  const savedEngine = process.env.SUIFORGE_ENGINE;
  delete process.env.SUIFORGE_ENGINE;
  try {
    await assert.rejects(fork2.warp(60), /need the sui-fork binary/);
  } finally {
    if (savedEngine !== undefined) process.env.SUIFORGE_ENGINE = savedEngine;
  }
  assert.deepEqual(fork2.taint, [], 'missing binary ran nothing: no taint');
});

// --- killed hypotheses, pinned as guards ------------------------------------

test('ephemeral + impersonation dedupe: bound/deduped as designed', async () => {
  let releaseExec;
  const { fork } = mockFork({ coins: whaleSui, forkOpts: { whale: WHALE },
    onExecute: () => new Promise((res) => {
      releaseExec = () => res({ response: { transaction: { digest: DIGEST, effects: { status: { success: true } } } } });
    }) });
  fork.phase('exploit');
  const pending = fork.ephemeral(1000n);
  await tick(30);
  fork.phase('setup'); releaseExec();
  const attacker = await pending;
  assert.equal(attacker.impersonated, false);
  assert.deepEqual(fork.taint.map((t) => `${t.kind}:${t.phase}`), ['deal:exploit']);
  assert.equal(fork.journal.find((j) => j.kind === 'ephemeral').phase, 'exploit');

  const { fork: fork2 } = mockFork({ coins: whaleSui });
  fork2.as(WHALE); fork2.as(WHALE);
  fork2.phase('exploit'); fork2.as(WHALE); fork2.as(WHALE);
  fork2.phase('setup'); fork2.as(WHALE);
  fork2.phase('exploit'); fork2.as(WHALE);
  assert.deepEqual(fork2.taint.map((t) => `${t.kind}:${t.phase}`),
    ['impersonate:setup', 'impersonate:exploit']);
});
