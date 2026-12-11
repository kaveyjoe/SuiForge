// Wave 9 cluster 4: concurrent-cheatcode operation lock.
// Offline mocks with gated (delayed) RPC: a holder operation blocks
// inside executeTransaction while further operations are submitted,
// proving FIFO serialization, submission-phase binding for queued
// ops, internal reentrancy (deal/ephemeral/dealCoin/publish/upgrade
// -> execute/deal), fail-fast nested user callbacks, and lock
// release on throw/abort/RPC error.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Transaction } from '@mysten/sui/transactions';
import { Fork, SUI_COIN_TYPE, normalizeAddress } from '../dist/sdk/index.js';
import { publishPackage } from '../dist/move/index.js';
import { handleFromPublish, upgradePackage } from '../dist/move/upgrade.js';
import { computeStamp } from '../dist/stamp/index.js';

const WHALE = '0x' + 'aa'.repeat(32);
const RECIP = '0x' + 'cc'.repeat(32);
const DIGEST = 'BbvPhyEDGsJaKDdbiHStukGoMWvNnB5kfRumDTCKvQ6K';
const PKG = '0x' + '11'.repeat(32);
const PKG2 = '0x' + '22'.repeat(32);
const CAP = '0x' + 'bb'.repeat(32);
const TOKEN_TYPE = '0x' + 'dd'.repeat(32) + '::token::TOKEN';
const id = (n) => '0x' + n.toString(16).padStart(64, '0');
const freshPin = () => ({ pinnedAt: Date.now(), now: Date.now() });

function deferred() {
  let resolve;
  let reject;
  const promise = new Promise((res, rej) => { resolve = res; reject = rej; });
  return { promise, resolve, reject };
}
const tick = () => new Promise((r) => setImmediate(r));
async function flush(n = 5) { for (let i = 0; i < n; i++) await tick(); }
function withTimeout(p, label) {
  let timer;
  return Promise.race([
    p,
    new Promise((_, rej) => {
      timer = setTimeout(() => rej(new Error(`timeout (deadlock?): ${label}`)), 5000);
    }),
  ]).finally(() => clearTimeout(timer));
}

function coinObject(objectId, balance, owner, coinType = SUI_COIN_TYPE) {
  const content = Buffer.alloc(40);
  content.writeBigUInt64LE(BigInt(balance), 32);
  return {
    id: objectId,
    version: '7',
    digest: DIGEST,
    type: `0x0000000000000000000000000000000000000000000000000000000000000002::coin::Coin<${coinType}>`,
    owner: { AddressOwner: owner },
    content: Promise.resolve(new Uint8Array(content)),
  };
}

const BUILT = {
  modules: ['oRzrCw=='],
  dependencies: [
    '0x0000000000000000000000000000000000000000000000000000000000000001',
    '0x0000000000000000000000000000000000000000000000000000000000000002',
  ],
  digest: Array.from({ length: 32 }, (_, i) => i),
  digestHex: `0x${Buffer.from(Array.from({ length: 32 }, (_, i) => i)).toString('hex')}`,
  dir: '/tmp/counter',
};

/**
 * Mock fork. `gate` (deferred) blocks the NEXT executeTransaction
 * once armed via armGate(). Events record start/end ordering.
 */
function mockFork({ engine = null, events = [] } = {}) {
  const calls = { execute: 0, owned: [] };
  let gate = null;
  let execMode = 'ok'; // ok | rpc-error | abort
  const client = {
    core: {
      async getOwnedObjects({ address }) {
        const addr = normalizeAddress(address);
        calls.owned.push(addr);
        events.push(`owned:${addr === WHALE ? 'whale' : 'other'}`);
        const objects = addr === WHALE
          ? [
              coinObject(id(0x9001), 5_000_000_000n, WHALE),
              coinObject(id(0x9003), 5_000_000n, WHALE, TOKEN_TYPE),
            ]
          : [coinObject(id(0x9002), 5_000_000_000n, addr)];
        return { objects, hasNextPage: false, cursor: null };
      },
      async getAllBalances() {
        return { balances: [], hasNextPage: false, cursor: null };
      },
      async getObjects({ objectIds }) {
        return {
          objects: objectIds.map((objectId) => ({
            id: objectId,
            version: '1',
            digest: DIGEST,
            type: '0x2::package::UpgradeCap',
            owner: { AddressOwner: WHALE },
          })),
        };
      },
    },
    transactionExecutionService: {
      async executeTransaction(request) {
        calls.execute++;
        const n = calls.execute;
        events.push(`exec${n}:start`);
        const mode = execMode; // captured at submission, gate may delay
        if (gate) {
          const g = gate;
          gate = null;
          await g.promise;
        }
        events.push(`exec${n}:end`);
        if (mode === 'rpc-error') throw new Error('mock RPC reset');
        const data = Transaction.from(request.transaction.bcs.value).getData();
        const kinds = data.commands.map((c) => c.$kind);
        let changedObjects = [];
        if (kinds.includes('Publish')) {
          changedObjects = [
            { objectId: PKG, inputState: 1, outputState: 3, idOperation: 2, outputOwner: { kind: 4 } },
            {
              objectId: CAP, inputState: 1, outputState: 2, idOperation: 2,
              outputOwner: { kind: 1, address: data.sender },
              objectType: '0x2::package::UpgradeCap',
            },
          ];
        } else if (kinds.includes('Upgrade')) {
          changedObjects = [
            { objectId: CAP, inputState: 2, outputState: 2, idOperation: 1 },
            { objectId: PKG2, inputState: 1, outputState: 3, idOperation: 2, outputOwner: { kind: 4 } },
          ];
        }
        return {
          response: {
            transaction: {
              digest: `Digest${n}111111111111111111111111111111111`,
              effects: mode === 'abort'
                ? {
                    status: {
                      success: false,
                      error: {
                        description: 'MoveAbort',
                        errorDetails: { oneofKind: 'abort', abort: { abortCode: 7n } },
                      },
                    },
                    changedObjects,
                  }
                : { status: { success: true }, changedObjects },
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
    ...(engine ? { engine } : {}),
  });
  return {
    fork,
    events,
    calls,
    armGate() { gate = deferred(); return gate; },
    setExecMode(m) { execMode = m; },
  };
}

function mockEngine(events, dataDir) {
  return {
    config: { dataDir },
    resolvedBinary: null,
    async warp(seconds) {
      events.push(`warp:${seconds}`);
      return { digest: 'WarpDigest', status: { timestampMs: 1000, checkpoint: 42 } };
    },
    async advanceCheckpoint() {
      events.push('advance');
      return { checkpoint: 43, timestampMs: 1000 };
    },
    async stop() { events.push('engine:stop'); },
    async start() { events.push('engine:start'); },
    async status() { return { checkpoint: 42, forkedAtCheckpoint: 42, epoch: 1, timestampMs: 1000 }; },
  };
}

function transferTx(amount = 1_000_000) {
  const tx = new Transaction();
  const [coin] = tx.splitCoins(tx.gas, [amount]);
  tx.transferObjects([coin], RECIP);
  return tx;
}

// --- execute + warp: serialization, FIFO, submission phase, stamp ---

test('op-lock: warp queued behind pending execute runs after it, in submission phase', async () => {
  const shared = [];
  const engine = mockEngine(shared, '/tmp/unused-data');
  const { fork, events, armGate } = mockFork({ engine, events: shared });
  const attacker = await fork.ephemeral(10_000_000n);
  events.length = 0;

  fork.phase('exploit');
  const gate = armGate();
  const execP = attacker.execute(transferTx());
  await flush();
  assert.deepEqual(events.filter((e) => e.startsWith('exec')), ['exec2:start']);

  // Flip to setup and queue a warp while the exploit execute is pending.
  fork.phase('setup');
  const warpP = fork.warp(60);
  await flush();
  assert.ok(!events.includes('warp:60'), 'warp must not run while execute is pending');

  gate.resolve();
  await withTimeout(Promise.all([execP, warpP]), 'execute+warp');

  const execEnd = events.indexOf('exec2:end');
  const warpAt = events.indexOf('warp:60');
  assert.ok(execEnd !== -1 && warpAt > execEnd, `order: ${events.join(',')}`);

  const execJournal = fork.journal.find((j) => j.kind === 'execute' && j.phase === 'exploit');
  const warpJournal = fork.journal.find((j) => j.kind === 'warp');
  assert.ok(execJournal, 'exploit execute journalled as exploit (not downgraded)');
  assert.equal(warpJournal.phase, 'setup');
  assert.ok(warpJournal.seq > execJournal.seq, 'journal seq = submission/execution order');
  const warpTaint = fork.taint.find((t) => t.kind === 'warp');
  assert.equal(warpTaint.phase, 'setup');

  // Stamp integrity: setup warp after the exploit sequence is YELLOW;
  // a further exploit execute makes it interleaved between exploit
  // steps, which the phase-flip guard grades RED.
  assert.equal(computeStamp(fork.taint, { ...freshPin(), journal: fork.journal }).color, 'YELLOW');
  fork.phase('exploit');
  await attacker.execute(transferTx());
  assert.equal(computeStamp(fork.taint, { ...freshPin(), journal: fork.journal }).color, 'RED');
});

// --- queued phase binding both directions ---

test('op-lock: queued exploit deal not downgraded, queued setup warp not upgraded', async () => {
  const engine = mockEngine([], '/tmp/unused-data');
  const { fork, events, armGate } = mockFork({ engine });
  const attacker = await fork.ephemeral(10_000_000n);

  const gate = armGate();
  const holder = attacker.execute(transferTx()); // setup holder
  await flush();

  fork.phase('exploit');
  const dealP = fork.deal(RECIP, 1_000_000n); // submitted exploit, queued
  fork.phase('setup');
  const warpP = fork.warp(30); // submitted setup, queued
  fork.phase('exploit'); // flip again before either acquires the lock
  await flush();
  assert.ok(!events.includes('warp:30'));

  gate.resolve();
  await withTimeout(Promise.all([holder, dealP, warpP]), 'queued phase binding');

  const dealTaint = fork.taint.filter((t) => t.kind === 'deal').at(-1);
  assert.equal(dealTaint.phase, 'exploit', 'queued exploit deal stays exploit');
  const warpTaint = fork.taint.find((t) => t.kind === 'warp');
  assert.equal(warpTaint.phase, 'setup', 'queued setup warp stays setup');
  // FIFO: deal executed before warp.
  assert.ok(dealTaint.seq < warpTaint.seq);
  assert.equal(computeStamp(fork.taint, { ...freshPin(), journal: fork.journal }).color, 'RED');
});

// --- snapshot / revert during pending execute ---

test('op-lock: snapshot and revert wait for pending execute before stopping engine', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'suiforge-oplock-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const dataDir = join(dir, 'data');
  const { mkdirSync } = await import('node:fs');
  mkdirSync(dataDir);
  writeFileSync(join(dataDir, 'state.txt'), 'v1');

  const engineEvents = [];
  const engine = mockEngine(engineEvents, dataDir);
  const { fork, events, armGate } = mockFork({ engine });
  const attacker = await fork.ephemeral(10_000_000n);
  events.length = 0;
  engineEvents.length = 0;

  fork.phase('exploit');
  const gate = armGate();
  const execP = attacker.execute(transferTx());
  await flush();
  const snapP = fork.snapshot(); // submitted exploit, queued
  fork.phase('setup');
  await flush();
  assert.ok(!engineEvents.includes('engine:stop'),
    'snapshot must not stop the engine under a pending execute');

  gate.resolve();
  const snapId = await withTimeout(snapP, 'snapshot after execute');
  await execP;
  assert.ok(events.indexOf('exec2:end') !== -1);
  assert.deepEqual(engineEvents, ['engine:stop', 'engine:start']);
  assert.equal(readFileSync(join(`${dataDir}.snapshots`, snapId, 'state.txt'), 'utf8'), 'v1');
  const snapTaint = fork.taint.find((x) => x.kind === 'snapshot');
  assert.equal(snapTaint.phase, 'exploit', 'snapshot phase bound at submission');

  // Revert likewise queues behind a pending execute.
  writeFileSync(join(dataDir, 'state.txt'), 'v2');
  events.length = 0;
  engineEvents.length = 0;
  const gate2 = armGate();
  const exec2P = attacker.execute(transferTx());
  await flush();
  const revertP = fork.revert(snapId);
  await flush();
  assert.ok(!engineEvents.includes('engine:stop'), 'revert waits for pending execute');
  gate2.resolve();
  await withTimeout(Promise.all([exec2P, revertP]), 'revert after execute');
  assert.equal(readFileSync(join(dataDir, 'state.txt'), 'utf8'), 'v1');
});

// --- deal concurrent with execute / deal vs deal enumeration ---

test('op-lock: deal enumeration+execute atomic vs concurrent execute and deal', async () => {
  const { fork, events, calls, armGate } = mockFork();
  const attacker = await fork.ephemeral(10_000_000n);
  events.length = 0;
  calls.owned.length = 0;

  const gate = armGate();
  const holder = attacker.execute(transferTx());
  await flush();
  const dealP = fork.deal(RECIP, 1_000_000n);
  await flush();
  assert.ok(!events.includes('owned:whale'),
    'queued deal must not enumerate whale coins before acquiring the lock');
  gate.resolve();
  await withTimeout(Promise.all([holder, dealP]), 'deal behind execute');
  assert.ok(events.indexOf('owned:whale') > events.indexOf('exec2:end'));

  // Two concurrent deals: the second enumeration waits for the first
  // deal's execute to finish (same coin objects cannot be double-spent).
  events.length = 0;
  calls.owned.length = 0;
  const gate2 = armGate();
  const d1 = fork.deal(RECIP, 1_000_000n);
  await flush();
  const d2 = fork.deal(RECIP, 2_000_000n);
  await flush();
  assert.equal(calls.owned.filter((a) => a === WHALE).length, 1,
    'second deal enumeration queued behind first deal');
  gate2.resolve();
  await withTimeout(Promise.all([d1, d2]), 'deal vs deal');
  assert.equal(calls.owned.filter((a) => a === WHALE).length, 2);
});

// --- internal reentrancy compositions ---

test('op-lock: ephemeral/dealCoin compositions reenter without deadlock, phase propagated', async () => {
  const { fork, armGate } = mockFork();
  const attacker = await fork.ephemeral(10_000_000n);

  // Queue ephemeral + dealCoin(SUI) + dealCoin(token) behind a holder,
  // all submitted in exploit; flip to setup while queued. Their inner
  // deal/execute legs must inherit the bound exploit phase.
  const gate = armGate();
  const holder = attacker.execute(transferTx());
  await flush();
  fork.phase('exploit');
  const ephP = fork.ephemeral(5_000_000n);
  const suiP = fork.dealCoin(RECIP, SUI_COIN_TYPE, 1_000_000n);
  const tokP = fork.dealCoin(RECIP, TOKEN_TYPE, 1000n);
  fork.phase('setup');
  gate.resolve();

  const [, fresh, suiRes, tokRes] = await withTimeout(
    Promise.all([holder, ephP, suiP, tokP]), 'reentrant compositions');
  assert.equal(fresh.impersonated, false);
  assert.equal(suiRes.strategy, 'whale-transfer');
  assert.equal(tokRes.strategy, 'whale-transfer');
  const dealTaints = fork.taint.filter((x) => x.kind === 'deal').slice(-3);
  assert.equal(dealTaints.length, 3);
  assert.ok(dealTaints.every((x) => x.phase === 'exploit'),
    `inner legs keep bound phase: ${JSON.stringify(dealTaints)}`);
});

// --- publish / upgrade serialization + reentrancy ---

test('op-lock: publish and upgrade serialize behind pending execute, execute reenters', async () => {
  const { fork, events, armGate } = mockFork();
  const attacker = await fork.ephemeral(10_000_000n);
  events.length = 0;

  fork.phase('exploit');
  const gate = armGate();
  const holder = attacker.execute(transferTx());
  await flush();
  const pubP = publishPackage(fork, attacker, '/tmp/counter', {
    built: BUILT, recordPath: null,
  });
  fork.phase('setup'); // flip while publish queued
  await flush();
  assert.equal(events.filter((e) => e.endsWith(':start')).length, 1,
    'publish execute must wait behind holder');

  gate.resolve();
  const pub = await withTimeout(pubP, 'publish behind execute');
  await holder;
  assert.equal(pub.packageId, PKG);
  assert.equal(pub.upgradeCapId, CAP);
  const pubJournal = fork.journal.filter((j) => j.kind === 'move-publish');
  assert.ok(pubJournal.length >= 2 && pubJournal.every((j) => j.phase === 'exploit'),
    'publish journal bound to submission phase');

  // Upgrade queued behind another gated execute.
  const handle = handleFromPublish(pub);
  const gate2 = armGate();
  const holder2 = attacker.execute(transferTx());
  await flush();
  const startsBefore = events.filter((e) => e.endsWith(':start')).length;
  const upP = upgradePackage(fork, attacker, '/tmp/counter', handle, {
    built: BUILT, recordPath: null, preflight: false,
  });
  await flush();
  assert.equal(events.filter((e) => e.endsWith(':start')).length, startsBefore,
    'upgrade execute must wait behind holder');
  gate2.resolve();
  const up = await withTimeout(upP, 'upgrade behind execute');
  await holder2;
  assert.equal(up.packageId, PKG2);
  assert.equal(handle.latestId, PKG2);
});

// --- FIFO across op kinds + advanceCheckpoint ---

test('op-lock: FIFO order across warp/advance/deal/execute behind a holder', async () => {
  const engineEvents = [];
  const engine = mockEngine(engineEvents, '/tmp/unused-data');
  const { fork, events, armGate } = mockFork({ engine });
  const attacker = await fork.ephemeral(10_000_000n);
  events.length = 0;
  engineEvents.length = 0;

  const gate = armGate();
  const holder = attacker.execute(transferTx());
  await flush();
  const order = [];
  const tag = (p, name) => p.then(() => order.push(name));
  const pending = [
    tag(fork.warp(10), 'warp'),
    tag(fork.advanceCheckpoint(), 'advance'),
    tag(fork.deal(RECIP, 1_000_000n), 'deal'),
    tag(attacker.execute(transferTx()), 'execute'),
  ];
  gate.resolve();
  await withTimeout(Promise.all([holder, ...pending]), 'FIFO');
  assert.deepEqual(order, ['warp', 'advance', 'deal', 'execute']);
  assert.deepEqual(engineEvents, ['warp:10', 'advance']);
  // Awaiting queued ops does not leave a stale nested context.
  await withTimeout(fork.warp(11), 'warp after queued ops complete');
});

// --- lock release on throw / abort / RPC error ---

test('op-lock: lock released on RPC error, Move abort, and validation throw', async () => {
  const engine = mockEngine([], '/tmp/unused-data');
  const { fork, armGate, setExecMode } = mockFork({ engine });
  const attacker = await fork.ephemeral(10_000_000n);

  // RPC error in holder; queued warp still runs.
  setExecMode('rpc-error');
  const gate = armGate();
  const holder = attacker.execute(transferTx());
  await flush();
  const warpP = fork.warp(5);
  gate.resolve();
  await assert.rejects(holder, /mock RPC reset/);
  await withTimeout(warpP, 'warp after RPC error');
  assert.ok(fork.taint.some((x) => x.kind === 'warp'));

  // Move abort in holder; queued deal still runs.
  setExecMode('abort');
  const gate2 = armGate();
  const aborting = attacker.execute(transferTx());
  await flush();
  setExecMode('ok'); // applies when deal's execute reaches RPC (after abort)
  const dealP = fork.deal(RECIP, 1_000_000n);
  gate2.resolve();
  await assert.rejects(aborting, /abort/i);
  await withTimeout(dealP, 'deal after abort');

  // Validation throw (queued invalid warp) does not wedge the queue.
  const gate3 = armGate();
  const holder3 = attacker.execute(transferTx());
  await flush();
  const badWarp = fork.warp(-1);
  const goodWarp = fork.warp(7);
  gate3.resolve();
  await holder3;
  await assert.rejects(badWarp, /positive number/);
  await withTimeout(goodWarp, 'warp after validation throw');
});

// --- nested user callback fails fast; forged token cannot bypass ---

test('op-lock: nested op from build-plugin callback rejects; forged token/phase ignored', async () => {
  const engineEvents = [];
  const engine = mockEngine(engineEvents, '/tmp/unused-data');
  const { fork } = mockFork({ engine });
  const attacker = await fork.ephemeral(10_000_000n);
  fork.phase('exploit');

  const nested = [];
  const tx = transferTx();
  tx.addBuildPlugin(async (data, _opts, next) => {
    // User callback inside the locked execute: every nested op must
    // reject (not deadlock, not interleave), including with a forged
    // internal-token lookalike and a forged bound phase.
    nested.push(await fork.warp(60).then(() => 'warp:ran', (e) => `warp:${e.message}`));
    nested.push(await attacker.execute(transferTx(), { _phase: 'setup' }, Symbol('suiforge.internal'))
      .then(() => 'exec:ran', (e) => `exec:${e.message}`));
    nested.push(await fork.deal(RECIP, 1_000_000n, { _phase: 'setup' })
      .then(() => 'deal:ran', (e) => `deal:${e.message}`));
    return next();
  });
  await withTimeout(attacker.execute(tx), 'outer execute with nested attempts');
  assert.equal(nested.length, 3);
  for (const n of nested) assert.match(n, /nested fork operation/);
  assert.ok(!engineEvents.includes('warp:60'), 'nested warp never ran');
  assert.ok(!fork.taint.some((x) => x.kind === 'warp'), 'no warp taint from nested attempt');
  assert.equal(fork.taint.filter((x) => x.kind === 'deal').length, 1,
    'only the setup ephemeral funding deal; nested deal never ran');
  // Outer execute journalled in exploit; lock free afterwards.
  assert.ok(fork.journal.some((j) => j.kind === 'execute' && j.phase === 'exploit'));
  await withTimeout(fork.warp(1), 'warp after outer completes');
});

// --- stale async context + cross-fork independence ---

test('op-lock: callback created inside an op but firing after it is a fresh submission', async () => {
  const engine = mockEngine([], '/tmp/unused-data');
  const { fork } = mockFork({ engine });
  const attacker = await fork.ephemeral(10_000_000n);
  let lateWarp;
  const tx = transferTx();
  tx.addBuildPlugin(async (data, _opts, next) => {
    lateWarp = new Promise((resolve) => {
      setTimeout(() => resolve(fork.warp(3)), 10);
    });
    return next();
  });
  await attacker.execute(tx);
  await withTimeout(lateWarp, 'late warp from stale context');
  assert.ok(fork.taint.some((x) => x.kind === 'warp'));
});

test('op-lock: different forks do not block each other', async () => {
  const a = mockFork({ engine: mockEngine([], '/tmp/unused-a') });
  const b = mockFork({ engine: mockEngine([], '/tmp/unused-b') });
  const attackerA = await a.fork.ephemeral(10_000_000n);
  const gate = a.armGate();
  const holder = attackerA.execute(transferTx());
  await flush();
  await withTimeout(b.fork.warp(9), 'warp on other fork');
  assert.ok(b.fork.taint.some((x) => x.kind === 'warp'));
  gate.resolve();
  await holder;
});
