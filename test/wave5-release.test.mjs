// Wave 5 tests (gaps 11-13): stamp fidelity auto-taint, acceptance
// fake-pass/discovery exclusion, report watermark marker alignment.
// Offline mocks only.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Transaction } from '@mysten/sui/transactions';
import {
  Actor,
  Fork,
  SUI_COIN_TYPE,
  detectFidelitySignals,
  normalizeAddress,
} from '../dist/sdk/index.js';
import { computeStamp, privilegedMarkerKinds } from '../dist/stamp/index.js';
import {
  generateReport,
  hasPrivilegedExploitSteps,
  privilegedExploitSteps,
} from '../dist/report/index.js';
import { discoverForkTests } from '../dist/runner/index.js';

const ACTOR = '0x' + 'a1'.repeat(32);
const RECIP = '0x' + 'c3'.repeat(32);
const DIGEST = 'BbvPhyEDGsJaKDdbiHStukGoMWvNnB5kfRumDTCKvQ6K';
const id = (n) => '0x' + n.toString(16).padStart(64, '0');
const NOW = Date.parse('2026-12-11T12:00:00.000Z');
const freshPin = { pinnedAt: NOW, now: NOW };

function coinObject(objectId, balance, owner = ACTOR) {
  const content = Buffer.alloc(40);
  content.writeBigUInt64LE(BigInt(balance), 32);
  return {
    id: objectId,
    version: '7',
    digest: DIGEST,
    type:
      '0x0000000000000000000000000000000000000000000000000000000000000002::coin::Coin<' +
      SUI_COIN_TYPE +
      '>',
    owner: { $kind: 'AddressOwner', AddressOwner: owner },
    content: Promise.resolve(new Uint8Array(content)),
  };
}

function mockFork() {
  const calls = { execute: [] };
  const client = {
    core: {
      async getOwnedObjects() {
        return {
          objects: [coinObject(id(0x9001), 1_000_000_000n)],
          hasNextPage: false,
          cursor: null,
        };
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
            type: '0x2::random::Random',
            owner: { $kind: 'Shared', Shared: { initialSharedVersion: '1' } },
          })),
        };
      },
    },
    transactionExecutionService: {
      async executeTransaction(request) {
        calls.execute.push(request);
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
  const fork = new Fork({ rpcUrl: 'http://127.0.0.1:19000', client });
  return { fork, calls };
}

/** Non-impersonated actor (own funds): execute taint must come from fidelity only. */
function ownActor(fork) {
  return new Actor(fork, ACTOR, false);
}

function sharedRef(tx, objectId) {
  return tx.sharedObjectRef({ objectId, initialSharedVersion: '1', mutable: false });
}

// ------------------------------------------------------------- detector

test('gap11 detector: system objects, framework calls, and non-matches', () => {
  const kinds = (build) => {
    const tx = new Transaction();
    build(tx);
    return detectFidelitySignals(tx.getData()).map((s) => s.kind);
  };
  assert.deepEqual(
    kinds((tx) => tx.moveCall({ target: '0xabc::pool::draw', arguments: [tx.object('0x8')] })),
    ['randomness'],
  );
  assert.deepEqual(
    kinds((tx) => tx.moveCall({ target: '0xabc::pool::stake', arguments: [sharedRef(tx, '0x5')] })),
    ['validator-read'],
  );
  assert.deepEqual(
    kinds((tx) => tx.moveCall({ target: '0xabc::pool::auth', arguments: [sharedRef(tx, '0x7')] })),
    ['epoch'],
  );
  assert.deepEqual(
    kinds((tx) => tx.moveCall({ target: '0x2::random::new_generator', arguments: [] })),
    ['randomness'],
  );
  assert.deepEqual(
    kinds((tx) => tx.moveCall({ target: '0x3::sui_system::request_add_stake', arguments: [] })),
    ['validator-read'],
  );
  assert.deepEqual(
    kinds((tx) => tx.moveCall({ target: '0x2::tx_context::epoch', arguments: [] })),
    ['epoch'],
  );
  // Clock 0x6 is exact/warp-tainted separately; user `random` module and
  // pure-address 0x8 are not sound matches.
  assert.deepEqual(
    kinds((tx) => tx.moveCall({ target: '0xabc::clock::now', arguments: [sharedRef(tx, '0x6')] })),
    [],
  );
  assert.deepEqual(
    kinds((tx) => tx.moveCall({ target: '0xabc::random::draw', arguments: [] })),
    [],
  );
  assert.deepEqual(
    kinds((tx) =>
      tx.moveCall({
        target: '0xabc::pool::note',
        arguments: [tx.pure.address(normalizeAddress('0x8'))],
      }),
    ),
    [],
  );
  // Both kinds in one PTB: one signal each, evidence present.
  const tx = new Transaction();
  tx.moveCall({ target: '0xabc::pool::draw', arguments: [tx.object('0x8'), sharedRef(tx, '0x5')] });
  const signals = detectFidelitySignals(tx.getData());
  assert.deepEqual(signals.map((s) => s.kind).sort(), ['randomness', 'validator-read']);
  assert.ok(signals.every((s) => s.evidence.length > 0));
});

// ------------------------------------------------------------- execute taint

test('gap11: exploit execute touching 0x8 stamps RED and watermarks', async () => {
  const { fork } = mockFork();
  fork.phase('exploit');
  const tx = new Transaction();
  tx.moveCall({ target: '0xabc::pool::draw', arguments: [tx.object('0x8')] });
  await ownActor(fork).execute(tx);
  const entry = fork.taint.find((t) => t.kind === 'randomness');
  assert.ok(entry, 'randomness taint journalled');
  assert.equal(entry.phase, 'exploit');
  assert.match(entry.detail, /^randomness: execute touches/);
  assert.equal(computeStamp(fork.taint, freshPin).color, 'RED');

  const rec = {
    id: 'run-wave5',
    startedAt: new Date(NOW).toISOString(),
    pinTimestampMs: NOW,
    network: 'mainnet',
    checkpoint: 1,
    seedAddresses: [],
    seedObjects: [],
    journal: [],
    taint: fork.taint,
    tests: [{ name: 'draw', ok: true }],
    command: 'suiforge test tests',
  };
  assert.equal(hasPrivilegedExploitSteps(rec), true);
  assert.match(generateReport(rec), /WATERMARK — PRIVILEGED EXPLOIT STEPS/);
});

test('gap11: setup execute touching 0x8 stamps YELLOW, not RED/GREEN', async () => {
  const { fork } = mockFork();
  fork.phase('setup');
  const tx = new Transaction();
  tx.moveCall({ target: '0xabc::pool::draw', arguments: [sharedRef(tx, '0x8')] });
  await ownActor(fork).execute(tx);
  fork.phase('exploit');
  fork.logTaint('execute', 'permissionless drain call');
  assert.equal(fork.taint[0].kind, 'randomness');
  assert.equal(fork.taint[0].phase, 'setup');
  assert.equal(computeStamp(fork.taint, freshPin).color, 'YELLOW');
});

test('gap11: clean exploit execute adds no fidelity taint and stays GREEN', async () => {
  const { fork } = mockFork();
  fork.phase('exploit');
  const tx = new Transaction();
  const [coin] = tx.splitCoins(tx.gas, [1_000_000]);
  tx.transferObjects([coin], RECIP);
  await ownActor(fork).execute(tx);
  assert.deepEqual(fork.taint, [], 'clean own-funds execute is untainted');
  fork.logTaint('execute', 'permissionless transfer');
  const stamp = computeStamp(fork.taint, freshPin);
  assert.equal(stamp.color, 'GREEN');
  assert.match(stamp.summary, /no detected randomness\/system\/epoch/);
  assert.match(stamp.summary, /undetectable/);
});

test('gap11: exploit 0x5 and epoch reads stamp RED; manual kinds accepted', async () => {
  const { fork } = mockFork();
  fork.phase('exploit');
  const tx = new Transaction();
  tx.moveCall({ target: '0xabc::pool::stake', arguments: [sharedRef(tx, '0x5')] });
  await ownActor(fork).execute(tx);
  assert.equal(fork.taint.at(-1).kind, 'validator-read');
  assert.equal(computeStamp(fork.taint, freshPin).color, 'RED');

  const { fork: fork2 } = mockFork();
  fork2.phase('exploit');
  const tx2 = new Transaction();
  tx2.moveCall({ target: '0x2::tx_context::epoch', arguments: [] });
  await ownActor(fork2).execute(tx2);
  assert.equal(fork2.taint.at(-1).kind, 'epoch');
  assert.equal(computeStamp(fork2.taint, freshPin).color, 'RED');

  // Transitive reads the detector cannot see: first-class manual kinds.
  for (const kind of ['epoch', 'randomness', 'validator-read']) {
    fork2.logTaint(kind, `${kind}: transitive read inside called package`);
  }
  assert.deepEqual(
    fork2.taint.slice(-3).map((t) => t.kind),
    ['epoch', 'randomness', 'validator-read'],
  );
});

test('gap11: raw tx bytes touching 0x8 are auto-tainted too', async () => {
  const { fork } = mockFork();
  fork.phase('exploit');
  const tx = new Transaction();
  tx.setSender(ACTOR);
  tx.setGasPrice(100);
  tx.setGasBudget(50_000_000);
  tx.setGasPayment([{ objectId: id(0x9001), version: '7', digest: DIGEST }]);
  tx.moveCall({ target: '0xabc::pool::draw', arguments: [sharedRef(tx, '0x8')] });
  const bytes = await tx.build();
  await ownActor(fork).execute(bytes);
  assert.ok(fork.taint.some((t) => t.kind === 'randomness' && t.phase === 'exploit'));
  assert.equal(computeStamp(fork.taint, freshPin).color, 'RED');
});

// ------------------------------------------------------------- watermark

test('gap11: report watermark follows stamp markers on execute details', () => {
  const base = {
    id: 'run-wave5-wm',
    startedAt: new Date(NOW).toISOString(),
    pinTimestampMs: NOW,
    network: 'mainnet',
    checkpoint: 1,
    seedAddresses: [],
    seedObjects: [],
    journal: [],
    tests: [{ name: 'x', ok: true }],
    command: 'suiforge test tests',
  };
  for (const detail of [
    'randomness: read 0x8',
    'validator-read: read 0x5',
    'epoch: depended on ctx.epoch()',
    'impersonated execute as 0xabc',
  ]) {
    const rec = {
      ...base,
      taint: [{ kind: 'execute', phase: 'exploit', detail, at: new Date(NOW).toISOString() }],
    };
    assert.equal(privilegedExploitSteps(rec).length, 1, detail);
    assert.match(generateReport(rec), /WATERMARK/, detail);
    assert.equal(computeStamp(rec.taint, freshPin).color, 'RED', detail);
  }
  const clean = {
    ...base,
    taint: [
      {
        kind: 'execute',
        phase: 'exploit',
        detail: 'called the randomness module and read validator set via public RPC',
        at: new Date(NOW).toISOString(),
      },
    ],
  };
  assert.deepEqual(privilegedMarkerKinds(clean.taint[0].detail), []);
  assert.equal(hasPrivilegedExploitSteps(clean), false);
  assert.doesNotMatch(generateReport(clean), /WATERMARK/);
});

// ------------------------------------------------------------- acceptance

test('gap12: acceptance excluded from default discovery, explicit opt-in works', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'suiforge-wave5-'));
  await mkdir(join(dir, 'tests', 'acceptance'), { recursive: true });
  await writeFile(join(dir, 'tests', 'smoke.fork.js'), 'export default async () => {};\n');
  await writeFile(join(dir, 'tests', 'acceptance', 'example-a.fork.js'), 'export default async () => {};\n');
  await writeFile(join(dir, 'tests', 'acceptance', 'example-b.fork.js'), 'export default async () => {};\n');

  const def = await discoverForkTests(join(dir, 'tests'));
  assert.deepEqual(def.map((f) => f.split('/').at(-1)), ['smoke.fork.js']);
  const root = await discoverForkTests(dir);
  assert.deepEqual(root.map((f) => f.split('/').at(-1)), ['smoke.fork.js']);

  const explicit = await discoverForkTests(join(dir, 'tests', 'acceptance'));
  assert.equal(explicit.length, 2);
  const optedIn = await discoverForkTests(join(dir, 'tests'), { includeAcceptance: true });
  assert.equal(optedIn.length, 3);
  const single = await discoverForkTests(join(dir, 'tests', 'acceptance', 'example-a.fork.js'));
  assert.equal(single.length, 1);
});

test('gap12: acceptance scaffold throws SKIP without env, never plain-returns', async () => {
  const saved = process.env.SUIFORGE_E2E;
  delete process.env.SUIFORGE_E2E;
  try {
    const mod = await import('../tests/acceptance/example.fork.js');
    await assert.rejects(
      mod.default({}, { assert() {} }),
      /SKIP example: SUIFORGE_E2E != 1 — acceptance not run\. This is a skip, NOT a pass/,
    );
  } finally {
    if (saved !== undefined) process.env.SUIFORGE_E2E = saved;
  }
});
