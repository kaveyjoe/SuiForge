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

function mockFork(forkOpts = {}) {
  const calls = { execute: [] };
  const client = {
    core: {
      async getOwnedObjects({ address }) {
        return {
          // Owner is the queried address, as a real client returns
          // (selectCoinObjects refuses foreign-owned coins).
          objects: [coinObject(id(0x9001), 1_000_000_000n, address)],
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
  const fork = new Fork({ rpcUrl: 'http://127.0.0.1:19000', client, ...forkOpts });
  return { fork, calls };
}

/** Directly-constructed actor: since Wave 7 Track 5 the constructor flag
 * is not trusted (only ephemeral() is non-impersonated), so this actor IS
 * impersonated; fidelity taint is still journalled before the execute
 * entry. The clean-execute test uses a real ephemeral actor instead. */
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

test('gap11: clean exploit execute adds no fidelity taint', async () => {
  // Real own-funds actor via ephemeral() (setup deal taint = YELLOW);
  // a clean exploit execute must add no fidelity (or any) taint.
  const { fork } = mockFork({ whale: ACTOR });
  fork.phase('setup');
  const attacker = await fork.ephemeral(10_000_000n);
  assert.equal(attacker.impersonated, false);
  fork.phase('exploit');
  const tx = new Transaction();
  const [coin] = tx.splitCoins(tx.gas, [1_000_000]);
  tx.transferObjects([coin], RECIP);
  const before = fork.taint.length;
  await attacker.execute(tx);
  assert.equal(fork.taint.length, before, 'clean own-funds execute adds no taint');
  assert.ok(!fork.taint.some((t) => ['randomness', 'validator-read', 'epoch'].includes(t.kind)));
  const stamp = computeStamp(fork.taint, freshPin);
  assert.equal(stamp.color, 'YELLOW', 'setup deal only — not RED, no fidelity taint');
});

test('gap11: exploit 0x5 stamps YELLOW, epoch RED; manual kinds accepted', async () => {
  // Own-funds ephemeral actor (setup deal) so impersonation taint
  // cannot mask the validator-read grading under test.
  const { fork } = mockFork({ whale: ACTOR });
  fork.phase('setup');
  const attacker = await fork.ephemeral(10_000_000n);
  fork.phase('exploit');
  const tx = new Transaction();
  tx.moveCall({ target: '0xabc::pool::stake', arguments: [sharedRef(tx, '0x5')] });
  await attacker.execute(tx);
  assert.ok(fork.taint.some((t) => t.kind === 'validator-read'), 'validator-read taint present');
  const stamp = computeStamp(fork.taint, freshPin);
  assert.equal(stamp.color, 'YELLOW', 'canonical 0x5 argument is not manufactured consent');
  assert.match(stamp.reasons.join(' '), /canonical protocols pass 0x5 permissionlessly/);

  const { fork: fork2 } = mockFork();
  fork2.phase('exploit');
  const tx2 = new Transaction();
  tx2.moveCall({ target: '0x2::tx_context::epoch', arguments: [] });
  await ownActor(fork2).execute(tx2);
  assert.ok(fork2.taint.some((t) => t.kind === 'epoch'), 'epoch taint present');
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
  // validator-read marker alone: YELLOW stamp, NO watermark.
  const valRec = {
    ...base,
    taint: [{ kind: 'execute', phase: 'exploit', detail: 'validator-read: read 0x5', at: new Date(NOW).toISOString() }],
  };
  assert.equal(privilegedExploitSteps(valRec).length, 0);
  assert.doesNotMatch(generateReport(valRec), /WATERMARK/);
  assert.equal(computeStamp(valRec.taint, freshPin).color, 'YELLOW');
  const valKindRec = {
    ...base,
    taint: [{ kind: 'validator-read', phase: 'exploit', detail: 'validator-read: 0x5', at: new Date(NOW).toISOString() }],
  };
  assert.equal(hasPrivilegedExploitSteps(valKindRec), false);
  assert.doesNotMatch(generateReport(valKindRec), /WATERMARK/);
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
