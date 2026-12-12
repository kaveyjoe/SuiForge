// Wave 10 Engineer 6 (SFR-06/07): transitive Move dependency detection.
// VERIFY-FIRST repro vs 0.1.2 (mock): PTB calls only 0xabc::pool::swap;
// journal objectChanges showed 0x8 + 0x9 mutated and a 0xb event, yet
// computeStamp returned GREEN [] — evidence present, stamp never looked.
// Classification: CONFIRMED BUG for post-execution evidence; DESIGN
// LIMITATION for traceless ctx.epoch() reads (disclosed, not capped).
// Offline mocks only. Imports built dist/ (npm test builds first).
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { Transaction } from '@mysten/sui/transactions';

import {
  Fork,
  analyzePackageDependencies,
  detectFidelitySignals,
  detectPostExecutionSignals,
  opaqueCalledPackages,
  parsePackageLinkage,
} from '../dist/sdk/index.js';
import { TaintJournal, TAINT_KINDS, CHEATCODE_KINDS } from '../dist/sdk/taint.js';
import {
  computeStamp as computeStampRaw,
  formatStamp,
  privilegedMarkerKinds,
} from '../dist/stamp/index.js';
import { hasPrivilegedExploitSteps } from '../dist/report/index.js';

const NOW = Date.parse('2026-12-11T12:00:00.000Z');
const computeStamp = (taint, opts = {}) =>
  computeStampRaw(taint, {
    pinnedAt: NOW, now: NOW, forkedAtCheckpoint: 354846261, ...opts,
  });
const at = '2026-12-11T00:00:00.000Z';
const pad = (hex) => '0x' + hex.padStart(64, '0');
const journalExec = (phase, seq, extra = {}) => ({
  kind: 'execute', phase, digest: `Digest${seq}1111111111111111111111111111111`,
  impersonated: false, detail: 'sender=0xattacker status=success', at, seq,
  targets: ['0xabc::pool::swap'], objectInputs: [{ id: '0x1234' }],
  dependencyProvenance: {
    status: 'linkage-checked', calledPackages: [pad('abc')],
    dependencies: [pad('2')], sensitiveDependencies: [], unknownPackages: [],
  },
  ...extra,
});

// ------------------------------------------------ post-execution signals

test('post-exec: system objects in effects/objectChanges, clock excluded', () => {
  const signals = detectPostExecutionSignals({
    effects: {
      changedObjects: [
        { objectId: pad('8'), versionBefore: '1', versionAfter: '2' },
        { objectId: pad('403'), versionBefore: '3', versionAfter: '3' },
        { objectId: pad('6'), versionBefore: '1', versionAfter: '2' },
        { objectId: pad('1234'), versionBefore: '1', versionAfter: '2' },
      ],
    },
  });
  assert.deepEqual(signals.map((s) => s.kind).sort(), ['denylist-read', 'randomness']);
  assert.match(signals.find((s) => s.kind === 'randomness').evidence[0], /0x8 \(Random\) mutated/);
  assert.match(signals.find((s) => s.kind === 'denylist-read').evidence[0], /touched/);

  // JSON-RPC mutated bucket + bare objectChanges shapes.
  assert.deepEqual(
    detectPostExecutionSignals({ effects: { mutated: [{ reference: { objectId: '0x9' } }] } })
      .map((s) => s.kind),
    ['bridge-read'],
  );
  assert.deepEqual(
    detectPostExecutionSignals({ objectChanges: [{ id: '0x5', change: 'mutated' }] })
      .map((s) => s.kind),
    ['validator-read'],
  );
  assert.deepEqual(detectPostExecutionSignals({}), []);
  assert.deepEqual(detectPostExecutionSignals(null), []);
});

test('post-exec: system-package events; lookalikes clean', () => {
  const kinds = (types) =>
    detectPostExecutionSignals({
      events: { events: types.map((eventType) => ({ eventType })) },
    }).map((s) => s.kind);
  assert.deepEqual(kinds(['0xb::bridge::TokenDeposited']), ['bridge-read']);
  assert.deepEqual(kinds(['0x3::validator::ValidatorEpochInfoEventV2']), ['validator-read']);
  assert.deepEqual(kinds([`${pad('2')}::random::RandomnessEvent`]), ['randomness']);
  assert.deepEqual(kinds(['0x2::deny_list::DenyListEvent']), ['denylist-read']);
  assert.deepEqual(kinds(['0x2::authenticator_state::JwkUpdated']), ['epoch']);
  // User package with lookalike modules / ordinary framework events: clean.
  assert.deepEqual(kinds(['0xabc::random::Win', '0xabc::bridge::Sent', '0x2::coin::CoinMinted']), []);
});

// ------------------------------------------------ linkage parsing / graph

test('parsePackageLinkage: gRPC, dependencies, JSON-RPC table, unknown vs empty', () => {
  assert.deepEqual(
    parsePackageLinkage({ package: { linkage: [
      { originalId: '0x2', upgradedId: '0x2' },
      { originalId: '0xdef', upgradedId: '0x999' },
    ] } }),
    [pad('2'), pad('def'), pad('999')],
  );
  assert.deepEqual(parsePackageLinkage({ linkage: [] }), []);
  assert.deepEqual(parsePackageLinkage({ dependencies: ['0x3'] }), [pad('3')]);
  assert.deepEqual(
    parsePackageLinkage({ content: { fields: { linkage_table: { fields: { contents: [
      { fields: { key: pad('b'), value: { fields: { upgraded_id: pad('b') } } } },
    ] } } } } }),
    [pad('b')],
  );
  assert.equal(parsePackageLinkage({ package: { modules: [] } }), null);
  assert.equal(parsePackageLinkage(null), null);
  assert.equal(parsePackageLinkage('nope'), null);
});

test('analyze: transitive graph to 0x3/0xb, cycle-safe, 0x2 not sensitive', async () => {
  const graph = {
    [pad('abc')]: [pad('2'), pad('def')],
    [pad('def')]: [pad('abc'), pad('3')], // cycle back to caller
  };
  const prov = await analyzePackageDependencies(
    ['0xabc::pool::swap', '0x2::coin::mint'],
    async (id) => graph[id] ?? null,
  );
  assert.equal(prov.status, 'linkage-checked');
  assert.deepEqual(prov.calledPackages, [pad('abc')]);
  assert.deepEqual(prov.sensitiveDependencies, [
    { calledPackage: pad('abc'), dependency: '0x3', kind: 'validator-read' },
  ]);

  const bridge = await analyzePackageDependencies(
    ['0xabc::pool::swap'], async () => [pad('b')],
  );
  assert.equal(bridge.sensitiveDependencies[0].kind, 'bridge-read');
});

test('analyze: unknown linkage, framework-only, fetch throw', async () => {
  const unknown = await analyzePackageDependencies(
    ['0xabc::pool::swap'], async () => null,
  );
  assert.equal(unknown.status, 'unknown');
  assert.deepEqual(unknown.unknownPackages, [pad('abc')]);
  assert.deepEqual(unknown.sensitiveDependencies, []);

  const thrown = await analyzePackageDependencies(
    ['0xabc::pool::swap'], async () => { throw new Error('rpc down'); },
  );
  assert.equal(thrown.status, 'unknown');

  const framework = await analyzePackageDependencies(
    ['0x2::coin::mint', '0xb::bridge::send_token'],
    async () => { throw new Error('must not fetch framework'); },
  );
  assert.equal(framework.status, 'framework-only');
  assert.deepEqual(opaqueCalledPackages(['0x1::option::none', '0xabc::p::f']), [pad('abc')]);
});

// ------------------------------------------------ stamp grading

const phaseEntry = { kind: 'phase', phase: 'exploit', detail: 'phase setup->exploit', phaseFrom: 'setup', phaseTo: 'exploit', at: new Date().toISOString(), seq: 0 };
test('stamp: journal objectChanges/events transitive evidence grades by phase', () => {
  // The exact verify-first repro: opaque target, 0x8+0x9 mutated, 0xb event.
  const repro = computeStamp([], {
    journal: [phaseEntry, journalExec('exploit', 1, {
      objectChanges: [
        { id: pad('8'), versionBefore: '1', versionAfter: '2', change: 'mutated' },
        { id: pad('9'), versionBefore: '1', versionAfter: '2', change: 'mutated' },
      ],
      events: [{ type: '0xb::bridge::TokenDeposited' }],
    })],
  });
  assert.equal(repro.color, 'RED');
  assert.match(repro.reasons.join('\n'), /randomness/);
  assert.match(repro.reasons.join('\n'), /bridge-read/);

  const yellow = computeStamp([], {
    journal: [phaseEntry, journalExec('exploit', 1, {
      objectChanges: [{ id: '0x403', change: 'mutated' }],
      events: [{ type: '0x3::staking_pool::StakingRequestEvent' }],
    })],
  });
  assert.equal(yellow.color, 'YELLOW');
  assert.match(yellow.reasons.join('\n'), /denylist-read/);
  assert.match(yellow.reasons.join('\n'), /validator-read/);

  const setup = computeStamp([], {
    journal: [
      journalExec('setup', 1, { objectChanges: [{ id: '0x8', change: 'mutated' }] }),
      { ...phaseEntry, seq: 2 },
      journalExec('exploit', 3),
    ],
  });
  assert.equal(setup.color, 'YELLOW');
  assert.match(setup.reasons.join('\n'), /setup-phase randomness/);

  // Clock change alone never downgrades.
  const clock = computeStamp([], {
    journal: [phaseEntry, journalExec('exploit', 1, {
      objectChanges: [{ id: '0x6', versionBefore: '1', versionAfter: '2' }],
    })],
  });
  assert.equal(clock.color, 'GREEN', JSON.stringify(clock.reasons));
});

test('stamp: sensitive linkage YELLOW cap; unknown linkage disclosed, GREEN kept', () => {
  const sensitive = computeStamp([], {
    journal: [phaseEntry, journalExec('exploit', 1, {
      dependencyProvenance: {
        status: 'linkage-checked', calledPackages: [pad('abc')],
        dependencies: [pad('b')],
        sensitiveDependencies: [
          { calledPackage: pad('abc'), dependency: '0xb', kind: 'bridge-read' },
        ],
        unknownPackages: [],
      },
    })],
  });
  assert.equal(sensitive.color, 'YELLOW');
  assert.match(sensitive.reasons.join('\n'), /dependency-unknown.*0x3\/0xb.*unproven/);

  const unknown = computeStamp([], {
    journal: [phaseEntry, journalExec('exploit', 1, {
      dependencyProvenance: {
        status: 'unknown', calledPackages: [pad('abc')], dependencies: [],
        sensitiveDependencies: [], unknownPackages: [pad('abc')],
      },
    })],
  });
  assert.equal(unknown.color, 'GREEN', JSON.stringify(unknown.reasons));
  assert.deepEqual(unknown.reasons, []);
  assert.match(unknown.disclosures.join('\n'), /dependency-provenance unknown for opaque package call/);
  assert.match(formatStamp(unknown), /🟢 GREEN[\s\S]*~ disclosure: dependency-provenance unknown/);

  // Legacy journal (no provenance recorded) over an opaque call: disclosed.
  const legacyEntry = journalExec('exploit', 1);
  delete legacyEntry.dependencyProvenance;
  const legacy = computeStamp([], { journal: [phaseEntry, legacyEntry] });
  assert.equal(legacy.color, 'GREEN');
  assert.match(legacy.disclosures.join('\n'), /dependency-provenance unknown/);

  // Linkage-checked, no sensitive deps: no disclosure, clean GREEN.
  const checked = computeStamp([], { journal: [phaseEntry, journalExec('exploit', 1)] });
  assert.equal(checked.color, 'GREEN');
  assert.equal(checked.disclosures, undefined);
});

test('taint: dependency-unknown recordable, YELLOW-grade, no watermark', () => {
  assert.ok(TAINT_KINDS.includes('dependency-unknown'));
  assert.ok(CHEATCODE_KINDS.includes('dependency-unknown'));
  assert.deepEqual(privilegedMarkerKinds('dependency-unknown: linkage 0xb'), ['dependency-unknown']);
  const j = new TaintJournal();
  j.setPhase('exploit');
  j.record('dependency-unknown', 'dependency-unknown: linkage reaches 0xb');
  j.record('execute', 'drain');
  assert.equal(j.privilegedExploit(), false);

  const stamp = computeStamp([
    { kind: 'dependency-unknown', phase: 'exploit', detail: 'dependency-unknown: linkage 0xb', at },
    { kind: 'execute', phase: 'exploit', detail: 'drain', at },
  ]);
  assert.equal(stamp.color, 'YELLOW');

  const rec = {
    id: 'r', startedAt: new Date(NOW).toISOString(), pinTimestampMs: NOW,
    network: 'mainnet', checkpoint: 1, forkedAtCheckpoint: 1,
    seedAddresses: [], seedObjects: [], journal: [],
    taint: [{ kind: 'dependency-unknown', phase: 'exploit', detail: 'x', at }],
    tests: [{ name: 't', ok: true }], command: 'suiforge test',
  };
  assert.equal(hasPrivilegedExploitSteps(rec), false);
  // Journal objectChanges 0x8 watermarks (RED evidence).
  rec.taint = [];
  rec.journal = [journalExec('exploit', 1, { objectChanges: [{ id: '0x8' }] })];
  assert.equal(hasPrivilegedExploitSteps(rec), true);
});

// ------------------------------------------------ Actor.execute (mock)

const ACTOR = '0xc69be1643c03894535d653664282da5ef18ecce0c996c634d2cf012f0c66eb6f';

async function opaqueTxBytes() {
  const tx = new Transaction();
  tx.setSender(ACTOR);
  tx.setGasPrice(100);
  tx.setGasBudget(50_000_000);
  tx.setGasPayment([{
    objectId: pad('1111'), version: '1',
    digest: 'BbvPhyEDGsJaKDdbiHStukGoMWvNnB5kfRumDTCKvQ6K',
  }]);
  tx.moveCall({
    target: '0xabc::pool::swap',
    arguments: [tx.sharedObjectRef({
      objectId: '0x1234', initialSharedVersion: '1', mutable: true,
    })],
  });
  assert.deepEqual(detectFidelitySignals(tx.getData()), [], 'PTB itself is clean');
  return tx.build();
}

function mockFork({ linkage, changedObjects = [], events = [] }) {
  const client = {
    transactionExecutionService: {
      async executeTransaction() {
        return { response: { transaction: {
          digest: 'OkDigest11111111111111111111111111111111',
          effects: { status: { success: true }, changedObjects },
          events: { events: events.map((eventType) => ({ eventType })) },
          balanceChanges: [], checkpoint: 354846261,
        } } };
      },
    },
    ...(linkage !== undefined
      ? { movePackageService: {
          async getPackage() {
            return { response: { package: { linkage } } };
          },
        } }
      : {}),
  };
  return new Fork({ rpcUrl: 'http://127.0.0.1:19000', client });
}

test('execute: transitive effects/events + sensitive linkage taint and journal', async () => {
  const fork = mockFork({
    linkage: [{ originalId: '0xb', upgradedId: '0xb' }],
    changedObjects: [{ objectId: pad('8'), versionBefore: '1', versionAfter: '2' }],
    events: ['0xb::bridge::TokenDeposited', '0xabc::pool::Swap'],
  });
  fork.phase('exploit');
  await fork.as(ACTOR).execute(await opaqueTxBytes());
  const kinds = fork.taint.map((t) => t.kind);
  assert.ok(kinds.includes('randomness'), kinds.join(','));
  assert.ok(kinds.includes('bridge-read'), kinds.join(','));
  assert.ok(kinds.includes('dependency-unknown'), kinds.join(','));
  assert.match(
    fork.taint.find((t) => t.kind === 'randomness').detail,
    /transitive dependence proven post-execution/,
  );
  const exec = fork.journal.find((j) => j.kind === 'execute');
  assert.deepEqual(exec.events.map((e) => e.type),
    ['0xb::bridge::TokenDeposited', '0xabc::pool::Swap']);
  assert.equal(exec.dependencyProvenance.status, 'linkage-checked');
  assert.equal(exec.dependencyProvenance.sensitiveDependencies[0].dependency, '0xb');
});

test('execute: unknown linkage recorded, no dependency taint; clean linkage checked', async () => {
  const unknownFork = mockFork({ linkage: undefined });
  unknownFork.phase('exploit');
  await unknownFork.as(ACTOR).execute(await opaqueTxBytes());
  const unknownExec = unknownFork.journal.find((j) => j.kind === 'execute');
  assert.equal(unknownExec.dependencyProvenance.status, 'unknown');
  assert.ok(!unknownFork.taint.some((t) => t.kind === 'dependency-unknown'));

  const cleanFork = mockFork({
    linkage: [{ originalId: '0x2', upgradedId: '0x2' }],
  });
  cleanFork.phase('exploit');
  await cleanFork.as(ACTOR).execute(await opaqueTxBytes());
  const cleanExec = cleanFork.journal.find((j) => j.kind === 'execute');
  assert.equal(cleanExec.dependencyProvenance.status, 'linkage-checked');
  assert.deepEqual(cleanExec.dependencyProvenance.sensitiveDependencies, []);
  assert.ok(!cleanFork.taint.some((t) =>
    ['dependency-unknown', 'randomness', 'bridge-read'].includes(t.kind)));
});
