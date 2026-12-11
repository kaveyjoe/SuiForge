// Wave 9 cluster 3: DenyList 0x403 = YELLOW (real seeded state,
// updates frozen at the pin, like validator-read 0x5); Bridge 0x9 =
// RED (fictional committee/limiter, like randomness/epoch).
// Offline only. Imports built dist/ (npm test builds first).
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { Transaction } from '@mysten/sui/transactions';

import { Fork, detectFidelitySignals, normalizeAddress } from '../dist/sdk/index.js';
import { TaintJournal, TAINT_KINDS, CHEATCODE_KINDS } from '../dist/sdk/taint.js';
import { computeStamp as computeStampRaw, privilegedMarkerKinds } from '../dist/stamp/index.js';
import {
  hasPrivilegedExploitSteps,
  privilegedExploitSteps,
} from '../dist/report/index.js';

const NOW = Date.parse('2026-12-11T12:00:00.000Z');
const computeStamp = (taint, opts = {}) =>
  computeStampRaw(taint, {
    pinnedAt: NOW,
    now: NOW,
    forkedAtCheckpoint: 354846261,
    ...opts,
  });
const at = '2026-12-11T00:00:00.000Z';
const entry = (kind, phase, detail = '') => ({ kind, phase, detail, at });
const exploitTx = () => entry('execute', 'exploit', 'drain reserve');
const journalExec = (phase, seq, extra = {}) => ({
  kind: 'execute',
  phase,
  digest: `Digest${seq}1111111111111111111111111111111`,
  impersonated: false,
  detail: 'sender=0xattacker',
  at,
  seq,
  ...extra,
});

// ------------------------------------------------------------- detector

test('detector: 0x403 / 0x9 object inputs (unresolved, shared, padded)', () => {
  const kinds = (build) => {
    const tx = new Transaction();
    build(tx);
    return detectFidelitySignals(tx.getData());
  };
  assert.deepEqual(
    kinds((tx) => tx.moveCall({ target: '0xabc::pool::swap', arguments: [tx.object('0x403')] })),
    [{ kind: 'denylist-read', evidence: ['input object 0x403 (DenyList)'] }],
  );
  assert.deepEqual(
    kinds((tx) =>
      tx.moveCall({
        target: '0xabc::pool::swap',
        arguments: [tx.sharedObjectRef({ objectId: '0x9', initialSharedVersion: '1', mutable: true })],
      }),
    ),
    [{ kind: 'bridge-read', evidence: ['input object 0x9 (Bridge)'] }],
  );
  // Fully padded forms normalise to the same system objects.
  const padded = (hex) => '0x' + hex.padStart(64, '0');
  assert.deepEqual(
    kinds((tx) => tx.moveCall({ target: '0xabc::p::f', arguments: [tx.object(padded('403')), tx.object(padded('9'))] }))
      .map((s) => s.kind)
      .sort(),
    ['bridge-read', 'denylist-read'],
  );
  // Pure-address arguments naming 0x403/0x9 are not object reads.
  assert.deepEqual(
    kinds((tx) =>
      tx.moveCall({
        target: '0xabc::pool::note',
        arguments: [tx.pure.address(normalizeAddress('0x403')), tx.pure.address(normalizeAddress('0x9'))],
      }),
    ),
    [],
  );
});

test('detector: framework/bridge targets, and non-matches', () => {
  const kinds = (target) => {
    const tx = new Transaction();
    tx.moveCall({ target, arguments: [] });
    return detectFidelitySignals(tx.getData()).map((s) => s.kind);
  };
  assert.deepEqual(kinds('0x2::deny_list::v2_contains_current_epoch'), ['denylist-read']);
  assert.deepEqual(kinds('0x2::coin::deny_list_v2_add'), ['denylist-read']);
  assert.deepEqual(kinds('0x2::coin_regulation::is_denied'), ['denylist-read']);
  assert.deepEqual(kinds('0xb::bridge::send_token'), ['bridge-read']);
  assert.deepEqual(kinds('0xb::limiter::check_limit'), ['bridge-read']);
  assert.deepEqual(kinds('0x2::bridge::committee'), ['bridge-read']);
  // Ordinary coin calls and user packages with lookalike modules: clean.
  assert.deepEqual(kinds('0x2::coin::mint'), []);
  assert.deepEqual(kinds('0xabc::deny_list::check'), []);
  assert.deepEqual(kinds('0xabc::bridge::send'), []);
  assert.deepEqual(kinds('0xabc::limiter::check'), []);
});

// ------------------------------------------------------------- stamp: taint kinds

test('stamp: denylist-read YELLOW in setup and exploit, never GREEN/RED', () => {
  const setup = computeStamp([entry('denylist-read', 'setup', 'checked 0x403'), exploitTx()]);
  assert.equal(setup.color, 'YELLOW');
  assert.match(setup.reasons.join('\n'), /setup-phase denylist-read/);

  const exploit = computeStamp([
    entry('denylist-read', 'exploit', 'denylist-read: execute touches input object 0x403 (DenyList)'),
    exploitTx(),
  ]);
  assert.equal(exploit.color, 'YELLOW');
  assert.match(exploit.reasons.join('\n'), /exploit-phase denylist-read.*0x403.*frozen/);
});

test('stamp: bridge-read YELLOW in setup, RED in exploit', () => {
  const setup = computeStamp([entry('bridge-read', 'setup', 'read 0x9'), exploitTx()]);
  assert.equal(setup.color, 'YELLOW');
  assert.match(setup.reasons.join('\n'), /setup-phase bridge-read/);

  const exploit = computeStamp([
    entry('bridge-read', 'exploit', 'bridge-read: execute touches input object 0x9 (Bridge)'),
    exploitTx(),
  ]);
  assert.equal(exploit.color, 'RED');
  assert.match(exploit.reasons.join('\n'), /exploit-phase bridge-read.*fictional/);
});

test('stamp: interleaved setup-labelled denylist stays YELLOW, bridge goes RED', () => {
  const denylist = computeStamp([
    exploitTx(),
    entry('denylist-read', 'setup', 'checked 0x403 mid-exploit'),
    exploitTx(),
  ]);
  assert.equal(denylist.color, 'YELLOW');
  assert.match(denylist.reasons.join('\n'), /setup-labelled denylist-read after exploit steps began/);

  const bridge = computeStamp([
    exploitTx(),
    entry('bridge-read', 'setup', 'read 0x9 mid-exploit'),
    exploitTx(),
  ]);
  assert.equal(bridge.color, 'RED');
  assert.match(bridge.reasons.join('\n'), /setup-labelled bridge-read after exploit steps began/);

  // Setup after the last exploit step cannot have affected the sequence.
  const after = computeStamp([exploitTx(), entry('bridge-read', 'setup', 'later test')]);
  assert.equal(after.color, 'YELLOW');
});

test('stamp: detail markers denylist-read: / bridge-read: grade by phase', () => {
  assert.deepEqual(privilegedMarkerKinds('denylist-read: read 0x403'), ['denylist-read']);
  assert.deepEqual(privilegedMarkerKinds('deny-list-read: read 0x403'), ['denylist-read']);
  assert.deepEqual(privilegedMarkerKinds('bridge-read: read 0x9'), ['bridge-read']);
  // Prose without a colon is not a marker.
  assert.deepEqual(privilegedMarkerKinds('read the bridge and deny list state'), []);

  assert.equal(
    computeStamp([entry('execute', 'exploit', 'denylist-read: read 0x403')]).color,
    'YELLOW',
  );
  assert.equal(
    computeStamp([entry('execute', 'exploit', 'bridge-read: read 0x9')]).color,
    'RED',
  );
  assert.equal(
    computeStamp([
      entry('execute', 'setup', 'denylist-read: read 0x403'),
      entry('execute', 'setup', 'bridge-read: read 0x9'),
      exploitTx(),
    ]).color,
    'YELLOW',
  );
  // Interleaved setup-labelled markers: denylist YELLOW, bridge RED.
  assert.equal(
    computeStamp([exploitTx(), entry('execute', 'setup', 'denylist-read: read 0x403'), exploitTx()]).color,
    'YELLOW',
  );
  assert.equal(
    computeStamp([exploitTx(), entry('execute', 'setup', 'bridge-read: read 0x9'), exploitTx()]).color,
    'RED',
  );
});

// ------------------------------------------------------------- stamp: journal

test('stamp journal: objectInputs/targets evidence grades denylist YELLOW, bridge RED', () => {
  const denylistInput = computeStamp([], {
    journal: [journalExec('exploit', 1, { objectInputs: [{ id: '0x403' }] })],
  });
  assert.equal(denylistInput.color, 'YELLOW');
  assert.match(denylistInput.reasons.join('\n'), /denylist-read/);

  const denylistTarget = computeStamp([], {
    journal: [journalExec('exploit', 1, { targets: ['0x2::deny_list::v2_contains_current_epoch'] })],
  });
  assert.equal(denylistTarget.color, 'YELLOW');

  const bridgeInput = computeStamp([], {
    journal: [journalExec('exploit', 1, { objectInputs: [{ id: '0x0000000000000000000000000000000000000000000000000000000000000009' }] })],
  });
  assert.equal(bridgeInput.color, 'RED');
  assert.match(bridgeInput.reasons.join('\n'), /bridge-read/);

  const bridgeTarget = computeStamp([], {
    journal: [journalExec('exploit', 1, { targets: ['0xb::limiter::check_limit'] })],
  });
  assert.equal(bridgeTarget.color, 'RED');
});

test('stamp journal: setup evidence YELLOW; interleaved denylist YELLOW, bridge RED', () => {
  const setup = computeStamp([], {
    journal: [
      journalExec('setup', 1, { objectInputs: [{ id: '0x9' }, { id: '0x403' }] }),
      journalExec('exploit', 2),
    ],
  });
  assert.equal(setup.color, 'YELLOW');

  const interleavedDenylist = computeStamp([], {
    journal: [
      journalExec('exploit', 1),
      journalExec('setup', 2, { objectInputs: [{ id: '0x403' }] }),
      journalExec('exploit', 3),
    ],
  });
  assert.equal(interleavedDenylist.color, 'YELLOW');
  assert.match(interleavedDenylist.reasons.join('\n'), /setup-labelled denylist-read/);

  const interleavedBridge = computeStamp([], {
    journal: [
      journalExec('exploit', 1),
      journalExec('setup', 2, { targets: ['0xb::bridge::send_token'] }),
      journalExec('exploit', 3),
    ],
  });
  assert.equal(interleavedBridge.color, 'RED');
});

test('stamp journal: journal-kind denylist-read/bridge-read entries', () => {
  const mk = (kind, phase) => ({
    kind, phase, detail: `${kind} step`, at, seq: 1,
  });
  assert.equal(
    computeStamp([exploitTx()], { journal: [mk('denylist-read', 'exploit')] }).color,
    'YELLOW',
  );
  assert.equal(
    computeStamp([exploitTx()], { journal: [mk('bridge-read', 'exploit')] }).color,
    'RED',
  );
  assert.equal(
    computeStamp([exploitTx()], { journal: [mk('bridge-read', 'setup')] }).color,
    'YELLOW',
  );
});

// ------------------------------------------------------------- TaintJournal + Fork vocabulary

test('TaintJournal: both kinds recordable; privilegedExploit denylist no, bridge yes', () => {
  assert.ok(TAINT_KINDS.includes('denylist-read') && TAINT_KINDS.includes('bridge-read'));
  assert.ok(CHEATCODE_KINDS.includes('denylist-read') && CHEATCODE_KINDS.includes('bridge-read'));

  const j = new TaintJournal();
  j.record('denylist_read', 'checked 0x403'); // canonicalised
  j.record('bridge-read', 'read 0x9 in setup');
  j.setPhase('exploit');
  j.record('execute', 'drain');
  j.record('denylist-read', 'denylist-read: read 0x403');
  assert.equal(j.entries()[0].kind, 'denylist-read');
  assert.equal(j.privilegedExploit(), false, 'denylist exploit + bridge setup is not privileged');
  assert.deepEqual(
    j.setupCheatcodes().map((e) => e.kind),
    ['denylist-read', 'bridge-read'],
  );
  // Round-trip preserves the new kinds.
  const restored = TaintJournal.deserialize(j.serialize());
  assert.deepEqual(restored.entries(), j.entries());

  j.record('bridge-read', 'bridge-read: read 0x9');
  assert.equal(j.privilegedExploit(), true, 'bridge-read in exploit is privileged');

  // Interleaved setup-labelled: bridge privileged, denylist not.
  const interleaved = (kind) => {
    const x = new TaintJournal();
    x.setPhase('exploit');
    x.record('execute', 'first');
    x.setPhase('setup');
    x.record(kind, `${kind} mid-exploit`);
    x.setPhase('exploit');
    x.record('execute', 'second');
    return x.privilegedExploit();
  };
  assert.equal(interleaved('bridge-read'), true);
  assert.equal(interleaved('denylist-read'), false);

  // Detail markers on execute.
  const m = new TaintJournal();
  m.setPhase('exploit');
  m.record('execute', 'denylist-read: read 0x403');
  assert.equal(m.privilegedExploit(), false);
  m.record('execute', 'bridge-read: read 0x9');
  assert.equal(m.privilegedExploit(), true);
});

test('Fork.logTaint accepts denylist-read/bridge-read', () => {
  const fork = new Fork({ rpcUrl: 'http://127.0.0.1:19000' });
  fork.logTaint('denylist-read', 'denylist-read: read 0x403');
  fork.logTaint('bridge-read', 'bridge-read: read 0x9');
  assert.deepEqual(fork.taint.map((t) => t.kind), ['denylist-read', 'bridge-read']);
});

// ------------------------------------------------------------- report watermark

const rec = (taint, journal = []) => ({
  id: 'run-wave9-c3',
  startedAt: new Date(NOW).toISOString(),
  pinTimestampMs: NOW,
  network: 'mainnet',
  checkpoint: 354846261,
  forkedAtCheckpoint: 354846261,
  seedAddresses: [],
  seedObjects: [],
  journal,
  taint,
  tests: [{ name: 'drain', ok: true }],
  command: 'suiforge test tests',
});

test('report: denylist-read never watermarks; bridge-read does (taint + journal)', () => {
  const deny = rec([entry('denylist-read', 'exploit', 'denylist-read: read 0x403'), exploitTx()]);
  assert.deepEqual(privilegedExploitSteps(deny), []);
  assert.equal(hasPrivilegedExploitSteps(deny), false);

  const bridge = rec([entry('bridge-read', 'exploit', 'bridge-read: read 0x9'), exploitTx()]);
  assert.ok(privilegedExploitSteps(bridge).some((s) => s.kind === 'bridge-read'));
  assert.equal(hasPrivilegedExploitSteps(bridge), true);

  // Journal-only evidence.
  const denyJournal = rec([], [journalExec('exploit', 1, { objectInputs: [{ id: '0x403' }] })]);
  assert.equal(hasPrivilegedExploitSteps(denyJournal), false);
  const bridgeJournal = rec([], [journalExec('exploit', 1, { targets: ['0xb::bridge::send_token'] })]);
  assert.equal(hasPrivilegedExploitSteps(bridgeJournal), true);
  const bridgeInput = rec([], [journalExec('exploit', 1, { objectInputs: [{ id: '0x9' }] })]);
  assert.equal(hasPrivilegedExploitSteps(bridgeInput), true);
});
