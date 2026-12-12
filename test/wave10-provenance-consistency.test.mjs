// Wave 10 SFR-10: report provenance consistency (verify-first).
//
// Reproduced against 0.1.2 before fixing:
//  1. CONFIRMED BUG — unpinned run (checkpoint 0): the CLI stamp
//     carried a "pinned checkpoint in the record is invalid" reason
//     (writeRecord passed pinnedCheckpoint: 0) that report
//     regeneration never reproduced (generateReport maps checkpoint
//     0 to null). Colour agreed (YELLOW), reasons did not, violating
//     "stamp inputs must be exactly what generateReport recomputes".
//  2. CONFIRMED BUG — aggregate (provenance) stamps dropped the
//     network from summary + Stamp.network: a testnet aggregate
//     summarised as a bare YELLOW with no network named, unlike the
//     whole-journal and per-test stamps. Same loss on the
//     malformed-provenance downgrade paths.
//  3. CONFIRMED BUG (partial fabrication) — stripping the integrity
//     block AND downgrading schemaVersion laundered a v2 record into
//     unverified-legacy GREEN even while it still claimed
//     suiforgeVersion 0.1.2, a version that always writes v2+chain.
//  DESIGN LIMITATION (asserted, not "fixed"): stripping the version
//  claim too, or forging a wholly self-consistent chain, is
//  indistinguishable without a signing key / trusted digest. Such
//  records must at least never render as chain-verified.
//  REFUTED: colour divergence across the generated variant sweep
//  below (only the unpinned reasons diverged), swapped stored stamp
//  (integrity RED; recomputed chain still RED — stored stamp is
//  never trusted), seedManifestVerified=true with null seeds
//  (writeRunRecord refuses; CLI acquire cannot produce it).
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';

import { computeStamp, formatStamp, stampOptionsForPin } from '../dist/stamp/index.js';
import {
  computeRecordIntegrity,
  generateReport,
  readRunRecord,
  verifyRecordIntegrity,
  writeRunRecord,
} from '../dist/report/index.js';

const at = '2026-12-11T12:00:00.000Z';
const T = Date.parse(at);
const clone = (r) => JSON.parse(JSON.stringify(r));

// --- generated variant sweep: CLI stamp == regenerated stamp --------

const J = (kind, phase, seq, o = {}) => ({ kind, phase, detail: o.detail ?? kind, at, seq });
const JE = (seq, o = {}) => ({
  kind: 'execute', phase: o.phase ?? 'exploit', digest: 'D' + seq,
  detail: o.detail ?? 'exec', at, seq, impersonated: o.imp ?? false,
  ...(o.objectInputs ? { objectInputs: o.objectInputs } : {}),
});
const Tn = (kind, phase, seq, o = {}) => ({
  kind, phase, detail: o.detail ?? kind, at, seq,
  ...(o.strategy ? { strategy: o.strategy } : {}),
});
function provFor(journal, taint, tests = 1, reverted = false) {
  const mk = (id, name, js, je, ts, te, rev) => ({
    testId: id, testName: name, snapshotId: rev ? 'snap' : null,
    journalIndexRange: [js, je], taintIndexRange: [ts, te],
    journalSeqRange: je > js
      ? [Math.min(...journal.slice(js, je).map((e) => e.seq)),
         Math.max(...journal.slice(js, je).map((e) => e.seq))] : null,
    taintSeqRange: te > ts
      ? [Math.min(...taint.slice(ts, te).map((e) => e.seq)),
         Math.max(...taint.slice(ts, te).map((e) => e.seq))] : null,
    reverted: rev, attached: false,
    isolation: { requested: rev, available: rev, achieved: rev },
  });
  if (tests === 1) return [mk('test-1', 't1', 0, journal.length, 0, taint.length, reverted)];
  const jm = Math.ceil(journal.length / 2), tm = Math.ceil(taint.length / 2);
  return [mk('test-1', 't1', 0, jm, 0, tm, reverted),
          mk('test-2', 't2', jm, journal.length, tm, taint.length, false)];
}

const SCENARIOS = {
  clean: { taint: [Tn('execute', 'exploit', 0)], journal: [JE(1)] },
  setupDeal: {
    taint: [Tn('deal', 'setup', 0, { strategy: 'whale-transfer' }), Tn('execute', 'exploit', 2)],
    journal: [J('deal', 'setup', 1), JE(3)],
  },
  exploitDeal: {
    taint: [Tn('execute', 'exploit', 0), Tn('deal', 'exploit', 2)],
    journal: [JE(1), J('deal', 'exploit', 3)],
  },
  impersonated: {
    taint: [Tn('execute', 'exploit', 0, { detail: 'impersonated execute as 0xabc digest=D1' })],
    journal: [JE(1, { imp: true })],
  },
  validatorRead: { taint: [Tn('execute', 'exploit', 0)], journal: [JE(1, { objectInputs: [{ id: '0x5' }] })] },
  denylistRead: { taint: [Tn('execute', 'exploit', 0)], journal: [JE(1, { objectInputs: [{ id: '0x403' }] })] },
  bridgeRead: { taint: [Tn('execute', 'exploit', 0)], journal: [JE(1, { objectInputs: [{ id: '0x9' }] })] },
  randomness: {
    taint: [Tn('randomness', 'exploit', 0), Tn('execute', 'exploit', 2)],
    journal: [JE(3, { objectInputs: [{ id: '0x8' }] })],
  },
  warpSetup: {
    taint: [Tn('warp', 'setup', 0), Tn('execute', 'exploit', 2)],
    journal: [J('warp', 'setup', 1), JE(3)],
  },
  interleavedSetupDeal: {
    taint: [Tn('execute', 'exploit', 0), Tn('deal', 'setup', 2), Tn('execute', 'exploit', 4)],
    journal: [JE(1), JE(5)],
  },
  unknownKind: { taint: [Tn('frobnicate', 'exploit', 0)], journal: [JE(1)] },
  empty: { taint: [], journal: [] },
  snapshotRevert: {
    taint: [Tn('snapshot', 'setup', 0), Tn('execute', 'exploit', 2),
            Tn('revert', 'exploit', 4), Tn('execute', 'exploit', 6)],
    journal: [JE(3), JE(7)],
  },
  customClientJournal: {
    taint: [Tn('execute', 'exploit', 0)],
    journal: [J('custom-client', 'setup', 1), JE(2)],
  },
};

let runSeq = 0;
/** Mirror src/cli/main.ts writeRecord stamp inputs + record shape. */
function cliStampAndRecord(label, s, o = {}) {
  const {
    network = 'mainnet', checkpoint = 1000, forkedAt = 1000, requested = 1000,
    pin = T - 60_000, seedVerified = true, seeds = [[], []],
    enginePinned = true, custom = false, attached = false,
    prov = provFor(s.journal, s.taint),
  } = o;
  const customUsed = custom ||
    s.journal.some((j) => j.kind === 'custom-client' || j.customClient === true);
  const cli = computeStamp(s.taint, {
    ...stampOptionsForPin(pin, T),
    journal: s.journal,
    forkedAtCheckpoint: forkedAt > 0 ? forkedAt : null,
    pinnedCheckpoint: checkpoint > 0 ? checkpoint : null, // SFR-10 fix
    requestedCheckpoint: requested ?? null,
    seedManifestVerified: seedVerified,
    engineBinaryPinned: enginePinned,
    network,
    customClientUsed: customUsed ? true : undefined,
    attached,
    provenance: prov,
  });
  const rec = {
    schemaVersion: 2, suiforgeVersion: '0.1.2', id: `run-w10-${++runSeq}`,
    startedAt: at, network, checkpoint,
    ...(forkedAt > 0 ? { forkedAtCheckpoint: forkedAt } : {}),
    requestedCheckpoint: requested ?? null, pinTimestampMs: pin,
    seedAddresses: seeds[0], seedObjects: seeds[1],
    seedManifestVerified: seedVerified,
    ...(enginePinned !== undefined ? { engineBinaryPinned: enginePinned, ...(enginePinned === true ? { engineBinarySha256: 'sha256:f80b43e8938405899d3faaf4f4d442c2e2581dc16c80381cdc6fc28aa2bf7a3f' } : {}) } : {}),
    customClientUsed: customUsed,
    journal: s.journal, taint: s.taint,
    tests: prov.map((p) => ({ name: p.testName, ok: true, provenance: p })),
    attached, testProvenance: prov, command: 'suiforge test x', stamp: cli,
  };
  const dir = mkdtempSync(join(tmpdir(), 'w10-sfr10-'));
  const persisted = readRunRecord(writeRunRecord(dir, rec));
  return { cli, persisted, md: generateReport(persisted), label };
}

function assertRegenEqualsCli({ cli, md, label }) {
  assert.ok(md.includes(formatStamp(cli)),
    `${label}: regenerated report must contain the exact CLI stamp\nCLI:\n${formatStamp(cli)}\n--- report head ---\n${md.split('\n').slice(0, 30).join('\n')}`);
  for (const pt of cli.perTest ?? []) {
    assert.ok(md.includes(`| ${pt.testName} | ${pt.stamp.color} |`),
      `${label}: per-test stamp for ${pt.testName} must regenerate as ${pt.stamp.color}`);
  }
}

test('property sweep: regeneration stamp == CLI stamp across generated variants', () => {
  let checked = 0;
  for (const [name, s] of Object.entries(SCENARIOS)) {
    for (const network of ['mainnet', 'testnet', 'devnet']) {
      assertRegenEqualsCli(cliStampAndRecord(`${name}/${network}`, s, { network })); checked++;
    }
    assertRegenEqualsCli(cliStampAndRecord(`${name}/2tests-reverted`, s,
      { prov: provFor(s.journal, s.taint, 2, true) })); checked++;
    assertRegenEqualsCli(cliStampAndRecord(`${name}/attached`, s, { attached: true })); checked++;
    assertRegenEqualsCli(cliStampAndRecord(`${name}/custom-flag`, s, { custom: true })); checked++;
  }
  const clean = SCENARIOS.clean;
  for (const [label, o] of Object.entries({
    stalePin: { pin: T - 25 * 3600e3 },
    pinBoundary24h: { pin: T - 24 * 3600e3 },
    pinUnknown: { pin: null },
    pinFuture: { pin: T + 3600e3 },
    unpinned: { checkpoint: 0, forkedAt: null, requested: null },
    requestedMismatch: { requested: 999 },
    forkedMismatch: { checkpoint: 1000, forkedAt: 999, requested: 999 },
    seedUnverified: { seedVerified: false, seeds: [null, null] },
    engineUnpinned: { enginePinned: false },
    engineAbsent: { enginePinned: undefined },
    noTests: { prov: [] },
  })) {
    assertRegenEqualsCli(cliStampAndRecord(`clean/${label}`, clean, o)); checked++;
  }
  assert.equal(checked, 95, 'sweep size is pinned so variants cannot silently drop');
});

test('SFR-10 repro 1: unpinned checkpoint 0 is a sentinel, not an invalid pin', () => {
  const s = SCENARIOS.clean;
  // Pre-fix CLI input (pinnedCheckpoint: 0) and regenerated input
  // (null) must now grade identically.
  const opts = {
    ...stampOptionsForPin(T - 60_000, T), journal: s.journal,
    forkedAtCheckpoint: null, requestedCheckpoint: null,
    seedManifestVerified: true, network: 'mainnet',
    provenance: provFor(s.journal, s.taint),
  };
  const withZero = computeStamp(s.taint, { ...opts, pinnedCheckpoint: 0 });
  const withNull = computeStamp(s.taint, { ...opts, pinnedCheckpoint: null });
  assert.deepEqual(withZero, withNull);
  assert.equal(withZero.color, 'YELLOW'); // forked-at unrecorded still downgrades
  assert.doesNotMatch(withZero.reasons.join(' '), /pinned checkpoint in the record is invalid/);
  // Other invalid pinned values still fail closed.
  for (const bad of [-1, 1.5, '1000', NaN]) {
    const st = computeStamp(s.taint, { ...opts, pinnedCheckpoint: bad });
    assert.match(st.reasons.join(' '), /pinned checkpoint in the record is invalid/, String(bad));
  }
});

test('SFR-10 repro 2: aggregate/per-test summaries name the network', () => {
  const s = SCENARIOS.clean;
  for (const network of ['mainnet', 'testnet', 'devnet']) {
    const { cli } = cliStampAndRecord(`net/${network}`, s, { network });
    assert.equal(cli.network, network);
    assert.ok(cli.summary.startsWith(`${network} fork — `), cli.summary);
    assert.ok(cli.perTest[0].stamp.summary.startsWith(`${network} fork — `));
    assert.equal(cli.perTest[0].stamp.network, network);
  }
  // Malformed provenance downgrade paths keep the naming too.
  const badProv = [{ ...provFor(s.journal, s.taint)[0], journalIndexRange: [0, 99] }];
  const st = computeStamp(s.taint, {
    ...stampOptionsForPin(T - 60_000, T), journal: s.journal,
    forkedAtCheckpoint: 1000, pinnedCheckpoint: 1000, requestedCheckpoint: 1000,
    seedManifestVerified: true, network: 'testnet', provenance: badProv,
  });
  assert.equal(st.color, 'YELLOW');
  assert.equal(st.network, 'testnet');
  assert.ok(st.summary.startsWith('testnet fork — '), st.summary);
  assert.ok(st.perTest[0].stamp.summary.startsWith('testnet fork — '),
    st.perTest[0].stamp.summary);
  // Malformed (non-array) provenance + unknown network.
  const st2 = computeStamp(s.taint, {
    ...stampOptionsForPin(T - 60_000, T), journal: s.journal,
    forkedAtCheckpoint: 1000, network: 'bogus', provenance: 'nope',
  });
  assert.ok(st2.summary.startsWith('unknown-network fork — '), st2.summary);
  // Legacy no-network call keeps the bare summary verbatim.
  const legacy = computeStamp(s.taint, {
    ...stampOptionsForPin(T - 60_000, T), journal: s.journal,
    forkedAtCheckpoint: 1000, provenance: provFor(s.journal, s.taint),
  });
  assert.doesNotMatch(legacy.summary, /fork —/);
  assert.equal(legacy.network, undefined);
});

// --- fabrication attempts ---------------------------------------------

function persistedClean(o = {}) {
  return cliStampAndRecord('fab', SCENARIOS.clean, o).persisted;
}
function assertRedFailed(rec, label) {
  const v = verifyRecordIntegrity(rec);
  assert.equal(v.status, 'failed', `${label}: ${JSON.stringify(v)}`);
  const md = generateReport(rec);
  assert.match(md, /🔴 RED/, label);
  assert.doesNotMatch(md, /🟢 GREEN/, label);
  assert.match(md, /Record integrity: \*\*FAILED\*\*/, label);
  const dir = mkdtempSync(join(tmpdir(), 'w10-fab-'));
  const p = join(dir, 'r.json');
  writeFileSync(p, JSON.stringify(rec));
  assert.throws(() => readRunRecord(p), /integrity/, label);
}

test('fabrication: edited/deleted/swapped/forged-chain records fail closed RED', () => {
  const rec = persistedClean();
  const attempts = [
    ['edited taint detail', (r) => { r.taint[0].detail = 'edited'; }],
    ['deleted journal entry', (r) => { r.journal.splice(0, 1); }],
    ['deleted taint entry + chain link', (r) => {
      r.taint.splice(0, 1); r.integrity.taintChain.pop();
      r.integrity.taintHead = '0'.repeat(64);
    }],
    ['swapped journal/taint chains', (r) => {
      [r.integrity.journalChain, r.integrity.taintChain] =
        [r.integrity.taintChain, r.integrity.journalChain];
    }],
    ['forged chain links', (r) => {
      r.integrity.journalChain = r.integrity.journalChain.map(() => 'a'.repeat(64));
      r.integrity.journalHead = 'a'.repeat(64);
    }],
    ['swapped stored stamp', (r) => {
      r.stamp = { color: 'GREEN', reasons: [], summary: 'forged' };
    }],
    ['deleted integrity block (schema v2)', (r) => { delete r.integrity; }],
    // SFR-10 repro 3: downgrade laundering that keeps the version claim.
    ['strip chain + schema->1, keep suiforge 0.1.2', (r) => {
      delete r.integrity; r.schemaVersion = 1;
    }],
    ['strip chain + schema deleted, keep suiforge 0.1.2', (r) => {
      delete r.integrity; delete r.schemaVersion;
    }],
    ['edit taint + strip chain + schema->1, keep 0.1.2', (r) => {
      r.taint[0].detail = 'clean'; delete r.integrity; r.schemaVersion = 1;
    }],
    ['strip chain + schema->1, claim suiforge 0.2.0', (r) => {
      delete r.integrity; r.schemaVersion = 1; r.suiforgeVersion = '0.2.0';
    }],
  ];
  for (const [label, mut] of attempts) {
    const r = clone(rec); mut(r);
    assertRedFailed(r, label);
  }
});

test('fabrication: swapped stamp with recomputed chain still regenerates RED', () => {
  // Stored stamp is never trusted: even a self-consistent chain over
  // a GREEN stamp claim on a RED journal regenerates RED.
  const red = cliStampAndRecord('red', SCENARIOS.exploitDeal).persisted;
  const r = clone(red);
  r.stamp = { color: 'GREEN', reasons: [], summary: 'forged green' };
  r.integrity = computeRecordIntegrity(r);
  assert.equal(verifyRecordIntegrity(r).status, 'verified',
    'self-consistent chain verifies (documented boundary)');
  const md = generateReport(r);
  assert.match(md, /🔴 RED/);
  assert.doesNotMatch(md, /🟢 GREEN/);
  assert.match(md, /WATERMARK — PRIVILEGED EXPLOIT STEPS/);
});

test('design limitation: full legacy downgrade is labelled, never verified', () => {
  // Stripping chain + schema + version claim is indistinguishable
  // from a genuine pre-v2 record (no signing key). It must render
  // unverified-legacy, never chain-verified.
  const r = clone(persistedClean());
  delete r.integrity; r.schemaVersion = 1; r.suiforgeVersion = '0.1.1';
  assert.equal(verifyRecordIntegrity(r).status, 'legacy');
  const md = generateReport(r);
  assert.match(md, /Record integrity: \*\*unverified-legacy\*\*/);
  assert.doesNotMatch(md, /Record integrity: \*\*verified\*\*/);
  // Genuine pre-v2 shapes stay readable (no version claim / old claim).
  for (const version of [undefined, '0.1.0', '0.1.1', '0.1.2-beta.1']) {
    const legacy = clone(persistedClean());
    delete legacy.integrity; legacy.schemaVersion = 1;
    if (version === undefined) delete legacy.suiforgeVersion;
    else legacy.suiforgeVersion = version;
    assert.equal(verifyRecordIntegrity(legacy).status, 'legacy', String(version));
  }
});
