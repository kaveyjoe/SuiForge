// Wave 9 cluster 11 — adversarial findings 1+2.
// F1: attached mode silently disabled isolation in cmdTest.
// F2: cross-test provenance aggregation laundered separately-reverted
//     tests into one GREEN sequence.
// Imports from ../dist/... — run `npm run build` first.
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';

import { runForkTests } from '../dist/runner/index.js';
import { computeStamp, computePerTestStamps } from '../dist/stamp/index.js';
import {
  generateReport,
  readRunRecord,
  writeRunRecord,
} from '../dist/report/index.js';

const NOW = Date.parse('2026-12-12T00:00:00.000Z');
const freshOpts = {
  pinnedAt: NOW - 60_000,
  now: NOW,
  forkedAtCheckpoint: 100,
  seedManifestVerified: true,
};

function writeTests(files) {
  const dir = mkdtempSync(join(tmpdir(), 'suiforge-c11-'));
  for (const [name, body] of Object.entries(files)) {
    writeFileSync(join(dir, name), body);
  }
  return dir;
}

/** Fork with shared seq counter across journal+taint, like the SDK. */
function seqFork(overrides = {}) {
  const fork = {
    journal: [],
    taint: [],
    seq: 0,
    state: 'pristine',
    currentPhase: 'setup',
    // SFR-02: like the real SDK, phase() journals the transition.
    phase(p) {
      if (fork.currentPhase === p) return;
      const from = fork.currentPhase;
      fork.currentPhase = p;
      fork.journal.push({
        kind: 'phase', phase: p, detail: `phase ${from}->${p}`,
        phaseFrom: from, phaseTo: p,
        at: new Date(NOW + fork.seq * 1000).toISOString(), seq: fork.seq++,
      });
    },
    log(kind, phase, detail, digest) {
      const at = new Date(NOW + fork.seq * 1000).toISOString();
      fork.taint.push({ kind, phase, detail, at, seq: fork.seq++ });
      fork.journal.push({
        kind, phase, detail, at, seq: fork.seq++,
        ...(digest ? { digest, impersonated: false } : {}),
      });
    },
    async snapshot() {
      fork.log('snapshot', 'setup', 'snapshot snap-1');
      return `snap:${fork.state}`;
    },
    async revert(id) {
      fork.log('revert', 'setup', `revert ${id}`);
      fork.state = String(id).split(':')[1];
    },
    ...overrides,
  };
  return fork;
}

const exploitTest = (label) => `
  ['${label}', async (fork) => {
     fork.phase('exploit');
     fork.log('execute', 'exploit', '${label} drain', 'digest-${label}');
     fork.state = 'dirty-${label}';
   }]`;

test('F2 repro: two separately-reverted GREEN tests do not aggregate GREEN', async () => {
  const dir = writeTests({
    'two.fork.js': `export const tests = [${exploitTest('first')},${exploitTest('second')}];\n`,
  });
  const fork = seqFork();
  const results = await runForkTests({ dir, fork });
  assert.ok(results.every((r) => r.ok), JSON.stringify(results));
  // Provenance: disjoint slices, snapshot ids, reverted, isolation achieved.
  const [p1, p2] = results.map((r) => r.provenance);
  assert.equal(p1.testId, 'test-1');
  assert.equal(p2.testId, 'test-2');
  assert.equal(p1.snapshotId, 'snap:pristine');
  assert.equal(p1.reverted, true);
  assert.equal(p2.reverted, true);
  assert.deepEqual(p1.isolation, { requested: true, available: true, achieved: true });
  assert.equal(p1.journalIndexRange[1], p2.journalIndexRange[0]);
  assert.ok(p1.journalSeqRange[1] < p2.journalSeqRange[0]);
  assert.ok(p1.taintSeqRange[1] < p2.taintSeqRange[0]);
  assert.equal(p1.attached, false);

  const provenance = results.map((r) => r.provenance);
  const stamp = computeStamp(fork.taint, {
    ...freshOpts, journal: fork.journal, attached: false, provenance,
  });
  // Each test alone is a clean permissionless sequence...
  assert.deepEqual(stamp.perTest.map((p) => p.stamp.color), ['GREEN', 'GREEN']);
  assert.ok(stamp.perTest.every((p) => p.stamp.scope === 'per-test'));
  // ...but the aggregate must not claim one GREEN continuous sequence:
  // test 2 never saw test 1's writes (state was reverted between them).
  assert.equal(stamp.scope, 'aggregate');
  assert.equal(stamp.color, 'YELLOW');
  assert.ok(
    stamp.reasons.some((r) => /separately-reverted tests/.test(r)),
    stamp.reasons.join('\n'),
  );
  // Backward compat: legacy whole-journal stamp (no provenance) is
  // unchanged — which is exactly why new records carry provenance.
  const legacy = computeStamp(fork.taint, { ...freshOpts, journal: fork.journal });
  assert.equal(legacy.color, 'GREEN');
  assert.equal(legacy.scope, undefined);
});

test('F2: shared-state tests (no revert between) may aggregate GREEN', async () => {
  const dir = writeTests({
    'shared.fork.js': `export const tests = [${exploitTest('first')},${exploitTest('second')}];\n`,
  });
  const fork = seqFork();
  const results = await runForkTests({ dir, fork, isolation: false });
  assert.ok(results.every((r) => r.provenance.reverted === false));
  assert.ok(results.every((r) => r.provenance.isolation.requested === false));
  const stamp = computeStamp(fork.taint, {
    ...freshOpts, journal: fork.journal, attached: false,
    provenance: results.map((r) => r.provenance),
  });
  assert.equal(stamp.color, 'GREEN');
  assert.equal(stamp.scope, 'aggregate');
  assert.deepEqual(stamp.perTest.map((p) => p.stamp.color), ['GREEN', 'GREEN']);
});

test('F2: isolated setup cheatcode in test 2 does not RED test 1 or the aggregate', async () => {
  const dir = writeTests({
    'iso.fork.js': `export const tests = [
       ${exploitTest('clean')},
       ['funded', async (fork) => {
          fork.phase('setup');
          fork.log('deal', 'setup', 'deal 1000 MIST');
          fork.phase('exploit');
          fork.log('execute', 'exploit', 'funded drain', 'digest-funded');
        }],
     ];\n`,
  });
  const fork = seqFork();
  const results = await runForkTests({ dir, fork });
  const stamp = computeStamp(fork.taint, {
    ...freshOpts, journal: fork.journal, attached: false,
    provenance: results.map((r) => r.provenance),
  });
  assert.deepEqual(stamp.perTest.map((p) => p.stamp.color), ['GREEN', 'YELLOW']);
  assert.equal(stamp.color, 'YELLOW'); // cross-test cap, not phase-flip RED
  assert.ok(!stamp.reasons.some((r) => /phase flip/.test(r)), stamp.reasons.join('\n'));
});

test('F2: manual revert between exploit steps inside one test is not GREEN', async () => {
  const dir = writeTests({
    'manual.fork.js': `export default async (fork) => {
       fork.phase('exploit');
       fork.log('execute', 'exploit', 'step one', 'digest-1');
       await fork.revert(await fork.snapshot());
       fork.log('execute', 'exploit', 'step two', 'digest-2');
     };\n`,
  });
  const fork = seqFork();
  const results = await runForkTests({ dir, fork, isolation: false });
  const stamp = computeStamp(fork.taint, {
    ...freshOpts, journal: fork.journal, attached: false,
    provenance: results.map((r) => r.provenance),
  });
  assert.equal(stamp.perTest[0].stamp.color, 'YELLOW');
  assert.equal(stamp.color, 'YELLOW');
  assert.ok(stamp.reasons.some((r) => /revert sits between exploit steps/.test(r)));
});

test('F2: forged/malformed provenance cannot launder the aggregate to GREEN', async () => {
  const dir = writeTests({
    'one.fork.js': `export const tests = [${exploitTest('only')}];\n`,
  });
  const fork = seqFork();
  const [r] = await runForkTests({ dir, fork });
  const forged = [{ ...r.provenance, journalSeqRange: [999, 1000] }];
  const stamp = computeStamp(fork.taint, {
    ...freshOpts, journal: fork.journal, attached: false, provenance: forged,
  });
  assert.notEqual(stamp.color, 'GREEN');
  assert.ok(stamp.reasons.some((x) => /provenance cannot be fully verified/.test(x)));
  const { problems } = computePerTestStamps(fork.taint, fork.journal, forged, freshOpts);
  assert.ok(problems.length > 0);
});

test('F1: attached runner warns loudly and discloses requested vs achieved', async () => {
  const dir = writeTests({
    'att.fork.js': `export const tests = [${exploitTest('a')},${exploitTest('b')}];\n`,
  });
  const fork = seqFork({
    async snapshot() {
      throw new Error('snapshot()/revert() require an owned engine');
    },
  });
  // No explicit isolation: attached defaults to requested, then warns.
  const results = await runForkTests({ dir, fork, attached: true });
  for (const r of results) {
    assert.ok(r.warning.includes('WITHOUT isolation'), r.warning);
    assert.ok(r.warning.includes('attached fork'), r.warning);
    assert.equal(r.provenance.attached, true);
    assert.equal(r.provenance.isolation.requested, true);
    assert.equal(r.provenance.isolation.available, false);
    assert.equal(r.provenance.isolation.achieved, false);
    assert.match(r.provenance.isolation.reason, /attached fork/);
    assert.equal(r.provenance.snapshotId, null);
    assert.equal(r.provenance.reverted, false);
  }
  // Attached stamp: pre-attach state unproven => YELLOW, never GREEN.
  const stamp = computeStamp(fork.taint, {
    ...freshOpts, journal: fork.journal, attached: true,
    provenance: results.map((r) => r.provenance),
  });
  assert.equal(stamp.color, 'YELLOW');
  assert.ok(stamp.reasons.some((x) => /attached to a fork/.test(x)));
});

test('F1: explicit --no-isolation on attached fork is disclosed, not warned', async () => {
  const dir = writeTests({
    'att.fork.js': `export const tests = [${exploitTest('a')}];\n`,
  });
  const fork = seqFork({
    async snapshot() { throw new Error('owned engine only'); },
  });
  const [r] = await runForkTests({ dir, fork, attached: true, isolation: false });
  assert.equal(r.warning, undefined);
  assert.equal(r.provenance.isolation.requested, false);
  assert.equal(r.provenance.isolation.achieved, false);
  assert.equal(r.provenance.attached, true);
});

test('F1: cmdTest passes requested isolation through (no silent && !attached)', () => {
  const src = readFileSync(new URL('../src/cli/main.ts', import.meta.url), 'utf8');
  assert.ok(!/isolation:\s*!flags\['no-isolation'\]\s*&&\s*!acq\.attached/.test(src));
  assert.ok(/isolation:\s*isolationEnabled/.test(src));
  assert.ok(/attached:\s*acq\.attached/.test(src));
});

function recordWith(overrides = {}) {
  return {
    schemaVersion: 1,
    id: 'run-c11-001',
    startedAt: new Date(NOW).toISOString(),
    network: 'mainnet',
    checkpoint: 100,
    forkedAtCheckpoint: 100,
    pinTimestampMs: NOW - 60_000,
    seedAddresses: [],
    seedObjects: [],
    seedManifestVerified: true,
    journal: [],
    taint: [],
    tests: [],
    command: 'suiforge test tests',
    ...overrides,
  };
}

test('F1+F2: run record + report disclose attached, isolation, per-test stamps', async () => {
  const dir = writeTests({
    'two.fork.js': `export const tests = [${exploitTest('first')},${exploitTest('second')}];\n`,
  });
  const fork = seqFork({
    async snapshot() { throw new Error('snapshot()/revert() require an owned engine'); },
  });
  const results = await runForkTests({ dir, fork, attached: true, isolation: true });
  const provenance = results.map((r) => r.provenance);
  const stamp = computeStamp(fork.taint, {
    ...freshOpts, journal: fork.journal, attached: true, provenance,
  });
  const rec = recordWith({
    journal: fork.journal,
    taint: fork.taint,
    tests: results.map((r, i) => ({
      name: r.name, ok: r.ok, detail: r.detail, warning: r.warning,
      provenance: r.provenance, stamp: stamp.perTest[i].stamp,
    })),
    attached: true,
    isolationEnabled: true,
    testProvenance: provenance,
    stamp,
  });
  const runsDir = mkdtempSync(join(tmpdir(), 'suiforge-c11-runs-'));
  const path = writeRunRecord(runsDir, rec);
  const back = readRunRecord(path);
  assert.equal(back.attached, true);
  assert.equal(back.isolationEnabled, true);
  assert.equal(back.testProvenance.length, 2);
  assert.equal(back.tests[0].stamp.color, 'YELLOW'); // attached downgrade

  const md = generateReport(back);
  assert.ok(md.includes('**Aggregate stamp**'), md.slice(0, 2000));
  assert.ok(md.includes('### Per-test stamps'));
  assert.ok(md.includes('| Attached fork | YES'));
  assert.ok(md.includes('| Isolation requested | yes |'));
  assert.ok(md.includes('| Isolation achieved | 0/2 test(s)'));
  assert.ok(md.includes('WITHOUT isolation') || md.includes('NOT achieved') || md.includes('isolation requested but'));
  assert.ok(!md.includes('🟢 GREEN'), 'attached aggregate must not render GREEN');
});

test('backward compat: legacy record renders, labelled unknown, stamp unchanged', () => {
  const at = new Date(NOW).toISOString();
  const rec = recordWith({
    journal: [
      { kind: 'phase', phase: 'exploit', detail: 'phase setup->exploit',
        phaseFrom: 'setup', phaseTo: 'exploit', at, seq: 0 },
      { kind: 'execute', phase: 'exploit', impersonated: false,
        digest: 'digest-legacy', detail: 'drain', at, seq: 1 },
    ],
    taint: [{ kind: 'execute', phase: 'exploit', detail: 'drain', at, seq: 2 }],
    tests: [{ name: 'legacy', ok: true }],
  });
  const md = generateReport(rec);
  assert.ok(md.includes('legacy record: no per-test provenance'));
  assert.ok(md.includes('| Attached fork | unknown (legacy record'));
  assert.ok(md.includes('| Isolation requested | unknown (legacy record'));
  assert.ok(!md.includes('### Per-test stamps'));
  // Legacy grading preserved (documented compat, not silent upgrade):
  assert.ok(md.includes('🟢 GREEN'), md.slice(0, 1500));
});
