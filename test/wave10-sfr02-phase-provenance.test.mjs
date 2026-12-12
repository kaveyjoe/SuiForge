// Wave 10 SFR-02 — phase provenance (verify-first).
// Pre-fix repro vs 0.1.2 (exact script in the Wave 10 report):
//  A transition journal said exploit, deal relabelled setup before the
//    first exploit step -> YELLOW (laundered), now RED.
//  B clean exploit-labelled execute with NO phase transition -> GREEN
//    from the label alone, now YELLOW (step uncorroborated).
//  C fork.logTaint('deal',{phase:'setup'}) in exploit phase and
//    fork.logJournal('phase','phase=setup') were accepted, now throw.
//  D phase() journalled redundant transitions with no from/to.
//  E flip-flop count / setup dependence absent from stamp+report
//    summary (author summary hid setup cheatcodes entirely).
//  F two setup deals collapsed to one deduped reason (x2), no
//    per-action provenance in the stamp.
//  G interleaved setup deal between exploit steps was already RED
//    (refuted as a gap; kept as regression).
import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';

import { computeStamp, formatStamp } from '../dist/stamp/index.js';
import { Fork } from '../dist/sdk/index.js';
import {
  generateReport,
  readRunRecord,
  writeRunRecord,
} from '../dist/report/index.js';

const FRESH = { checkpointAgeMs: 0, forkedAtCheckpoint: 1, network: 'mainnet' };
const at = (s) => new Date(Date.parse('2026-01-01T00:00:00Z') + s * 1000).toISOString();
const T = (kind, phase, detail, seq, extra = {}) =>
  ({ kind, phase, detail, at: at(seq), seq, ...extra });
const J = (kind, phase, detail, seq, extra = {}) =>
  ({ kind, phase, detail, at: at(seq), seq, ...extra });
const trans = (from, to, seq) =>
  J('phase', to, `phase ${from}->${to}`, seq, { phaseFrom: from, phaseTo: to });
const exec = (seq, phase = 'exploit', digest = 'D' + seq, extra = {}) =>
  J('execute', phase, 'sender=0xattacker', seq, { digest, impersonated: false, ...extra });
const stamp = (taint, journal) => computeStamp(taint, { ...FRESH, journal });

test('SFR-02 A: setup label contradicting transition timeline is RED, not YELLOW', () => {
  const s = stamp(
    [T('deal', 'setup', 'deal 1000', 2)],
    [trans('setup', 'exploit', 1), exec(3)],
  );
  assert.equal(s.color, 'RED');
  assert.match(s.reasons.join('\n'), /contradicts the journalled phase timeline/);
  assert.equal(s.counts.setupCheatcodes, 0);
  assert.equal(s.phaseProvenance.privilegedActions[0].grade, 'contradicted-red');
  assert.equal(s.phaseProvenance.privilegedActions[0].timelinePhase, 'exploit');
});

test('SFR-02 B: GREEN never from labels alone when a journal is supplied', () => {
  const noTrans = stamp([], [exec(1)]);
  assert.equal(noTrans.color, 'YELLOW');
  assert.equal(noTrans.counts.exploitSteps, 0);
  assert.match(noTrans.reasons.join('\n'), /label alone does not prove/);
  assert.equal(noTrans.phaseProvenance.exploitTransitionCorroborated, false);
  // Transition journalled only AFTER the execute does not corroborate it.
  const late = stamp([], [exec(1), trans('setup', 'exploit', 2)]);
  assert.equal(late.color, 'YELLOW');
  assert.equal(late.counts.exploitSteps, 0);
  // Proper transition first: GREEN.
  const ok = stamp([], [trans('setup', 'exploit', 1), exec(2)]);
  assert.equal(ok.color, 'GREEN');
  assert.equal(ok.counts.exploitSteps, 1);
  assert.equal(ok.phaseProvenance.exploitTransitionCorroborated, true);
  // Legacy transition detail form still corroborates.
  const legacy = stamp([], [J('phase', 'exploit', 'phase=exploit', 1), exec(2)]);
  assert.equal(legacy.color, 'GREEN');
});

test('SFR-02 G: interleaving stays RED, with and without transitions', () => {
  const bare = stamp([T('deal', 'setup', 'deal 1000', 2)], [exec(1), exec(3)]);
  assert.equal(bare.color, 'RED');
  const flipFlop = stamp(
    [T('deal', 'setup', 'deal 1000', 4)],
    [trans('setup', 'exploit', 1), exec(2), trans('exploit', 'setup', 3),
     trans('setup', 'exploit', 5), exec(6)],
  );
  assert.equal(flipFlop.color, 'RED');
  assert.match(flipFlop.reasons.join('\n'), /phase flip cannot launder/);
  assert.equal(flipFlop.counts.phaseFlipFlops, 1);
  assert.match(flipFlop.summary, /1 flip-flop/);
});

test('SFR-02: legitimate flip-flop setup window grades YELLOW with counts disclosed', () => {
  const s = stamp(
    [T('deal', 'setup', 'deal 1000', 3)],
    [trans('setup', 'exploit', 1), trans('exploit', 'setup', 2),
     trans('setup', 'exploit', 4), exec(5)],
  );
  assert.equal(s.color, 'YELLOW');
  assert.equal(s.counts.phaseTransitions, 3);
  assert.equal(s.counts.phaseFlipFlops, 1);
  assert.equal(s.counts.setupCheatcodes, 1);
  assert.match(s.summary, /phase provenance: 3 transition\(s\), 1 flip-flop\(s\)/);
  assert.match(s.summary, /setup-dependent evidence: 1 setup cheatcode/);
  assert.deepEqual(
    s.phaseProvenance.transitions.map((t) => `${t.from}->${t.to}`),
    ['setup->exploit', 'exploit->setup', 'setup->exploit'],
  );
});

test('SFR-02: setup-dependent evidence visible in GREEN stamp summary + counts', () => {
  const s = stamp([], [exec(1, 'setup', 'SETUPD'), trans('setup', 'exploit', 2), exec(3)]);
  assert.equal(s.color, 'GREEN');
  assert.equal(s.counts.setupExecutions, 1);
  assert.match(s.summary, /setup-dependent evidence: 0 setup cheatcode\(s\), 1 setup execution/);
  assert.deepEqual(s.phaseProvenance.setupDependent.executionDigests, ['SETUPD']);
  assert.match(formatStamp(s), /setup execution/);
});

test('SFR-02 F: privileged actions explicit per action, not deduped away', () => {
  const s = stamp(
    [T('deal', 'setup', 'deal 111 -> 0xaaa', 1), T('deal', 'setup', 'deal 222 -> 0xbbb', 2)],
    [trans('setup', 'exploit', 3), exec(4)],
  );
  assert.equal(s.color, 'YELLOW');
  assert.equal(s.counts.privilegedActions, 2);
  assert.deepEqual(
    s.phaseProvenance.privilegedActions.map((a) => [a.seq, a.kind, a.grade]),
    [[1, 'deal', 'setup-yellow'], [2, 'deal', 'setup-yellow']],
  );
  assert.match(s.phaseProvenance.privilegedActions[1].detail, /222/);
  assert.equal(s.phaseProvenance.setupDependent.actions.length, 2);
});

test('SFR-02: bound-phase phaseSeq proof distinguishes queued setup from relabel', () => {
  // Queued setup deal (phaseSeq -1 = initial setup) completing after
  // the flip to exploit: legitimate bound phase, YELLOW setup.
  const queued = stamp(
    [T('deal', 'setup', 'deal 1000', 2, { phaseSeq: -1 })],
    [trans('setup', 'exploit', 1), exec(3)],
  );
  assert.equal(queued.color, 'YELLOW');
  assert.equal(queued.counts.setupCheatcodes, 1);
  // Forged phaseSeq pointing at the exploit transition for a setup
  // deal: unproven, RED.
  const forged = stamp(
    [T('deal', 'setup', 'deal 1000', 2, { phaseSeq: 1 })],
    [trans('setup', 'exploit', 1), exec(3)],
  );
  assert.equal(forged.color, 'RED');
  // Nonexistent phaseSeq: RED.
  const bogus = stamp(
    [T('deal', 'setup', 'deal 1000', 2, { phaseSeq: 99 })],
    [trans('setup', 'exploit', 1), exec(3)],
  );
  assert.equal(bogus.color, 'RED');
  // Exploit execute with phaseSeq proof completing after flip back
  // to setup still counts (bound at submission).
  const boundExec = stamp([], [
    trans('setup', 'exploit', 1), trans('exploit', 'setup', 2),
    exec(3, 'exploit', 'D3', { phaseSeq: 1 }),
  ]);
  assert.equal(boundExec.counts.exploitSteps, 1);
});

test('SFR-02: malformed / chain-breaking transitions are RED and never corroborate', () => {
  const mismatch = stamp([], [
    J('phase', 'exploit', 'phase=setup', 1), exec(2),
  ]);
  assert.equal(mismatch.color, 'RED');
  assert.equal(mismatch.counts.exploitSteps, 0);
  const chain = stamp([], [
    trans('exploit', 'setup', 1), exec(2),
  ]);
  assert.equal(chain.color, 'RED');
  assert.match(chain.reasons.join('\n'), /contradicts the journalled phase timeline/);
});

test('SFR-02: setup-labelled clean execute on exploit timeline is not setup evidence', () => {
  const s = stamp([], [
    trans('setup', 'exploit', 1), exec(2, 'setup', 'HIDDEN'), exec(3),
  ]);
  assert.equal(s.color, 'YELLOW');
  assert.equal(s.counts.setupExecutions, 0);
  assert.equal(s.counts.exploitSteps, 2);
  assert.match(s.reasons.join('\n'), /setup-labelled execute contradicts/);
});

test('SFR-02 C/D: SDK binds phase; relabel and forged transitions throw', () => {
  const fork = new Fork({ rpcUrl: 'http://127.0.0.1:9123', network: 'mainnet' });
  fork.phase('setup'); // redundant: journals nothing
  assert.equal(fork.journal.length, 0);
  fork.phase('exploit');
  assert.equal(fork.journal.length, 1);
  const [tr] = fork.journal;
  assert.equal(tr.kind, 'phase');
  assert.equal(tr.detail, 'phase setup->exploit');
  assert.equal(tr.phaseFrom, 'setup');
  assert.equal(tr.phaseTo, 'exploit');
  assert.ok(Object.isFrozen(tr));
  assert.throws(
    () => fork.logTaint('deal', 'deal 1000', { phase: 'setup' }),
    /does not match the current phase/,
  );
  assert.throws(
    () => fork.logJournal('execute', 'x', 'D1', undefined,
      { phase: 'setup', impersonated: false }),
    /does not match the current phase/,
  );
  assert.throws(
    () => fork.logJournal('phase', 'phase=setup'),
    /only by fork\.phase\(\)/,
  );
  // Same-phase manual taint is recorded under the current phase with
  // phaseSeq pointing at the transition that established it.
  fork.logTaint('randomness', 'randomness: transitive read');
  const taint = fork.taint.at(-1);
  assert.equal(taint.phase, 'exploit');
  assert.equal(taint.phaseSeq, tr.seq);
  fork.phase('setup');
  fork.logTaint('deal', 'deal 1000');
  assert.equal(fork.taint.at(-1).phase, 'setup');
  assert.equal(fork.taint.at(-1).phaseSeq, fork.journal.at(-1).seq);
});

test('SFR-02: report summary discloses phase/setup even with author summary; record round-trips', () => {
  const rec = {
    id: 'run-sfr02', startedAt: at(100), network: 'mainnet', checkpoint: 1,
    forkedAtCheckpoint: 1, pinTimestampMs: Date.parse(at(100)),
    seedAddresses: [], seedObjects: [], seedManifestVerified: true,
    summary: 'Clean permissionless exploit, nothing arranged.',
    journal: [trans('setup', 'exploit', 1), trans('exploit', 'setup', 3),
      trans('setup', 'exploit', 5), exec(6)],
    taint: [T('deal', 'setup', 'deal 1000', 4)],
    tests: [{ name: 't', ok: true }], command: 'suiforge test', attached: false,
  };
  const md = generateReport(rec);
  const summary = md.split('## Summary')[1].split('## Pinned')[0];
  assert.match(summary, /Phase provenance:\*\* 3 phase transition\(s\), 1 flip-flop/);
  assert.match(summary, /1 setup cheatcode\(s\)/);
  assert.match(md, /### Phase provenance/);
  assert.match(md, /Privileged actions, individually:/);
  assert.match(md, /\| 4 \| taint \| deal \| setup \| setup \| setup-yellow \|/);
  // Stored phaseProvenance survives write/read under the hash-chain.
  const dir = mkdtempSync(join(tmpdir(), 'suiforge-sfr02-'));
  const s = stamp(rec.taint, rec.journal);
  const path = writeRunRecord(dir, { ...rec, phaseProvenance: s.phaseProvenance, stamp: s });
  const back = readRunRecord(path);
  assert.equal(back.phaseProvenance.flipFlopCount, 1);
  assert.equal(back.phaseProvenance.transitionCount, 3);
  assert.equal(back.stamp.counts.phaseFlipFlops, 1);
});

test('SFR-02: per-test slice inherits carried phase from before the slice', () => {
  const journal = [trans('setup', 'exploit', 1), exec(2)];
  const s = computeStamp([], {
    ...FRESH, journal,
    provenance: [{
      testId: 'test-1', testName: 'only', snapshotId: null,
      journalIndexRange: [1, 2], taintIndexRange: [0, 0],
      journalSeqRange: [2, 2], taintSeqRange: null,
      reverted: false, attached: false,
      isolation: { requested: false, available: false, achieved: false },
    }],
  });
  assert.equal(s.perTest[0].stamp.color, 'GREEN');
  assert.equal(s.color, 'GREEN');
  assert.equal(s.counts.phaseTransitions, 1);
});
