// Wave 8 Track 1: stamp/taint/journal provenance adversarial regressions.
// Offline/mock only. Each test names a verified laundering/forgery/
// counting/regeneration inconsistency found in the post-0.1.1 tree.
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';

import { computeStamp } from '../dist/stamp/index.js';
import {
  generateReport,
  hasPrivilegedExploitSteps,
  privilegedExploitSteps,
  readRunRecord,
  writeRunRecord,
} from '../dist/report/index.js';
import { TaintJournal } from '../dist/sdk/taint.js';
import { Fork, planDeal, recordStrategy } from '../dist/sdk/index.js';
import { Transaction } from '@mysten/sui/transactions';

const AT = '2026-12-11T00:00:00.000Z';
const FRESH = { checkpointAgeMs: 0, forkedAtCheckpoint: 100 };
const t = (kind, phase, detail = 'x', seq, at = AT) => ({
  kind, phase, detail, at, ...(seq !== undefined ? { seq } : {}),
});
const j = (digest, seq, extra = {}) => ({
  kind: 'execute', phase: 'exploit', digest, detail: 'sender=0xa',
  at: AT, impersonated: false, ...(seq !== undefined ? { seq } : {}), ...extra,
});

// --- Phase-flip guard: cross-source + reordered interleaving ---------

test('wave8: setup deal between journal exec and taint exec is RED (cross-source)', () => {
  const a = computeStamp(
    [t('deal', 'setup', 'deal 1', 2), t('execute', 'exploit', 'ok', 3)],
    { ...FRESH, journal: [j('D1', 1)] },
  );
  assert.equal(a.color, 'RED');
  const b = computeStamp(
    [t('execute', 'exploit', 'ok', 1), t('deal', 'setup', 'deal 1', 2)],
    { ...FRESH, journal: [j('D1', 3)] },
  );
  assert.equal(b.color, 'RED');
});

test('wave8: reordering the taint array cannot hide interleaving its seq/at prove', () => {
  const bySeq = computeStamp(
    [t('execute', 'exploit', 'ok', 1), t('execute', 'exploit', 'ok2', 3), t('deal', 'setup', 'deal 1', 2)],
    { ...FRESH, journal: [] },
  );
  assert.equal(bySeq.color, 'RED');
  const byAt = computeStamp(
    [
      t('execute', 'exploit', 'ok', undefined, '2026-12-11T00:00:00.000Z'),
      t('execute', 'exploit', 'ok2', undefined, '2026-12-11T00:00:02.000Z'),
      t('deal', 'setup', 'deal 1', undefined, '2026-12-11T00:00:01.000Z'),
    ],
    { ...FRESH, journal: [] },
  );
  assert.equal(byAt.color, 'RED');
  // Setup cheatcode genuinely before/after all exploit steps stays YELLOW.
  assert.equal(computeStamp(
    [t('deal', 'setup', 'deal 1', 1), t('execute', 'exploit', 'ok', 2)],
    { ...FRESH, journal: [] },
  ).color, 'YELLOW');
  assert.equal(computeStamp(
    [t('execute', 'exploit', 'ok', 1), t('deal', 'setup', 'deal 1', 2)],
    { ...FRESH, journal: [] },
  ).color, 'YELLOW');
});

test('wave8: duplicate seq values fail closed RED', () => {
  const s = computeStamp([t('deal', 'setup', 'deal 1', 1)], {
    ...FRESH, journal: [j('D1', 1), j('D2', 2)],
  });
  assert.equal(s.color, 'RED');
  assert.match(s.reasons.join(' '), /duplicate seq/);
});

// --- Journal grading fail-closed --------------------------------------

test('wave8: journal-only privileged steps grade like taint (no GREEN laundering)', () => {
  // Non-boolean impersonated.
  assert.equal(computeStamp([], { ...FRESH, journal: [j('D1', 1, { impersonated: 'true' })] }).color, 'RED');
  // Phase variant must not hide an impersonated execute.
  assert.equal(computeStamp([t('execute', 'exploit', 'ok', 2)], {
    ...FRESH, journal: [j('D1', 1, { phase: 'Exploit', impersonated: true })],
  }).color, 'RED');
  // Journal-only deal in exploit / warp in setup.
  assert.equal(computeStamp([], {
    ...FRESH,
    journal: [{ kind: 'deal', phase: 'exploit', digest: 'D1', detail: 'deal', at: AT, seq: 1 }, j('D2', 2)],
  }).color, 'RED');
  const warpSetup = computeStamp([], {
    ...FRESH,
    journal: [{ kind: 'warp', phase: 'setup', detail: 'warp +9', at: AT, seq: 1 }, j('D2', 2)],
  });
  assert.equal(warpSetup.color, 'YELLOW');
  assert.equal(warpSetup.counts.setupCheatcodes, 1);
  // Impersonated execute-error with no digest.
  assert.equal(computeStamp([], {
    ...FRESH,
    journal: [{ kind: 'execute-error', phase: 'exploit', detail: 'err', at: AT, seq: 1, impersonated: true }, j('D2', 2)],
  }).color, 'RED');
  // Unknown journal kind / malformed entry / non-array journal.
  assert.equal(computeStamp([], {
    ...FRESH,
    journal: [{ kind: 'mint-everything', phase: 'exploit', digest: 'D1', detail: 'x', at: AT, seq: 1 }, j('D2', 2)],
  }).color, 'RED');
  assert.equal(computeStamp([], { ...FRESH, journal: [null, j('D2', 2)] }).color, 'RED');
  assert.equal(computeStamp([t('execute', 'exploit', 'ok', 1)], { ...FRESH, journal: 'evil' }).color, 'RED');
  // Unrecorded phase/impersonated cannot stamp GREEN.
  assert.equal(computeStamp([], {
    ...FRESH, journal: [{ kind: 'execute', digest: 'D1', detail: 'x', at: AT }],
  }).color, 'YELLOW');
});

test('wave8: journal entries already in taint are not double-counted', () => {
  const s = computeStamp(
    [t('deal', 'setup', 'deal 1 digest=Ddeal', 2, AT)],
    {
      ...FRESH,
      journal: [
        { kind: 'execute', phase: 'setup', digest: 'Ddeal', detail: 'sender=0xw', at: AT, seq: 1, impersonated: true },
        { kind: 'deal', phase: 'setup', digest: 'Ddeal', detail: 'deal 1', at: AT, seq: 3 },
        { kind: 'phase', phase: 'exploit', detail: 'phase setup->exploit', phaseFrom: 'setup', phaseTo: 'exploit', at: AT, seq: 4 },
        j('D2', 5),
      ],
    },
  );
  assert.equal(s.color, 'YELLOW');
  assert.equal(s.counts.setupCheatcodes, 1);
  assert.equal(s.reasons.length, 1);
});

test('wave8: journal getter-flip cannot validate one seq and store another', () => {
  let reads = 0;
  const flip = {
    kind: 'execute', phase: 'exploit', digest: 'D1', detail: 'x', at: AT,
    impersonated: false,
    get seq() { reads += 1; return reads <= 3 ? 1 : 999; },
  };
  const s = computeStamp([t('deal', 'setup', 'deal 1', 500)], {
    ...FRESH, journal: [flip, j('D2', 600)],
  });
  assert.equal(s.color, 'RED');
});

// --- Counting ----------------------------------------------------------

test('wave8: counting dedupes taint digests and reports them in exploitDigests', () => {
  const dup = computeStamp(
    [t('execute', 'exploit', 'ok digest=D1', 1), t('execute', 'exploit', 'ok digest=D1', 2)],
    { ...FRESH, journal: [
      { kind: 'phase', phase: 'exploit', detail: 'phase setup->exploit', phaseFrom: 'setup', phaseTo: 'exploit', at: AT, seq: 0 },
    ] },
  );
  assert.equal(dup.counts.exploitSteps, 1);
  assert.deepEqual(dup.counts.exploitDigests, ['D1']);
  const unknownSetup = computeStamp(
    [t('mystery', 'setup', 'x', 1), t('execute', 'exploit', 'ok', 3)],
    { ...FRESH, journal: [
      { kind: 'phase', phase: 'exploit', detail: 'phase setup->exploit', phaseFrom: 'setup', phaseTo: 'exploit', at: AT, seq: 2 },
    ] },
  );
  assert.equal(unknownSetup.counts.setupCheatcodes, 1);
});

// --- Report regeneration consistency -----------------------------------

const baseRecord = (overrides = {}) => ({
  id: 'r1', startedAt: AT, network: 'mainnet', checkpoint: 100,
  forkedAtCheckpoint: 100, pinTimestampMs: Date.parse(AT) - 1000,
  seedAddresses: [], seedObjects: [],
  tests: [{ name: 't', ok: true }], command: 'suiforge test',
  taint: [], journal: [], ...overrides,
});

test('wave8: RED stamp always watermarks; summary/proves never claim clean', () => {
  const interleaved = generateReport(baseRecord({
    taint: [t('execute', 'exploit', 'ok', 1), t('deal', 'setup', 'deal 1', 2), t('execute', 'exploit', 'ok2', 3)],
  }));
  assert.match(interleaved, /🔴 RED/);
  assert.match(interleaved, /WATERMARK/);
  assert.doesNotMatch(interleaved, /none privileged/);
  assert.doesNotMatch(interleaved, /exploit phase used no privileged/);

  const journalImp = generateReport(baseRecord({ journal: [j('D1', 1, { impersonated: true })] }));
  assert.match(journalImp, /🔴 RED/);
  assert.match(journalImp, /WATERMARK/);
  assert.doesNotMatch(journalImp, /none privileged/);

  const phaseVariant = baseRecord({
    taint: [{ kind: 'deal', phase: 'Exploit', detail: 'deal 1', at: AT }],
    journal: [j('D1', 1)],
  });
  const md = generateReport(phaseVariant);
  assert.match(md, /WATERMARK/);
  // The entry is shown in the exploit taint table, not dropped.
  assert.ok((md.match(/deal 1/g) ?? []).length >= 1);
  assert.equal(hasPrivilegedExploitSteps(phaseVariant), true);
  assert.equal(privilegedExploitSteps(phaseVariant).length, 1);
  // validator_read is YELLOW, not privileged.
  assert.equal(privilegedExploitSteps(baseRecord({
    taint: [{ kind: 'validator_read', phase: 'exploit', detail: 'x', at: AT }],
  })).length, 0);
});

test('wave8: malformed record renders honest RED instead of crashing', () => {
  const md = generateReport(baseRecord({ taint: [null], journal: [null], tests: [null] }));
  assert.match(md, /🔴 RED/);
  assert.match(md, /WATERMARK/);
});

test('wave8: report summary counts come from the stamp (no double-count)', () => {
  const md = generateReport(baseRecord({
    taint: [t('execute', 'setup', 'setup exec', 1), t('snapshot', 'setup', 'snap', 2)],
    journal: [
      { kind: 'phase', phase: 'exploit', detail: 'phase setup->exploit', phaseFrom: 'setup', phaseTo: 'exploit', at: AT, seq: 3 },
      j('D1', 4), j('D1', 5)],
  }));
  assert.match(md, /0 setup cheatcode\(s\), 1 exploit-phase execution\(s\)/);
});

test('wave8: writeRunRecord cannot write a future schemaVersion it then refuses', () => {
  const dir = mkdtempSync(join(tmpdir(), 'suiforge-wave8-'));
  const path = writeRunRecord(dir, baseRecord({ schemaVersion: 99 }));
  assert.equal(JSON.parse(readFileSync(path, 'utf8')).schemaVersion, 2); // Wave 9 schema v2 (integrity chain)
  assert.equal(readRunRecord(path).id, 'r1');
});

// --- TaintJournal parity / seq -----------------------------------------

test('wave8: TaintJournal markers match the stamp vocabulary', () => {
  const tj = new TaintJournal();
  tj.setPhase('exploit');
  tj.record('execute', 'impersonated execute as 0xabc');
  assert.equal(tj.privilegedExploit(), true);
  const tj2 = new TaintJournal();
  tj2.record('execute', 'deal: 100');
  assert.equal(tj2.setupCheatcodes().length, 1);
});

test('wave8: TaintJournal preserves SDK seq and continues the counter', () => {
  const restored = TaintJournal.deserialize([
    { kind: 'deal', phase: 'setup', detail: 'deal 1', at: AT, seq: 7, strategy: 'whale-transfer' },
  ]);
  assert.equal(restored.entries()[0].seq, 7);
  const next = restored.record('execute', 'drain');
  assert.equal(next.seq, 8);
  assert.equal(TaintJournal.deserialize(restored.serialize()).entries()[1].seq, 8);
});

test('wave8: TaintJournal deserialize snapshots fields once (getter-flip)', () => {
  let reads = 0;
  const evil = {
    kind: 'execute', phase: 'exploit', at: AT,
    get detail() { reads += 1; return reads === 1 ? 'clean' : 'impersonated execute as 0xabc'; },
  };
  const restored = TaintJournal.deserialize([evil]);
  assert.equal(restored.entries()[0].detail, 'clean');
  assert.equal(reads, 1);
});

test('wave8: TaintJournal interleaved setup cheatcode is privileged, not setup', () => {
  const tj = new TaintJournal();
  tj.setPhase('exploit');
  tj.record('execute', 'step 1');
  tj.setPhase('setup');
  tj.record('deal', 'top up');
  tj.setPhase('exploit');
  tj.record('execute', 'step 2');
  assert.equal(tj.privilegedExploit(), true);
  assert.equal(tj.setupCheatcodes().length, 0);
});

// --- SDK journal/taint hardening ---------------------------------------

const WHALE = '0x' + '11'.repeat(32);
const ATT = '0x' + '22'.repeat(32);
function mockFork(handler) {
  return new Fork({
    rpcUrl: 'http://127.0.0.1:9000',
    client: { transactionExecutionService: { executeTransaction: handler } },
  });
}
async function bytesFor(sender) {
  const tx = new Transaction();
  tx.setSender(sender);
  tx.setGasPrice(100);
  tx.setGasBudget(1_000_000);
  tx.setGasPayment([{
    objectId: '0x' + '33'.repeat(32), version: '1',
    digest: '11111111111111111111111111111111',
  }]);
  const [coin] = tx.splitCoins(tx.gas, [100]);
  tx.transferObjects([coin], ATT);
  return tx.build();
}

test('wave8: logJournal extra cannot override kind/phase; entries frozen', () => {
  const fork = mockFork(async () => ({}));
  // SFR-02: a public phase relabel throws outright.
  assert.throws(
    () => fork.logJournal('deal', 'deal 1', 'D1', undefined, { phase: 'exploit' }),
    /does not match the current phase/,
  );
  fork.logJournal('deal', 'deal 1', 'D1', undefined, {
    kind: 'execute', phase: 'setup', impersonated: false, at: AT,
  });
  // Wave 9: the mock client is a custom client, disclosed as the
  // first journal entry; the deal entry follows it.
  assert.equal(fork.journal[0].kind, 'custom-client');
  const dealEntry = fork.journal.find((j) => j.kind === 'deal');
  assert.ok(dealEntry);
  // kind/detail/at/seq cannot be overridden via extra.
  assert.equal(dealEntry.phase, 'setup');
  assert.notEqual(dealEntry.at, AT);
  assert.ok(Object.isFrozen(dealEntry));
  assert.throws(() => fork.logTaint('mint-everything', 'x'), /unknown taint kind/);
  fork.logTaint('deal', 'deal 1');
  assert.ok(Object.isFrozen(fork.taint[0]));
});

test('wave8: impersonated execute RPC error taints its phase', async () => {
  const fork = mockFork(async () => { throw new Error('rpc boom'); });
  const actor = fork.as(WHALE); // impersonate logged in setup
  fork.phase('exploit');
  await assert.rejects(actor.execute(await bytesFor(WHALE)), /rpc boom/);
  const stamp = computeStamp(fork.taint, { ...FRESH, journal: fork.journal });
  assert.equal(stamp.color, 'RED');
});

test('wave8: journal records actual sender/impersonation for tx-bytes mismatch', async () => {
  const fork = mockFork(async () => ({
    response: {
      transaction: {
        digest: 'Dwhale',
        effects: {
          status: { success: true },
          gasUsed: { computationCost: '1', storageCost: '0', storageRebate: '0' },
        },
      },
    },
  }));
  fork.phase('exploit');
  await fork.as(ATT).execute(await bytesFor(WHALE));
  const exec = fork.journal.find((e) => e.kind === 'execute');
  assert.equal(exec.sender, WHALE);
  assert.equal(exec.impersonated, true);
});

test('wave8: recordStrategy carries shared seq and freezes the entry', () => {
  const plan = planDeal({ coinType: '0x2::sui::SUI', amount: 5_000_000n, whale: WHALE });
  const taint = [];
  const entry = recordStrategy(taint, plan[0], {
    recipient: ATT, digest: 'DigestXYZ', at: AT, seq: 42,
  });
  assert.equal(entry.seq, 42);
  assert.ok(Object.isFrozen(entry));
  assert.throws(
    () => recordStrategy([], plan[0], { recipient: ATT, seq: -1 }),
    /seq/,
  );
});

test('wave8: requested checkpoint alone does not verify pin provenance in report', () => {
  const rec = baseRecord({
    forkedAtCheckpoint: undefined,
    taint: [t('execute', 'exploit', 'drain', 1)],
    journal: [j('D1', 2)],
  });
  const md = generateReport(rec);
  assert.match(md, /🟡 YELLOW/);
  assert.match(md, /pin provenance is unverified/);
});
