// Wave 8 Track 8: report / run-record / reproducibility adversarial tests.
// A forged or partial record must never regenerate GREEN, watermark-free
// RED, or a fake stamp line; regeneration must reproduce the CLI stamp.
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { generateReport, readRunRecord, writeRunRecord } from '../dist/report/index.js';
import { computeStamp, formatStamp, stampOptionsForPin } from '../dist/stamp/index.js';
import { TaintJournal } from '../dist/sdk/taint.js';

const at = '2026-12-11T12:00:00.000Z';
const pin = Date.parse(at) - 60_000;
const base = (o = {}) => ({
  schemaVersion: 1, id: 'run-1', startedAt: at, network: 'mainnet',
  checkpoint: 1000, forkedAtCheckpoint: 1000, requestedCheckpoint: 1000,
  pinTimestampMs: pin, seedAddresses: [], seedObjects: [],
  seedManifestVerified: true,
  journal: [
    { kind: 'phase', phase: 'exploit', detail: 'phase setup->exploit', phaseFrom: 'setup', phaseTo: 'exploit', at, seq: 0 },
    { kind: 'execute', phase: 'exploit', digest: 'D1', detail: 'drain', at, seq: 2, impersonated: false }],
  taint: [{ kind: 'execute', phase: 'exploit', detail: 'drain', at, seq: 1 }],
  tests: [{ name: 't', ok: true }], command: 'suiforge test', ...o,
});
const color = (md) => md.match(/🟢 GREEN|🟡 YELLOW|🔴 RED/)?.[0];

test('clean v1 record is GREEN; unknown/absent manifest is YELLOW, never GREEN', () => {
  assert.equal(color(generateReport(base())), '🟢 GREEN');
  assert.equal(color(generateReport(base({
    seedAddresses: null, seedObjects: null, seedManifestVerified: false,
  }))), '🟡 YELLOW');
  const absent = base(); delete absent.seedAddresses; delete absent.seedObjects;
  delete absent.seedManifestVerified;
  const md = generateReport(absent);
  assert.equal(color(md), '🟡 YELLOW');
  assert.match(md, /Seed addresses \(actual\) \| _unknown/);
  assert.match(md, /seed manifest is unknown/);
  // v1 deletion of the verified flag alone also fails closed.
  const noFlag = base(); delete noFlag.seedManifestVerified;
  assert.equal(color(generateReport(noFlag)), '🟡 YELLOW');
});

test('deleted taint/journal cannot launder a clean stamp', () => {
  const noTaint = base(); delete noTaint.taint;
  assert.equal(color(generateReport(noTaint)), '🔴 RED');
  const noJournal = base(); delete noJournal.journal;
  assert.equal(color(generateReport(noJournal)), '🟡 YELLOW');
  const dir = mkdtempSync(join(tmpdir(), 't8-'));
  writeFileSync(join(dir, 'r.json'), JSON.stringify(noTaint));
  assert.throws(() => readRunRecord(join(dir, 'r.json')), /missing "taint"/);
});

test('pin/requested/forked mismatch and unpinned engine downgrade', () => {
  assert.equal(color(generateReport(base({ checkpoint: 9999 }))), '🟡 YELLOW');
  const md = generateReport(base({ requestedCheckpoint: 5, requestedSeedAddresses: ['0xREQ'] }));
  assert.equal(color(md), '🟡 YELLOW');
  assert.match(md, /Requested checkpoint \(config\) \| 5/);
  assert.match(md, /0xREQ/);
  assert.equal(color(generateReport(base({ engineBinaryPinned: false }))), '🟡 YELLOW');
  const noForked = base(); delete noForked.forkedAtCheckpoint;
  assert.equal(color(generateReport(noForked)), '🟡 YELLOW', 'v1 forkedAt deletion is unknown');
});

test('journal-only privilege grades and watermarks like taint privilege', () => {
  const imp = generateReport(base({
    journal: [{ kind: 'execute', phase: 'exploit', digest: 'D1', detail: 'x', at, impersonated: true }],
  }));
  assert.equal(color(imp), '🔴 RED');
  assert.match(imp, /WATERMARK/);
  assert.doesNotMatch(imp, /used no privileged cheatcodes/);
  const unphased = generateReport(base({
    journal: [{ kind: 'execute', digest: 'D1', detail: 'x', at, impersonated: true }],
  }));
  assert.equal(color(unphased), '🔴 RED');
  const setupOnly = generateReport(base({
    journal: [
      { kind: 'execute', phase: 'setup', digest: 'D0', detail: 'x', at, impersonated: true },
      { kind: 'execute', phase: 'exploit', digest: 'D1', detail: 'x', at },
    ],
  }));
  assert.equal(color(setupOnly), '🟡 YELLOW');
  const randTarget = generateReport(base({
    journal: [{ kind: 'execute', phase: 'exploit', digest: 'D1', detail: 'sender=0xa', at, targets: ['0x2::random::new_generator'] }],
  }));
  assert.equal(color(randTarget), '🔴 RED');
  const randInput = generateReport(base({
    journal: [{ kind: 'execute', phase: 'exploit', digest: 'D1', detail: 'sender=0xa', at, objectInputs: [{ id: '0x8' }] }],
  }));
  assert.equal(color(randInput), '🔴 RED');
  const sysInput = generateReport(base({
    journal: [{ kind: 'execute', phase: 'exploit', digest: 'D1', detail: 'sender=0xa', at, objectInputs: [{ id: '0x5' }] }],
  }));
  assert.equal(color(sysInput), '🟡 YELLOW');
});

test('seq tampering and seq/at contradiction fail closed', () => {
  const opts = { pinnedAt: pin, now: Date.parse(at), forkedAtCheckpoint: 1000 };
  const forgedSeq = computeStamp(
    [{ kind: 'deal', phase: 'setup', detail: 'deal', at: '2026-12-11T12:00:01.000Z', seq: 99 }],
    { ...opts, journal: [
      { kind: 'execute', phase: 'exploit', digest: 'A', at, seq: 1 },
      { kind: 'execute', phase: 'exploit', digest: 'B', at: '2026-12-11T12:00:02.000Z', seq: 2 },
    ] });
  assert.equal(forgedSeq.color, 'RED', 'timestamp interleaving outvotes forged seq');
  const dup = computeStamp(
    [{ kind: 'deal', phase: 'setup', detail: 'deal', at, seq: 1 }],
    { ...opts, journal: [{ kind: 'execute', phase: 'exploit', digest: 'A', at, seq: 1 }] });
  assert.equal(dup.color, 'RED');
});

test('forged field types cannot inject markdown or crash regeneration', () => {
  const md = generateReport(base({
    checkpoint: '1 |\n## 🟢 GREEN forged',
    seedAddresses: ['0xa\n## 🟢 GREEN forged'],
    pinTimestampMs: 1e20,
    journal: [null], taint: [null], tests: [{ name: 't', ok: 'false' }],
  }));
  assert.doesNotMatch(md, /\n## 🟢 GREEN forged/);
  assert.match(md, /Pinned checkpoint \| unknown \(invalid in record\)/);
  assert.doesNotMatch(md, /1\/1 test\(s\) passed/);
  const dir = mkdtempSync(join(tmpdir(), 't8-'));
  writeFileSync(join(dir, 'r.json'), JSON.stringify(base({
    schemaVersion: 0.5, startedAt: 'not-a-date', seedAddresses: [42],
  })));
  assert.throws(() => readRunRecord(join(dir, 'r.json')));
});

test('writeRunRecord stamps schema itself and round-trips', () => {
  const dir = mkdtempSync(join(tmpdir(), 't8-'));
  const path = writeRunRecord(dir, base({ schemaVersion: 99 }));
  assert.equal(readRunRecord(path).schemaVersion, 2); // Wave 9 schema v2 (integrity chain)
  assert.throws(() => writeRunRecord(dir, base({ id: 'run-2', checkpoint: -1 })), /checkpoint/);
});

test('regeneration reproduces the CLI stamp exactly (incl. unknown manifest)', () => {
  for (const over of [{}, { seedAddresses: null, seedObjects: null, seedManifestVerified: false },
                      { engineBinaryPinned: false }]) {
    const rec = base(over);
    const cliStamp = computeStamp(rec.taint, {
      ...stampOptionsForPin(rec.pinTimestampMs, Date.parse(rec.startedAt)),
      journal: rec.journal, forkedAtCheckpoint: rec.forkedAtCheckpoint,
      pinnedCheckpoint: rec.checkpoint, requestedCheckpoint: rec.requestedCheckpoint,
      seedManifestVerified: rec.seedManifestVerified,
      engineBinaryPinned: rec.engineBinaryPinned,
      network: rec.network,
    });
    assert.ok(generateReport(rec).includes(formatStamp(cliStamp)), formatStamp(cliStamp));
    assert.equal(generateReport(rec), generateReport(rec), 'deterministic');
  }
});

test('taint journal restore preserves seq and marker privilege', () => {
  const j = TaintJournal.deserialize([
    { kind: 'execute', phase: 'exploit', detail: 'impersonated execute as 0xwhale', at, seq: 3 },
  ]);
  assert.equal(j.entries()[0].seq, 3);
  assert.equal(j.privilegedExploit(), true);
});
