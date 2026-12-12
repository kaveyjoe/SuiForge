// Wave 7 Track 2+8: provenance regression — the exact real-mainnet.fork.js
// run shape must never stamp "nothing is proven yet" over exploit digests.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { computeStamp } from '../dist/stamp/index.js';
import { generateReport, readRunRecord } from '../dist/report/index.js';
import { provenanceFromResult, provenanceFromTxData } from '../dist/sdk/index.js';
import { writeFileSync, mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const at = '2026-12-11T16:40:02.000Z';
const taint = [
  { kind: 'deal', phase: 'setup', detail: 'deal 10000000 MIST 0xwhale -> 0xattacker', at, seq: 0, strategy: 'whale-transfer' },
  { kind: 'impersonate', phase: 'setup', detail: 'impersonate 0xwhale', at, seq: 2 },
  { kind: 'deal', phase: 'setup', detail: 'deal 1000000000 MIST 0xwhale -> 0xattacker', at, seq: 3, strategy: 'whale-transfer' },
  { kind: 'warp', phase: 'setup', detail: 'warp +3600s', at, seq: 4 },
];
const journal = [
  { kind: 'execute', phase: 'setup', sender: '0xwhale', impersonated: true, digest: 'DealDigest1111111111111111111111111111111', detail: 'sender=0xwhale', at, seq: 1 },
  // SFR-02: a real run journals the phase transition; exploit steps
  // are corroborated by it, not by their labels alone.
  { kind: 'phase', phase: 'exploit', detail: 'phase setup->exploit', phaseFrom: 'setup', phaseTo: 'exploit', at, seq: 5 },
  { kind: 'execute', phase: 'exploit', sender: '0xattacker', impersonated: false, status: 'success', digest: 'ExploitDigest111111111111111111111111111', targets: ['0x2::clock::timestamp_ms'], gasUsed: '1000', detail: 'sender=0xattacker', at, seq: 6 },
  { kind: 'execute', phase: 'exploit', sender: '0xrecipient', impersonated: false, status: 'success', digest: 'ExploitDigest222222222222222222222222222', detail: 'sender=0xrecipient', at, seq: 7 },
  { kind: 'execute', phase: 'exploit', sender: '0xattacker', impersonated: false, status: 'abort', digest: 'ExploitDigest333333333333333333333333333', detail: 'sender=0xattacker status=abort', at, seq: 8 },
];
const fresh = { pinnedAt: Date.parse(at) - 60_000, now: Date.parse(at), forkedAtCheckpoint: 354846261 };

test('real-mainnet shape: YELLOW, exploit steps counted, no false nothing-proven', () => {
  const stamp = computeStamp(taint, { ...fresh, journal });
  assert.equal(stamp.color, 'YELLOW');
  assert.ok(!stamp.reasons.some((r) => /nothing is proven/.test(r)), stamp.reasons.join('\n'));
  assert.equal(stamp.counts.exploitSteps, 3);
  assert.equal(stamp.counts.exploitDigests.length, 3);
  assert.ok(stamp.reasons.some((r) => /whale-funded transfer.*consent manufactured/.test(r)));
  assert.ok(!stamp.reasons.some((r) => /balances were manufactured/.test(r)));
});

test('mint deal wording says supply manufactured', () => {
  const stamp = computeStamp(
    [{ kind: 'deal', phase: 'setup', detail: 'deal via treasurycap-mint', at, strategy: 'treasurycap-mint' }],
    { ...fresh, journal },
  );
  assert.ok(stamp.reasons.some((r) => /minted new supply/.test(r)));
});

test('unpinned / unrecorded pin can never be GREEN', () => {
  const exploitOnly = [{ kind: 'execute', phase: 'exploit', detail: 'drain', at, seq: 9 }];
  assert.equal(computeStamp(exploitOnly, { journal }).color, 'YELLOW');
  assert.equal(computeStamp(exploitOnly, { ...fresh, journal, forkedAtCheckpoint: null }).color, 'YELLOW');
  // Wave 8: the shared journal fixture contains a setup impersonated
  // (deal) execute, which now grades YELLOW even without taint — so
  // the GREEN pin assertion uses only its exploit executions.
  assert.equal(computeStamp(exploitOnly, { ...fresh, journal }).color, 'YELLOW');
  assert.equal(
    computeStamp(exploitOnly, { ...fresh, journal: journal.filter((e) => e.phase === 'exploit') }).color,
    'GREEN',
  );
});

test('impersonated journal execute in exploit is RED even without taint', () => {
  const stamp = computeStamp([], {
    ...fresh,
    journal: [{ kind: 'execute', phase: 'exploit', impersonated: true, digest: 'X111111111111111111111111111111111111111', detail: 'x', at }],
  });
  assert.equal(stamp.color, 'RED');
});

test('provenance extraction: targets, inputs, changes, balances', () => {
  const tx = provenanceFromTxData({
    commands: [{ $kind: 'MoveCall', MoveCall: { package: '0xabc', module: 'pool', function: 'swap' } }],
    inputs: [{ Object: { SharedObject: { objectId: '0xpool', initialSharedVersion: '7' } } }],
  });
  assert.deepEqual(tx.targets, ['0xabc::pool::swap']);
  assert.equal(tx.objectInputs[0].versionBefore, '7');
  const res = provenanceFromResult({
    checkpoint: 354846269,
    objectChanges: [{ objectId: '0xpool', versionBefore: '7', versionAfter: '8', change: 'mutated' }],
    balanceChanges: [{ address: '0xa', coinType: '0x2::sui::SUI', amount: '-5' }],
  });
  assert.equal(res.objectChanges[0].versionAfter, '8');
  assert.equal(res.balanceChanges[0].amount, '-5');
  assert.equal(res.checkpointAfter, 354846269);
});

test('report: unique digests, provenance table, determinism, v0 record renders', () => {
  const rec = {
    id: 'run-test', startedAt: at, network: 'mainnet', checkpoint: 354846261,
    forkedAtCheckpoint: 354846261, pinTimestampMs: Date.parse(at) - 60_000,
    seedAddresses: [], seedObjects: [], journal, taint,
    tests: [{ name: 'real-mainnet', ok: true }], command: 'suiforge test tests/real-mainnet.fork.js',
  };
  const md1 = generateReport(rec);
  const md2 = generateReport(rec);
  assert.equal(md1, md2);
  assert.match(md1, /3 exploit-phase execution\(s\)/);
  assert.ok(!/nothing is proven yet/.test(md1));
  assert.match(md1, /0x2::clock::timestamp_ms/);
  assert.match(md1, /Record schema \| v0/);
});

test('readRunRecord rejects newer schema and bad checkpoint', () => {
  const dir = mkdtempSync(join(tmpdir(), 'suiforge-rec-'));
  const base = { id: 'r1', startedAt: at, network: 'mainnet', checkpoint: 1, command: 'x' };
  writeFileSync(join(dir, 'a.json'), JSON.stringify({ ...base, schemaVersion: 99 }));
  assert.throws(() => readRunRecord(join(dir, 'a.json')), /newer than supported/);
  writeFileSync(join(dir, 'b.json'), JSON.stringify({ ...base, checkpoint: -1 }));
  assert.throws(() => readRunRecord(join(dir, 'b.json')), /invalid "checkpoint"/);
});

test('validator-read exploit + journal steps: YELLOW, counted, no false nothing-proven', () => {
  const stamp = computeStamp(
    [{ kind: 'validator-read', phase: 'exploit', detail: 'validator-read: execute touches 0x5', at, seq: 9 }],
    { ...fresh, journal },
  );
  assert.equal(stamp.color, 'YELLOW');
  assert.equal(stamp.counts.exploitSteps, 4); // 1 taint step + 3 journal executions
  assert.ok(!stamp.reasons.some((r) => /nothing is proven/.test(r)), stamp.reasons.join('\n'));
  assert.match(stamp.reasons.join(' '), /canonical protocols pass 0x5 permissionlessly/);
});

test('legacy taint-only call names its blind spot instead of claiming nothing proven', () => {
  const stamp = computeStamp(taint, fresh); // no opts.journal
  assert.equal(stamp.color, 'YELLOW');
  assert.match(
    stamp.reasons.join(' '),
    /no exploit-phase steps recorded in the taint journal.*pass opts\.journal/,
  );
});
