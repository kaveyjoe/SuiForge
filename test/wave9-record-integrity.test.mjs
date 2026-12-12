// Wave 9 cluster 5: run-record authenticity hash-chain.
// Tampering / deletion / reordering of journal+taint (and edits to any
// other covered field) must be detected on read and on report
// regeneration, failing closed to RED — never a silent GREEN.
// Pre-v2 records without a chain stay readable as unverified-legacy.
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';

import {
  canonicalRecordJson,
  computeRecordIntegrity,
  generateReport,
  readRunRecord,
  verifyRecordIntegrity,
  writeRunRecord,
} from '../dist/report/index.js';

const at = '2026-12-11T12:00:00.000Z';
const base = (o = {}) => ({
  id: 'run-1',
  startedAt: at,
  network: 'mainnet',
  checkpoint: 1000,
  forkedAtCheckpoint: 1000,
  requestedCheckpoint: 1000,
  pinTimestampMs: Date.parse(at) - 60_000,
  seedAddresses: [],
  seedObjects: [],
  seedManifestVerified: true,
  journal: [
    { kind: 'phase', phase: 'exploit', detail: 'phase setup->exploit', phaseFrom: 'setup', phaseTo: 'exploit', at, seq: 0 },
    { kind: 'execute', phase: 'exploit', digest: 'D1', detail: 'drain', at, seq: 2, impersonated: false },
    { kind: 'execute', phase: 'exploit', digest: 'D2', detail: 'sweep', at, seq: 4, impersonated: false },
  ],
  taint: [
    { kind: 'execute', phase: 'exploit', detail: 'drain', at, seq: 1 },
    { kind: 'execute', phase: 'exploit', detail: 'sweep', at, seq: 3 },
  ],
  tests: [{ name: 't', ok: true }],
  balances: [{ address: '0xa', coinType: '0x2::sui::SUI', before: '1', after: '2' }],
  command: 'suiforge test',
  stamp: { color: 'GREEN', reasons: [], summary: 'x' },
  ...o,
});

function written(o = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'w9c5-'));
  const path = writeRunRecord(dir, base(o));
  return { dir, path, rec: readRunRecord(path) };
}
const clone = (r) => JSON.parse(JSON.stringify(r));
const color = (md) => md.match(/🟢 GREEN|🟡 YELLOW|🔴 RED/)?.[0];

function assertFailsClosed(rec, dir, label) {
  const v = verifyRecordIntegrity(rec);
  assert.equal(v.status, 'failed', `${label}: ${JSON.stringify(v)}`);
  assert.equal(v.ok, false, label);
  assert.ok(v.reasons.length > 0, label);
  const md = generateReport(rec);
  assert.equal(color(md), '🔴 RED', `${label}: regenerated report must fail closed`);
  assert.doesNotMatch(md, /🟢 GREEN/, label);
  assert.match(md, /Record integrity: \*\*FAILED\*\*/, label);
  assert.match(md, /WATERMARK — RECORD INTEGRITY FAILURE/, label);
  const p = join(dir, 'tampered.json');
  writeFileSync(p, JSON.stringify(rec));
  assert.throws(() => readRunRecord(p), /FAILED record-integrity verification/, label);
}

test('write computes chain+digest; read verifies; report shows verified + boundary', () => {
  const { rec } = written();
  assert.equal(rec.schemaVersion, 2);
  assert.equal(rec.integrity.algorithm, 'sha256');
  assert.equal(rec.integrity.journalChain.length, 3);
  assert.equal(rec.integrity.taintChain.length, 2);
  assert.equal(rec.integrity.journalHead, rec.integrity.journalChain[2]);
  assert.equal(rec.integrity.taintHead, rec.integrity.taintChain[1]);
  assert.match(rec.integrity.recordDigest, /^[0-9a-f]{64}$/);
  assert.deepEqual(verifyRecordIntegrity(rec), {
    status: 'verified',
    ok: true,
    legacy: false,
    reasons: [],
    recordDigest: rec.integrity.recordDigest,
    journalHead: rec.integrity.journalHead,
    taintHead: rec.integrity.taintHead,
  });
  const md = generateReport(rec);
  assert.equal(color(md), '🟢 GREEN');
  assert.match(md, /Record integrity: \*\*verified\*\*/);
  assert.ok(md.includes(rec.integrity.recordDigest));
  // Honest boundary is printed, not overclaimed.
  assert.match(md, /no signing key/);
  assert.match(md, /wholly forged record with a self-consistent chain is still possible/);
  assert.match(md, /trusted out-of-band/);
});

test('tamper: editing a journal or taint entry is detected', () => {
  const { dir, rec } = written();
  const a = clone(rec); a.taint[0].detail = 'edited';
  assertFailsClosed(a, dir, 'taint detail edit');
  assert.match(verifyRecordIntegrity(a).reasons.join(' '), /taint chain mismatch at entry 1/);
  const b = clone(rec); b.journal[1].impersonated = true;
  assertFailsClosed(b, dir, 'journal impersonated flip');
  const c = clone(rec); c.journal[0].phase = 'setup';
  assertFailsClosed(c, dir, 'journal phase flip');
  const d = clone(rec); d.taint.push({ kind: 'deal', phase: 'setup', detail: 'x', at, seq: 9 });
  assertFailsClosed(d, dir, 'taint insertion');
});

test('delete: removing an entry (even with its chain link) is detected', () => {
  const { dir, rec } = written();
  const a = clone(rec); a.journal.splice(0, 1);
  assertFailsClosed(a, dir, 'journal deletion');
  const b = clone(rec); b.taint.splice(1, 1);
  assertFailsClosed(b, dir, 'taint deletion');
  // Attacker also truncates the chain and rewrites the head to match:
  // the overall record digest still covers entries+counts+heads.
  const c = clone(rec);
  c.taint.splice(1, 1);
  c.integrity.taintChain.pop();
  c.integrity.taintHead = c.integrity.taintChain[0];
  assertFailsClosed(c, dir, 'taint deletion with chain truncation');
  const d = clone(rec); d.integrity.journalChain.pop();
  assertFailsClosed(d, dir, 'chain truncation alone');
  const e = clone(rec); delete e.integrity;
  assertFailsClosed(e, dir, 'integrity block deleted from v2 record');
});

test('reorder: swapping journal or taint entries is detected', () => {
  const { dir, rec } = written();
  const a = clone(rec); a.taint.reverse();
  assertFailsClosed(a, dir, 'taint reorder');
  const b = clone(rec); b.journal.reverse();
  assertFailsClosed(b, dir, 'journal reorder');
  const c = clone(rec);
  [c.integrity.journalChain, c.integrity.taintChain] =
    [c.integrity.taintChain, c.integrity.journalChain];
  assertFailsClosed(c, dir, 'journal/taint chains swapped');
});

test('covered fields: pin, seed manifest, tests, stamp, command edits detected', () => {
  const { dir, rec } = written();
  const edits = [
    ['checkpoint', (r) => { r.checkpoint = 999; }],
    ['forkedAtCheckpoint', (r) => { r.forkedAtCheckpoint = 999; }],
    ['pinTimestampMs', (r) => { r.pinTimestampMs += 1; }],
    ['seedAddresses', (r) => { r.seedAddresses = ['0xabc']; }],
    ['seedManifestVerified', (r) => { r.seedManifestVerified = false; }],
    ['tests ok flip', (r) => { r.tests[0].ok = false; }],
    ['balances', (r) => { r.balances[0].after = '999'; }],
    ['command', (r) => { r.command = 'suiforge test other'; }],
    ['stored stamp', (r) => { r.stamp.color = 'RED'; }],
    ['startedAt', (r) => { r.startedAt = '2026-12-11T12:00:01.000Z'; }],
    ['id', (r) => { r.id = 'run-2'; }],
    ['recordDigest itself', (r) => { r.integrity.recordDigest = '0'.repeat(64); }],
    ['unknown integrity field', (r) => { r.integrity.extra = 'x'; }],
  ];
  for (const [label, mut] of edits) {
    const r = clone(rec); mut(r);
    assertFailsClosed(r, dir, label);
  }
});

test('legacy: pre-v2 record without chain reads, stamps as before, marked unverified', () => {
  const dir = mkdtempSync(join(tmpdir(), 'w9c5-legacy-'));
  for (const schemaVersion of [undefined, 0, 1]) {
    const legacy = base(schemaVersion === undefined ? {} : { schemaVersion });
    const v = verifyRecordIntegrity(legacy);
    assert.equal(v.status, 'legacy');
    assert.equal(v.legacy, true);
    assert.equal(v.ok, false);
    const md = generateReport(legacy);
    assert.equal(color(md), '🟢 GREEN', 'legacy stamp graded as before');
    assert.match(md, /Record integrity: \*\*unverified-legacy\*\*/);
    assert.match(md, /unverified-legacy \(pre-v2 record, no hash-chain\)/);
    const p = join(dir, `legacy-${schemaVersion}.json`);
    writeFileSync(p, JSON.stringify(legacy));
    assert.equal(readRunRecord(p).id, 'run-1', 'legacy record still readable');
  }
  // A legacy record that DOES carry a (tampered) chain must fail:
  // present chain = verified or failed, never legacy-laundered.
  const { rec } = written();
  const downgraded = clone(rec);
  downgraded.schemaVersion = 1;
  downgraded.taint[0].detail = 'edited';
  assert.equal(verifyRecordIntegrity(downgraded).status, 'failed');
});

test('round-trip determinism: canonical form and digest stable across JSON', () => {
  const { path, rec } = written();
  // Recompute after file round-trip: identical block.
  assert.deepEqual(computeRecordIntegrity(rec), rec.integrity);
  assert.deepEqual(computeRecordIntegrity(clone(rec)), rec.integrity);
  // Key order / whitespace in the file do not matter.
  const shuffled = {};
  for (const k of Object.keys(rec).reverse()) shuffled[k] = rec[k];
  const dir = mkdtempSync(join(tmpdir(), 'w9c5-shuffle-'));
  const p = join(dir, 'shuffled.json');
  writeFileSync(p, JSON.stringify(shuffled));
  assert.equal(verifyRecordIntegrity(readRunRecord(p)).status, 'verified');
  assert.equal(readFileSync(path, 'utf8').includes(rec.integrity.recordDigest), true);
  // Canonicalization mirrors JSON normalization.
  assert.equal(
    canonicalRecordJson({ b: 1, a: [undefined, NaN, Infinity, -0, { d: 2, c: 1 }], u: undefined }),
    '{"a":[null,null,null,0,{"c":1,"d":2}],"b":1}',
  );
  const withDate = { at: new Date(at), n: 1e21, s: 'héllo\n"q"' };
  assert.equal(
    canonicalRecordJson(withDate),
    canonicalRecordJson(JSON.parse(JSON.stringify(withDate))),
  );
  assert.throws(() => canonicalRecordJson({ x: 1n }), /BigInt/);
  const cyclic = {}; cyclic.self = cyclic;
  assert.throws(() => canonicalRecordJson(cyclic), /circular/);
});

test('empty journal/taint chain to genesis; later insertion detected', () => {
  const { dir, rec } = written({ journal: [], taint: [], tests: [] });
  assert.deepEqual(rec.integrity.journalChain, []);
  assert.match(rec.integrity.journalHead, /^[0-9a-f]{64}$/);
  assert.equal(verifyRecordIntegrity(rec).status, 'verified');
  const r = clone(rec);
  r.taint.push({ kind: 'execute', phase: 'exploit', detail: 'late', at, seq: 0 });
  assertFailsClosed(r, dir, 'insertion into empty taint log');
});

test('caller-supplied integrity is recomputed on write, never trusted', () => {
  const forged = {
    algorithm: 'sha256', version: 1,
    journalChain: ['0'.repeat(64), '0'.repeat(64)],
    taintChain: ['0'.repeat(64), '0'.repeat(64)],
    journalHead: '0'.repeat(64), taintHead: '0'.repeat(64),
    recordDigest: '0'.repeat(64),
  };
  const { rec } = written({ integrity: forged });
  assert.notEqual(rec.integrity.recordDigest, forged.recordDigest);
  assert.equal(verifyRecordIntegrity(rec).status, 'verified');
});

test('malformed integrity block: read refuses, report renders RED', () => {
  const { dir, rec } = written();
  for (const bad of [null, 'x', { algorithm: 'md5' }, { ...rec.integrity, version: 99 }]) {
    const r = clone(rec); r.integrity = bad;
    assert.equal(verifyRecordIntegrity(r).status, 'failed');
    assert.equal(color(generateReport(r)), '🔴 RED');
    const p = join(dir, 'bad.json');
    writeFileSync(p, JSON.stringify(r));
    assert.throws(() => readRunRecord(p), /integrity/);
  }
});

test('honest boundary: wholly forged self-consistent record verifies (no signing key)', () => {
  // This is the documented limit, asserted so it is never overclaimed:
  // anyone can recompute a chain+digest over fabricated contents.
  // Detection requires a digest trusted out-of-band.
  const forged = base({ schemaVersion: 2, title: 'fabricated' });
  forged.integrity = computeRecordIntegrity(forged);
  assert.equal(verifyRecordIntegrity(forged).status, 'verified');
  const md = generateReport(forged);
  assert.match(md, /no signing key/);
  assert.match(md, /does not prove|not that the run happened|possible/);
});
