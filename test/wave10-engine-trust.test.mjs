// Wave 10 Engineer 7: engine binary trust labelling + TOCTOU residual.
// Verify-first repros (vs 0.1.2) that these tests pin shut:
//  - computeStamp(engineBinaryPinned: null | "false" | 0) graded GREEN.
//  - generateReport over source=env + non-pin sha with pinned absent
//    (or "false", or forged true) graded GREEN and, for "false"/true,
//    printed "(matches compile-time pin)".
//  - an explicit 0777 script in a 0777 directory resolved AND executed:
//    another uid could swap/rewrite it between hash and exec, so the
//    recorded sha256 need not be the bytes that ran.
import assert from 'node:assert/strict';
import { chmodSync, mkdtempSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { computeStamp } from '../dist/stamp/index.js';
import { generateReport, writeRunRecord, readRunRecord } from '../dist/report/index.js';
import {
  ENGINE_PINS,
  execVerifiedBinary,
  resolveBinary,
} from '../dist/engine/index.js';

const at = '2026-12-11T12:00:00.000Z';
const pin = Date.parse(at) - 60_000;
const taint = [{ kind: 'execute', phase: 'exploit', detail: 'drain digest=D1', at, seq: 1 }];
const journal = [
  { kind: 'phase', phase: 'exploit', detail: 'phase setup->exploit', phaseFrom: 'setup', phaseTo: 'exploit', at, seq: 0 },
  { kind: 'execute', phase: 'exploit', digest: 'D1', detail: 'drain', at, seq: 2, impersonated: false },
];
const stampOpts = {
  pinnedAt: pin, now: Date.parse(at), forkedAtCheckpoint: 1000,
  journal, network: 'mainnet',
};
const base = (o = {}) => ({
  schemaVersion: 1, id: 'run-w10', startedAt: at, network: 'mainnet',
  checkpoint: 1000, forkedAtCheckpoint: 1000, requestedCheckpoint: 1000,
  pinTimestampMs: pin, seedAddresses: [], seedObjects: [],
  seedManifestVerified: true, journal, taint,
  tests: [{ name: 't', ok: true }], command: 'suiforge test',
  attached: false, ...o,
});
const color = (md) => md.match(/🟢 GREEN|🟡 YELLOW|🔴 RED/)?.[0];
const dead = `sha256:${'0'.repeat(64)}`;

test('wave10: untrusted-by-pin stamp cap — false/null/malformed YELLOW, legacy undefined unchanged', () => {
  assert.equal(computeStamp(taint, { ...stampOpts, engineBinaryPinned: true }).color, 'GREEN');
  for (const v of [false, null, 'false', 0, 1]) {
    const s = computeStamp(taint, { ...stampOpts, engineBinaryPinned: v });
    assert.equal(s.color, 'YELLOW', String(v));
    assert.match(s.reasons.join(' '), /untrusted-by-pin/, String(v));
  }
  // Legacy caller omitting the flag grades as before (documented).
  assert.equal(computeStamp(taint, stampOpts).color, 'GREEN');
});

test('wave10: report derives trust — user-named/forged/absent pin never GREEN, always labelled', () => {
  const cases = [
    { engineBinarySource: 'env', engineBinarySha256: dead },
    { engineBinarySource: 'env', engineBinarySha256: dead, engineBinaryPinned: false, engineBinaryTrust: 'untrusted-by-pin' },
    { engineBinarySource: 'env', engineBinarySha256: dead, engineBinaryPinned: true, engineBinaryTrust: 'pinned' },
    { engineBinarySource: 'explicit', engineBinarySha256: dead, engineBinaryPinned: 'false' },
    { engineBinaryPinned: false },
    { engineBinaryTrust: 'pinned' },
  ];
  for (const over of cases) {
    const md = generateReport(base(over));
    assert.equal(color(md), '🟡 YELLOW', JSON.stringify(over));
    assert.match(md, /ENGINE BINARY UNTRUSTED-BY-PIN/);
    assert.match(md, /trust=untrusted-by-pin/);
    assert.doesNotMatch(md, /matches compile-time pin/);
  }
  const pinned = generateReport(base({
    engineBinarySource: 'env',
    engineBinarySha256: ENGINE_PINS['linux-x64'].binarySha256,
    engineBinaryPinned: true,
    engineBinaryTrust: 'pinned',
  }));
  assert.equal(color(pinned), '🟢 GREEN');
  assert.match(pinned, /trust=pinned .*matches compile-time pin/);
  assert.doesNotMatch(pinned, /UNTRUSTED-BY-PIN/);
  // Legacy record, no engine provenance: graded as before, labelled unknown.
  const legacy = generateReport(base());
  assert.equal(color(legacy), '🟢 GREEN');
  assert.match(legacy, /trust=unknown \(legacy record\)/);
});

test('wave10: writeRunRecord refuses a forged pinned claim, persists untrusted-by-pin', () => {
  const dir = mkdtempSync(join(tmpdir(), 'w10-rec-'));
  assert.throws(
    () => writeRunRecord(dir, base({
      id: 'run-forged', engineBinarySource: 'env',
      engineBinarySha256: dead, engineBinaryPinned: true,
      engineBinaryTrust: 'pinned',
    })),
    /untrusted-by-pin/,
  );
  const path = writeRunRecord(dir, base({
    id: 'run-user', engineBinarySource: 'env',
    engineBinarySha256: dead, engineBinaryPinned: false,
    engineBinaryTrust: 'untrusted-by-pin',
  }));
  const rec = readRunRecord(path);
  assert.equal(rec.engineBinaryTrust, 'untrusted-by-pin');
  assert.equal(color(generateReport(rec)), '🟡 YELLOW');
});

const posixOnly = process.platform === 'win32' ? { skip: 'POSIX mode bits' } : {};

test('wave10: resolveBinary labels user-named binary untrusted-by-pin', posixOnly, () => {
  const dir = mkdtempSync(join(tmpdir(), 'w10-res-'));
  const fake = join(dir, 'sui-fork');
  writeFileSync(fake, '#!/bin/sh\necho ok\n');
  chmodSync(fake, 0o755);
  const resolved = resolveBinary(fake, { env: {} });
  assert.equal(resolved.pinned, false);
  assert.equal(resolved.trust, 'untrusted-by-pin');
});

test('wave10: exec gate refuses other-writable binary/dir (script + ELF), allows sticky dir', posixOnly, async () => {
  const dir = mkdtempSync(join(tmpdir(), 'w10-exec-'));
  const script = join(dir, 'sui-fork');
  writeFileSync(script, '#!/bin/sh\necho verified-original\n');

  // Group/other-writable file: in-place rewrite defeats even fd-exec.
  chmodSync(dir, 0o755);
  chmodSync(script, 0o777);
  await assert.rejects(
    execVerifiedBinary(resolveBinary(script, { env: {} }), []),
    /group\/other-writable/,
  );

  // Tight file, writable non-sticky directory: rename swap before the
  // interpreter re-opens the path (exec-by-path fallback).
  chmodSync(script, 0o755);
  chmodSync(dir, 0o777);
  await assert.rejects(
    execVerifiedBinary(resolveBinary(script, { env: {} }), []),
    /directory .* group\/other-writable/,
  );

  // Sticky-bit directory (/tmp semantics): only the owner can rename
  // entries, so the fallback is safe and must keep working.
  chmodSync(dir, 0o1777);
  const out = await execVerifiedBinary(resolveBinary(script, { env: {} }), []);
  assert.equal(out.stdout, 'verified-original\n');
  chmodSync(dir, 0o755);

  // Symlink in a safe dir pointing into a writable dir: the target's
  // directory is what the interpreter re-resolves through.
  const targetDir = mkdtempSync(join(tmpdir(), 'w10-target-'));
  const target = join(targetDir, 'real-fork');
  writeFileSync(target, '#!/bin/sh\necho target\n');
  chmodSync(target, 0o755);
  chmodSync(targetDir, 0o777);
  const link = join(dir, 'link-fork');
  symlinkSync(target, link);
  await assert.rejects(
    execVerifiedBinary(resolveBinary(link, { env: {} }), []),
    /directory .* group\/other-writable/,
  );
  chmodSync(targetDir, 0o755);

  // ELF-header file, other-writable: refused at the trust gate, not
  // handed to execve (previously: spawned, exit 2 format error).
  const elf = join(dir, 'elf-fork');
  writeFileSync(elf, Buffer.concat([Buffer.from([0x7f, 0x45, 0x4c, 0x46]), Buffer.alloc(100)]));
  chmodSync(elf, 0o777);
  await assert.rejects(
    execVerifiedBinary(resolveBinary(elf, { env: {} }), []),
    /group\/other-writable/,
  );
});
