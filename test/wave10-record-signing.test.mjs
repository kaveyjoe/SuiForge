// Wave 10 SFR-03: optional Ed25519 run-record signing.
// Unsigned (incl. pre-v2 legacy) stays valid + labelled unsigned;
// a signed record verifies only for the exact signed bytes and the
// pinned signer; tamper / wrong-key / stripped-signature-under-
// policy all fail closed. Key material never lands in the record,
// report, or error messages.
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';

import {
  computeRecordIntegrity,
  generateReport,
  readRunRecord,
  recordSigningOptionsFromEnv,
  signRunRecord,
  signerFingerprint,
  verifyRecordIntegrity,
  verifyRecordSignature,
  writeRunRecord,
} from '../dist/report/index.js';

const at = '2026-12-11T12:00:00.000Z';
const base = (o = {}) => ({
  id: 'run-sign-1',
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
    { kind: 'execute', phase: 'exploit', digest: 'D1', detail: 'drain', at, seq: 1, impersonated: false },
  ],
  taint: [
    { kind: 'execute', phase: 'exploit', detail: 'drain', at, seq: 0 },
  ],
  tests: [{ name: 'poc', ok: true }],
  command: 'suiforge test tests',
  attached: false,
  isolationEnabled: true,
  testProvenance: [{
    testId: 'test-1', testName: 'poc', snapshotId: null,
    journalIndexRange: [0, 1], taintIndexRange: [0, 1],
    journalSeqRange: [1, 1], taintSeqRange: [0, 0],
    reverted: false, attached: false,
    isolation: { requested: true, available: true, achieved: true },
  }],
  ...o,
});

const keypair = () => {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  return {
    privateKey,
    pem: privateKey.export({ format: 'pem', type: 'pkcs8' }),
    fingerprint: signerFingerprint(publicKey),
  };
};
const dir = () => mkdtempSync(join(tmpdir(), 'suiforge-sign-'));

test('signed write/read roundtrip: pubkey+signature+fingerprint in record, no key material', () => {
  const k = keypair();
  const path = writeRunRecord(dir(), base(), { signingKey: k.pem, signedAt: at });
  const text = readFileSync(path, 'utf8');
  const rec = readRunRecord(path);
  assert.equal(rec.signature.algorithm, 'ed25519');
  assert.equal(rec.signature.fingerprint, k.fingerprint);
  assert.equal(rec.signature.signedAt, at);
  assert.equal(Buffer.from(rec.signature.publicKey, 'base64').length, 44);
  assert.equal(Buffer.from(rec.signature.signature, 'base64').length, 64);
  assert.equal(signerFingerprint(rec.signature.publicKey), k.fingerprint);
  assert.deepEqual(verifyRecordSignature(rec), {
    status: 'signed-verified', ok: true, verified: true, signed: true,
    reasons: [], fingerprint: k.fingerprint,
    publicKey: rec.signature.publicKey, signedAt: at,
  });
  assert.equal(verifyRecordIntegrity(rec).status, 'verified');
  // Private key material appears nowhere persisted or rendered.
  const secretBody = k.pem.split('\n')[1];
  assert.ok(!text.includes('PRIVATE KEY') && !text.includes(secretBody));
  const md = generateReport(rec);
  assert.ok(!md.includes(secretBody));
  assert.match(md, /Record signature: \*\*signed \(Ed25519, verified\)\*\*/);
  assert.ok(md.includes(k.fingerprint));
  assert.match(md, /\| Record signature \| signed \(Ed25519, verified;/);
});

test('key from file path and from env-var name (incl. literal-\\n PEM)', () => {
  const k = keypair();
  const d = dir();
  const keyPath = join(d, 'signing.key');
  writeFileSync(keyPath, k.pem, { mode: 0o600 });
  const byPath = readRunRecord(
    writeRunRecord(d, base({ id: 'run-by-path' }), { signingKeyPath: keyPath }),
  );
  assert.equal(byPath.signature.fingerprint, k.fingerprint);

  const env = { MY_CI_SECRET: k.pem.replace(/\n/g, '\\n') };
  const byEnv = readRunRecord(
    writeRunRecord(d, base({ id: 'run-by-env' }), {
      signingKeyEnv: 'MY_CI_SECRET', env,
    }),
  );
  assert.equal(byEnv.signature.fingerprint, k.fingerprint);

  // CLI env wiring: path var, env-name var, both (error), neither.
  assert.deepEqual(
    recordSigningOptionsFromEnv({ SUIFORGE_SIGNING_KEY_PATH: keyPath }),
    { signingKeyPath: keyPath },
  );
  const viaName = recordSigningOptionsFromEnv({
    SUIFORGE_SIGNING_KEY_ENV: 'MY_CI_SECRET', ...env,
  });
  assert.equal(viaName.signingKeyEnv, 'MY_CI_SECRET');
  assert.equal(recordSigningOptionsFromEnv({}), undefined);
  assert.throws(
    () => recordSigningOptionsFromEnv({
      SUIFORGE_SIGNING_KEY_PATH: keyPath,
      SUIFORGE_SIGNING_KEY_ENV: 'MY_CI_SECRET', ...env,
    }),
    /both set/,
  );
});

test('broken key config fails before writing, never echoes material', () => {
  const d = dir();
  const bogus = '-----BEGIN PRIVATE KEY-----\nSECRETSECRETSECRET\n-----END PRIVATE KEY-----';
  for (const opts of [
    { signingKey: bogus },
    { signingKeyPath: join(d, 'missing.key') },
    { signingKeyEnv: 'NOPE_UNSET', env: {} },
    { signingKey: bogus, signingKeyPath: '/x' },
  ]) {
    assert.throws(
      () => writeRunRecord(d, base({ id: 'run-broken' }), opts),
      (err) => !err.message.includes('SECRETSECRET'),
    );
  }
  // Non-Ed25519 key refused.
  const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 });
  assert.throws(
    () => writeRunRecord(d, base({ id: 'run-rsa' }), { signingKey: rsa.privateKey }),
    /not an Ed25519/,
  );
});

test('tampered signed record fails verify + read + report (even with recomputed chain)', () => {
  const k = keypair();
  const d = dir();
  const path = writeRunRecord(d, base(), { signingKey: k.pem });
  const rec = JSON.parse(readFileSync(path, 'utf8'));

  const edited = structuredClone(rec);
  edited.tests[0].ok = false;
  assert.equal(verifyRecordSignature(edited).status, 'failed');
  assert.equal(verifyRecordIntegrity(edited).status, 'failed');

  // Attacker recomputes a self-consistent hash-chain: integrity
  // verifies, signature must still fail — that is the SFR-03 point.
  const rechained = structuredClone(edited);
  rechained.integrity = computeRecordIntegrity(rechained);
  assert.equal(verifyRecordIntegrity(rechained).status, 'verified');
  const v = verifyRecordSignature(rechained);
  assert.equal(v.status, 'failed');
  assert.match(v.reasons.join(' '), /does not verify/);
  const p2 = join(d, 'rechained.json');
  writeFileSync(p2, JSON.stringify(rechained));
  assert.throws(() => readRunRecord(p2), /FAILED record-signature/);
  const md = generateReport(rechained);
  assert.match(md, /Record signature: \*\*FAILED\*\*/);
  assert.match(md, /WATERMARK — RECORD SIGNATURE FAILURE/);
  assert.match(md, /🔴 RED/);

  // Signer-metadata tamper (signedAt / fingerprint) also fails.
  for (const mutate of [
    (r) => { r.signature.signedAt = '2027-01-01T00:00:00.000Z'; },
    (r) => { r.signature.fingerprint = '0'.repeat(64); },
    (r) => { r.signature.extra = 'x'; },
  ]) {
    const m = structuredClone(rec); mutate(m);
    assert.equal(verifyRecordSignature(m).status, 'failed');
  }
});

test('wrong key: re-signed forgery verifies embedded, fails pinned fingerprint/key', () => {
  const legit = keypair();
  const attacker = keypair();
  const signed = signRunRecord(
    { ...base(), integrity: computeRecordIntegrity(base()) },
    { signingKey: legit.pem },
  );
  assert.equal(
    verifyRecordSignature(signed, { expectedFingerprint: legit.fingerprint }).status,
    'signed-verified',
  );
  // Attacker forges + re-signs with their own key.
  const forged = signRunRecord(
    { ...base({ title: 'forged' }), integrity: computeRecordIntegrity(base({ title: 'forged' })) },
    { signingKey: attacker.pem },
  );
  assert.equal(verifyRecordSignature(forged).status, 'signed-verified');
  const pinned = verifyRecordSignature(forged, {
    expectedFingerprint: `sha256:${legit.fingerprint}`,
  });
  assert.equal(pinned.status, 'failed');
  assert.match(pinned.reasons.join(' '), /wrong key/);
  assert.equal(
    verifyRecordSignature(signed, { expectedFingerprint: attacker.fingerprint }).status,
    'failed',
  );
  const d = dir();
  const p = join(d, 'forged.json');
  writeFileSync(p, JSON.stringify(forged));
  assert.throws(
    () => readRunRecord(p, { expectedFingerprint: legit.fingerprint }),
    /wrong key/,
  );
});

test('unsigned + legacy remain valid, labelled unsigned; policy can require signed', () => {
  const d = dir();
  const path = writeRunRecord(d, base()); // no key configured
  const rec = readRunRecord(path);
  assert.equal(rec.signature, undefined);
  assert.deepEqual(verifyRecordSignature(rec), {
    status: 'unsigned', ok: true, verified: false, signed: false, reasons: [],
  });
  const md = generateReport(rec);
  assert.match(md, /Record signature: \*\*unsigned\*\*/);
  assert.match(md, /\| Record signature \| unsigned \(valid, unauthenticated\) \|/);
  assert.throws(() => readRunRecord(path, { requireSigned: true }), /unsigned/);
  assert.equal(
    verifyRecordSignature(rec, { expectedFingerprint: 'a'.repeat(64) }).status,
    'failed',
  );

  // Pre-v2 legacy (no chain, no signature): readable, unsigned.
  const legacy = base({ id: 'run-legacy', schemaVersion: 1 });
  const lp = join(d, 'legacy.json');
  writeFileSync(lp, JSON.stringify(legacy));
  const lrec = readRunRecord(lp);
  assert.equal(verifyRecordSignature(lrec).status, 'unsigned');
  assert.match(generateReport(lrec), /unverified-legacy/);
  assert.match(generateReport(lrec), /Record signature: \*\*unsigned\*\*/);
});

test('caller-supplied signature is stripped, never trusted; sign refuses tampered chain', () => {
  const k = keypair();
  const attacker = keypair();
  const preSigned = signRunRecord(
    { ...base(), integrity: computeRecordIntegrity(base()) },
    { signingKey: attacker.pem },
  );
  // Unsigned write strips it; signed write replaces with configured key.
  const d = dir();
  assert.equal(readRunRecord(writeRunRecord(d, preSigned)).signature, undefined);
  const resigned = readRunRecord(
    writeRunRecord(d, { ...preSigned, id: 'run-resigned' }, { signingKey: k.pem }),
  );
  assert.equal(resigned.signature.fingerprint, k.fingerprint);

  const tampered = { ...base(), integrity: computeRecordIntegrity(base()) };
  tampered.tests = [{ name: 'poc', ok: false }];
  assert.throws(
    () => signRunRecord(tampered, { signingKey: k.pem }),
    /refusing to sign/,
  );
  assert.throws(() => signRunRecord(base(), {}), /no signing key/);
});
