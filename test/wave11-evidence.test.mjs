// Wave 11 Track E — content-addressed evidence bundle + offline verify.
// Tamper matrix: mutate journal entry / stamp / engine identity / pin /
// config / signature, reorder entries, truncate — EVERY case must FAIL
// verification; the untampered signed bundle must PASS; a wrong-key
// signature must FAIL. Sample bundle generation lives here (sampleInput).
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign as cryptoSign } from 'node:crypto';
import test from 'node:test';

import {
  bundleFromRunRecord,
  canonicalEvidenceJson,
  computeEvidenceIntegrity,
  createEvidenceBundle,
  EVIDENCE_SIGNATURE_DOMAIN,
  normalizeEvidenceValue,
  parseEvidenceBundle,
  serializeEvidenceBundle,
  signEvidenceBundle,
} from '../dist/evidence/bundle.js';
import {
  verifyEvidenceBundle,
  verifyEvidenceBundleText,
} from '../dist/evidence/verify.js';
import { ENGINE_PINS } from '../dist/engine/pins.js';
import { signerFingerprint } from '../dist/report/index.js';

const at = (s) =>
  new Date(Date.parse('2026-12-12T00:00:00.000Z') + s * 1000).toISOString();
const PIN = ENGINE_PINS['linux-x64'];

const keypair = () => {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  return {
    privateKey,
    pem: privateKey.export({ format: 'pem', type: 'pkcs8' }),
    publicPem: publicKey.export({ format: 'pem', type: 'spki' }),
    fingerprint: signerFingerprint(publicKey),
  };
};
const signer = keypair();
const attacker = keypair();

/** Sample bundle input: mainnet, pinned engine, fresh pin, GREEN. */
const sampleInput = (o = {}) => ({
  runId: 'run-evidence-1',
  createdAt: at(3600),
  runStartedAt: at(0),
  suiforgeVersion: '0.1.4',
  network: 'mainnet',
  pin: {
    checkpoint: 354_855_174,
    forkedAtCheckpoint: 354_855_174,
    requestedCheckpoint: 354_855_174,
    pinTimestampMs: Date.parse(at(0)) - 60_000,
  },
  config: {
    whale: '0xabc',
    port: 9000,
    network: 'mainnet',
    dealAmountMist: 1_500_000_000n, // bigint: canonical form must cope
    nested: { z: 1, a: [true, null, 'x'] },
  },
  seeds: {
    addresses: ['0xabc'],
    objects: ['0x6'],
    manifestVerified: true,
  },
  engine: {
    suiForkVersion: PIN.tag,
    binarySha256: PIN.binarySha256,
    arch: 'x64',
    platform: 'linux',
    binarySource: 'project',
  },
  journal: [
    {
      kind: 'phase', phase: 'exploit', detail: 'phase setup->exploit',
      at: at(1), seq: 1, phaseFrom: 'setup', phaseTo: 'exploit',
    },
    {
      kind: 'execute', phase: 'exploit', detail: 'sender=0xattacker',
      at: at(2), seq: 2, digest: 'D1', impersonated: false,
      gasUsed: '1000',
    },
    {
      kind: 'execute', phase: 'exploit', detail: 'sender=0xattacker',
      at: at(3), seq: 4, digest: 'D2', impersonated: false,
      gasUsed: '2000',
    },
  ],
  taint: [
    { kind: 'execute', phase: 'exploit', detail: 'step 1', at: at(2), seq: 3 },
    { kind: 'execute', phase: 'exploit', detail: 'step 2', at: at(3), seq: 5 },
  ],
  provenance: { attached: false, isolationEnabled: true, customClientUsed: false },
  transactions: [
    { digest: 'D1', txBytes: Buffer.from('tx-bytes-one') },
    { digest: 'D2', txBytes: Buffer.from('tx-bytes-two').toString('base64') },
  ],
  tests: [{ name: 'poc', ok: true }],
  command: 'suiforge test tests/poc.fork.js',
  ...o,
});

const signedBundle = (o = {}, key = signer) =>
  createEvidenceBundle(sampleInput(o), {
    signingKey: key.pem,
    signedAt: at(3600),
  });
const clone = (b) => JSON.parse(serializeEvidenceBundle(b));
const verifyPinned = (b) =>
  verifyEvidenceBundle(b, { expectedFingerprint: signer.fingerprint });

test('sample bundle: signed GREEN mainnet bundle verifies offline', () => {
  const b = signedBundle();
  assert.equal(b.format, 'suiforge-evidence-bundle');
  assert.equal(b.manifest.stamp.color, 'GREEN');
  assert.deepEqual(b.manifest.stamp.reasons, []);
  assert.equal(b.manifest.engine.pinTrust, 'pinned');
  assert.match(b.bundleId, /^sha256:[0-9a-f]{64}$/);
  assert.equal(b.bundleId, `sha256:${b.integrity.manifestDigest}`);
  assert.equal(b.integrity.journalCount, 3);
  assert.equal(b.integrity.journalChain.length, 3);
  assert.equal(
    b.manifest.transactions[0].txBytesHash,
    `sha256:${createHash('sha256').update('tx-bytes-one').digest('hex')}`,
  );
  // bigint config survived as its reserved encoding.
  assert.deepEqual(b.manifest.config.dealAmountMist, {
    $bigint: '1500000000',
  });
  const v = verifyPinned(b);
  assert.equal(v.ok, true, JSON.stringify(v.failures));
  assert.equal(v.status, 'verified');
  assert.equal(v.signed, true);
  assert.equal(v.signatureVerified, true);
  assert.equal(v.stampColor, 'GREEN');
  assert.deepEqual(v.warnings, []);
  assert.deepEqual(v.checks, {
    shape: true, integrity: true, transactions: true,
    enginePin: true, stamp: true, signature: true,
  });
  // Text round-trip (what `suiforge verify <file>` will do).
  const text = serializeEvidenceBundle(b);
  const vt = verifyEvidenceBundleText(text, {
    expectedFingerprint: signer.fingerprint,
    expectedBundleId: b.bundleId,
  });
  assert.equal(vt.ok, true, JSON.stringify(vt.failures));
  assert.deepEqual(parseEvidenceBundle(text).bundleId, b.bundleId);
});

test('content-addressed + immutable: deterministic id, frozen, no aliasing', () => {
  const input = sampleInput();
  const a = createEvidenceBundle(input, { signingKey: signer.pem, signedAt: at(3600) });
  const b = signedBundle();
  assert.equal(a.bundleId, b.bundleId);
  assert.equal(serializeEvidenceBundle(a), serializeEvidenceBundle(b));
  // Key order in config does not change the content address.
  const shuffled = sampleInput();
  shuffled.config = {
    nested: { a: [true, null, 'x'], z: 1 },
    dealAmountMist: 1_500_000_000n,
    network: 'mainnet', port: 9000, whale: '0xabc',
  };
  assert.equal(createEvidenceBundle(shuffled).bundleId, a.bundleId);
  assert.equal(Object.isFrozen(a), true);
  assert.equal(Object.isFrozen(a.manifest), true);
  assert.equal(Object.isFrozen(a.manifest.journal), true);
  assert.throws(() => { a.manifest.pin.checkpoint = 1; }, TypeError);
  // Mutating caller input after creation cannot reach into the bundle.
  input.journal[1].detail = 'mutated after the fact';
  input.config.whale = '0xevil';
  assert.equal(verifyPinned(a).ok, true);
});

test('canonical serialization: sorted keys, bigint/bytes/Date, round-trip stable', () => {
  assert.equal(
    canonicalEvidenceJson({ b: 1n, a: { d: 2, c: [3n] } }),
    canonicalEvidenceJson({ a: { c: [3n], d: 2 }, b: 1n }),
  );
  const value = {
    n: -0, big: -42n, bytes: new Uint8Array([1, 2, 3]),
    when: new Date(at(0)), drop: undefined, arr: [undefined, 1],
  };
  const canon = canonicalEvidenceJson(value);
  const roundTripped = JSON.parse(JSON.stringify(normalizeEvidenceValue(value)));
  assert.equal(canonicalEvidenceJson(roundTripped), canon);
  assert.match(canon, /\{"\$bigint":"-42"\}/);
  assert.throws(() => canonicalEvidenceJson({ x: Number.NaN }), /non-finite/);
  assert.throws(() => canonicalEvidenceJson({ x: () => 1 }), /not evidence/);
  const cycle = {}; cycle.self = cycle;
  assert.throws(() => canonicalEvidenceJson(cycle), /circular/);
  assert.throws(() => canonicalEvidenceJson({ m: new Map() }), /non-plain/);
});

// --- Tamper matrix ---------------------------------------------------------
// Each case mutates a fresh clone of the signed sample; every one must
// FAIL under the pinned-signer policy.
const tamperCases = [
  ['journal entry detail', (b) => { b.manifest.journal[1].detail = 'sender=0xvictim'; }],
  ['journal entry digest', (b) => { b.manifest.journal[1].digest = 'FORGED'; }],
  ['journal entry impersonated flag', (b) => { b.manifest.journal[1].impersonated = true; }],
  ['taint entry kind', (b) => { b.manifest.taint[0].kind = 'deal'; }],
  ['stamp colour', (b) => { b.manifest.stamp.color = 'YELLOW'; }],
  ['stamp reasons', (b) => { b.manifest.stamp.reasons = ['nothing to see']; }],
  ['stamp summary', (b) => { b.manifest.stamp.summary = 'totally safe'; }],
  ['engine sui-fork version', (b) => { b.manifest.engine.suiForkVersion = 'mainnet-v9.9.9'; }],
  ['engine binary sha256', (b) => { b.manifest.engine.binarySha256 = `sha256:${'0'.repeat(64)}`; }],
  ['engine arch', (b) => { b.manifest.engine.arch = 'arm64'; }],
  ['engine platform', (b) => { b.manifest.engine.platform = 'darwin'; }],
  ['engine pin-trust label', (b) => { b.manifest.engine.pinTrust = 'untrusted-by-pin'; }],
  ['engine binary source', (b) => { b.manifest.engine.binarySource = 'explicit'; }],
  ['pin checkpoint', (b) => { b.manifest.pin.checkpoint += 1; }],
  ['pin forked-at checkpoint', (b) => { b.manifest.pin.forkedAtCheckpoint -= 1; }],
  ['pin requested checkpoint', (b) => { b.manifest.pin.requestedCheckpoint = null; }],
  ['pin timestamp', (b) => { b.manifest.pin.pinTimestampMs -= 86_400_000; }],
  ['network', (b) => { b.manifest.network = 'testnet'; }],
  ['config value', (b) => { b.manifest.config.whale = '0xevil'; }],
  ['config bigint amount', (b) => { b.manifest.config.dealAmountMist = { $bigint: '1' }; }],
  ['config added key', (b) => { b.manifest.config.backdoor = true; }],
  ['seeds addresses', (b) => { b.manifest.seeds.addresses = ['0xevil']; }],
  ['seeds manifestVerified', (b) => { b.manifest.seeds.manifestVerified = false; }],
  ['suiforge version', (b) => { b.manifest.suiforgeVersion = '9.9.9'; }],
  ['run id', (b) => { b.manifest.runId = 'run-other'; }],
  ['createdAt', (b) => { b.manifest.createdAt = at(7200); }],
  ['command', (b) => { b.manifest.command = 'suiforge test other.js'; }],
  ['tests result', (b) => { b.manifest.tests[0].ok = false; }],
  ['provenance attached', (b) => { b.manifest.provenance.attached = true; }],
  ['tx digest', (b) => { b.manifest.transactions[0].digest = 'FORGED'; }],
  ['tx bytes hash', (b) => { b.manifest.transactions[0].txBytesHash = `sha256:${'f'.repeat(64)}`; }],
  ['tx journal index', (b) => { b.manifest.transactions[0].journalIndex = 2; }],
  ['signature value', (b) => {
    const raw = Buffer.from(b.signature.signature, 'base64');
    raw[0] ^= 0xff;
    b.signature.signature = raw.toString('base64');
  }],
  ['signature signedAt', (b) => { b.signature.signedAt = at(9999); }],
  ['signature fingerprint', (b) => { b.signature.fingerprint = '0'.repeat(64); }],
  ['signature public key (attacker key)', (b) => {
    const other = signedBundle({}, attacker);
    b.signature.publicKey = other.signature.publicKey;
    b.signature.fingerprint = other.signature.fingerprint;
  }],
  ['reorder journal entries', (b) => {
    [b.manifest.journal[1], b.manifest.journal[2]] =
      [b.manifest.journal[2], b.manifest.journal[1]];
  }],
  ['reorder taint entries', (b) => { b.manifest.taint.reverse(); }],
  ['reorder transactions', (b) => { b.manifest.transactions.reverse(); }],
  ['truncate journal (drop last entry)', (b) => { b.manifest.journal.pop(); }],
  ['truncate journal (drop first entry)', (b) => { b.manifest.journal.shift(); }],
  ['truncate taint', (b) => { b.manifest.taint.pop(); }],
  ['truncate journal chain', (b) => { b.integrity.journalChain.pop(); }],
  ['insert journal entry', (b) => {
    b.manifest.journal.push({ kind: 'execute', phase: 'exploit', detail: 'extra', at: at(9), seq: 9, digest: 'D3', impersonated: false });
  }],
  ['delete manifest field', (b) => { delete b.manifest.config; }],
  ['add manifest field', (b) => { b.manifest.extra = 'smuggled'; }],
  ['add top-level field', (b) => { b.extra = 'smuggled'; }],
  ['bundleId', (b) => { b.bundleId = `sha256:${'a'.repeat(64)}`; }],
  ['manifest digest', (b) => { b.integrity.manifestDigest = 'b'.repeat(64); }],
  ['journal head', (b) => { b.integrity.journalHead = 'c'.repeat(64); }],
  ['merkle root', (b) => { b.integrity.journalMerkleRoot = 'd'.repeat(64); }],
  ['journal count', (b) => { b.integrity.journalCount = 99; }],
  ['format string', (b) => { b.format = 'suiforge-evidence-bundle-v2'; }],
  ['bundle version', (b) => { b.version = 2; }],
  ['strip signature', (b) => { delete b.signature; }],
  ['strip integrity', (b) => { delete b.integrity; }],
];

for (const [name, mutate] of tamperCases) {
  test(`tamper matrix FAILS: ${name}`, () => {
    const b = clone(signedBundle());
    mutate(b);
    const v = verifyPinned(b);
    assert.equal(v.ok, false, `tampered (${name}) must not verify`);
    assert.equal(v.status, 'failed');
    assert.ok(v.failures.length >= 1);
    for (const f of v.failures) {
      assert.match(f.code, /^[a-z][a-z0-9.-]*$/);
      assert.equal(typeof f.path, 'string');
      assert.ok(f.message.length > 0);
    }
  });
}

test('tamper matrix: truncated bundle file text fails, never throws', () => {
  const text = serializeEvidenceBundle(signedBundle());
  for (const cut of [text.slice(0, 40), text.slice(0, -10), '', 'not json', '[]', 'null']) {
    const v = verifyEvidenceBundleText(cut, {
      expectedFingerprint: signer.fingerprint,
    });
    assert.equal(v.ok, false);
    assert.equal(v.status, 'failed');
  }
  assert.equal(
    verifyEvidenceBundleText(text.slice(0, 40)).failures[0].code,
    'shape.parse',
  );
});

test('wrong key: bundle signed by another key fails the pinned fingerprint', () => {
  const foreign = signedBundle({}, attacker);
  // Self-consistent under its own key…
  assert.equal(verifyEvidenceBundle(foreign).ok, true);
  assert.match(
    verifyEvidenceBundle(foreign).warnings.join('\n'),
    /not pinned/,
  );
  // …but FAILS against the pinned signer, by fingerprint and by key.
  const byFp = verifyPinned(foreign);
  assert.equal(byFp.ok, false);
  assert.ok(byFp.failures.some((f) => f.code === 'signature.wrong-key'));
  const byKey = verifyEvidenceBundle(foreign, {
    expectedPublicKey: signer.publicPem,
  });
  assert.equal(byKey.ok, false);
  assert.ok(byKey.failures.some((f) => f.code === 'signature.wrong-key'));
});

test('wrong key: expectedBundleId pin rejects a different valid bundle', () => {
  const a = signedBundle();
  const other = signedBundle({ runId: 'run-evidence-2' });
  const v = verifyEvidenceBundle(other, {
    expectedFingerprint: signer.fingerprint,
    expectedBundleId: a.bundleId,
  });
  assert.equal(v.ok, false);
  assert.ok(v.failures.some((f) => f.code === 'bundle-id.not-pinned'));
});

test('unsigned bundle: fails by default, labelled pass only when allowed', () => {
  const unsigned = createEvidenceBundle(sampleInput());
  const strict = verifyEvidenceBundle(unsigned);
  assert.equal(strict.ok, false);
  assert.ok(strict.failures.some((f) => f.code === 'signature.missing'));
  const lax = verifyEvidenceBundle(unsigned, {
    requireSigned: false,
    expectedBundleId: unsigned.bundleId,
  });
  assert.equal(lax.ok, true, JSON.stringify(lax.failures));
  assert.equal(lax.status, 'unsigned');
  assert.equal(lax.signed, false);
  assert.match(lax.warnings.join('\n'), /unsigned bundle/);
  // Signing later produces a bundle that passes the strict policy.
  const later = signEvidenceBundle(unsigned, {
    signingKey: signer.pem, signedAt: at(3600),
  });
  assert.equal(verifyPinned(later).ok, true);
  assert.equal(later.bundleId, unsigned.bundleId);
  // Refuses to sign tampered evidence.
  const tampered = clone(unsigned);
  tampered.manifest.pin.checkpoint += 1;
  assert.throws(
    () => signEvidenceBundle(tampered, { signingKey: signer.pem }),
    /refusing to sign/,
  );
});

test('stamp lie re-signed with the real key still FAILS (recompute)', () => {
  // YELLOW run: setup deal. Attacker (or a lying signer) upgrades the
  // stamp to GREEN, recomputes integrity honestly, and re-signs with
  // the genuine key via raw crypto — signature + digest all valid.
  const yellowInput = sampleInput({
    taint: [
      { kind: 'deal', phase: 'setup', detail: 'deal 1 SUI', at: at(1), seq: 0 },
      { kind: 'execute', phase: 'exploit', detail: 'step', at: at(2), seq: 3 },
    ],
  });
  const yellow = createEvidenceBundle(yellowInput, {
    signingKey: signer.pem, signedAt: at(3600),
  });
  assert.equal(yellow.manifest.stamp.color, 'YELLOW');
  assert.equal(verifyPinned(yellow).ok, true);

  const forged = clone(yellow);
  forged.manifest.stamp = {
    ...forged.manifest.stamp, color: 'GREEN', reasons: [],
  };
  // Honest integrity recompute over the forged manifest (attacker can
  // do this — hashes are not secret), then a genuine-key signature.
  forged.integrity = computeEvidenceIntegrity(forged.manifest);
  forged.bundleId = `sha256:${forged.integrity.manifestDigest}`;
  const { signature: _old, ...covered } = forged;
  const { signature: _v, ...meta } = forged.signature;
  forged.signature = {
    ...meta,
    signature: cryptoSign(
      null,
      Buffer.from(canonicalEvidenceJson({
        domain: EVIDENCE_SIGNATURE_DOMAIN, bundle: covered, signer: meta,
      }), 'utf8'),
      signer.privateKey,
    ).toString('base64'),
  };
  const v = verifyPinned(forged);
  assert.equal(v.signatureVerified, true, 'signature itself is genuine');
  assert.equal(v.checks.integrity, true, 'digest honestly recomputed');
  assert.equal(v.ok, false, 'stamp lie must still fail');
  assert.ok(v.failures.some((f) => f.code === 'stamp.recompute-mismatch'));
});

test('labels alone never GREEN: uncorroborated exploit label grades YELLOW', () => {
  const noTransition = sampleInput({
    journal: sampleInput().journal.slice(1), // drop phase transition
  });
  const b = createEvidenceBundle(noTransition, {
    signingKey: signer.pem, signedAt: at(3600),
  });
  assert.equal(b.manifest.stamp.color, 'YELLOW');
  assert.equal(verifyPinned(b).ok, true);
});

test('only mainnet GREEN: testnet bundle grades YELLOW and verifies', () => {
  const b = signedBundle({ network: 'testnet' });
  assert.equal(b.manifest.stamp.color, 'YELLOW');
  assert.match(b.manifest.stamp.summary, /testnet/);
  assert.equal(verifyPinned(b).ok, true);
});

test('untrusted-by-pin engine caps YELLOW; pinned claim must be backed', () => {
  const userBinary = sampleInput({
    engine: {
      suiForkVersion: 'custom-build',
      binarySha256: `sha256:${'1'.repeat(64)}`,
      arch: 'x64', platform: 'linux', binarySource: 'explicit',
    },
  });
  const b = createEvidenceBundle(userBinary, {
    signingKey: signer.pem, signedAt: at(3600),
  });
  assert.equal(b.manifest.engine.pinTrust, 'untrusted-by-pin');
  assert.equal(b.manifest.stamp.color, 'YELLOW');
  assert.equal(verifyPinned(b).ok, true);
  // Builder refuses to mint an unbacked 'pinned' claim…
  assert.throws(
    () => createEvidenceBundle(sampleInput({
      engine: { ...userBinary.engine, pinTrust: 'pinned' },
    })),
    /refusing to mint pin evidence/,
  );
  // …including the other arch's pin digest claimed on x64.
  assert.throws(
    () => createEvidenceBundle(sampleInput({
      engine: {
        suiForkVersion: PIN.tag,
        binarySha256: ENGINE_PINS['linux-arm64'].binarySha256,
        arch: 'x64', platform: 'linux', pinTrust: 'pinned',
      },
    })),
    /refusing to mint pin evidence/,
  );
});

test('builder refusals: stamp mismatch, tx set mismatch, bad inputs', () => {
  const good = signedBundle();
  assert.throws(
    () => createEvidenceBundle(sampleInput({
      stamp: { ...good.manifest.stamp, color: 'RED' },
    })),
    /supplied stamp is RED but the journal grades GREEN/,
  );
  assert.throws(
    () => createEvidenceBundle(sampleInput({
      transactions: [{ digest: 'D1' }],
    })),
    /digest set does not match/,
  );
  assert.throws(
    () => createEvidenceBundle(sampleInput({ network: 'mainNet' })),
    /network must be/,
  );
  assert.throws(
    () => createEvidenceBundle(sampleInput({
      pin: { checkpoint: 0 },
    })),
    /positive integer/,
  );
  assert.throws(
    () => createEvidenceBundle(sampleInput({ config: { x: Infinity } })),
    /non-finite/,
  );
});

test('bundleFromRunRecord: re-derives stamp + trust, verifies', () => {
  const rec = {
    schemaVersion: 2,
    suiforgeVersion: '0.1.4',
    id: 'run-evidence-1',
    startedAt: at(0),
    network: 'mainnet',
    checkpoint: 354_855_174,
    forkedAtCheckpoint: 354_855_174,
    requestedCheckpoint: 354_855_174,
    configSnapshot: { whale: '0xabc', port: 9000, network: 'mainnet' },
    pinTimestampMs: Date.parse(at(0)) - 60_000,
    engineVersion: PIN.tag,
    engineBinaryPath: 'sui-fork',
    engineBinarySource: 'project',
    engineBinarySha256: PIN.binarySha256,
    engineBinaryPinned: true,
    engineBinaryTrust: 'pinned',
    seedAddresses: ['0xabc'],
    seedObjects: ['0x6'],
    seedManifestVerified: true,
    journal: sampleInput().journal,
    taint: sampleInput().taint,
    tests: [{ name: 'poc', ok: true }],
    attached: false,
    isolationEnabled: true,
    // Explicit false: unknown provenance caps below GREEN (G3), so a
    // GREEN-eligible record must record both flags as exactly false.
    customClientUsed: false,
    command: 'suiforge test tests/poc.fork.js',
    // Stored stamp lies (RED); bundle must re-derive, not trust it.
    stamp: { color: 'RED', reasons: ['stale'], summary: 'stale' },
  };
  const b = bundleFromRunRecord(rec, {
    arch: 'x64', platform: 'linux', createdAt: at(3600),
    signingKey: signer.pem, signedAt: at(3600),
  });
  assert.equal(b.manifest.stamp.color, 'GREEN');
  assert.equal(b.manifest.engine.pinTrust, 'pinned');
  assert.equal(verifyPinned(b).ok, true);
  // A record claiming pinned over a non-pin digest bundles untrusted.
  const lying = bundleFromRunRecord(
    { ...rec, engineBinarySha256: `sha256:${'2'.repeat(64)}` },
    { arch: 'x64', platform: 'linux', createdAt: at(3600),
      signingKey: signer.pem, signedAt: at(3600) },
  );
  assert.equal(lying.manifest.engine.pinTrust, 'untrusted-by-pin');
  assert.equal(lying.manifest.stamp.color, 'YELLOW');
  assert.equal(verifyPinned(lying).ok, true);
  // A record missing customClientUsed (unknown provenance) bundles
  // YELLOW, never GREEN, and verifies honestly (G3).
  const { customClientUsed: _omitted, ...unknownProv } = rec;
  const unknown = bundleFromRunRecord(unknownProv, {
    arch: 'x64', platform: 'linux', createdAt: at(3600),
    signingKey: signer.pem, signedAt: at(3600),
  });
  assert.equal(unknown.manifest.provenance.customClientUsed, null);
  assert.equal(unknown.manifest.stamp.color, 'YELLOW');
  assert.equal(verifyPinned(unknown).ok, true);
});

test('verify never throws on garbage', () => {
  for (const junk of [null, undefined, 42, 'x', [], { manifest: 1 },
    { format: 'suiforge-evidence-bundle', version: 1, manifest: {}, integrity: {} }]) {
    const v = verifyEvidenceBundle(junk);
    assert.equal(v.ok, false);
    assert.ok(v.failures.length >= 1);
  }
});
