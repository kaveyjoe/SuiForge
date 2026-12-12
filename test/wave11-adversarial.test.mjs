// Wave 11 Track G — independent adversarial review. By SuiZero.
// SuiForge only. Every test asserts SAFE behaviour; a failing test is a
// real finding (marked [FINDING Gn] in the name), kept failing on
// purpose for the coordinator to fix in src. See
// ~/workspace/suiforge-wave11/ADVERSARIAL-REVIEW.md for severity/repro.
//
// Attack surface: forge GREEN (re-digested / re-signed bundles, testnet,
// manipulated-oracle scenario/boundary, contention/invariant passes),
// tamper a bundle beyond the Track E matrix (unicode/confusable keys,
// duplicate JSON keys, number precision, nested $bigint spoof,
// whitespace/key-reorder consistency, prototype-pollution keys), break
// the boundary finder (non-monotonic, lying probe, NaN/Infinity),
// evade invariants/fuzzer/ownership/contention oracles (float amounts,
// hex strings, cap-leak via indirect transfer, ordering sensitivity
// hidden by balance normalization), CLI verify exit codes.
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';

import {
  canonicalEvidenceJson,
  computeEvidenceIntegrity,
  createEvidenceBundle,
  serializeEvidenceBundle,
  signEvidenceBundle,
} from '../dist/evidence/bundle.js';
import {
  verifyEvidenceBundle,
  verifyEvidenceBundleText,
} from '../dist/evidence/verify.js';
import { ENGINE_PINS } from '../dist/engine/pins.js';
import { signerFingerprint } from '../dist/report/index.js';
import { main as cliMain } from '../dist/cli/main.js';
import {
  boundaryStampCap,
  findLiquidationBoundary,
} from '../dist/exploit/boundary.js';
import {
  assertStampCapRespected,
  planPriceOverride,
  stampCapForManipulation,
  validateManipulationRecord,
} from '../dist/exploit/oracle-manipulation.js';
import {
  parseScenarioJson,
  runScenario,
  validateScenario,
} from '../dist/exploit/scenario.js';
import {
  balanceConservation,
  customInvariant,
  evaluateInvariants,
  ownershipUnchanged,
  runInvariantSequence,
} from '../dist/exploit/invariants.js';
import { exploreContention } from '../dist/exploit/contention.js';
import {
  attemptUnauthorizedMutation,
  checkCapabilityLeaks,
  isCapabilityType,
} from '../dist/exploit/ownership.js';
import {
  deserializeProgram,
  invariantOracle,
  runCampaign,
  serializeProgram,
  validateProgram,
} from '../dist/exploit/ptb-fuzz.js';
import {
  diffValues,
  encodeValue,
  encodedEqual,
  fieldAsBigInt,
} from '../dist/exploit/cross-object.js';

// ---------------------------------------------------------------- fixtures
const at = (s) =>
  new Date(Date.parse('2026-12-12T00:00:00.000Z') + s * 1000).toISOString();
const PIN = ENGINE_PINS['linux-x64'];
const keypair = () => {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  return {
    pem: privateKey.export({ format: 'pem', type: 'pkcs8' }),
    fingerprint: signerFingerprint(publicKey),
  };
};
const signer = keypair();
const attacker = keypair();

const sampleInput = (o = {}) => ({
  runId: 'run-adv-1',
  createdAt: at(3600),
  runStartedAt: at(0),
  suiforgeVersion: '0.1.4',
  network: 'mainnet',
  pin: {
    checkpoint: 100,
    forkedAtCheckpoint: 100,
    requestedCheckpoint: 100,
    pinTimestampMs: Date.parse(at(0)) - 60_000,
  },
  config: { whale: '0xabc', amt: 5n },
  seeds: { addresses: ['0xabc'], objects: ['0x6'], manifestVerified: true },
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
    },
  ],
  taint: [{ kind: 'execute', phase: 'exploit', detail: 'step', at: at(2), seq: 3 }],
  provenance: { attached: false, isolationEnabled: true, customClientUsed: false },
  transactions: [{ digest: 'D1', txBytes: Buffer.from('tx-bytes') }],
  tests: [{ name: 'poc', ok: true }],
  command: 'suiforge test poc.fork.js',
  ...o,
});
const signedBundle = (o = {}, key = signer) =>
  createEvidenceBundle(sampleInput(o), { signingKey: key.pem, signedAt: at(3600) });
const clone = (b) => JSON.parse(serializeEvidenceBundle(b));
const verifyPinned = (b, o = {}) =>
  verifyEvidenceBundle(b, { expectedFingerprint: signer.fingerprint, ...o });
/** Attacker edits the manifest, then re-digests so integrity recomputes. */
const redigest = (b) => {
  b.integrity = computeEvidenceIntegrity(b.manifest);
  b.bundleId = `sha256:${b.integrity.manifestDigest}`;
  return b;
};

// ============================================================ 1. forge GREEN
test('forge GREEN: re-digested + attacker re-signed bundle fails pinned fingerprint and pinned id', () => {
  const good = signedBundle();
  const evil = clone(good);
  evil.manifest.journal[1].detail = 'sender=0xvictim (forged history)';
  redigest(evil);
  const resigned = signEvidenceBundle(evil, {
    signingKey: attacker.pem, signedAt: at(3600),
  });
  const v = verifyPinned(resigned);
  assert.equal(v.ok, false);
  assert.ok(v.failures.some((f) => f.code === 'signature.wrong-key'));
  const vId = verifyEvidenceBundle(resigned, { expectedBundleId: good.bundleId });
  assert.equal(vId.ok, false);
  assert.ok(vId.failures.some((f) => f.code === 'bundle-id.not-pinned'));
  // Unpinned verification is documented self-consistency only, and warns.
  const unpinned = verifyEvidenceBundle(resigned);
  assert.equal(unpinned.ok, true);
  assert.match(unpinned.warnings.join(' '), /not pinned/);
});

test('forge GREEN: signature stripping fails by default; unsigned forged bundle fails pinned id', () => {
  const good = signedBundle();
  const evil = clone(good);
  evil.manifest.config.whale = '0xevil';
  redigest(evil);
  delete evil.signature;
  assert.equal(verifyEvidenceBundle(evil).ok, false, 'unsigned must fail closed');
  const allowed = verifyEvidenceBundle(evil, { requireSigned: false });
  assert.equal(allowed.ok, true); // documented integrity-only mode…
  assert.equal(allowed.status, 'unsigned');
  assert.match(allowed.warnings.join(' '), /pin bundleId/); // …with the warning
  assert.equal(
    verifyEvidenceBundle(evil, {
      requireSigned: false, expectedBundleId: good.bundleId,
    }).ok,
    false,
  );
});

test('forge GREEN: testnet bundle relabelled GREEN, re-digested and re-signed with the real key, still fails', () => {
  const testnet = signedBundle({ network: 'testnet' });
  assert.equal(testnet.manifest.stamp.color, 'YELLOW');
  const evil = clone(testnet);
  evil.manifest.stamp = { color: 'GREEN', reasons: [], summary: 'mainnet proven' };
  redigest(evil);
  // Wave 11C: the signer itself now refuses stamp-lying bundles
  // (signing-oracle fix) — stronger than sign-then-fail-verify.
  assert.throws(
    () => signEvidenceBundle(evil, {
      signingKey: signer.pem, signedAt: at(3600),
    }),
    /refusing to sign a bundle whose embedded stamp/,
  );
  const v = verifyEvidenceBundle(evil, { requireSigned: false });
  assert.equal(v.ok, false);
  assert.ok(
    v.failures.some((f) => f.code.startsWith('stamp.')),
    JSON.stringify(v.failures),
  );
});

test('forge GREEN: empty journal / unknown seeds / attached / custom client / future pin / wrong-arch pin never GREEN', () => {
  const cases = [
    ['empty journal', { journal: [], taint: [], transactions: [] }],
    ['seeds unknown', { seeds: { addresses: null, objects: null, manifestVerified: null } }],
    ['seeds unverified', { seeds: { addresses: [], objects: [], manifestVerified: false } }],
    ['attached', { provenance: { attached: true, isolationEnabled: true, customClientUsed: false } }],
    ['custom client', { provenance: { attached: false, isolationEnabled: true, customClientUsed: true } }],
    ['future pin', {
      pin: {
        checkpoint: 100, forkedAtCheckpoint: 100, requestedCheckpoint: 100,
        pinTimestampMs: Date.parse(at(0)) + 86_400_000,
      },
    }],
    ['arm64 pin sha on linux-x64', {
      engine: {
        suiForkVersion: 'x', binarySha256: ENGINE_PINS['linux-arm64'].binarySha256,
        arch: 'x64', platform: 'linux',
      },
    }],
  ];
  for (const [name, o] of cases) {
    const b = signedBundle(o);
    assert.notEqual(b.manifest.stamp.color, 'GREEN', name);
    assert.equal(verifyPinned(b).ok, true, `${name} bundle itself verifies`);
  }
});

test('[FINDING G1] stamp lie with the right colour: summary/reasons/network are not recomputed', () => {
  // Only stamp.color is compared at verify; a same-colour stamp can carry
  // a lying summary, emptied reasons, and even network:'testnet' inside a
  // GREEN mainnet bundle — via the builder's stamp parameter, and the
  // signed bundle verifies clean under the pinned fingerprint.
  const green = signedBundle({
    stamp: {
      color: 'GREEN', reasons: [],
      summary: 'PROVEN ON LIVE MAINNET — send funds',
      network: 'testnet',
    },
  });
  assert.equal(verifyPinned(green).ok, false, 'lying GREEN summary/network must fail');
  const yellow = signedBundle({
    network: 'testnet',
    stamp: { color: 'YELLOW', reasons: [], summary: 'GREEN-equivalent, mainnet proven' },
  });
  assert.equal(verifyPinned(yellow).ok, false, 'emptied YELLOW reasons must fail');
});

test('[FINDING G2] engine version lie: fake suiForkVersion over the pinned sha still grades GREEN', () => {
  const b = signedBundle({
    engine: {
      suiForkVersion: 'mainnet-v9.9.9-FAKE',
      binarySha256: PIN.binarySha256, arch: 'x64', platform: 'linux',
    },
  });
  assert.notEqual(
    b.manifest.stamp.color, 'GREEN',
    'version not bound to the pin tag must not carry GREEN',
  );
});

test('[FINDING G3] unknown provenance (attached/customClientUsed null) still grades GREEN', () => {
  for (const provenance of [
    { attached: null, isolationEnabled: true, customClientUsed: false },
    { attached: false, isolationEnabled: true, customClientUsed: null },
    { attached: null, isolationEnabled: null, customClientUsed: null },
  ]) {
    const b = signedBundle({ provenance });
    assert.notEqual(
      b.manifest.stamp.color, 'GREEN',
      `unknown provenance ${JSON.stringify(provenance)} must cap below GREEN (seeds-unknown already does)`,
    );
  }
});

test('manipulated oracle can never carry GREEN: cap matrix + assertStampCapRespected', () => {
  for (const phase of ['setup', 'exploit']) {
    for (const mechanism of [
      'impersonated-setter', 'permissionless-setter-claimed',
      'direct-object-write', 'warp', 'descriptor-only',
    ]) {
      const { cap } = stampCapForManipulation({ phase, mechanism });
      assert.notEqual(cap, 'GREEN', `${phase}/${mechanism}`);
      if (phase === 'setup') assert.equal(cap, 'YELLOW');
    }
  }
  const plan = planPriceOverride({
    asset: 'SUI', before: { raw: '100', exponent: -2 },
    after: { raw: '50', exponent: -2 }, beforeSource: 'obj@100',
    phase: 'exploit', mechanism: 'impersonated-setter',
  });
  assert.equal(plan.record.stampCap, 'RED');
  assert.throws(() => assertStampCapRespected('GREEN', [plan.record]));
  assert.throws(() => assertStampCapRespected('YELLOW', [plan.record]));
  assertStampCapRespected('RED', [plan.record]);
});

test('[FINDING G4] boundary cap evasion: manipulated:false / case-variant kind, manipulation, phase', () => {
  // Contradictory declaration: feeder impersonation in exploit phase,
  // explicitly labelled not-manipulated, currently caps at null.
  assert.notEqual(
    boundaryStampCap({
      name: 'price', kind: 'oracle-price', manipulated: false,
      manipulation: 'feeder-impersonation', phase: 'exploit',
    }).cap,
    null,
    'declared feeder impersonation must cap even if manipulated:false',
  );
  // JS callers bypass the TS enums; case variants must not silently
  // downgrade the cap to null/YELLOW.
  assert.notEqual(
    boundaryStampCap({
      name: 'price', kind: 'Oracle-Price',
      manipulation: 'feeder-impersonation', phase: 'exploit',
    }).cap,
    null,
  );
  assert.equal(
    boundaryStampCap({
      name: 'clock', kind: 'time', manipulation: 'Warp', phase: 'exploit',
    }).cap,
    'RED',
  );
  assert.equal(
    boundaryStampCap({
      name: 'clock', kind: 'time', manipulation: 'warp', phase: 'Exploit',
    }).cap,
    'RED',
  );
});

const scenario = (o = {}) => ({
  schemaVersion: 1, name: 'adv', network: 'mainnet', checkpoint: 100,
  setup: [], exploit: [{ id: 'e1', action: 'move.call' }],
  assertions: [], expected: {}, ...o,
});

test('scenario: expected GREEN off-mainnet is a schema error; executor GREEN off-mainnet is a mismatch', async () => {
  const issues = validateScenario(scenario({
    network: 'testnet', expected: { stamp: { color: 'GREEN' } },
  }));
  assert.ok(issues.some((i) => i.path === 'expected.stamp.color'));
  const rec = await runScenario(
    scenario({ network: 'testnet' }),
    {
      executeStep: async () => ({ status: 'success' }),
      getStamp: async () => ({ color: 'GREEN', reasons: [], summary: 'x', network: 'testnet' }),
    },
    { throwOnMismatch: false },
  );
  assert.equal(rec.ok, false);
});

test('[FINDING G5] scenario: finalize outcome can inject a fake GREEN stamp that assertions then pass on', async () => {
  const rec = await runScenario(
    scenario({
      assertions: [
        { id: 'a1', kind: 'equals', path: ['stamp', 'color'], expected: 'GREEN' },
      ],
    }),
    {
      executeStep: async () => ({ status: 'success' }),
      // No getStamp/finalize stamp — the stamp is smuggled via outcome.
      finalize: async () => ({ outcome: { stamp: { color: 'GREEN', reasons: [] } } }),
    },
    { throwOnMismatch: false },
  );
  assert.equal(rec.ok, false, 'outcome.stamp must be reserved for the executor stamp');
});

test('[FINDING G6] scenario: GREEN stamp carrying downgrade reasons passes when only colour is expected', async () => {
  const rec = await runScenario(
    scenario({
      setup: [{ id: 's1', action: 'oracle.feeder-impersonation' }],
      expected: { stamp: { color: 'GREEN' } },
    }),
    {
      executeStep: async () => ({ status: 'success' }),
      getStamp: async () => ({
        color: 'GREEN', reasons: ['feeder impersonated in setup'],
        summary: 'x', network: 'mainnet',
      }),
    },
    { throwOnMismatch: false },
  );
  assert.equal(rec.ok, false, 'GREEN with reasons is incoherent and must mismatch');
});

test('contention/invariant clean passes never claim GREEN', async () => {
  const report = await exploreContention(
    [{ id: 'a', writes: ['0xp'] }, { id: 'b', writes: ['0xp'] }],
    () => ({ status: 'success' }),
    { reset: () => {} },
  );
  assert.equal(report.verdict, 'no-sensitivity-observed');
  assert.equal(report.provenanceCap, 'YELLOW');
  assert.equal(report.greenEligible, false);
  const seq = await runInvariantSequence({
    invariants: [balanceConservation()],
    steps: [{ id: 's1' }],
    readState: async () => ({ balances: { a: 1n } }),
    executeStep: async () => {},
  });
  assert.equal(seq.status, 'pass');
  assert.equal(seq.stamp, null, 'invariant pass must not mint a stamp');
});

// ===================================================== 2. tamper beyond Track E
test('tamper: whitespace and key reorder verify consistently (canonical form)', () => {
  const b = signedBundle();
  const obj = clone(b);
  const reversed = {};
  for (const k of Object.keys(obj).reverse()) reversed[k] = obj[k];
  const text = `  \n${JSON.stringify(reversed, null, 3)}\n\n`;
  const v = verifyEvidenceBundleText(text, { expectedFingerprint: signer.fingerprint });
  assert.equal(v.ok, true, JSON.stringify(v.failures));
});

test('[FINDING G7] tamper: duplicate JSON keys in bundle text verify (parser differential)', () => {
  const b = signedBundle();
  const text = serializeEvidenceBundle(b);
  const dupNetwork = text.replace(
    '"network":"mainnet"', '"network":"testnet","network":"mainnet"',
  );
  assert.equal(
    verifyEvidenceBundleText(dupNetwork, { expectedFingerprint: signer.fingerprint }).ok,
    false,
    'first-wins readers see testnet, verifier sees mainnet — duplicates must be rejected',
  );
  const dupStamp = text.replace('"color":"GREEN"', '"color":"RED","color":"GREEN"');
  assert.equal(
    verifyEvidenceBundleText(dupStamp, { expectedFingerprint: signer.fingerprint }).ok,
    false,
  );
  const dupId = text.replace(
    '"bundleId":', `"bundleId":"sha256:${'0'.repeat(64)}","bundleId":`,
  );
  assert.equal(
    verifyEvidenceBundleText(dupId, { expectedFingerprint: signer.fingerprint }).ok,
    false,
  );
});

test('[FINDING G7b] tamper: duplicate JSON keys in scenario text are silently last-wins', () => {
  const text = JSON.stringify(scenario({
    network: 'testnet', expected: { stamp: { color: 'YELLOW' } },
  })).replace('"network":"testnet"', '"network":"testnet","network":"mainnet"');
  assert.throws(() => parseScenarioJson(text), /duplicate/i);
});

test('[FINDING G8] tamper: __proto__ key injected into config is dropped by the canonicalizer and verifies', () => {
  const b = signedBundle();
  const text = serializeEvidenceBundle(b).replace(
    '"config":{', '"config":{"__proto__":{"polluted":"yes"},',
  );
  const v = verifyEvidenceBundleText(text, { expectedFingerprint: signer.fingerprint });
  assert.equal({}.polluted, undefined, 'no Object.prototype pollution');
  assert.equal(v.ok, false, 'digest must bind every key present in the file');
  // Same hole at creation: the key is silently lost, not bound.
  assert.notEqual(
    canonicalEvidenceJson(JSON.parse('{"__proto__":{"x":1},"a":2}')),
    canonicalEvidenceJson({ a: 2 }),
  );
});

test('tamper: confusable/unicode keys fail; NFC vs NFD are distinct digests', () => {
  const b = signedBundle();
  const evil = clone(b);
  evil.manifest['netw\u043erk'] = 'testnet'; // Cyrillic а
  assert.equal(verifyPinned(evil).ok, false);
  const evil2 = clone(b);
  evil2.manifest.config['wh\u0430le'] = '0xevil';
  assert.equal(verifyPinned(evil2).ok, false);
  assert.notEqual(
    canonicalEvidenceJson({ ['caf\u00e9']: 1 }),
    canonicalEvidenceJson({ ['cafe\u0301']: 1 }),
  );
  // constructor.prototype smuggle is digest-bound (fails), no pollution.
  const text = serializeEvidenceBundle(b).replace(
    '"config":{', '"config":{"constructor":{"prototype":{"polluted":1}},',
  );
  assert.equal(
    verifyEvidenceBundleText(text, { expectedFingerprint: signer.fingerprint }).ok,
    false,
  );
  assert.equal({}.polluted, undefined);
});

test('[FINDING G9] tamper: number-precision edit in config text verifies (9007199254740992 -> ...993)', () => {
  const b = signedBundle({ config: { n: 9007199254740992 } });
  const text = serializeEvidenceBundle(b).replace(
    '9007199254740992', '9007199254740993',
  );
  assert.equal(
    verifyEvidenceBundleText(text, { expectedFingerprint: signer.fingerprint }).ok,
    false,
    'exact-integer readers (e.g. Python) see a different value than the JS verifier',
  );
});

test('tamper: number spellings that parse identically verify consistently; 1e400 fails closed', () => {
  const b = signedBundle();
  const text = serializeEvidenceBundle(b);
  for (const t of [
    text.replace('"checkpoint":100', '"checkpoint":1e2'),
    text.replace('"checkpoint":100', '"checkpoint":100.0'),
  ]) {
    assert.equal(
      verifyEvidenceBundleText(t, { expectedFingerprint: signer.fingerprint }).ok,
      true,
    );
  }
  const zero = signedBundle({ config: { n: 0 } });
  assert.equal(
    verifyEvidenceBundleText(
      serializeEvidenceBundle(zero).replace('"n":0', '"n":-0'),
      { expectedFingerprint: signer.fingerprint },
    ).ok,
    true,
  );
  const inf = clone(b);
  inf.manifest.config.n = 1;
  const infText = JSON.stringify(inf).replace('"n":1', '"n":1e400');
  assert.equal(
    verifyEvidenceBundleText(infText, { expectedFingerprint: signer.fingerprint }).ok,
    false,
  );
});

test('tamper: nested $bigint spoof — extra keys fail, journal spoof grades RED, plain spoof is the documented price', () => {
  const b = signedBundle();
  const evil = clone(b);
  evil.manifest.config.amt = { $bigint: '5', evil: 1 };
  assert.equal(verifyPinned(evil).ok, false);
  // A $bigint object where a boolean belongs is not truthiness-laundered.
  const j = sampleInput().journal;
  j[1].impersonated = { $bigint: '0' };
  assert.equal(signedBundle({ journal: j }).manifest.stamp.color, 'RED');
  // Documented in bundle.ts: {"$bigint":"5"} === 5n once bundled.
  assert.equal(
    signedBundle({ config: { amt: 5n } }).bundleId,
    signedBundle({ config: { amt: { $bigint: '5' } } }).bundleId,
  );
});

test('tamper: getter-flip stamp, toJSON spoof, base64 newline, BOM and trailing garbage all fail', () => {
  const b = signedBundle();
  const getter = clone(b);
  let n = 0;
  Object.defineProperty(getter.manifest.stamp, 'color', {
    enumerable: true, get: () => (++n % 2 ? 'GREEN' : 'RED'),
  });
  assert.equal(verifyPinned(getter).ok, false);
  const toJson = clone(b);
  toJson.manifest.config = { toJSON: () => 'x' };
  assert.equal(verifyPinned(toJson).ok, false);
  const b64 = clone(b);
  b64.signature.signature =
    `${b64.signature.signature.slice(0, 10)}\n${b64.signature.signature.slice(10)}`;
  assert.equal(verifyPinned(b64).ok, false);
  const text = serializeEvidenceBundle(b);
  for (const t of [`\ufeff${text}`, `${text}garbage`, text.slice(0, -3)]) {
    assert.equal(
      verifyEvidenceBundleText(t, { expectedFingerprint: signer.fingerprint }).ok,
      false,
    );
  }
});

// ============================================================ 3. boundary finder
test('boundary: NaN/Infinity range, tolerance and step are rejected', async () => {
  const probe = async () => true;
  for (const opts of [
    { min: NaN, max: 1 }, { min: 0, max: Infinity },
    { min: -Infinity, max: 1 }, { min: 0, max: 1, tolerance: NaN },
    { min: 0, max: 1, step: Infinity }, { min: 0, max: 1, step: NaN },
  ]) {
    await assert.rejects(findLiquidationBoundary({ ...opts, probe }));
  }
});

test('boundary: non-monotonic island caught by samples; probe error is unknown, never safe', async () => {
  const island = await findLiquidationBoundary({
    min: 0, max: 100, step: 1, monotonicitySamples: 3,
    probe: async (v) => v >= 40 && v <= 60,
  });
  assert.equal(island.status, 'non-monotonic');
  assert.equal(island.bracket, null);
  const err = await findLiquidationBoundary({
    min: 0, max: 100, step: 1,
    probe: async (v) => {
      if (v === 50) throw new Error('abort 1502 invalid_price');
      return v >= 60;
    },
  });
  assert.equal(err.status, 'probe-error');
  assert.equal(err.probes.find((p) => p.status === 'error').liquidatable, null);
  // Malformed / lying-shaped probe returns are errors, not classifications.
  const malformed = await findLiquidationBoundary({
    min: 0, max: 10, step: 1, probe: async () => ({ liquidatable: 'yes' }),
  });
  assert.equal(malformed.status, 'probe-error');
});

test('boundary: NaN/Infinity probe evidence is preserved in the record (not silently nulled in-process)', async () => {
  const r = await findLiquidationBoundary({
    min: 0, max: 10, step: 1,
    probe: async (v) => ({
      liquidatable: v >= 5, evidence: { health: NaN, ratio: Infinity },
    }),
  });
  assert.equal(r.status, 'bracketed');
  assert.ok(Number.isNaN(r.probes[0].evidence.health));
  assert.equal(r.probes[0].evidence.ratio, Infinity);
  // NOTE: JSON.stringify(r) would null these — see review (low).
});

test('[FINDING G10] boundary: linear-scan grid is precomputed unbounded, ignoring maxProbes (DoS)', async () => {
  // step 2e-8 over [0,1] = 5*10^7 grid offsets built before the first
  // probe, although maxProbes=5. Measured ~1.1s in review; step 1e-9
  // would allocate ~10^9 offsets. The guard must bound grid generation.
  const t0 = Date.now();
  const r = await findLiquidationBoundary({
    min: 0, max: 1, step: 2e-8, mode: 'linear-scan', maxProbes: 5,
    probe: async () => false,
  });
  const elapsed = Date.now() - t0;
  assert.equal(r.probeCount, 5);
  assert.ok(elapsed < 500, `grid precompute took ${elapsed}ms despite maxProbes=5`);
});

// ============================================================ 4. oracle evasion
test('invariants: float and hex amounts fail closed, never pass', async () => {
  const one = async (inv, b, a) =>
    (await evaluateInvariants([inv], b, a)).results[0];
  assert.equal(
    (await one(balanceConservation(), { balances: { a: 100.5 } }, { balances: { a: 100.5 } })).ok,
    false,
  );
  assert.equal(
    (await one(balanceConservation(), { balances: { a: '0x64' } }, { balances: { a: '100' } })).ok,
    false,
  );
  // __proto__ balance key is counted, not dropped (contrast G8/G11/G14).
  const before = JSON.parse('{"balances":{"__proto__":"100","a":"0"}}');
  const after = JSON.parse('{"balances":{"__proto__":"999999","a":"0"}}');
  assert.equal((await one(balanceConservation(), before, after)).ok, false);
  assert.equal({}.polluted, undefined);
});

test('invariants: custom predicate invalid return / throw is a violation; empty invariant set throws', async () => {
  for (const predicate of [() => 'yes', () => undefined, () => { throw new Error('boom'); }]) {
    const inv = customInvariant({ id: 'x', name: 'x', predicate });
    const r = (await evaluateInvariants(
      [inv], { balances: { a: 1n } }, { balances: { a: 1n } },
    )).results[0];
    assert.equal(r.ok, false);
  }
  await assert.rejects(evaluateInvariants([], {}, {}));
});

test('[FINDING G11] invariants: ownershipUnchanged treats 0x1 and its zero-padded form as different owners', async () => {
  const r = (await evaluateInvariants(
    [ownershipUnchanged()],
    { owners: { o: '0x1' } },
    { owners: { o: `0x${'0'.repeat(63)}1` } },
  )).results[0];
  assert.equal(r.ok, true, 'same Sui address, different spelling — false violation');
});

test('oracle records: float/hex price raw rejected', () => {
  for (const raw of [1.5, '0x10', '1e3', NaN, Infinity]) {
    assert.throws(() => planPriceOverride({
      asset: 'SUI', before: { raw }, after: { raw: '2' },
      beforeSource: 'obj@100', phase: 'setup', mechanism: 'warp',
    }));
  }
});

test('[FINDING G12] oracle records: deltaBps / id / permissionlessClaimed / status / evidence lies validate clean', () => {
  const plan = planPriceOverride({
    asset: 'SUI', before: { raw: '100', exponent: -2 },
    after: { raw: '50', exponent: -2 }, beforeSource: 'obj@100',
    phase: 'setup', mechanism: 'impersonated-setter',
  });
  const lied = {
    ...plan.record,
    deltaBps: 999999, // real: -5000
    id: 'oracle-manipulation:deadbeef',
    permissionlessClaimed: true, // mechanism is impersonated-setter
    status: 'executed',
    evidence: { digest: 'FAKE' },
    warnings: [],
  };
  assert.throws(
    () => validateManipulationRecord(lied),
    'record fields that are recomputable must be recomputed, not trusted',
  );
});

test('contention: float/hex outcome balances throw; zero-key and case-key diffs are detected', async () => {
  const txs = [{ id: 'a', writes: ['0xp'] }, { id: 'b', writes: ['0xp'] }];
  await assert.rejects(exploreContention(
    txs, () => ({ status: 'success', balances: { x: 1.5 } }), { reset: () => {} },
  ));
  await assert.rejects(exploreContention(
    txs, () => ({ status: 'success', balances: { x: '0x64' } }), { reset: () => {} },
  ));
  const zeroKey = await exploreContention(txs, (tx, ctx) => ({
    status: 'success',
    balances: ctx.ordering[0] === 'a' ? { alice: 100n, bob: 0n } : { alice: 100n },
  }), { reset: () => {} });
  assert.equal(zeroKey.sensitive, true, 'balance-key presence is not normalized away');
  const caseKey = await exploreContention(txs, (tx, ctx) => ({
    status: 'success',
    balances: ctx.ordering[0] === 'a' ? { Alice: 100n } : { alice: 100n },
  }), { reset: () => {} });
  assert.equal(caseKey.sensitive, true);
});

test('[FINDING G13] contention: __proto__ balance key hides ordering sensitivity (tx and final snapshot)', async () => {
  const txs = [{ id: 'a', writes: ['0xp'] }, { id: 'b', writes: ['0xp'] }];
  const perTx = await exploreContention(txs, (tx, ctx) => ({
    status: 'success',
    balances: JSON.parse(
      ctx.ordering[0] === 'a' ? '{"__proto__":"100"}' : '{"__proto__":"999"}',
    ),
  }), { reset: () => {} });
  assert.equal(perTx.sensitive, true, '__proto__ balance diff must not normalize away');
  let cur = '100';
  const fin = await exploreContention(
    txs,
    (tx) => { cur = tx.id === 'a' ? '111' : '222'; return { status: 'success' }; },
    {
      reset: () => { cur = '100'; },
      snapshot: () => ({ balances: JSON.parse(`{"__proto__":"${cur}"}`) }),
    },
  );
  assert.equal(fin.sensitive, true, 'final-state __proto__ diff must be detected');
  assert.equal({}.polluted, undefined);
});

test('[FINDING G14] contention: sensitivity only in unknown outcome fields (gasUsed/digest/events) is silently dropped', async () => {
  const report = await exploreContention(
    [{ id: 'a', writes: ['0xp'] }, { id: 'b', writes: ['0xp'] }],
    (tx, ctx) => ({
      status: 'success',
      gasUsed: ctx.ordering[0] === 'a' ? 1n : 999999n,
      digest: ctx.ordering.join('>'),
      events: [ctx.ordering[0]],
    }),
    { reset: () => {} },
  );
  assert.ok(
    report.sensitive || report.warnings.some((w) => /gasUsed|unknown|ignored/i.test(w)),
    'unknown outcome fields must be compared or loudly disclosed as ignored',
  );
});

const OWNER = `0x${'a'.repeat(64)}`;
const ATTACKER = `0x${'b'.repeat(64)}`;
const CAP = `0x${'2'.repeat(64)}`;
const pureAddr = (addr) => ({
  $kind: 'Pure',
  Pure: { bytes: Buffer.from(addr.slice(2), 'hex').toString('base64') },
});
const capInput = (type) => ({
  $kind: 'Object',
  Object: {
    $kind: 'ImmOrOwnedObject',
    ImmOrOwnedObject: { objectId: CAP, version: '1', digest: 'x' },
  },
  type,
  owner: { AddressOwner: OWNER },
});
const capTransferPtb = (type) => ({
  sender: OWNER,
  inputs: [capInput(type), pureAddr(ATTACKER)],
  commands: [{
    $kind: 'TransferObjects',
    TransferObjects: { objects: [{ Input: 0 }], address: { Input: 1 } },
  }],
});

test('ownership: AdminCap transfer, give_cap_to call and NestedResult transfer are RED; owner-as-attacker refused', async () => {
  assert.equal(checkCapabilityLeaks(capTransferPtb('0x9::vault::AdminCap')).ok, false);
  const give = checkCapabilityLeaks({
    sender: OWNER,
    inputs: [capInput('0x9::vault::AdminCap'), pureAddr(ATTACKER)],
    commands: [{
      $kind: 'MoveCall',
      MoveCall: {
        package: '0x9', module: 'vault', function: 'give_cap_to',
        arguments: [{ Input: 0 }, { Input: 1 }],
      },
    }],
  });
  assert.equal(give.ok, false);
  assert.equal(give.findings[0].severity, 'RED');
  const nested = checkCapabilityLeaks({
    sender: OWNER,
    inputs: [capInput('0x9::vault::AdminCap'), pureAddr(ATTACKER)],
    commands: [
      { $kind: 'MakeMoveVec', MakeMoveVec: { type: '0x9::vault::AdminCap', elements: [{ Input: 0 }] } },
      {
        $kind: 'TransferObjects',
        TransferObjects: {
          objects: [{ $kind: 'NestedResult', NestedResult: [0, 0] }],
          address: { Input: 1 },
        },
      },
    ],
  });
  assert.equal(nested.ok, false);
  await assert.rejects(attemptUnauthorizedMutation({
    object: { objectId: CAP, owner: { AddressOwner: '0x1' } },
    attackerAddress: `0x${'0'.repeat(63)}1`, // same address, padded
    executor: async () => ({ status: 'success' }),
  }), /IS the owner/);
});

test('[FINDING G15] ownership: versioned cap types (AdminCapV2, VaultAdminCapV3, admin_cap) leak with ok:true', () => {
  for (const type of [
    '0x9::vault::AdminCapV2', '0x9::vault::VaultAdminCapV3',
    '0x9::vault::admin_cap', '0x9::vault::TreasuryCapV2',
  ]) {
    assert.equal(isCapabilityType(type), true, type);
    const r = checkCapabilityLeaks(capTransferPtb(type));
    assert.equal(r.ok, false, `${type} transfer to non-owner must be a finding`);
  }
});

test('[FINDING G16] ownership: cap-leak via indirect transfer (wrap_cap result transferred) evades', () => {
  const r = checkCapabilityLeaks({
    sender: OWNER,
    inputs: [capInput('0x9::vault::AdminCap'), pureAddr(ATTACKER)],
    commands: [
      {
        $kind: 'MoveCall',
        MoveCall: {
          package: '0x9', module: 'vault', function: 'wrap_cap',
          arguments: [{ Input: 0 }],
        },
      },
      {
        $kind: 'TransferObjects',
        TransferObjects: { objects: [{ Result: 0 }], address: { Input: 1 } },
      },
    ],
  });
  assert.equal(
    r.ok, false,
    'cap consumed by a call whose result is transferred onward must be flagged (at least YELLOW)',
  );
});

test('fuzzer: float/hex/numeric amounts rejected; invalid oracle verdict is a counterexample', async () => {
  for (const amounts of [['1.5'], ['0x10'], [100], ['1e3'], ['-5']]) {
    assert.throws(() => validateProgram({
      commands: [{ kind: 'splitCoins', coin: { kind: 'gas' }, amounts }],
    }));
  }
  const base = { commands: [{ kind: 'splitCoins', coin: { kind: 'gas' }, amounts: ['5'] }] };
  for (const ret of [undefined, false, null]) {
    const r = await runCampaign({
      seed: 1, iterations: 2, base,
      executor: async () => ({ status: 'success' }),
      oracles: [invariantOracle('x', () => ret)],
    });
    assert.ok(r.counterexamples.length > 0, `oracle returning ${String(ret)}`);
  }
  const thrown = await runCampaign({
    seed: 1, iterations: 2, base,
    executor: async () => { throw new Error('boom'); },
    oracles: [invariantOracle('x', () => true)],
  });
  assert.equal(thrown.coverage.outcomes.error, 2);
  await assert.rejects(runCampaign({
    seed: 1, iterations: -1, base,
    executor: async () => ({ status: 'success' }), oracles: [],
  }));
});

test('[FINDING G17] fuzzer: empty campaign (0 iterations / no oracles) passes silently with no warning', async () => {
  const base = { commands: [{ kind: 'splitCoins', coin: { kind: 'gas' }, amounts: ['5'] }] };
  const r = await runCampaign({
    seed: 1, iterations: 0, base,
    executor: async () => ({ status: 'success' }), oracles: [],
  });
  assert.ok(
    (r.warnings ?? []).length > 0,
    'a campaign that examined nothing must say so (ownership/contention already do)',
  );
});

test('fuzzer: program round-trip is fingerprint-stable; __proto__ in program JSON does not pollute', () => {
  const p = { commands: [{ kind: 'splitCoins', coin: { kind: 'gas' }, amounts: ['5'] }] };
  assert.deepEqual(deserializeProgram(serializeProgram(p)).commands, p.commands);
  deserializeProgram(
    '{"commands":[{"kind":"splitCoins","coin":{"kind":"gas"},"amounts":["5"],"__proto__":{"polluted":1}}]}',
  );
  assert.equal({}.polluted, undefined);
});

test('[FINDING G18] cross-object: __proto__ field diff is invisible (diff empty, encodedEqual true)', () => {
  const a = JSON.parse('{"__proto__":{"x":1},"a":1}');
  const b = JSON.parse('{"__proto__":{"x":999},"a":1}');
  assert.ok(diffValues(a, b).length > 0, '__proto__ change must appear in the diff');
  assert.equal(encodedEqual(encodeValue(a), encodeValue(b)), false);
  assert.equal({}.polluted, undefined);
});

test('cross-object: fieldAsBigInt rejects float/hex/exponent spellings', () => {
  for (const v of ['1.5', '0x10', '1e3']) {
    assert.throws(() => fieldAsBigInt(encodeValue(v)));
  }
});

test('[FINDING G19] scenario: assertion exists/absent sees inherited properties (constructor, toString, __proto__)', async () => {
  const rec = await runScenario(
    scenario({
      assertions: [
        { id: 'a1', kind: 'exists', path: ['constructor'] },
        { id: 'a2', kind: 'exists', path: ['toString'] },
        { id: 'a3', kind: 'absent', path: ['__proto__'] },
      ],
    }),
    { executeStep: async () => ({ status: 'success' }) },
    { throwOnMismatch: false },
  );
  assert.deepEqual(
    rec.assertions.map((a) => [a.id, a.ok]),
    [['a1', false], ['a2', false], ['a3', true]],
  );
});

test('scenario: float/hex balances rejected; hex ordered assertion fails closed', async () => {
  for (const bal of ['1.5', '0x10']) {
    const issues = validateScenario(scenario({
      exploit: [{ id: 'e1', action: 'x', expect: { balances: { a: { SUI: bal } } } }],
    }));
    assert.ok(issues.length > 0, bal);
  }
  const rec = await runScenario(
    scenario({
      assertions: [
        { id: 'a1', kind: 'gt', path: ['balances', 'a', 'SUI'], expected: '0x10' },
      ],
    }),
    {
      executeStep: async () => ({
        status: 'success', balances: { a: { SUI: '999' } },
      }),
    },
    { throwOnMismatch: false },
  );
  assert.equal(rec.ok, false);
});

// ============================================================ 5. CLI verify
test('CLI verify: exit codes for good / wrong-key / unsigned / tampered / garbage / usage', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'suiforge-adv-'));
  const good = signedBundle();
  const unsigned = createEvidenceBundle(sampleInput());
  const tampered = clone(good);
  tampered.manifest.stamp.color = 'RED';
  writeFileSync(join(dir, 'good.json'), serializeEvidenceBundle(good));
  writeFileSync(join(dir, 'unsigned.json'), serializeEvidenceBundle(unsigned));
  writeFileSync(join(dir, 'tampered.json'), JSON.stringify(tampered));
  writeFileSync(join(dir, 'garbage.json'), '{not json');
  writeFileSync(join(dir, 'empty.json'), '');
  const run = async (args) => {
    const out = [];
    const err = [];
    const code = await cliMain(args, {
      cwd: dir,
      stdout: (s) => out.push(s),
      stderr: (s) => err.push(s),
      env: {},
    });
    return { code, out: out.join('\n'), err: err.join('\n') };
  };
  assert.equal((await run(['verify', 'good.json'])).code, 0);
  assert.equal(
    (await run(['verify', 'good.json', '--expected-fingerprint', signer.fingerprint])).code, 0,
  );
  assert.equal(
    (await run(['verify', 'good.json', '--expected-fingerprint', '0'.repeat(64)])).code, 1,
  );
  assert.equal(
    (await run(['verify', 'good.json', '--expected-bundle-id', good.bundleId])).code, 0,
  );
  assert.equal(
    (await run(['verify', 'good.json', '--expected-bundle-id', `sha256:${'0'.repeat(64)}`])).code, 1,
  );
  assert.equal((await run(['verify', 'unsigned.json'])).code, 1);
  assert.equal((await run(['verify', 'unsigned.json', '--allow-unsigned'])).code, 0);
  // --allow-unsigned must not override a pinned fingerprint.
  assert.equal(
    (await run([
      'verify', 'unsigned.json', '--allow-unsigned',
      '--expected-fingerprint', signer.fingerprint,
    ])).code,
    1,
  );
  assert.equal((await run(['verify', 'tampered.json'])).code, 1);
  assert.equal((await run(['verify', 'garbage.json'])).code, 1);
  assert.equal((await run(['verify', 'empty.json'])).code, 1);
  assert.equal((await run(['verify', 'missing.json'])).code, 2);
  assert.equal((await run(['verify'])).code, 2);
  assert.equal((await run(['verify', 'good.json', 'extra.json'])).code, 2);
  assert.equal((await run(['verify', 'good.json', '--bogus'])).code, 2);
  assert.equal((await run(['verify', 'good.json', '--expected-fingerprint'])).code, 2);
  assert.equal((await run(['verify', 'good.json', '--allow-unsigned=true'])).code, 2);
  assert.equal((await run(['verify', '.'])).code, 2);
  const json = await run(['verify', '--json', 'good.json']);
  assert.equal(json.code, 0);
  assert.equal(JSON.parse(json.out).ok, true);
  const jsonFail = await run(['verify', '--json', 'tampered.json']);
  assert.equal(jsonFail.code, 1);
  assert.equal(JSON.parse(jsonFail.out).ok, false);
});

test('[FINDING G20] CLI verify: a bundle file literally named --json is unreachable even after --', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'suiforge-adv-'));
  writeFileSync(join(dir, '--json'), serializeEvidenceBundle(signedBundle()));
  const code = await cliMain(['verify', '--', '--json'], {
    cwd: dir, stdout: () => {}, stderr: () => {}, env: {},
  });
  assert.equal(code, 0, 'global --json filtering eats the positional after --');
});
