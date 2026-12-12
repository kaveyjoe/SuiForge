// SuiForge Wave 11C Track E — adversarial re-review of new code.
// By SuiZero. Attacks flash-loan fake repayment/profit accounting,
// phase-taint laundering, record-id collisions, oracle record lies,
// evidence bundle tamper, and GREEN forgery via Wave 11 modules.
// Every test asserts SAFE behaviour; each names the finding it pins.
// Fully offline. Labels alone never GREEN; only mainnet GREEN.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { Transaction } from '@mysten/sui/transactions';

import {
  applyFlashLoanRecord,
  assertFlashLoanAccounting,
  assertFlashLoanStampCapRespected,
  classifyFlashLoanFailure,
  composeFlashLoan,
  createFlashLoanRecord,
  createMockFlashLender,
  evaluateFlashLoanOutcome,
  flashLoanDetail,
  planFlashLoan,
  runMockFlashLoan,
  stampCapForFlashLoan,
  validateFlashLoanFailure,
  validateFlashLoanRecord,
} from '../dist/exploit/flash-loan.js';
import {
  assertStampCapRespected,
  manipulationDetail,
  planConfidenceManipulation,
  planPriceOverride,
  validateManipulationRecord,
} from '../dist/exploit/oracle-manipulation.js';
import {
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

const lender = (fee = { kind: 'fixed', fee: 0n }) => ({
  name: 'Scallop', shape: 'hot-potato-receipt',
  coinType: '0x2::sui::SUI', fee, feeSource: 'receipt getter at pin',
});
// Well-formed base58 32-byte digest (format only; see fence notes).
const DIGEST = '11111111111111111111111111111111';
const clean = {
  lender: lender(), principal: 1000n, proceeds: 1500n,
  fundingSource: 'own-funds', actor: 'fresh-ephemeral',
};

// --- F1: provenance enum laundering (was cap:null = GREEN-eligible) ---

test('F1: garbage/case/padded funding+actor throw, never cap null', () => {
  for (const fundingSource of [
    'Exploit-Deal', 'EXPLOIT-DEAL', 'exploit-deal ', ' exploit-deal',
    'garbage', '', 0, false,
  ]) {
    assert.throws(
      () => stampCapForFlashLoan({ fundingSource, actor: 'fresh-ephemeral' }),
      /fundingSource must be one of/, JSON.stringify(fundingSource));
    assert.throws(
      () => createFlashLoanRecord({ ...clean, fundingSource }),
      /fundingSource must be one of/);
  }
  for (const actor of ['Impersonated', 'IMPERSONATED', 'garbage', '', false]) {
    assert.throws(
      () => stampCapForFlashLoan({ fundingSource: 'own-funds', actor }),
      /actor must be one of/, JSON.stringify(actor));
  }
  // Explicit unknown still caps YELLOW; clean still imposes no cap.
  assert.equal(stampCapForFlashLoan({ fundingSource: null, actor: null }).cap, 'YELLOW');
  assert.equal(stampCapForFlashLoan({}).cap, 'YELLOW');
  assert.equal(stampCapForFlashLoan(
    { fundingSource: 'own-funds', actor: 'fresh-ephemeral' }).cap, null);
  assert.equal(stampCapForFlashLoan(
    { fundingSource: 'exploit-deal', actor: 'fresh-ephemeral' }).cap, 'RED');
});

test('F1b: unknown network/phase never silently mainnet/exploit', () => {
  for (const network of [null, 123, '', '  ']) {
    assert.throws(
      () => stampCapForFlashLoan(
        { fundingSource: 'own-funds', actor: 'own-account', network }),
      /network must be/, JSON.stringify(network));
  }
  assert.throws(
    () => stampCapForFlashLoan(
      { fundingSource: 'own-funds', actor: 'own-account', phase: null }),
    /phase must be/);
  assert.equal(stampCapForFlashLoan({
    fundingSource: 'own-funds', actor: 'own-account', network: 'testnet',
  }).cap, 'YELLOW');
});

// --- Phase-taint laundering (held + pinned) ----------------------------

test('phase coherence: exploit input under setup loan is refused', () => {
  assert.throws(() => stampCapForFlashLoan({
    phase: 'setup', fundingSource: 'exploit-deal', actor: 'own-account',
  }), /incoherent/);
  assert.throws(() => stampCapForFlashLoan({
    phase: 'setup', fundingSource: 'own-funds', actor: 'own-account',
    steps: [{ name: 's', manufactured: { mechanism: 'deal', phase: 'exploit' } }],
  }), /incoherent|relabel/);
  // Setup input under exploit loan caps YELLOW, taint stays setup.
  const cap = stampCapForFlashLoan({
    phase: 'exploit', fundingSource: 'setup-deal', actor: 'own-account',
  });
  assert.equal(cap.cap, 'YELLOW');
  assert.deepEqual(cap.taintKinds.map((t) => [t.kind, t.phase]),
    [['deal', 'setup']]);
  assert.throws(() => assertFlashLoanStampCapRespected('GREEN', cap),
    /violates the flash-loan cap YELLOW/);
});

test('apply: stripped taint/reasons record is refused, not applied', () => {
  const rec = createFlashLoanRecord({ ...clean, fundingSource: 'setup-deal' });
  const stripped = structuredClone(rec);
  stripped.stampCap.taintKinds = [];
  stripped.stampCap.reasons = [];
  const calls = [];
  const fork = {
    currentPhase: 'exploit',
    logJournal: (k) => calls.push(k), logTaint: (k) => calls.push(k),
  };
  assert.throws(() => applyFlashLoanRecord(fork, stripped), /stamp cap/);
  assert.deepEqual(calls, []);
  // Honest record: prior-phase taint carries the YELLOW cap, no
  // over-grading journal entry.
  const applied = applyFlashLoanRecord(fork, rec);
  assert.deepEqual(applied.priorPhaseTaintKinds, ['deal']);
  assert.equal(applied.journalKind, null);
});

// --- F2: fake repayment / status coherence ------------------------------

test('F2: fake digest and incoherent status/evidence are refused', () => {
  assert.throws(() => createFlashLoanRecord(
    { ...clean, status: 'executed', digest: 'FAKE' }), /digest/);
  assert.throws(() => createFlashLoanRecord(
    { ...clean, status: 'planned', digest: DIGEST }), /planned/);
  const failure = classifyFlashLoanFailure(
    { stage: 'repay', principal: 1000n, fee: 0n, fundsAvailable: 1n });
  assert.throws(() => createFlashLoanRecord(
    { ...clean, status: 'planned', failure }), /planned/);
  assert.throws(() => createFlashLoanRecord(
    { ...clean, status: 'executed', digest: DIGEST, failure }), /executed/);
  // Executed but under-repaid / underpaid / unmeasured / fee unknown.
  assert.throws(() => createFlashLoanRecord({
    ...clean, proceeds: 10n, status: 'executed', digest: DIGEST,
  }), /under-repaid/);
  assert.throws(() => createFlashLoanRecord({
    ...clean, repaidActual: 1n, status: 'executed', digest: DIGEST,
  }), /underpay/);
  assert.throws(() => createFlashLoanRecord({
    lender: lender(), principal: 1000n,
    fundingSource: 'own-funds', actor: 'own-account',
    status: 'executed', digest: DIGEST,
  }), /measured proceeds/);
  assert.throws(() => createFlashLoanRecord({
    ...clean, lender: lender({ kind: 'unknown' }),
    status: 'executed', digest: DIGEST,
  }), /known fee/);
  assert.throws(() => createFlashLoanRecord(
    { ...clean, repaidActual: 1000n, proceeds: undefined }),
    /repaidActual requires/);
  // Honest executed record validates.
  const ok = createFlashLoanRecord({
    ...clean, repaidActual: 1000n, status: 'executed', digest: DIGEST,
  });
  assert.equal(validateFlashLoanRecord(ok), ok);
});

test('F2b: hand-built failure evidence does not validate', () => {
  const fake = {
    kind: 'borrow-abort', stage: 'borrow', stepName: null,
    abortCode: null, error: null, principal: 999999n, fee: 888n,
    repayDue: 1n, fundsAvailable: 0n, shortfall: 0n,
    rolledBack: false, note: 'trust me profit', fidelity: 'x',
  };
  assert.throws(() => validateFlashLoanFailure(fake), /does not recompute/);
  assert.throws(() => createFlashLoanRecord(
    { ...clean, status: 'rolled-back', failure: fake }), /does not recompute/);
  // Real failure for a different principal contradicts the record.
  const other = classifyFlashLoanFailure(
    { stage: 'repay', principal: 5n, fee: 0n, fundsAvailable: 1n });
  assert.throws(() => createFlashLoanRecord(
    { ...clean, status: 'rolled-back', failure: other }), /contradicts/);
  assert.throws(() => classifyFlashLoanFailure(
    { stage: 'repay', abortCode: 'not-a-code' }), /abortCode/);
});

// --- F3: record tamper field-for-field ----------------------------------

test('F3: outcome/stampCap/fidelity/extra-field tamper fails validation', () => {
  const rec = createFlashLoanRecord({
    ...clean, fundingSource: 'setup-deal',
    repaidActual: 1000n, status: 'executed', digest: DIGEST,
  });
  const tampers = [
    ['outcome.netProfit', (r) => { r.outcome.netProfit = 999999n; }],
    ['outcome.repaidExact', (r) => { r.outcome.repaidExact = false; }],
    ['outcome null on executed', (r) => { r.outcome = null; }],
    ['cap reasons stripped', (r) => { r.stampCap.reasons = []; }],
    ['cap taint stripped', (r) => { r.stampCap.taintKinds = []; }],
    ['cap note GREEN lie', (r) => { r.stampCap.note = 'GREEN PROVEN'; }],
    ['mayGradeWorse false', (r) => { r.stampCap.mayGradeWorse = false; }],
    ['fidelity lie', (r) => { r.fidelity = 'live mainnet proven'; }],
    ['extra stamp field', (r) => { r.stamp = { color: 'GREEN' }; }],
    ['at non-canonical', (r) => { r.at = '2026-01-01'; }],
    ['digest fake', (r) => { r.digest = 'FAKE'; }],
    ['lender extra field', (r) => { r.lender.stamp = 'GREEN'; }],
    ['fee extra field', (r) => { r.lender.fee.evil = 1; }],
    ['accounting extra field', (r) => { r.accounting.evil = 1n; }],
  ];
  for (const [label, mut] of tampers) {
    const clone = structuredClone(rec);
    mut(clone);
    assert.throws(() => validateFlashLoanRecord(clone), undefined, label);
  }
  assert.equal(validateFlashLoanRecord(structuredClone(rec)).id, rec.id);
});

// --- F4: mock lender receipt forgery -------------------------------------

test('F4: forged/mutated mock receipt cannot repay below principal+fee', () => {
  const mock = createMockFlashLender(
    { liquidity: 10000n, fee: { kind: 'fixed', fee: 50n } });
  const { receipt } = mock.borrow(1000n);
  const forged = {
    id: receipt.id, principal: 1n, fee: 0n, repayDue: 1n, consumed: false,
  };
  assert.throws(() => mock.repay(1n, forged), /foreign/);
  receipt.repayDue = 1n; // mutation is display-only; map decides
  receipt.fee = 0n;
  assert.throws(() => mock.repay(1n, receipt), /repay due 1050/);
  assert.equal(mock.liquidity, 9000n);
  mock.repay(1050n, receipt);
  assert.equal(mock.liquidity, 10050n);
  assert.throws(() => mock.repay(1050n, receipt), /consumed|foreign/);
  // Rollback of a forged receipt mints nothing.
  const mock2 = createMockFlashLender(
    { liquidity: 1000n, fee: { kind: 'fixed', fee: 0n } });
  const b = mock2.borrow(1000n);
  mock2.rollback({ ...b.receipt });
  assert.equal(mock2.liquidity, 0n);
  mock2.rollback(b.receipt);
  mock2.rollback(b.receipt);
  assert.equal(mock2.liquidity, 1000n);
});

// --- F5: profit accounting lies ------------------------------------------

test('F5: overpayment, overflow, unaccounted repay, assert defaults', () => {
  assert.throws(() => evaluateFlashLoanOutcome(
    { principal: 1000n, fee: 10n, proceeds: 2000n, repaidActual: 5000n }),
    /unaccounted/);
  const over = evaluateFlashLoanOutcome(
    { principal: 1000n, fee: 10n, proceeds: 6000n, repaidActual: 5000n });
  assert.equal(over.overpaidBy, 3990n);
  assert.equal(over.netProfit, 1000n); // 6000-1000-10-3990
  assert.equal(over.profitKept, 1000n);
  assert.throws(
    () => assertFlashLoanAccounting(over, { exactNetProfit: 4990n }),
    /net profit 1000/);
  // Underpaid outcome fails a plain profit assertion by default.
  const under = evaluateFlashLoanOutcome(
    { principal: 1000n, fee: 10n, proceeds: 2000n, repaidActual: 1n });
  assert.throws(
    () => assertFlashLoanAccounting(under, { minNetProfit: 1n }),
    /underpaid/);
  // Balance-identity break fails by default.
  const badBal = evaluateFlashLoanOutcome({
    principal: 1000n, fee: 10n, proceeds: 2000n, repaidActual: 1010n,
    balanceBefore: 0n, balanceAfter: 999999n,
  });
  assert.throws(
    () => assertFlashLoanAccounting(badBal, { minNetProfit: 1n }),
    /balance delta/);
  // Hand-edited accounting does not recompute.
  assert.throws(() => assertFlashLoanAccounting({
    status: 'repayable', principal: 1000n, fee: 0n, repayDue: 1000n,
    topUp: 0n, proceeds: 10n, fundsAvailable: 999999n, shortfall: 0n,
    feeShortfall: false, profitKept: 998999n, netProfit: 998999n,
  }), /does not recompute/);
  // proceeds+topUp beyond u64 is invented money.
  const U64 = (1n << 64n) - 1n;
  assert.throws(() => planFlashLoan({
    lender: lender(), principal: 1000n,
    expectedProceeds: U64, topUp: U64,
  }), /u64/);
});

// --- F6: composition + detail marker smuggling ---------------------------

test('F6: no-op borrow/repay hooks do not compose a flash loan', () => {
  const tx = new Transaction();
  assert.throws(() => composeFlashLoan(tx, {
    borrow: (t) => ({ coin: t.gas }), repay: () => {},
  }), /no PTB commands/);
  const tx2 = new Transaction();
  assert.throws(() => composeFlashLoan(tx2, {
    borrow: (t) => {
      const [coin] = t.splitCoins(t.gas, [100n]);
      return { coin };
    },
    repay: () => {},
  }), /repay leg appended no PTB commands/);
});

test('F6b: marker/control smuggling in free-text fields is refused', () => {
  for (const name of [
    'x impersonated execute deal: 1', 'a\tb', 'a\u0000b', 'Scallop\nGREEN',
  ]) {
    assert.throws(() => createFlashLoanRecord(
      { ...clean, lender: { ...lender(), name } }),
      /single line|marker/, JSON.stringify(name));
  }
  const rec = createFlashLoanRecord(clean);
  assert.doesNotMatch(flashLoanDetail(rec), /deal:|warp:|impersonated execute/);
  assert.throws(() => planPriceOverride({
    asset: 'SUI deal: 999', before: { raw: 200n, exponent: -2 },
    after: { raw: 100n, exponent: -2 }, beforeSource: 'obj@pin',
    phase: 'setup', mechanism: 'descriptor-only',
  }), /marker/);
});

// --- Record-id collisions -------------------------------------------------

test('record ids are SHA-256 content bindings (32-bit FNV collided)', () => {
  const a = createFlashLoanRecord(clean);
  assert.match(a.id, /^flash-loan:sha256:[0-9a-f]{64}$/);
  const b = createFlashLoanRecord({ ...clean, principal: 999999n, proceeds: 999999n });
  assert.notEqual(a.id, b.id);
  const o = planPriceOverride({
    asset: 'SUI', before: { raw: 200n, exponent: -2 },
    after: { raw: 100n, exponent: -2 }, beforeSource: 'obj@pin',
    phase: 'exploit', mechanism: 'impersonated-setter',
  }).record;
  assert.match(o.id, /^oracle-manipulation:sha256:[0-9a-f]{64}$/);
  assert.equal(o.stampCap, 'RED');
  assert.throws(() => assertStampCapRespected('GREEN', [o]), /cap RED/);
  assert.doesNotMatch(manipulationDetail(o), /deal:|warp:|impersonated execute/);
});

// --- Oracle record lies (residuals) ---------------------------------------

test('oracle: forged confidence exponent warning does not validate', () => {
  const plan = planConfidenceManipulation({
    asset: 'SUI',
    before: { price: { raw: 200n, exponent: -2 }, confidenceRaw: 1n },
    after: { price: { raw: 20000n, exponent: -4 }, confidenceRaw: 200n },
    beforeSource: 'obj@pin', phase: 'setup',
    mechanism: 'direct-object-write',
  });
  assert.equal(validateManipulationRecord(plan.record), plan.record);
  const forged = structuredClone(plan.record);
  forged.warnings = [
    ...forged.warnings.filter((w) => !w.startsWith('exponent changed')),
    'exponent changed 0 -> 99; delta was computed on aligned values, but confirm the protocol reads the new exponent',
  ];
  assert.throws(() => validateManipulationRecord(forged), /warnings/);
});

// --- Evidence bundle tamper / GREEN forgery --------------------------------

const PIN = ENGINE_PINS['linux-x64'];
const kp = generateKeyPairSync('ed25519');
const pem = kp.privateKey.export({ format: 'pem', type: 'pkcs8' });
const at = (s) => new Date(
  Date.parse('2026-12-12T00:00:00.000Z') + s * 1000).toISOString();
const bundleInput = (o = {}) => ({
  runId: 'r1', createdAt: at(3600), runStartedAt: at(0),
  suiforgeVersion: '0.1.4', network: 'mainnet',
  pin: {
    checkpoint: 100, forkedAtCheckpoint: 100, requestedCheckpoint: 100,
    pinTimestampMs: Date.parse(at(0)) - 60000,
  },
  config: {}, seeds: { addresses: ['0xabc'], objects: ['0x6'], manifestVerified: true },
  engine: {
    suiForkVersion: PIN.tag, binarySha256: PIN.binarySha256,
    arch: 'x64', platform: 'linux', binarySource: 'project',
  },
  journal: [
    { kind: 'phase', phase: 'exploit', detail: 'phase setup->exploit', at: at(1), seq: 1, phaseFrom: 'setup', phaseTo: 'exploit' },
    { kind: 'execute', phase: 'exploit', detail: 'sender=0xattacker', at: at(2), seq: 2, digest: 'D1', impersonated: false, gasUsed: '1000' },
  ],
  taint: [],
  provenance: { attached: false, isolationEnabled: true, customClientUsed: false },
  tests: [{ name: 'poc', ok: true }], command: 'suiforge test poc',
  ...o,
});
const reseal = (bundle, mut) => {
  const c = JSON.parse(serializeEvidenceBundle(bundle));
  delete c.signature;
  mut(c.manifest);
  c.integrity = computeEvidenceIntegrity(c.manifest);
  c.bundleId = `sha256:${c.integrity.manifestDigest}`;
  return c;
};

test('evidence: resealed stamp/engine/provenance lies fail + signer refuses', () => {
  const bundle = createEvidenceBundle(bundleInput(),
    { signingKey: pem, signedAt: at(3600) });
  assert.equal(bundle.manifest.stamp.color, 'GREEN');
  assert.equal(verifyEvidenceBundle(bundle).ok, true);
  const lies = [
    ['stamp summary', (m) => { m.stamp.summary = 'PROVEN LIVE MAINNET'; }],
    ['impersonated execute', (m) => { m.journal[1].impersonated = true; }],
    ['exploit deal added', (m) => {
      m.journal.push({ kind: 'deal', phase: 'exploit', detail: 'x', at: at(3), seq: 3 });
    }],
    ['testnet GREEN', (m) => { m.network = 'testnet'; }],
    ['engine version fake', (m) => { m.engine.suiForkVersion = 'mainnet-v9.9.9-FAKE'; }],
    ['attached unknown', (m) => { m.provenance.attached = null; }],
    ['attached string', (m) => { m.provenance.attached = 'false'; }],
    ['createdAt non-canonical', (m) => { m.createdAt = '2026-12-12'; }],
    ['pin mismatch', (m) => { m.pin.forkedAtCheckpoint = 999; }],
  ];
  for (const [label, mut] of lies) {
    const evil = reseal(bundle, mut);
    assert.equal(
      verifyEvidenceBundle(evil, { requireSigned: false }).ok, false, label);
    assert.throws(
      () => signEvidenceBundle(evil, { signingKey: pem, signedAt: at(3600) }),
      /refusing to sign/, label);
  }
  // Tamper without reseal: integrity chain catches journal/stamp edits.
  const tampered = JSON.parse(serializeEvidenceBundle(bundle));
  tampered.manifest.journal[1].impersonated = true;
  assert.equal(verifyEvidenceBundle(tampered).ok, false);
  const text = serializeEvidenceBundle(bundle)
    .replace('"network":"mainnet"', '"network":"testnet","network":"mainnet"');
  assert.equal(verifyEvidenceBundleText(text).ok, false);
});

test('evidence: create refuses self-invalid provenance/seed types', () => {
  assert.throws(() => createEvidenceBundle(bundleInput({
    provenance: { attached: 'false', isolationEnabled: true, customClientUsed: false },
  })), /provenance\.attached/);
  assert.throws(() => createEvidenceBundle(bundleInput({
    seeds: { addresses: [], objects: [], manifestVerified: 'true' },
  })), /manifestVerified/);
  assert.throws(() => createEvidenceBundle(bundleInput({
    seeds: { addresses: null, objects: null, manifestVerified: true },
  })), /inconsistent/);
});

// --- Mock run end-to-end sanity (held) -------------------------------------

test('mock run: repaid exact, under-repaid rolls back with evidence', () => {
  const mock = createMockFlashLender(
    { liquidity: 100000n, fee: { kind: 'bps', bps: 5 } });
  const ok = runMockFlashLoan(
    { lender: mock, principal: 10000n, steps: (c) => c + 100n });
  assert.equal(ok.status, 'repaid');
  assert.equal(ok.outcome.repaidExact, true);
  const bad = runMockFlashLoan(
    { lender: mock, principal: 10000n, steps: (c) => c - 1n });
  assert.equal(bad.status, 'rolled-back');
  assert.equal(validateFlashLoanFailure(bad.failure), bad.failure);
});
