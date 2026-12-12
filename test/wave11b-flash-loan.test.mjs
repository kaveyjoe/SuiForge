// Wave 11B Track 1: flash-loan execution. Fully offline — exact
// bigint accounting, PTB composition shape, mock-lender protocol
// proof, failure/rollback evidence, taint/stamp caps. The real
// lender proof is the fork demo in tests/acceptance/scallop-flash-loan/.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Transaction } from '@mysten/sui/transactions';

import {
  FLASH_LOAN_FIDELITY,
  FLASH_LOAN_JOURNAL_KIND,
  FlashLoanAssertionError,
  FlashLoanError,
  addFlashLoanBorrowCall,
  applyFlashLoanRecord,
  assertFlashLoanAccounting,
  assertFlashLoanStampCapRespected,
  classifyFlashLoanFailure,
  composeFlashLoan,
  createFlashLoanRecord,
  createMockFlashLender,
  evaluateFlashLoanOutcome,
  flashLoanDetail,
  formatFlashLoanRecord,
  mergeFlashLoanTopUp,
  normalizeFlashLoanAmount,
  planFlashLoan,
  quoteFlashLoanFee,
  runMockFlashLoan,
  splitExactRepayCoin,
  stampCapForFlashLoan,
  validateFlashLoanLender,
  validateFlashLoanRecord,
} from '../dist/exploit/flash-loan.js';
import { computeStamp } from '../dist/stamp/index.js';

const SUI = '0x2::sui::SUI';
const PKG = '0x560a9732944dbed51a46036558e452431c25392765e7e3da02506bc6a226c825';
const lender = (fee = { kind: 'bps', bps: 5 }) => ({
  name: 'MockLender',
  shape: 'hot-potato-receipt',
  coinType: SUI,
  borrowTarget: `${PKG}::flash_loan::borrow_flash_loan`,
  repayTarget: `${PKG}::flash_loan::repay_flash_loan`,
  fee,
  feeSource: 'mock lender terms (unit test)',
});

// --- amounts & fee quoting -------------------------------------------------

test('amounts: exact bigint normalization, floats and junk rejected', () => {
  assert.equal(normalizeFlashLoanAmount(10n), 10n);
  assert.equal(normalizeFlashLoanAmount(' 10000000000 '), 10_000_000_000n);
  assert.equal(normalizeFlashLoanAmount(42), 42n);
  assert.throws(() => normalizeFlashLoanAmount(1.5), FlashLoanError);
  assert.throws(() => normalizeFlashLoanAmount('1e9'), FlashLoanError);
  assert.throws(() => normalizeFlashLoanAmount('-5'), FlashLoanError);
  assert.throws(() => normalizeFlashLoanAmount(-5n), FlashLoanError);
  assert.throws(() => normalizeFlashLoanAmount(2n ** 64n, 'x', { maxU64: true }), /u64/);
  assert.throws(() => normalizeFlashLoanAmount(0n, 'x', { allowZero: false }), /greater than zero/);
});

test('fee quote: bps ceil is default and exact (5bps of 10 SUI)', () => {
  const q = quoteFlashLoanFee(10_000_000_000n, { kind: 'bps', bps: 5 });
  assert.equal(q.fee, 5_000_000n);
  assert.equal(q.repayDue, 10_005_000_000n);
  // Ceil vs floor on a non-divisible principal.
  assert.equal(quoteFlashLoanFee(1_000_001n, { kind: 'bps', bps: 5 }).fee, 501n);
  assert.equal(quoteFlashLoanFee(1_000_001n, { kind: 'bps', bps: 5, rounding: 'floor' }).fee, 500n);
  assert.equal(quoteFlashLoanFee(1_000_000n, { kind: 'bps', bps: 0 }).fee, 0n);
});

test('fee quote: fixed, rate, quoted-total, unknown', () => {
  assert.equal(quoteFlashLoanFee(100n, { kind: 'fixed', fee: 3n }).repayDue, 103n);
  assert.equal(quoteFlashLoanFee(1000n, { kind: 'rate', numerator: 1n, denominator: 2000n }).fee, 1n); // ceil(0.5)
  assert.equal(quoteFlashLoanFee(1000n, { kind: 'rate', numerator: 1n, denominator: 2000n, rounding: 'floor' }).fee, 0n);
  const quoted = quoteFlashLoanFee(100n, { kind: 'quoted-total', totalRepay: 104n });
  assert.equal(quoted.fee, 4n);
  assert.throws(() => quoteFlashLoanFee(100n, { kind: 'quoted-total', totalRepay: 99n }), /below principal/);
  const unknown = quoteFlashLoanFee(100n, { kind: 'unknown' });
  assert.equal(unknown.fee, null);
  assert.equal(unknown.repayDue, null);
  assert.throws(() => quoteFlashLoanFee(0n, { kind: 'fixed', fee: 0n }), /greater than zero/);
  assert.throws(() => quoteFlashLoanFee(100n, { kind: 'bps', bps: -1 }), FlashLoanError);
});

// --- lender validation ------------------------------------------------------

test('lender: feeSource required, targets/type validated, shape closed', () => {
  const ok = validateFlashLoanLender(lender());
  assert.equal(ok.name, 'MockLender');
  assert.throws(() => validateFlashLoanLender({ ...lender(), feeSource: '' }), /feeSource/);
  assert.throws(() => validateFlashLoanLender({ ...lender(), shape: 'magic' }), /shape/);
  assert.throws(() => validateFlashLoanLender({ ...lender(), borrowTarget: 'not-a-target' }), Error);
  assert.throws(() => validateFlashLoanLender({ ...lender(), coinType: 'SUI' }), Error);
  assert.throws(() => validateFlashLoanLender({ ...lender(), poolObjectId: '0x0' }), /zero address/);
});

// --- plan accounting --------------------------------------------------------

test('plan: baseline (proceeds = principal) nets exactly -fee', () => {
  const plan = planFlashLoan({ lender: lender(), principal: 10_000_000_000n, topUp: 5_000_000n });
  const a = plan.accounting;
  assert.equal(a.status, 'repayable');
  assert.equal(a.fee, 5_000_000n);
  assert.equal(a.profitKept, 0n);
  assert.equal(a.netProfit, -5_000_000n);
  assert.equal(plan.fidelity, FLASH_LOAN_FIDELITY);
});

test('plan: profitable steps, topUp is returned capital not profit', () => {
  const plan = planFlashLoan({
    lender: lender({ kind: 'fixed', fee: 5n }),
    principal: 100n, topUp: 10n, expectedProceeds: 130n,
  });
  const a = plan.accounting;
  assert.equal(a.fundsAvailable, 140n);
  assert.equal(a.profitKept, 35n); // 140 - 105
  assert.equal(a.netProfit, 25n); // 130 - 100 - 5
});

test('plan: fee shortfall distinguished from under-repayment', () => {
  const feeShort = planFlashLoan({ lender: lender({ kind: 'fixed', fee: 5n }), principal: 100n });
  assert.equal(feeShort.accounting.status, 'under-repaid');
  assert.equal(feeShort.accounting.feeShortfall, true);
  assert.equal(feeShort.accounting.shortfall, 5n);
  assert.equal(feeShort.accounting.profitKept, null);
  assert.match(feeShort.warnings.join(' '), /fee shortfall/);

  const under = planFlashLoan({
    lender: lender({ kind: 'fixed', fee: 5n }), principal: 100n, expectedProceeds: 90n,
  });
  assert.equal(under.accounting.feeShortfall, false);
  assert.equal(under.accounting.shortfall, 15n);
  assert.equal(under.accounting.netProfit, -15n);
  assert.match(under.warnings.join(' '), /under-repayment/);
});

test('plan: unknown fee stays honest-null, never invented', () => {
  const plan = planFlashLoan({ lender: lender({ kind: 'unknown' }), principal: 100n, topUp: 1000n });
  assert.equal(plan.accounting.status, 'fee-unknown');
  assert.equal(plan.accounting.fee, null);
  assert.equal(plan.accounting.netProfit, null);
  assert.match(plan.warnings.join(' '), /fee terms unknown/);
});

// --- outcome + assertions ---------------------------------------------------

test('outcome: exact repay, over/underpaid, balance identity with gas', () => {
  const out = evaluateFlashLoanOutcome({
    principal: 100n, fee: 5n, topUp: 10n, proceeds: 130n, repaidActual: 105n,
    balanceBefore: 1000n, balanceAfter: 1024n, gasPaid: 1n,
  });
  assert.equal(out.repaidExact, true);
  assert.equal(out.overpaidBy, 0n);
  assert.equal(out.netProfit, 25n);
  assert.equal(out.balanceDelta, 24n);
  assert.equal(out.expectedBalanceDelta, 24n); // 25 - 1 gas
  assert.equal(out.balanceDeltaMatches, true);

  const over = evaluateFlashLoanOutcome({ principal: 100n, fee: 5n, proceeds: 130n, repaidActual: 110n });
  assert.equal(over.repaidExact, false);
  assert.equal(over.overpaidBy, 5n);
  const under = evaluateFlashLoanOutcome({ principal: 100n, fee: 5n, proceeds: 130n, repaidActual: 100n });
  assert.equal(under.underpaidBy, 5n);
  assert.throws(
    () => evaluateFlashLoanOutcome({ principal: 100n, fee: 5n, proceeds: 130n, balanceBefore: 1n }),
    /supplied together/,
  );
});

test('assertions: exact numbers in failures, unknown fee fails closed', () => {
  const plan = planFlashLoan({ lender: lender({ kind: 'fixed', fee: 5n }), principal: 100n, topUp: 5n });
  assertFlashLoanAccounting(plan.accounting, { exactNetProfit: -5n, maxFee: 5n });
  assert.throws(() => assertFlashLoanAccounting(plan.accounting, { minNetProfit: 0n }),
    (e) => e instanceof FlashLoanAssertionError && /net profit -5/.test(e.message));
  assert.throws(() => assertFlashLoanAccounting(plan.accounting, { exactNetProfit: 0n }), /!== expected exact 0/);
  const short = planFlashLoan({ lender: lender({ kind: 'fixed', fee: 5n }), principal: 100n });
  assert.throws(() => assertFlashLoanAccounting(short.accounting), /fee shortfall/);
  const unknown = planFlashLoan({ lender: lender({ kind: 'unknown' }), principal: 100n, topUp: 100n });
  assert.throws(() => assertFlashLoanAccounting(unknown.accounting), /unproven/);
  const out = evaluateFlashLoanOutcome({ principal: 100n, fee: 5n, proceeds: 130n, repaidActual: 110n });
  assert.throws(() => assertFlashLoanAccounting(out, { requireExactRepay: true }), /repaid 110 !== repay due 105/);
  assert.throws(() => assertFlashLoanAccounting(out, { requireBalanceDeltaMatch: true }), /unproven/);
});

// --- failure / rollback evidence -------------------------------------------

test('failure: fee shortfall vs under-repayment vs step/borrow abort', () => {
  const feeShort = classifyFlashLoanFailure({
    stage: 'repay', principal: 100n, fee: 5n, fundsAvailable: 102n,
    error: new Error('MoveAbort(0xabc::flash_loan, 1)'),
  });
  assert.equal(feeShort.kind, 'fee-shortfall');
  assert.equal(feeShort.shortfall, 3n);
  assert.equal(feeShort.rolledBack, true);
  assert.equal(feeShort.abortCode, '1');

  const under = classifyFlashLoanFailure({ stage: 'repay', principal: 100n, fee: 5n, fundsAvailable: 90n });
  assert.equal(under.kind, 'under-repayment');
  assert.equal(under.shortfall, 15n);

  // A step abort is a step abort even when funds would be short:
  // the step never returned proceeds to measure.
  const step = classifyFlashLoanFailure({
    stage: 'step', stepName: 'liquidate', principal: 100n, fee: 5n, fundsAvailable: 0n,
    abortCode: 7,
  });
  assert.equal(step.kind, 'step-abort');
  assert.equal(step.stepName, 'liquidate');
  assert.equal(classifyFlashLoanFailure({ stage: 'borrow' }).kind, 'borrow-abort');
  assert.equal(classifyFlashLoanFailure({ stage: 'unknown' }).kind, 'unknown');
  assert.match(feeShort.note, /rolled back/);
});

// --- mock lender protocol proof --------------------------------------------

test('mock lender: borrow/repay exact, hot potato single-use, liquidity', () => {
  const mock = createMockFlashLender({ liquidity: 1000n, fee: { kind: 'bps', bps: 10 } });
  const { coin, receipt } = mock.borrow(500n);
  assert.equal(coin, 500n);
  assert.equal(receipt.fee, 1n); // ceil(500*10/10000)=ceil(0.5)
  assert.equal(receipt.repayDue, 501n);
  assert.equal(mock.liquidity, 500n);
  assert.throws(() => mock.repay(500n, receipt), /shortfall 1/);
  assert.equal(mock.repay(501n, receipt).overpaidBy, 0n);
  assert.equal(mock.liquidity, 1001n);
  assert.equal(mock.feesCollected, 1n);
  assert.throws(() => mock.repay(501n, receipt), /consumed or foreign/);
  assert.throws(() => mock.borrow(2000n), /exceeds liquidity/);
  assert.throws(() => createMockFlashLender({ liquidity: 1n, fee: { kind: 'unknown' } }), /unknown-fee mock/);
});

test('mock run: profitable sequence repays, pool gains exactly the fee', () => {
  const mock = createMockFlashLender({ liquidity: 1_000_000n, fee: { kind: 'bps', bps: 5 } });
  const run = runMockFlashLoan({
    lender: mock, principal: 100_000n,
    steps: (coin) => coin + 2_000n, // steps return principal + 2000
  });
  assert.equal(run.status, 'repaid');
  assert.equal(run.accounting.fee, 50n);
  assert.equal(run.accounting.netProfit, 1_950n);
  assert.equal(run.outcome.repaidExact, true);
  assert.equal(run.liquidityAfter - run.liquidityBefore, 50n);
  assert.equal(mock.loansRepaid, 1);
});

test('mock run: fee shortfall rolls back exactly (pool + counters)', () => {
  const mock = createMockFlashLender({ liquidity: 1_000_000n, fee: { kind: 'fixed', fee: 500n } });
  const run = runMockFlashLoan({
    lender: mock, principal: 100_000n, steps: (coin) => coin, // no topUp: fee uncovered
  });
  assert.equal(run.status, 'rolled-back');
  assert.equal(run.failure.kind, 'fee-shortfall');
  assert.equal(run.failure.shortfall, 500n);
  assert.equal(run.liquidityAfter, run.liquidityBefore);
  assert.equal(mock.loansOpened, 0);
  assert.equal(mock.loansRepaid, 0);
  assert.equal(mock.feesCollected, 0n);
});

test('mock run: step abort and under-repayment roll back with evidence', () => {
  const mock = createMockFlashLender({ liquidity: 1_000_000n, fee: { kind: 'fixed', fee: 10n } });
  const aborted = runMockFlashLoan({
    lender: mock, principal: 50_000n, stepName: 'swap',
    steps: () => { throw new Error('abort code 42 in pool::swap'); },
  });
  assert.equal(aborted.status, 'rolled-back');
  assert.equal(aborted.failure.kind, 'step-abort');
  assert.equal(aborted.failure.abortCode, '42');
  assert.equal(aborted.liquidityAfter, aborted.liquidityBefore);

  const under = runMockFlashLoan({
    lender: mock, principal: 50_000n, steps: (coin) => coin - 1_000n,
  });
  assert.equal(under.failure.kind, 'under-repayment');
  assert.equal(under.failure.shortfall, 1_010n);
  assert.equal(under.liquidityAfter, under.liquidityBefore);
});

// --- PTB composition --------------------------------------------------------

test('composition: borrow -> steps -> repay order + command counts', () => {
  const tx = new Transaction();
  const order = [];
  const composition = composeFlashLoan(tx, {
    borrow: (t) => {
      order.push('borrow');
      return addFlashLoanBorrowCall(t, {
        packageId: PKG, module: 'flash_loan', function: 'borrow_flash_loan',
        typeArguments: [SUI],
        args: [{ kind: 'object', objectId: '0x07871c4b3c847a0f674510d4978d5cf6f960452795e8ff6f189fd2088a3f6ac7' },
               { kind: 'object', objectId: '0xa757975255146dc9686aa823b7838b507f315d704f428cbadad2f4ea061939d9' },
               { kind: 'u64', value: 100n }],
      });
    },
    steps: [
      (t, ctx) => { order.push('step0'); assert.ok(ctx.receipt); },
      (t, ctx) => {
        order.push('step1');
        const [topUp] = t.splitCoins(t.gas, [5n]);
        return mergeFlashLoanTopUp(t, ctx.coin, topUp);
      },
    ],
    repay: (t, ctx) => {
      order.push('repay');
      const { repayCoin, profitCoin } = splitExactRepayCoin(t, ctx.coin, 105n, 105n);
      assert.equal(profitCoin, null); // exact funds: no split needed
      t.moveCall({
        target: `${PKG}::flash_loan::repay_flash_loan`, typeArguments: [SUI],
        arguments: [t.object('0x07871c4b3c847a0f674510d4978d5cf6f960452795e8ff6f189fd2088a3f6ac7'),
                    t.object('0xa757975255146dc9686aa823b7838b507f315d704f428cbadad2f4ea061939d9'),
                    repayCoin, ctx.receipt],
      });
    },
  });
  assert.deepEqual(order, ['borrow', 'step0', 'step1', 'repay']);
  assert.equal(composition.hasReceipt, true);
  assert.equal(composition.stepCount, 2);
  assert.ok(composition.totalCommands >= 4);
  assert.equal(composition.borrowCommands, 1);
});

test('composition: hook failure names the leg, partial PTB never returned', () => {
  assert.throws(() => composeFlashLoan(new Transaction(), {
    borrow: () => { throw new Error('bad target'); },
    repay: () => {},
  }), /borrow leg failed to compose/);
  assert.throws(() => composeFlashLoan(new Transaction(), {
    borrow: (t) => ({ coin: t.gas }),
    steps: [() => { throw new Error('boom'); }],
    repay: () => {},
  }), /step 0 failed to compose/);
  assert.throws(() => composeFlashLoan(new Transaction(), {
    borrow: (t) => ({ coin: t.gas }),
    repay: () => { throw new Error('no receipt'); },
  }), /repay leg failed to compose/);
  assert.throws(() => composeFlashLoan(new Transaction(), {
    borrow: () => ({}), repay: () => {},
  }), /must return \{ coin/);
});

test('splitExactRepayCoin: unknown due and short funds refuse to guess', () => {
  const tx = new Transaction();
  const [coin] = tx.splitCoins(tx.gas, [100n]);
  assert.throws(() => splitExactRepayCoin(tx, coin, null), /refusing to guess/);
  assert.throws(() => splitExactRepayCoin(tx, coin, 105n, 100n), /shortfall 5/);
  const { repayCoin, profitCoin } = splitExactRepayCoin(tx, coin, 60n, 100n);
  assert.ok(repayCoin && profitCoin);
});

// --- stamp cap / taint ------------------------------------------------------

test('stamp cap: clean mainnet loan imposes no cap (and is not GREEN)', () => {
  const cap = stampCapForFlashLoan({
    fundingSource: 'own-funds', actor: 'fresh-ephemeral', network: 'mainnet',
  });
  assert.equal(cap.cap, null);
  assert.equal(cap.mayGradeWorse, true);
  assert.match(cap.note, /not a GREEN stamp/);
  assertFlashLoanStampCapRespected('GREEN', cap); // no cap to violate
});

test('stamp cap: manufactured inputs cap honestly by phase', () => {
  assert.equal(stampCapForFlashLoan({ fundingSource: 'exploit-deal', actor: 'own-account' }).cap, 'RED');
  assert.equal(stampCapForFlashLoan({ fundingSource: 'setup-deal', actor: 'own-account' }).cap, 'YELLOW');
  assert.equal(stampCapForFlashLoan({ fundingSource: 'own-funds', actor: 'impersonated' }).cap, 'RED');
  assert.equal(stampCapForFlashLoan({}).cap, 'YELLOW'); // unknown provenance
  assert.equal(stampCapForFlashLoan({
    fundingSource: 'own-funds', actor: 'own-account', network: 'testnet',
  }).cap, 'YELLOW'); // only mainnet GREEN
  const oracleStep = stampCapForFlashLoan({
    fundingSource: 'own-funds', actor: 'own-account',
    steps: [{ name: 'liquidate', manufactured: { mechanism: 'oracle-manipulation', phase: 'exploit' } }],
  });
  assert.equal(oracleStep.cap, 'RED');
  const warpSetup = stampCapForFlashLoan({
    fundingSource: 'own-funds', actor: 'own-account',
    steps: [{ name: 'age', manufactured: { mechanism: 'warp', phase: 'setup' } }],
  });
  assert.equal(warpSetup.cap, 'YELLOW');
  assert.deepEqual(warpSetup.taintKinds.map((t) => t.kind), ['warp']);
  assert.throws(() => assertFlashLoanStampCapRespected('GREEN', oracleStep), /violates the flash-loan cap RED/);
});

// --- record / journal emission ---------------------------------------------

test('record: deterministic id, revalidation catches tampered profit/cap', () => {
  const input = {
    lender: lender({ kind: 'fixed', fee: 5n }), principal: 100n, topUp: 5n,
    fundingSource: 'own-funds', actor: 'fresh-ephemeral',
  };
  const a = createFlashLoanRecord(input);
  const b = createFlashLoanRecord({ ...input, at: '2026-01-01T00:00:00.000Z' });
  assert.equal(a.id, b.id);
  assert.equal(validateFlashLoanRecord(a), a);
  const tamperedProfit = structuredClone(a);
  tamperedProfit.accounting.netProfit = 999n;
  assert.throws(() => validateFlashLoanRecord(tamperedProfit), /does not recompute/);
  const capped = createFlashLoanRecord({ ...input, fundingSource: 'exploit-deal' });
  assert.equal(capped.stampCap.cap, 'RED');
  const tamperedCap = structuredClone(capped);
  tamperedCap.stampCap.cap = null;
  assert.throws(() => validateFlashLoanRecord(tamperedCap), /cap/);
  assert.throws(() => createFlashLoanRecord({ ...input, status: 'executed' }), /digest/);
  assert.throws(() => createFlashLoanRecord({ ...input, status: 'rolled-back' }), /failure evidence/);
  assert.match(formatFlashLoanRecord(a), /net profit: -5/);
  assert.match(flashLoanDetail(a), /principal=100 fee=5/);
  assert.doesNotMatch(flashLoanDetail(capped), /deal:|warp:|impersonated execute/);
});

test('apply: clean loan logs nothing; capped loan logs taint + journal', () => {
  const calls = [];
  const fork = {
    currentPhase: 'exploit',
    logJournal: (kind, detail) => calls.push(['journal', kind, detail]),
    logTaint: (kind, detail) => calls.push(['taint', kind, detail]),
  };
  const clean = createFlashLoanRecord({
    lender: lender(), principal: 100n, topUp: 1n,
    fundingSource: 'own-funds', actor: 'own-account',
  });
  const cleanApplied = applyFlashLoanRecord(fork, clean);
  assert.equal(cleanApplied.journalKind, null);
  assert.deepEqual(cleanApplied.taintKinds, []);
  assert.deepEqual(cleanApplied.priorPhaseTaintKinds, []);
  assert.equal(calls.length, 0);

  const capped = createFlashLoanRecord({
    lender: lender(), principal: 100n, topUp: 1n,
    fundingSource: 'exploit-deal', actor: 'own-account',
  });
  const applied = applyFlashLoanRecord(fork, capped);
  assert.equal(applied.journalKind, FLASH_LOAN_JOURNAL_KIND);
  assert.deepEqual(applied.taintKinds, ['deal']);
  assert.equal(calls.length, 2);

  const setupFork = { ...fork, currentPhase: 'setup' };
  assert.throws(() => applyFlashLoanRecord(setupFork, clean), /does not match/);
});

test('stamp integration: capped journal entry grades fail-closed', () => {
  // Exploit-phase unknown journal kind -> RED, mirroring oracle records.
  const stamp = computeStamp([], {
    journal: [{
      kind: FLASH_LOAN_JOURNAL_KIND, phase: 'exploit',
      detail: 'flash loan capped', at: new Date().toISOString(),
    }],
    network: 'mainnet',
  });
  assert.equal(stamp.color, 'RED');
});

// --- Wave 11C: record-id bigint + phase-taint correction -------------------

test('record id: bigint fee specs hash canonically (fixed/rate/quoted-total)', () => {
  const base = { principal: 100n, topUp: 10n, fundingSource: 'own-funds', actor: 'own-account' };
  for (const fee of [
    { kind: 'fixed', fee: 5n },
    { kind: 'rate', numerator: 1n, denominator: 20n },
    { kind: 'quoted-total', totalRepay: 105n },
    { kind: 'bps', bps: 500 },
    { kind: 'unknown' },
  ]) {
    const rec = createFlashLoanRecord({ ...base, lender: lender(fee) });
    assert.match(rec.id, /^flash-loan:sha256:[0-9a-f]{64}$/);
    assert.equal(validateFlashLoanRecord(rec), rec);
  }
  // Same content, different amount spellings -> same id.
  const a = createFlashLoanRecord({ ...base, lender: lender({ kind: 'fixed', fee: 5n }) });
  const b = createFlashLoanRecord({ ...base, lender: lender({ kind: 'fixed', fee: '5' }) });
  assert.equal(a.id, b.id);
});

test('phase-taint: setup-deal funding an exploit loan caps YELLOW, never relabelled RED', () => {
  const calls = [];
  const fork = {
    currentPhase: 'exploit',
    logJournal: (kind, detail) => calls.push(['journal', kind, detail]),
    logTaint: (kind, detail) => calls.push(['taint', kind, detail]),
  };
  const rec = createFlashLoanRecord({
    lender: lender(), principal: 100n, topUp: 1n,
    fundingSource: 'setup-deal', actor: 'fresh-ephemeral', phase: 'exploit',
  });
  assert.equal(rec.stampCap.cap, 'YELLOW');
  const applied = applyFlashLoanRecord(fork, rec);
  // Nothing re-logged in exploit: setup deal tainted itself in setup.
  assert.equal(calls.length, 0);
  assert.equal(applied.journalKind, null);
  assert.deepEqual(applied.priorPhaseTaintKinds, ['deal']);
  assert.match(applied.capEnforcement, /prior-phase \(setup\) taint/);
  // Stamp over the honest journal (setup deal + exploit execute) = YELLOW.
  const stamp = computeStamp(
    [{ kind: 'deal', phase: 'setup', detail: 'setup deal', at: new Date().toISOString() }],
    { journal: [], network: 'mainnet' },
  );
  assert.equal(stamp.color, 'YELLOW');
});

test('phase-taint: exploit manufactured input under setup loan is rejected, not laundered', () => {
  assert.throws(() => stampCapForFlashLoan({
    phase: 'setup', fundingSource: 'exploit-deal', actor: 'own-account',
  }), /incoherent/);
  assert.throws(() => stampCapForFlashLoan({
    phase: 'setup', fundingSource: 'own-funds', actor: 'own-account',
    steps: [{ name: 'warp-step', manufactured: { mechanism: 'warp', phase: 'exploit' } }],
  }), /incoherent/);
  // Setup manufactured input under exploit loan stays coherent (YELLOW).
  assert.equal(stampCapForFlashLoan({
    phase: 'exploit', fundingSource: 'setup-deal', actor: 'own-account',
  }).cap, 'YELLOW');
});

test('phase-taint: unknown provenance in exploit over-grades fail-closed via journal', () => {
  const calls = [];
  const fork = {
    currentPhase: 'exploit',
    logJournal: (kind) => calls.push(['journal', kind]),
    logTaint: (kind) => calls.push(['taint', kind]),
  };
  const rec = createFlashLoanRecord({ lender: lender(), principal: 100n, topUp: 1n });
  assert.equal(rec.stampCap.cap, 'YELLOW'); // unknown funding + actor
  const applied = applyFlashLoanRecord(fork, rec);
  assert.equal(applied.journalKind, FLASH_LOAN_JOURNAL_KIND);
  assert.match(applied.capEnforcement, /over-grades fail-closed/);
  assert.deepEqual(calls, [['journal', FLASH_LOAN_JOURNAL_KIND]]);
});
