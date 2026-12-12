// SuiForge Wave 11C — Scallop REAL-LENDER flash-loan fork demo. By SuiZero.
// Locally forked Sui mainnet state at pinned checkpoint 355050000
// (epoch 1339, 2026-12-12T06:11:20.677Z). Exact state/execution —
// not network/time/randomness/economics. Only mainnet GREEN;
// manufactured setup (ephemeral + whale deal) caps stamp YELLOW.
// Labels alone never GREEN.
// Run: node run-demo.mjs   (writes results.json)
import { writeFileSync } from 'node:fs';
import { createFork } from 'suiforge';
import {
  planFlashLoan, evaluateFlashLoanOutcome, assertFlashLoanAccounting,
  classifyFlashLoanFailure, createFlashLoanRecord, applyFlashLoanRecord,
  formatFlashLoanRecord, assertFlashLoanStampCapRespected,
} from 'suiforge/exploit';
import { computeStamp } from 'suiforge/stamp';
import {
  PIN, ENGINE, PKG, VERSION, MARKET, WHALE, SUI, ONE, PRINCIPAL, TRANCHE,
  BUFFER, SEED_OBJECTS, feeProbeTx, mainLoanTx, underRepayTx,
  userDelta, gasPaid, eventTypes, abortInfo,
} from './scallop.mjs';

const log = (...a) => console.log(...a);
const results = { pin: PIN, epoch: 1339, lender: 'Scallop', package: PKG, versionObject: VERSION, marketObject: MARKET };
const stampNow = (fork) => computeStamp(fork.taint, { journal: fork.journal, network: 'mainnet' });

const fork = await createFork({
  network: 'mainnet', checkpoint: PIN, port: 19241, dataDir: '.data-flashloan',
  seedAddresses: [WHALE], seedObjects: SEED_OBJECTS, whale: WHALE, binaryPath: ENGINE,
});
try {
  const status = await fork.status();
  log('fork status:', JSON.stringify(status));
  if (status.forkedAtCheckpoint !== PIN) throw new Error(`pin mismatch ${status.forkedAtCheckpoint} != ${PIN}`);

  fork.phase('setup');
  const user = await fork.ephemeral();
  await fork.deal(user.address, 5n * ONE);
  const funded = await fork.balance(user.address, SUI);
  log(`setup: user=${user.address} funded=${funded} MIST (ephemeral + whale deal, consent manufactured)`);
  results.user = user.address;
  results.fundedMist = String(funded);
  const BASE = await fork.snapshot();
  log('BASE snapshot', BASE);

  fork.phase('exploit');

  // ---- 1. Fee probe: borrow 10 SUI, exact fee read in-PTB, repay exact.
  log('\n=== (1) fee probe: borrow 10 SUI, fee from reserve::flash_loan_fee in-PTB ===');
  const bal0 = await fork.balance(user.address, SUI);
  const probe = feeProbeTx();
  log('composition', JSON.stringify(probe.composition, (k, v) => (k === 'tx' ? undefined : v)));
  const probeRes = await user.execute(probe.tx);
  const probeDelta = userDelta(probeRes, user.address);
  const probeGas = gasPaid(probeRes);
  const fee = -(probeDelta + probeGas);
  log(`probe digest=${probeRes.digest} delta=${probeDelta} gas=${probeGas} => exact fee=${fee} MIST`);
  log('probe events', eventTypes(probeRes));
  if (fee < 0n) throw new Error(`negative measured fee ${fee}`);
  results.feeProbe = {
    digest: probeRes.digest, principalMist: String(PRINCIPAL),
    balanceDeltaMist: String(probeDelta), gasMist: String(probeGas),
    feeMist: String(fee), events: eventTypes(probeRes),
  };

  // Lender descriptor with sourced fee (never invented).
  const lender = {
    name: 'Scallop', shape: 'hot-potato-receipt', coinType: SUI,
    borrowTarget: `${PKG}::flash_loan::borrow_flash_loan`,
    repayTarget: `${PKG}::flash_loan::repay_flash_loan`,
    poolObjectId: MARKET,
    receiptType: `0xefe8b36d5b2e43728cc323298626b83177803521d195cfb11e15b910e892fddf::reserve::FlashLoan<${SUI}>`,
    fee: { kind: 'fixed', fee },
    feeSource: `reserve::flash_loan_fee receipt getter read in-PTB at pin ${PIN}; exact fee measured from fee-probe balance delta+gas on locally forked mainnet state`,
    permissionlessClaimed: true,
  };
  const plan = planFlashLoan({
    lender, principal: PRINCIPAL, topUp: fee + BUFFER,
    expectedProceeds: PRINCIPAL,
    steps: [{ name: 'scallop mint->redeem 4 SUI tranche', kind: 'deposit' }],
  });
  log('plan accounting', JSON.stringify(plan.accounting, (k, v) => (typeof v === 'bigint' ? String(v) : v)));
  log('plan warnings', plan.warnings);

  // ---- 2. Main loan from BASE state: borrow/use/repay exact.
  log('\n=== (2) main loan: borrow 10 SUI, use 4 SUI tranche (mint->redeem), repay exact ===');
  await fork.revert(BASE);
  fork.phase('exploit');
  const balBefore = await fork.balance(user.address, SUI);
  const main = mainLoanTx(user.address);
  log('composition', JSON.stringify(main.composition, (k, v) => (k === 'tx' ? undefined : v)));
  const mainRes = await user.execute(main.tx);
  const balAfter = await fork.balance(user.address, SUI);
  const delta = userDelta(mainRes, user.address);
  const gas = gasPaid(mainRes);
  // delta = netProfit - gas; netProfit = proceeds - principal - fee;
  // proceeds = principal - rounding  =>  rounding = -(delta+gas) - fee.
  const rounding = -(delta + gas) - fee;
  const proceeds = PRINCIPAL - rounding;
  log(`main digest=${mainRes.digest} delta=${delta} gas=${gas} balance ${balBefore} -> ${balAfter}`);
  log(`derived mint/redeem rounding=${rounding} MIST proceeds=${proceeds} netProfit=${proceeds - PRINCIPAL - fee}`);
  log('main events', eventTypes(mainRes));
  if (balAfter - balBefore !== delta) throw new Error('balance identity broken vs balanceChanges');
  if (rounding < 0n || rounding > BUFFER) throw new Error(`rounding ${rounding} outside [0, ${BUFFER}]`);

  const outcome = evaluateFlashLoanOutcome({
    principal: PRINCIPAL, fee, topUp: fee + BUFFER, proceeds,
    repaidActual: PRINCIPAL + fee,
    balanceBefore: balBefore, balanceAfter: balAfter, gasPaid: gas,
  });
  log('outcome', JSON.stringify(outcome, (k, v) => (typeof v === 'bigint' ? String(v) : v)));
  assertFlashLoanAccounting(outcome, {
    requireRepayable: true, requireExactRepay: true,
    requireBalanceDeltaMatch: true, exactNetProfit: -(fee + rounding),
  });
  log('assertions: repayable + exact repay + balance-delta identity + exact net profit OK');

  const record = createFlashLoanRecord({
    lender, principal: PRINCIPAL, topUp: fee + BUFFER, proceeds,
    repaidActual: PRINCIPAL + fee, digest: mainRes.digest, status: 'executed',
    phase: 'exploit', network: 'mainnet',
    fundingSource: 'setup-deal', actor: 'fresh-ephemeral',
    steps: [{ name: 'scallop mint->redeem 4 SUI tranche', kind: 'deposit' }],
  });
  log(formatFlashLoanRecord(record));
  const applied = applyFlashLoanRecord(fork, record);
  log('applyFlashLoanRecord', JSON.stringify(applied));
  results.mainLoan = {
    digest: mainRes.digest, principalMist: String(PRINCIPAL),
    trancheMist: String(TRANCHE), feeMist: String(fee),
    repayDueMist: String(PRINCIPAL + fee), repaidActualMist: String(PRINCIPAL + fee),
    topUpMist: String(fee + BUFFER), bufferMist: String(BUFFER),
    roundingMist: String(rounding), proceedsMist: String(proceeds),
    profitKeptMist: String(outcome.profitKept), netProfitMist: String(outcome.netProfit),
    balanceBeforeMist: String(balBefore), balanceAfterMist: String(balAfter),
    balanceDeltaMist: String(delta), gasMist: String(gas),
    events: eventTypes(mainRes), recordId: record.id,
    stampCap: record.stampCap.cap, capReasons: record.stampCap.reasons,
    applied,
  };

  // ---- 3. Under-repayment failure probe: repay principal - 1 MIST.
  // (Fee at pin measures exactly 0, so principal-only repay is exact;
  //  skim 1 MIST to prove repayment enforcement + atomic rollback.)
  log('\n=== (3) failure probe: repay principal-1 MIST (under-repayment, rollback) ===');
  const balPreFail = await fork.balance(user.address, SUI);
  let failure = null;
  try {
    const res = await user.execute(underRepayTx(user.address).tx);
    log('UNEXPECTED SUCCESS digest', res.digest, 'delta', String(userDelta(res, user.address)));
    failure = { outcome: 'success-unexpected', digest: res.digest };
  } catch (e) {
    const info = abortInfo(e);
    log('aborted as expected:', JSON.stringify(info));
    const evidence = classifyFlashLoanFailure({
      stage: 'repay', error: e, principal: PRINCIPAL, fee,
      fundsAvailable: PRINCIPAL - 1n,
    });
    log('failure evidence', JSON.stringify(evidence, (k, v) => (typeof v === 'bigint' ? String(v) : v)));
    const balPostFail = await fork.balance(user.address, SUI);
    log(`balance ${balPreFail} -> ${balPostFail} (delta ${balPostFail - balPreFail} = gas only, loan rolled back)`);
    failure = {
      outcome: 'aborted', ...info, kind: evidence.kind,
      shortfallMist: String(evidence.shortfall), rolledBack: evidence.rolledBack,
      balanceDeltaMist: String(balPostFail - balPreFail),
    };
  }
  results.underRepayProbe = failure;

  // ---- Stamp + journal/taint.
  const stamp = stampNow(fork);
  log('\n=== stamp (computeStamp over fork taint+journal) ===');
  log(JSON.stringify({ color: stamp.color, reasons: stamp.reasons, summary: stamp.summary, counts: stamp.counts }, null, 1));
  assertFlashLoanStampCapRespected(stamp.color, record.stampCap);
  log(`stamp ${stamp.color} respects flash-loan cap ${record.stampCap.cap}`);
  log('taint entries:', JSON.stringify(fork.taint.map((t) => [t.kind, t.phase, t.detail.slice(0, 90)]), null, 1));
  log('journal entries:', JSON.stringify(fork.journal.map((j) => [j.kind, j.phase, (j.digest ?? '').slice(0, 12)]), null, 1));
  results.stamp = { color: stamp.color, summary: stamp.summary, reasons: stamp.reasons };
  results.taint = fork.taint.map((t) => ({ kind: t.kind, phase: t.phase, detail: t.detail }));
  results.journal = fork.journal.map((j) => ({ kind: j.kind, phase: j.phase, digest: j.digest ?? null }));
  if (stamp.color !== 'YELLOW') throw new Error(`expected YELLOW stamp (setup deal caps), got ${stamp.color}`);

  writeFileSync(new URL('./results.json', import.meta.url), JSON.stringify(results, null, 2) + '\n');
  log('\nwrote results.json');
  log(`RESULT: PASS pin=${PIN} principal=${PRINCIPAL} fee=${fee} repayDue=${PRINCIPAL + fee} rounding=${rounding} net=${outcome.netProfit} stamp=${stamp.color} cap=${record.stampCap.cap}`);
} finally {
  await fork.close();
}
