// Wave 11C: real Scallop flash loan on locally forked Sui mainnet
// state @355050000 (epoch 1339), run via `suiforge test` so a real
// run record is produced, then sealed into an evidence bundle
// (../seal-bundle.mjs). By SuiZero. Only mainnet GREEN; setup deal
// caps YELLOW. Labels alone never GREEN.
import {
  evaluateFlashLoanOutcome, assertFlashLoanAccounting,
  createFlashLoanRecord, applyFlashLoanRecord, formatFlashLoanRecord,
} from 'suiforge/exploit';
import {
  PIN, PKG, MARKET, SUI, ONE, PRINCIPAL, BUFFER,
  feeProbeTx, mainLoanTx, userDelta, gasPaid, eventTypes,
} from '../../scallop.mjs';

export default async (fork, t) => {
  const status = await fork.status();
  console.log('fork status:', JSON.stringify(status));
  t.assert(status.forkedAtCheckpoint === PIN, `pinned checkpoint ${PIN}`);
  fork.phase('setup');
  const user = await fork.ephemeral();
  await fork.deal(user.address, 5n * ONE);
  console.log('user', user.address, 'funded', String(await fork.balance(user.address, SUI)));
  fork.phase('exploit');

  // Fee probe: exact fee from reserve::flash_loan_fee read in-PTB.
  const probeRes = await user.execute(feeProbeTx().tx);
  const fee = -(userDelta(probeRes, user.address) + gasPaid(probeRes));
  console.log('fee probe digest', probeRes.digest, 'exact fee MIST', String(fee), eventTypes(probeRes));
  t.assert(fee >= 0n, 'fee measured exact, non-negative');

  // Main loan: borrow 10 SUI, use 4 SUI tranche mint->redeem, repay exact.
  const balBefore = await fork.balance(user.address, SUI);
  const mainRes = await user.execute(mainLoanTx(user.address).tx);
  const balAfter = await fork.balance(user.address, SUI);
  const delta = userDelta(mainRes, user.address);
  const gas = gasPaid(mainRes);
  const rounding = -(delta + gas) - fee;
  const proceeds = PRINCIPAL - rounding;
  console.log('main digest', mainRes.digest, 'delta', String(delta), 'gas', String(gas),
    'rounding', String(rounding), 'net', String(proceeds - PRINCIPAL - fee), eventTypes(mainRes));
  t.assert(Boolean(mainRes.digest), 'main flash loan executed');
  t.assert(rounding >= 0n && rounding <= BUFFER, 'mint/redeem rounding within buffer');

  const outcome = evaluateFlashLoanOutcome({
    principal: PRINCIPAL, fee, topUp: fee + BUFFER, proceeds,
    repaidActual: PRINCIPAL + fee,
    balanceBefore: balBefore, balanceAfter: balAfter, gasPaid: gas,
  });
  assertFlashLoanAccounting(outcome, {
    requireRepayable: true, requireExactRepay: true,
    requireBalanceDeltaMatch: true, exactNetProfit: -(fee + rounding),
  });
  console.log('outcome exact: repayDue', String(outcome.repayDue),
    'profitKept', String(outcome.profitKept), 'netProfit', String(outcome.netProfit));

  const record = createFlashLoanRecord({
    lender: {
      name: 'Scallop', shape: 'hot-potato-receipt', coinType: SUI,
      borrowTarget: `${PKG}::flash_loan::borrow_flash_loan`,
      repayTarget: `${PKG}::flash_loan::repay_flash_loan`,
      poolObjectId: MARKET,
      fee: { kind: 'fixed', fee },
      feeSource: `reserve::flash_loan_fee receipt getter read in-PTB at pin ${PIN}; exact fee measured from fee-probe balance delta+gas on locally forked mainnet state`,
      permissionlessClaimed: true,
    },
    principal: PRINCIPAL, topUp: fee + BUFFER, proceeds,
    repaidActual: PRINCIPAL + fee, digest: mainRes.digest, status: 'executed',
    phase: 'exploit', network: 'mainnet',
    fundingSource: 'setup-deal', actor: 'fresh-ephemeral',
    steps: [{ name: 'scallop mint->redeem 4 SUI tranche', kind: 'deposit' }],
  });
  console.log(formatFlashLoanRecord(record));
  console.log('apply', JSON.stringify(applyFlashLoanRecord(fork, record)));
  t.assert(record.stampCap.cap === 'YELLOW', 'setup-deal funding caps stamp at YELLOW');
};
