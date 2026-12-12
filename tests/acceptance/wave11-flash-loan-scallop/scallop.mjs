// SuiForge Wave 11C — Scallop real-lender flash-loan demo, shared
// constants + PTB builders. By SuiZero. Product: SuiForge.
//
// Claim discipline: everything executes against locally forked Sui
// mainnet state at pinned checkpoint 355050000 (epoch 1339). Exact
// state, exact execution — not exact network, time, randomness, or
// economics. Only mainnet can stamp GREEN; manufactured setup
// (ephemeral funding + whale deal) caps the stamp at YELLOW.
// Labels alone never GREEN.
//
// IDs/signatures GraphQL-verified 2026-12-12 (verify-scallop.mjs ->
// graphql-verification.txt), never guessed:
//  - protocol package (latest, v21 at verification):
//    0x560a9732944dbed51a46036558e452431c25392765e7e3da02506bc6a226c825
//    (types originate at 0xefe8b36d...::version/market/reserve)
//  - flash_loan::borrow_flash_loan<T>(&Version, &mut Market, u64)
//      -> (Coin<T>, reserve::FlashLoan<T>)   PUBLIC, hot-potato receipt
//  - flash_loan::repay_flash_loan<T>(&Version, &mut Market, Coin<T>,
//      reserve::FlashLoan<T>) -> ()           PUBLIC
//  - reserve::flash_loan_fee<T>(&FlashLoan<T>) -> u64          PUBLIC
//  - reserve::flash_loan_loan_amount<T>(&FlashLoan<T>) -> u64  PUBLIC
//  - Version (Shared): 0x07871c4b...f6ac7, Market (Shared): 0xa7579752...39d9
//    (same objects as tests/acceptance/scallop, re-verified live)
import { Transaction } from '@mysten/sui/transactions';
import { composeFlashLoan } from 'suiforge/exploit';

export const PIN = 355050000;
export const ENGINE = process.env.SUIFORGE_ENGINE ?? 'sui-fork';
export const PKG = '0x560a9732944dbed51a46036558e452431c25392765e7e3da02506bc6a226c825';
export const ORIGIN = '0xefe8b36d5b2e43728cc323298626b83177803521d195cfb11e15b910e892fddf';
export const VERSION = '0x07871c4b3c847a0f674510d4978d5cf6f960452795e8ff6f189fd2088a3f6ac7';
export const MARKET = '0xa757975255146dc9686aa823b7838b507f315d704f428cbadad2f4ea061939d9';
export const WHALE = '0x3da9008becbe94a0e1e2971066bbb112c056ae0d48024a6be1f93340d68c0494';
export const SUI = '0x2::sui::SUI';
export const ONE = 1_000_000_000n;
export const PRINCIPAL = 10n * ONE;      // borrow exactly 10 SUI
export const TRANCHE = 4n * ONE;         // "use" tranche: mint -> redeem
export const BUFFER = 1_000_000n;        // covers mint/redeem rounding (MIST)
export const SEED_OBJECTS = [VERSION, MARKET, '0x6'];

export function borrowCall(tx, amount) {
  const [coin, receipt] = tx.moveCall({
    target: `${PKG}::flash_loan::borrow_flash_loan`,
    typeArguments: [SUI],
    arguments: [tx.object(VERSION), tx.object(MARKET), tx.pure.u64(amount)],
  });
  return { coin, receipt };
}
export function feeGetter(tx, receipt) {
  const [fee] = tx.moveCall({
    target: `${PKG}::reserve::flash_loan_fee`,
    typeArguments: [SUI],
    arguments: [receipt],
  });
  return fee;
}
export function loanAmountGetter(tx, receipt) {
  const [amount] = tx.moveCall({
    target: `${PKG}::reserve::flash_loan_loan_amount`,
    typeArguments: [SUI],
    arguments: [receipt],
  });
  return amount;
}
export function repayCall(tx, coin, receipt) {
  tx.moveCall({
    target: `${PKG}::flash_loan::repay_flash_loan`,
    typeArguments: [SUI],
    arguments: [tx.object(VERSION), tx.object(MARKET), coin, receipt],
  });
}

/**
 * Fee probe PTB: borrow PRINCIPAL, read the exact fee from the
 * receipt getter in-PTB, split that exact fee from gas, merge into
 * the borrowed coin, repay the whole coin (principal + fee exact).
 * Balance delta = -(fee + gas), which measures the fee exactly.
 */
export function feeProbeTx() {
  const tx = new Transaction();
  const composition = composeFlashLoan(tx, {
    borrow: (t) => borrowCall(t, PRINCIPAL),
    steps: [(t, ctx) => {
      const fee = feeGetter(t, ctx.receipt);
      const [feeCoin] = t.splitCoins(t.gas, [fee]);
      t.mergeCoins(ctx.coin, [feeCoin]);
    }],
    repay: (t, ctx) => repayCall(t, ctx.coin, ctx.receipt),
  });
  return { tx, composition };
}

/**
 * Main loan PTB: borrow exactly 10 SUI; read fee + loan amount from
 * the receipt getters in-PTB; USE a 4 SUI tranche (Scallop
 * mint -> MarketCoin -> redeem -> SUI, real reserve roundtrip);
 * top up exact fee (in-PTB getter) + BUFFER for rounding; split the
 * merged funds by [loan_amount, fee] getter results and merge those
 * two coins into an exact repay coin (PTB split/merge arithmetic —
 * no guessed fee, no overpay); repay; leftover (BUFFER - rounding)
 * returns to the borrower.
 */
export function mainLoanTx(recipient) {
  const tx = new Transaction();
  let repayCoin = null;
  const composition = composeFlashLoan(tx, {
    borrow: (t) => borrowCall(t, PRINCIPAL),
    steps: [
      (t, ctx) => {
        const fee = feeGetter(t, ctx.receipt);
        const loanAmount = loanAmountGetter(t, ctx.receipt);
        // Use: 4 SUI tranche through Scallop mint/redeem.
        const [tranche] = t.splitCoins(ctx.coin, [TRANCHE]);
        const [marketCoin] = t.moveCall({
          target: `${PKG}::mint::mint`, typeArguments: [SUI],
          arguments: [t.object(VERSION), t.object(MARKET), tranche, t.object('0x6')],
        });
        const [back] = t.moveCall({
          target: `${PKG}::redeem::redeem`, typeArguments: [SUI],
          arguments: [t.object(VERSION), t.object(MARKET), marketCoin, t.object('0x6')],
        });
        t.mergeCoins(ctx.coin, [back]);
        // Top up exact fee (getter result) + rounding buffer.
        const [feeCoin] = t.splitCoins(t.gas, [fee]);
        const [bufferCoin] = t.splitCoins(t.gas, [BUFFER]);
        t.mergeCoins(ctx.coin, [feeCoin, bufferCoin]);
        // Exact repay coin: split by [loan_amount, fee] getters, merge.
        const [principalCoin, feeCoin2] = t.splitCoins(ctx.coin, [loanAmount, fee]);
        t.mergeCoins(principalCoin, [feeCoin2]);
        repayCoin = principalCoin;
        // Leftover profit coin (BUFFER - rounding) back to borrower.
        t.transferObjects([ctx.coin], recipient);
      },
    ],
    repay: (t, ctx) => repayCall(t, repayCoin, ctx.receipt),
  });
  return { tx, composition };
}

/**
 * Failure probe PTB: borrow PRINCIPAL, skim 1 MIST off the borrowed
 * coin, repay PRINCIPAL-1 (under-repayment by exactly 1 MIST; the
 * SUI flash-loan fee at the pin measures 0, so principal-only repay
 * is exact and succeeds — see run output). Expected: repay leg
 * aborts, whole PTB rolls back, no debt remains, skim never lands.
 */
export function underRepayTx(recipient) {
  const tx = new Transaction();
  const composition = composeFlashLoan(tx, {
    borrow: (t) => borrowCall(t, PRINCIPAL),
    steps: [(t, ctx) => {
      const [skim] = t.splitCoins(ctx.coin, [1n]);
      t.transferObjects([skim], recipient);
    }],
    repay: (t, ctx) => repayCall(t, ctx.coin, ctx.receipt),
  });
  return { tx, composition };
}

export function userDelta(res, addr) {
  let s = 0n;
  for (const c of res?.balanceChanges ?? []) {
    const owner = c.address ?? c.owner?.AddressOwner ?? c.owner?.address ?? c.owner;
    if (String(owner).toLowerCase() === addr.toLowerCase()) s += BigInt(c.amount);
  }
  return s;
}
export function gasPaid(res) {
  const g = res?.effects?.gasUsed;
  if (!g) return null;
  return BigInt(g.computationCost) + BigInt(g.storageCost) - BigInt(g.storageRebate);
}
export function eventTypes(res) {
  const evs = res?.events?.events ?? res?.events ?? [];
  return (Array.isArray(evs) ? evs : []).map((e) => e.eventType ?? e.type ?? '?');
}
export function abortInfo(e) {
  return {
    digest: e?.digest ?? e?.result?.digest,
    abortCode: e?.abortCode !== undefined ? String(e.abortCode) : undefined,
    description: e?.description,
    message: String(e?.message ?? e).slice(0, 600),
  };
}

