// SuiForge vs REAL Suilend MAIN_POOL — benign obligation/CDP proof.
// Run: PIN=<fresh checkpoint> PIN_TS=<checkpoint ISO ts> PORT=19179 node suilend-proof.mjs
// (suiforge dep = local tree file:../reviews/ForkSUI; @mysten/sui pinned 1.45.2 to match.)
// IDs sourced, never guessed:
//  - @suilend/sdk@18.0.0 (official npm): LENDING_MARKET_ID/TYPE, pyth/wormhole
//    state ids, publishedAt package; UpgradeCap read on-chain via GraphQL
//    confirms latest package == SDK publishedAt, market version 8.
//  - LendingMarket object read via Sui GraphQL: reserve 0 = SUI (open LTV 70),
//    reserve 7 = USDC; stored price_last_update was ~9-10 min old at discovery
//    (staleness bound 60s), so borrow must first refresh from Pyth.
//  - Pyth PriceInfoObjects resolved via @pythnetwork/pyth-sui-js
//    getPriceFeedObjectId(feedId from reserve price_identifier) and read
//    on-chain: publish timestamps were fresh (seconds old) at discovery.
// Flow (all exploit-phase, after setup deal): refresh SUI+USDC reserve prices
// (permissionless keeper work) -> create_obligation -> deposit 5 SUI
// (mint cTokens + deposit into obligation + rebalance_staker, per SDK) ->
// borrow_request 1 USDC + fulfill -> repay 1 USDC -> withdraw cTokens (max)
// -> redeem -> exact balance deltas + stamp.
import { createFork } from 'suiforge';
import { computeStamp, formatStamp } from 'suiforge/stamp';
import { Transaction } from '@mysten/sui/transactions';

const CHECKPOINT = Number(process.env.PIN); // set fresh at run time
const PIN_TS = process.env.PIN_TS; // ISO timestamp of that checkpoint
const PKG = '0xcb4f73954ee5b1429af01cd19e4175e3a93c4df3a663a65d79912b92599eb729';
const ORIG = '0xf95b06141ed4a174f239417323bde3f209b972f5930d8521ea38a52aff3a6ddf';
const LM = '0x84030d26d85eaa7035084a057f2f11f701b7e2e4eda87551becbc7c97505ece1';
const MAIN_POOL = `${ORIG}::suilend::MAIN_POOL`;
const SUI = '0x2::sui::SUI';
const USDC = '0xdba34672e30cb065b1f93e3ab55318768fd6fef66c15942c9f7cb846e2f900e7::usdc::USDC';
const PRICE_SUI = '0x89b2add829cb6fcd017153fff428bc9faec4d06d643ecfc435af5b55a9e987f0';
const PRICE_USDC = '0x6ddfc6f9921e55998cbc2e68f78eba897981d79ac17f66c5277bc38954a2a3f8';
const WHALE = '0xc69be1643c03894535d653664282da5ef18ecce0c996c634d2cf012f0c66eb6f'; // 109.9 SUI at discovery
const evTypes=(r)=>J(((r.events?.events)??r.events??[]).map(e=>e.eventType??e.type));
const J = (x) => JSON.stringify(x, (k, v) => (typeof v === 'bigint' ? v.toString() : v));

const fork = await createFork({
  checkpoint: CHECKPOINT, port: Number(process.env.PORT || 19179), dataDir: '.suiforge-suilend/data', whale: WHALE,
  seedAddresses: [WHALE], seedObjects: [LM, PRICE_SUI, PRICE_USDC],
});
console.log('fork status', J(await fork.status()));

fork.phase('setup');
const user = await fork.ephemeral(8_000_000_000n); // 8 SUI dealt (setup taint)
console.log('user', user.address, 'SUI', (await fork.balance(user.address, SUI)).toString());

fork.phase('exploit');
const call = (tx, fn, typeArguments, args) =>
  tx.moveCall({ target: `${PKG}::lending_market::${fn}`, typeArguments, arguments: args });

// 1. Permissionless oracle refresh for both reserves (frozen-oracle guard:
//    if PriceInfo publish time is stale vs pin Clock this aborts; capture it).
try {
  const tx = new Transaction();
  call(tx, 'refresh_reserve_price_pro_compatible', [MAIN_POOL],
    [tx.object(LM), tx.pure.u64(0n), tx.object('0x6'), tx.object(PRICE_SUI)]);
  call(tx, 'refresh_reserve_price_pro_compatible', [MAIN_POOL],
    [tx.object(LM), tx.pure.u64(7n), tx.object('0x6'), tx.object(PRICE_USDC)]);
  const r = await user.execute(tx);
  console.log('refresh digest', r.digest, 'eventTypes', evTypes(r));
} catch (e) {
  console.log('REFRESH ABORT (frozen oracle):', String(e).slice(0, 1500), J(e.result ?? {}).slice(0, 1500));
}

// 2. Create obligation -> ObligationOwnerCap to user.
let capId, obligationId;
{
  const tx = new Transaction();
  const cap = call(tx, 'create_obligation', [MAIN_POOL], [tx.object(LM)]);
  tx.transferObjects([cap], user.address);
  const r = await user.execute(tx);
  console.log('create_obligation digest', r.digest, 'eventTypes', evTypes(r));
  capId = (r.effects?.changedObjects ?? []).find(
    (c) => String(c.objectType).includes('ObligationOwnerCap'))?.objectId;
  obligationId = (r.effects?.changedObjects ?? []).find(
    (c) => String(c.objectType).includes('::obligation::Obligation<'))?.objectId;
  console.log('cap', capId, 'obligation', obligationId);
  if (!capId) throw new Error('no ObligationOwnerCap created');
  if (!obligationId) throw new Error('no Obligation object in changedObjects');
}

// 3. Deposit 5 SUI collateral: mint cTokens, deposit into obligation, rebalance.
{
  const before = await fork.balance(user.address, SUI);
  const tx = new Transaction();
  const [coin] = tx.splitCoins(tx.gas, [5_000_000_000n]);
  const [ct] = call(tx, 'deposit_liquidity_and_mint_ctokens', [MAIN_POOL, SUI],
    [tx.object(LM), tx.pure.u64(0n), tx.object('0x6'), coin]);
  call(tx, 'deposit_ctokens_into_obligation', [MAIN_POOL, SUI],
    [tx.object(LM), tx.pure.u64(0n), tx.object(capId), tx.object('0x6'), ct]);
  call(tx, 'rebalance_staker', [MAIN_POOL],
    [tx.object(LM), tx.pure.u64(0n), tx.object('0x5')]);
  const r = await user.execute(tx, { minGasCoinTotal: 5_100_000_000n });
  const after = await fork.balance(user.address, SUI);
  console.log('deposit 5 SUI digest', r.digest, 'SUI delta', (after - before).toString(),
    'eventTypes', evTypes(r), 'balanceChanges', J(r.balanceChanges ?? []));
}

// 4. Borrow 1 USDC (borrow_request + fulfill_liquidity_request, per SDK).
let borrowed = 0n, usdcCoin;
try {
  const tx = new Transaction();
  const [req] = call(tx, 'borrow_request', [MAIN_POOL, USDC],
    [tx.object(LM), tx.pure.u64(7n), tx.object(capId), tx.object('0x6'), tx.pure.u64(1_000_000n)]);
  const [coin] = call(tx, 'fulfill_liquidity_request', [MAIN_POOL, USDC],
    [tx.object(LM), tx.pure.u64(7n), req]);
  tx.transferObjects([coin], user.address);
  const r = await user.execute(tx);
  borrowed = await fork.balance(user.address, USDC);
  usdcCoin = (r.effects?.changedObjects ?? []).find(
    (c) => String(c.objectType).includes('::coin::Coin<') && String(c.objectType).includes('::usdc::USDC'))?.objectId;
  console.log('usdc coin', usdcCoin);
  console.log('borrow 1 USDC digest', r.digest, 'USDC balance', borrowed.toString(),
    'eventTypes', evTypes(r), 'balanceChanges', J(r.balanceChanges ?? []));
} catch (e) {
  console.log('BORROW ABORT:', String(e).slice(0, 1500), J(e.result ?? {}).slice(0, 1500));
}

if (borrowed > 0n) {
  // 5. Repay: pass whole borrowed coin as max_repay_coins, leftover returns.
  const tx = new Transaction();
  call(tx, 'repay', [MAIN_POOL, USDC],
    [tx.object(LM), tx.pure.u64(7n), tx.pure.id(obligationId), tx.object('0x6'), tx.object(usdcCoin)]);
  tx.transferObjects([tx.object(usdcCoin)], user.address);
  const r = await user.execute(tx);
  console.log('repay digest', r.digest, 'USDC balance after',
    (await fork.balance(user.address, USDC)).toString(),
    'eventTypes', evTypes(r));
}

{ // 6. Withdraw (runs whether or not borrow succeeded) all cTokens (U64_MAX) + redeem to SUI (SDK withdraw path).
  const before = await fork.balance(user.address, SUI);
  const tx2 = new Transaction();
  const [ct] = call(tx2, 'withdraw_ctokens', [MAIN_POOL, SUI],
    [tx2.object(LM), tx2.pure.u64(0n), tx2.object(capId), tx2.object('0x6'),
     tx2.pure.u64(18446744073709551615n)]);
  const [none] = tx2.moveCall({ target: '0x1::option::none',
    typeArguments: [`${ORIG}::lending_market::RateLimiterExemption<${MAIN_POOL}, ${SUI}>`], arguments: [] });
  const [req] = call(tx2, 'redeem_ctokens_and_withdraw_liquidity_request', [MAIN_POOL, SUI],
    [tx2.object(LM), tx2.pure.u64(0n), tx2.object('0x6'), ct, none]);
  call(tx2, 'unstake_sui_from_staker', [MAIN_POOL],
    [tx2.object(LM), tx2.pure.u64(0n), req, tx2.object('0x5')]);
  const [coin] = call(tx2, 'fulfill_liquidity_request', [MAIN_POOL, SUI],
    [tx2.object(LM), tx2.pure.u64(0n), req]);
  tx2.transferObjects([coin], user.address);
  const r2 = await user.execute(tx2);
  const after = await fork.balance(user.address, SUI);
  console.log('withdraw+redeem digest', r2.digest, 'SUI delta', (after - before).toString(),
    'final SUI', after.toString(), 'eventTypes', evTypes(r2));
}

console.log('final balances SUI', (await fork.balance(user.address, SUI)).toString(), 'USDC', (await fork.balance(user.address, USDC)).toString());
console.log('taint', J(fork.taint));
console.log('journal', J(fork.journal ?? []));
const stamp = computeStamp(fork.taint, { pinnedAt: PIN_TS, journal: fork.journal, forkedAtCheckpoint: CHECKPOINT });
console.log('STAMP', formatStamp(stamp));
console.log('stamp detail', J(stamp));
await Promise.race([fork.close(), new Promise((r) => setTimeout(r, 5000))]);
process.exit(0);
