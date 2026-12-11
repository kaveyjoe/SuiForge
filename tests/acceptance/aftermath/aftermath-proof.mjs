// SuiForge proof vs REAL Aftermath weighted AMM (benign swaps only).
// IDs discovered on-chain via Sui GraphQL 2026-12-11, never guessed:
//  pool: recent successful swap::swap_exact_in tx
//        6nfrBnHNeeSyKyMmj4NjNn6djGVLMn7n1ete3mHEzW6e emitted
//        SwapEventV2 pool_id=b0cc...e181, SUI->USDC; object read confirms
//        Pool<AF_LP> name "SUI/USDC", weights 20/80, flatness 0,
//        fees_swap_in 0.25% each side.
//  shared objects + arg pattern copied from that tx's transactionJson
//        (inputs 4..11); types re-verified by GraphQL object reads.
//  AMM package: original efe1... (type origin), latest published-at
//        e520... v6 (GraphQL package query; live tx called e520...).
//  swap_exact_in<LP,CoinIn,CoinOut>(pool, registry, protocolFeeVault,
//        treasury, insuranceFund, referralVault, coinIn, amountOutMin,
//        u64=1e18 as in live tx) -> Coin<CoinOut>
// Design vs Cetus CLMM: constant-function weighted (geometric-mean,
// flatness=0) multi-asset pool (2-8 assets, here 2 at 20/80 weights),
// no ticks/positions/sqrt-price; price from reserve ratio + weights.
import { createFork } from 'suiforge';
import { computeStamp, formatStamp } from 'suiforge/stamp';
import { Transaction } from '@mysten/sui/transactions';

const CHECKPOINT = 354860400; // epoch 1338, 2026-12-11T17:35:19.419Z (GraphQL)
const PIN_TS = '2026-12-11T17:35:19.419Z';
const AMM = '0xe52057ba34734150ec14b6be4c7710a2ddf46dae5a962333617cf5cba8f8b9cf'; // v6 latest
const POOL = '0xb0cc4ce941a6c6ac0ca6d8e6875ae5d86edbec392c3333d008ca88f377e5e181';
const REGISTRY = '0xfcc774493db2c45c79f688f88d28023a3e7d98e4ee9f48bbf5c7990f651577ae';
const FEE_VAULT = '0xf194d9b1bcad972e45a7dd67dd49b3ee1e3357a00a50850c52cd51bb450e13b4';
const TREASURY = '0x28e499dff5e864a2eafe476269a4f5035f1c16f338da7be18b103499abf271ce';
const INSURANCE = '0xf0c40d67b078000e18032334c3325c47b9ec9f3d9ae4128be820d54663d14e3b';
const REFERRAL = '0x35d35b0e5b177593d8c3a801462485572fc30861e6ce96a55af6dc4730709278';
const LP = '0xd1a3eab6e9659407cb2a5a529d13b4102e498619466fc2d01cb0a6547bbdb376::af_lp::AF_LP';
const USDC = '0xdba34672e30cb065b1f93e3ab55318768fd6fef66c15942c9f7cb846e2f900e7::usdc::USDC';
const SUI = '0x2::sui::SUI';
const WHALE = '0xc69be1643c03894535d653664282da5ef18ecce0c996c634d2cf012f0c66eb6f'; // 109.9 SUI coin balance at discovery

const fork = await createFork({
  checkpoint: CHECKPOINT, port: 19171, dataDir: '.suiforge-aftermath/data', whale: WHALE,
  seedAddresses: [WHALE],
  seedObjects: [POOL, REGISTRY, FEE_VAULT, TREASURY, INSURANCE, REFERRAL],
});
console.log('fork status', JSON.stringify(await fork.status()));

fork.phase('setup');
const trader = await fork.ephemeral(3_000_000_000n); // 3 SUI dealt from whale (setup taint)
console.log('trader', trader.address);
async function bals(label) {
  const sui = await fork.balance(trader.address, SUI);
  const usdc = await fork.balance(trader.address, USDC);
  console.log(label, 'SUI_MIST', sui.toString(), 'USDC_micro', usdc.toString());
  return { sui, usdc };
}
const b0 = await bals('before');

fork.phase('exploit');
function swapTx(coinInType, coinOutType, coinIn, amountOutMin) {
  const tx = new Transaction();
  const [out] = tx.moveCall({
    target: `${AMM}::swap::swap_exact_in`,
    typeArguments: [LP, coinInType, coinOutType],
    arguments: [tx.object(POOL), tx.object(REGISTRY), tx.object(FEE_VAULT),
      tx.object(TREASURY), tx.object(INSURANCE), tx.object(REFERRAL),
      coinIn(tx), tx.pure.u64(amountOutMin), tx.pure.u64(1_000_000_000_000_000_000n)],
  });
  tx.transferObjects([out], trader.address);
  return tx;
}
const J = (x) => JSON.stringify(x, (_, v) => typeof v === 'bigint' ? v.toString() : v);
function parseSwapEvent(r) {
  const evs = r.events?.events ?? r.events ?? [];
  for (const e of evs) {
    if (!String(e.eventType).includes('SwapEventV2')) continue;
    const b = Uint8Array.from(Object.values(e.contents.value));
    let o = 64; const u8 = () => b[o++];
    const str = () => { const n = u8(); const s = new TextDecoder().decode(b.slice(o, o + n)); o += n; return s; };
    const u64 = () => { let v = 0n; for (let i = 7; i >= 0; i--) v = (v << 8n) | BigInt(b[o + i]); o += 8; return v.toString(); };
    const referrerTag = u8();
    const nIn = u8(); const typesIn = Array.from({length:nIn}, str);
    const amountsIn = Array.from({length:u8()}, u64);
    const nOut = u8(); const typesOut = Array.from({length:nOut}, str);
    const amountsOut = Array.from({length:u8()}, u64);
    const reserves = Array.from({length:u8()}, u64);
    return { eventType: e.eventType, referrerTag, typesIn, amountsIn, typesOut, amountsOut, reservesAfter: reserves };
  }
  return null;
}
function summarize(label, r) {
  console.log(label, 'digest', r.digest);
  console.log(label, 'swapEvent', J(parseSwapEvent(r)));
  console.log(label, 'balanceChanges', J(r.balanceChanges ?? []));
  console.log(label, 'gasUsed', J(r.effects?.gasUsed ?? r.gasUsed ?? null));
}

// Swap 1: 1 SUI -> USDC (split from gas coin)
const r1 = await trader.execute(
  swapTx(SUI, USDC, (tx) => tx.splitCoins(tx.gas, [1_000_000_000n])[0], 1n),
  { minGasCoinTotal: 1_100_000_000n });
summarize('swap1 1SUI->USDC', r1);
const b1 = await bals('after swap1');
console.log('swap1 USDC out micro', (b1.usdc - b0.usdc).toString(),
  'SUI spent incl gas MIST', (b0.sui - b1.sui).toString());

// Swap 2 (back): half the received USDC -> SUI. Need a USDC coin object:
// split via coin::split on a coin fetched... use fork coin selection if
// available through trader/fork helpers; fall back to listing owned objects.
let usdcCoinId = null;
try {
  const { selectCoinObjects } = await import('suiforge');
  const coins = await selectCoinObjects(fork.client, trader.address, USDC);
  console.log('usdc coin objects', JSON.stringify(coins.map(c => ({id:c.objectId,balance:c.balance.toString()}))));
  if (coins.length) usdcCoinId = coins[0].objectId;
} catch (e) { console.log('selectCoinObjects failed', String(e).slice(0,500)); }

if (usdcCoinId && b1.usdc > 2n) {
  const backAmt = b1.usdc / 2n;
  const tx = new Transaction();
  const [part] = tx.splitCoins(tx.object(usdcCoinId), [backAmt]);
  const [out] = tx.moveCall({
    target: `${AMM}::swap::swap_exact_in`,
    typeArguments: [LP, USDC, SUI],
    arguments: [tx.object(POOL), tx.object(REGISTRY), tx.object(FEE_VAULT),
      tx.object(TREASURY), tx.object(INSURANCE), tx.object(REFERRAL),
      part, tx.pure.u64(1n), tx.pure.u64(1_000_000_000_000_000_000n)],
  });
  tx.transferObjects([out], trader.address);
  const r2 = await trader.execute(tx);
  summarize(`swap2 ${backAmt} microUSDC->SUI`, r2);
  const b2 = await bals('after swap2 (back)');
  console.log('swap2 SUI out net-of-gas MIST', (b2.sui - b1.sui).toString(),
    'USDC spent micro', (b1.usdc - b2.usdc).toString());
} else {
  console.log('swap2 skipped: no USDC coin object enumerated');
}

console.log('taint', JSON.stringify(fork.taint));
console.log('journal', JSON.stringify(fork.journal ?? null).slice(0, 4000));
const stamp = computeStamp(fork.taint, { pinTimestampMs: Date.parse(PIN_TS), judgedAtMs: Date.now() });
console.log('STAMP', formatStamp(stamp));
console.log('stamp detail', JSON.stringify(stamp));
await Promise.race([fork.close(), new Promise((r) => setTimeout(r, 5000))]);
process.exit(0);
