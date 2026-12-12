// SuiForge Wave 11C track D — liquidation execution proof. By SuiZero.
// Locally forked Sui mainnet state at pinned checkpoint 355050000
// (epoch 1339, Wave 11B boundary pin). Exact state/execution — not
// network/time/randomness/economics. Only mainnet GREEN; manufactured
// setup (deal/warp) caps the stamp at YELLOW. IDs: graphql-verification.txt.
import { createFork } from 'suiforge';
import { Transaction } from '@mysten/sui/transactions';

export const PIN = Number(process.env.PIN ?? 355065000);
export const ENGINE = process.env.SUIFORGE_ENGINE ?? 'sui-fork';
export const SUI = '0x2::sui::SUI';
export const USDC = '0xdba34672e30cb065b1f93e3ab55318768fd6fef66c15942c9f7cb846e2f900e7::usdc::USDC';
export const ONE = 1_000_000_000n;
export const WHALE = '0x3da9008becbe94a0e1e2971066bbb112c056ae0d48024a6be1f93340d68c0494';

export const NAVI = {
  pkg: '0xb3e30ea20b048e468ec403bce5ae63769d7b3b3ff81dbed8e4a813167bbc0089',
  storage: '0xbb4e2f4b6205c2e2a2db47aeb4f830796ec7c005f88537ee775986639bc442fe',
  poolSui: '0x96df0fce3c471489f4debaaa762cf960b3d97820bd1f3f025ff8190730e958c5',
  poolUsdc: '0xa3582097b4c57630046c0c49a88bfc6b202a3ec0a9db5597c31765f7563755a8',
  oracle: '0x1568865ed9a0b5ec414220e8f79b3d04c77acc82358f6e5ae4635687392ffbef',
  incV2: '0xf87a8acb8b81d14307894d12595541a73f19933f88e1326d5be349c7a6f7559c',
  incV3: '0x62982dad27fb10bb314b3384d5de8d2ac2d72ab2dbeae5d801dbdb9efa816c80',
  oraclePkg: '0xaadae8013396f705a170d758854f348ac2be137cdbeb96e44e92bc52d9f739b5',
  oracleConfig: '0x1afe1cb83634f581606cc73c4487ddd8cc39a944b951283af23f7d69d5589478',
  supra: '0xaa0315f0748c1f24ddb2b45f7939cff40f7a8104af5ccbc4a1d32f870c0b4105',
  switchboard: '0x1fa7566f40f93cdbafd5a029a231e06664219444debb59beec2fe3f19ca08b7e',
  pythSui: '0x89b2add829cb6fcd017153fff428bc9faec4d06d643ecfc435af5b55a9e987f0',
  pythUsdc: '0x6ddfc6f9921e55998cbc2e68f78eba897981d79ac17f66c5277bc38954a2a3f8',
  suiFeed: '0x2cab9b151ca1721624b09b421cc57d0bb26a1feb5da1f821492204b098ec35c9',
  usdcFeed: '0xe120611435395f144b4bcc4466a00b6b26d7a27318f96e148648852a9dd6b31c',
};
export const CETUS = {
  pkg: '0x276cc3060ce52f746c711627dcc72fb859d75f0f31f6a0ed4cfe0ff32c7fdacd',
  pool: '0x51e883ba7c0b566a26cbc8a94cd33eb0abd418a77cc1e60ad22fd9b1f29cd2ab',
  config: '0xdaa46292632c3c4d8f31f23ea0f9b36a28ff3677e9684980e4438403a67a3d8f',
  partner: '0x639b5e433da31739e800cd085f356e64cae222966d0f1b11bd9dc76b322ff58b',
};

export const SEED_OBJECTS = [
  NAVI.storage, NAVI.poolSui, NAVI.poolUsdc, NAVI.oracle, NAVI.incV2, NAVI.incV3,
  '0xab644b5fd11aa11e930d1c7bc903ef609a9feaf9ffe1b23532ad8441854fbfaf', // ReserveData asset0
  '0x4c8a2c72a22ae8da803a8519798d312c86e74a9e0d6ec0eec2bfcf7e4b3fef5e', // ReserveData asset10
  NAVI.oracleConfig, NAVI.supra, NAVI.switchboard, NAVI.pythSui, NAVI.pythUsdc,
  '0xcabedb8323898122fcc6d32e8b11930c7cd0e13202544ec83662148ca18cd306', // Price DF asset0
  '0xed2b174f83a397ed865a32ed78ba3d647fe92f1666e4f153ccc68491b4570639', // Price DF asset10
  '0xd294a8797718ce49c67a04eb3208134e13060194e62b42b749c2fda4a1bc2298', // PriceFeed DF SUI
  '0x84235051c1c12e03a5bd8da0f93611a7489360e11376684f9597a941638c5722', // PriceFeed DF USDC
  '0x5e0433cbaed2d96af70a77da913c16c8314fd6a144792834b8d793f72c19ffd6', // SUI Pyth config DF
  '0xf4ceb061a30e245233481025820229065714ae00e13ef1d4d693984bd6adca8a', // SUI Supra config DF
  '0x9bfd06013163528734cf7b697adbc3ec25fcc160e8b12934b01c3e82f59e643a', // USDC Pyth config DF
  '0x321aa8363656c8367749d2bbf33a225f9881311d9b17def844af5d53a3250fb7', // USDC Supra config DF
  CETUS.pool, CETUS.config, CETUS.partner, '0x6', '0x5',
];

export async function bootFork(port, dataDir) {
  const fork = await createFork({
    network: 'mainnet', checkpoint: PIN, port, dataDir,
    seedAddresses: [WHALE], seedObjects: SEED_OBJECTS,
    whale: WHALE, binaryPath: ENGINE,
  });
  const status = await fork.status();
  console.log('fork status:', JSON.stringify(status));
  if (status.forkedAtCheckpoint !== PIN) throw new Error(`pin mismatch ${status.forkedAtCheckpoint} != ${PIN}`);
  return fork;
}

// Refresh BOTH feeds (SUI + USDC) — the Wave 11B fence was USDC unseeded.
export function oraclePrologue(tx) {
  for (const [pyth, feed] of [[NAVI.pythSui, NAVI.suiFeed], [NAVI.pythUsdc, NAVI.usdcFeed]]) {
    tx.moveCall({
      target: `${NAVI.oraclePkg}::oracle_pro::update_single_price_v3`,
      arguments: [tx.object('0x6'), tx.object(NAVI.oracleConfig), tx.object(NAVI.oracle),
        tx.object(NAVI.supra), tx.object(pyth), tx.object(NAVI.switchboard),
        tx.pure.address(feed)],
    });
  }
}
export function depositSuiTx(amount) {
  const tx = new Transaction();
  const [coin] = tx.splitCoins(tx.gas, [amount]);
  tx.moveCall({
    target: `${NAVI.pkg}::incentive_v3::entry_deposit`, typeArguments: [SUI],
    arguments: [tx.object('0x6'), tx.object(NAVI.storage), tx.object(NAVI.poolSui),
      tx.pure.u8(0), coin, tx.pure.u64(amount), tx.object(NAVI.incV2), tx.object(NAVI.incV3)],
  });
  return tx;
}
export function borrowUsdcTx(amount) {
  const tx = new Transaction(); oraclePrologue(tx);
  tx.moveCall({
    target: `${NAVI.pkg}::incentive_v3::entry_borrow_v2`, typeArguments: [USDC],
    arguments: [tx.object('0x6'), tx.object(NAVI.oracle), tx.object(NAVI.storage),
      tx.object(NAVI.poolUsdc), tx.pure.u8(10), tx.pure.u64(amount),
      tx.object(NAVI.incV2), tx.object(NAVI.incV3), tx.object('0x5')],
  });
  return tx;
}
// Liquidate: repay USDC debt (asset 10), seize SUI collateral (asset 0).
export function liquidationTx(usdcCoinObjectId, user, amount) {
  const tx = new Transaction(); oraclePrologue(tx);
  const [coin] = tx.splitCoins(tx.object(usdcCoinObjectId), [amount]);
  tx.moveCall({
    target: `${NAVI.pkg}::incentive_v3::entry_liquidation_v2`, typeArguments: [USDC, SUI],
    arguments: [tx.object('0x6'), tx.object(NAVI.oracle), tx.object(NAVI.storage),
      tx.pure.u8(10), tx.object(NAVI.poolUsdc), coin, tx.pure.u8(0), tx.object(NAVI.poolSui),
      tx.pure.address(user), tx.pure.u64(amount),
      tx.object(NAVI.incV2), tx.object(NAVI.incV3), tx.object('0x5')],
  });
  return tx;
}
// Cetus flash_swap SUI->USDC (pattern: Wave 11B common / examples/cetus-swap.fork.js).
export function cetusSwapSuiToUsdcTx(amountMist, recipient, sqrtPriceLimit) {
  const tx = new Transaction();
  const [usdcBalOut, suiBalOut, receipt] = tx.moveCall({
    target: `${CETUS.pkg}::pool::flash_swap`, typeArguments: [USDC, SUI],
    arguments: [tx.object(CETUS.config), tx.object(CETUS.pool), tx.pure.bool(false),
      tx.pure.bool(true), tx.pure.u64(amountMist), tx.pure.u128(sqrtPriceLimit), tx.object('0x6')],
  });
  const [suiIn] = tx.splitCoins(tx.gas, [amountMist]);
  const [suiBalanceIn] = tx.moveCall({ target: '0x2::coin::into_balance', typeArguments: [SUI], arguments: [suiIn] });
  const [zeroUsdc] = tx.moveCall({ target: '0x2::balance::zero', typeArguments: [USDC], arguments: [] });
  tx.moveCall({ target: `${CETUS.pkg}::pool::repay_flash_swap`, typeArguments: [USDC, SUI],
    arguments: [tx.object(CETUS.config), tx.object(CETUS.pool), zeroUsdc, suiBalanceIn, receipt] });
  const [usdcCoin] = tx.moveCall({ target: '0x2::coin::from_balance', typeArguments: [USDC], arguments: [usdcBalOut] });
  const [suiRem] = tx.moveCall({ target: '0x2::coin::from_balance', typeArguments: [SUI], arguments: [suiBalOut] });
  tx.transferObjects([usdcCoin, suiRem], recipient);
  return tx;
}
export function deltaFor(res, addr, coinType) {
  const norm = (t) => String(t).replace(/^0x0+/, '0x');
  let s = 0n;
  for (const c of res?.balanceChanges ?? []) {
    const owner = c.address ?? c.owner?.AddressOwner ?? c.owner?.address;
    if (owner?.toLowerCase() === addr.toLowerCase() && norm(c.coinType) === norm(coinType)) s += BigInt(c.amount);
  }
  return s;
}
export function eventTypes(res) {
  const evs = res?.events?.events ?? res?.events ?? [];
  return (Array.isArray(evs) ? evs : []).map((e) => e.eventType ?? e.type ?? '?');
}
export function eventsParsed(res) {
  const evs = res?.events?.events ?? res?.events ?? [];
  return (Array.isArray(evs) ? evs : []).map((e) => ({ type: e.eventType ?? e.type, parsed: e.parsedJson ?? e.parsed ?? null }));
}
export function abortInfo(e) {
  return { digest: e?.digest ?? e?.result?.digest,
    abortCode: e?.abortCode !== undefined ? String(e.abortCode) : undefined,
    description: e?.description, message: String(e?.message ?? e).slice(0, 600) };
}
export function gasOf(res) {
  const g = res?.effects?.gasUsed;
  if (!g) return null;
  return BigInt(g.computationCost) + BigInt(g.storageCost) - BigInt(g.storageRebate);
}
