// cetus-swap.fork.js — protocol-level fidelity proof (Wave 7, Track 1).
//
// Real Cetus CLMM USDC/SUI pool on a locally forked Sui mainnet state.
// IDs discovered via Cetus stats API and verified on-chain via Sui
// GraphQL (object type, owner, version/digest at the pin) — never guessed:
//   pool    0x51e883ba…cd2ab  Pool<USDC, SUI>, tick_spacing 10, fee 0.05%
//   config  0xdaa46292…3d8f   GlobalConfig (package_version 16)
//   partner 0x639b5e43…58b    Partner "aggregator-default" (seeded; core flash_swap path used)
//   package 0x276cc306…acd    Cetus CLMM v16 (latest; types originate at
//                             0x1eabed72…2fb — calling the original package
//                             would fail Cetus's package-version check)
//
// Run (suiforge.toml must seed the whale + pool/config/partner/Clock):
//   suiforge engine pull
//   suiforge init --checkpoint <recent mainnet checkpoint>
//   # seed_addresses = ["0xc69be164…eb6f"], whale = same,
//   # seed_objects = [pool, config, partner, 0x6]
//   suiforge start
//   suiforge test examples/cetus-swap.fork.js
//
// What it proves: a permissionless swap against the real deployed Cetus
// pool state at the pin, exact balance + pool-state deltas, and a second
// swap against the modified pool (multi-tx persistence at protocol level).
// What it does not prove: mainnet ordering/congestion, oracle-keeper or
// aggregator routing behaviour, or amounts at any later checkpoint.

import { Transaction } from '@mysten/sui/transactions';
import {
  contentUidOffset,
  expectBalance,
  fetchBalance,
  fetchObjects,
  objectContentBytes,
  selectCoinObjects,
} from 'suiforge';

export const CETUS = {
  package:
    '0x276cc3060ce52f746c711627dcc72fb859d75f0f31f6a0ed4cfe0ff32c7fdacd',
  pool: '0x51e883ba7c0b566a26cbc8a94cd33eb0abd418a77cc1e60ad22fd9b1f29cd2ab',
  config:
    '0xdaa46292632c3c4d8f31f23ea0f9b36a28ff3677e9684980e4438403a67a3d8f',
  partner:
    '0x639b5e433da31739e800cd085f356e64cae222966d0f1b11bd9dc76b322ff58b',
  usdc: '0xdba34672e30cb065b1f93e3ab55318768fd6fef66c15942c9f7cb846e2f900e7::usdc::USDC',
  sui: '0x2::sui::SUI',
};

/** Decode Pool fields from BCS content after the UID. */
export async function readPool(fork) {
  const { objects, missing } = await fetchObjects(fork, [CETUS.pool]);
  if (missing.length > 0) {
    throw new Error(
      `Cetus pool ${CETUS.pool} not on fork — seed it via seed_objects`,
    );
  }
  const obj = objects.get(CETUS.pool);
  const bytes = await objectContentBytes(obj);
  const off = bytes ? contentUidOffset(bytes, CETUS.pool) : -1;
  if (!bytes || off < 0) throw new Error('Cetus pool content unreadable');
  const view = new DataView(bytes.buffer, bytes.byteOffset + off + 32);
  const u64 = (o) => view.getBigUint64(o, true);
  const u128 = (o) => u64(o) + (u64(o + 8) << 64n);
  return {
    version: obj.version,
    digest: obj.digest,
    coinA: u64(0), // USDC balance (6dp)
    coinB: u64(8), // SUI balance (9dp)
    tickSpacing: view.getUint32(16, true),
    feeRate: u64(20),
    liquidity: u128(28),
    sqrtPrice: u128(44),
    tickBits: view.getUint32(60, true),
  };
}

export default async (fork, t) => {
  const status = await fork.status();
  t.assert(status.forkedAtCheckpoint > 0, 'fork pinned to a mainnet checkpoint');

  const before = await readPool(fork);
  console.log(
    `pool before: v${before.version} coinA(USDC)=${before.coinA} ` +
      `coinB(SUI)=${before.coinB} tickSpacing=${before.tickSpacing} ` +
      `feeRate=${before.feeRate} liquidity=${before.liquidity} ` +
      `sqrtPrice=${before.sqrtPrice}`,
  );
  t.assert(before.tickSpacing === 10, 'pool tick_spacing is 10');
  t.assert(before.feeRate === 500n, 'pool fee_rate is 500 (0.05%)');
  t.assert(before.liquidity > 0n, 'pool has live liquidity');
  t.assert(before.coinA > 0n && before.coinB > 0n, 'pool reserves non-empty');

  // Setup: fund a fresh attacker with real whale SUI (taint-logged).
  fork.phase('setup');
  const attacker = await fork.ephemeral();
  await fork.deal(attacker.address, 2_000_000_000n); // +2 SUI

  // Exploit: permissionless swap 1 SUI -> USDC (coin_b -> coin_a).
  fork.phase('exploit');
  const swap1 = new Transaction();
  const [usdcBalOut, suiBalOut, receipt1] = swap1.moveCall({
    target: `${CETUS.package}::pool::flash_swap`,
    typeArguments: [CETUS.usdc, CETUS.sui],
    arguments: [
      swap1.object(CETUS.config),
      swap1.object(CETUS.pool),
      swap1.pure.bool(false), // a2b = false: coin_b (SUI) -> coin_a (USDC)
      swap1.pure.bool(true), // by_amount_in
      swap1.pure.u64(1_000_000_000n), // 1 SUI in
      swap1.pure.u128(before.sqrtPrice * 2n), // sqrt price limit (generous)
      swap1.object('0x6'),
    ],
  });
  const [suiIn] = swap1.splitCoins(swap1.gas, [1_000_000_000n]);
  const [suiBalanceIn] = swap1.moveCall({
    target: '0x2::coin::into_balance',
    typeArguments: [CETUS.sui],
    arguments: [suiIn],
  });
  const [zeroUsdc] = swap1.moveCall({
    target: '0x2::balance::zero',
    typeArguments: [CETUS.usdc],
    arguments: [],
  });
  swap1.moveCall({
    target: `${CETUS.package}::pool::repay_flash_swap`,
    typeArguments: [CETUS.usdc, CETUS.sui],
    arguments: [
      swap1.object(CETUS.config),
      swap1.object(CETUS.pool),
      zeroUsdc,
      suiBalanceIn,
      receipt1,
    ],
  });
  const [usdcCoin] = swap1.moveCall({
    target: '0x2::coin::from_balance',
    typeArguments: [CETUS.usdc],
    arguments: [usdcBalOut],
  });
  const [suiRemainder] = swap1.moveCall({
    target: '0x2::coin::from_balance',
    typeArguments: [CETUS.sui],
    arguments: [suiBalOut],
  });
  swap1.transferObjects([usdcCoin, suiRemainder], attacker.address);
  const r1 = await attacker.execute(swap1);
  t.assert(Boolean(r1?.digest), 'Cetus flash_swap b2a executed with digest');
  console.log(`swap1 1 SUI -> USDC digest=${r1.digest}`);

  const usdcBal = await fetchBalance(fork, attacker.address, CETUS.usdc);
  console.log(`attacker USDC after swap1: ${usdcBal} (6dp)`);
  // Independent reference: spot price from pool sqrt price. Cetus
  // sqrtPrice is sqrt(coin_b_raw / coin_a_raw) in Q64.64; implied USDC
  // per SUI must bracket the executed amount (fee + impact < 1%).
  const sqrt = Number(before.sqrtPrice) / 2 ** 64;
  const impliedUsdcPerSui = 1e9 / (sqrt * sqrt) / 1e6; // raw ratio -> human
  const executedUsdcPerSui = Number(usdcBal) / 1e6;
  console.log(
    `reference: implied ${impliedUsdcPerSui.toFixed(6)} USDC/SUI, ` +
      `executed ${executedUsdcPerSui.toFixed(6)} USDC/SUI`,
  );
  t.assert(usdcBal > 0n, 'attacker received USDC');
  t.assert(
    Math.abs(executedUsdcPerSui / impliedUsdcPerSui - 1) < 0.01,
    'executed price within 1% of pool sqrt-price reference',
  );

  const mid = await readPool(fork);
  console.log(
    `pool after swap1: v${mid.version} coinA=${mid.coinA} coinB=${mid.coinB} sqrtPrice=${mid.sqrtPrice}`,
  );
  t.assert(mid.coinB > before.coinB, 'pool SUI reserve increased');
  t.assert(mid.coinA < before.coinA, 'pool USDC reserve decreased');
  t.assert(
    before.coinA - mid.coinA >= usdcBal,
    'pool USDC decrease covers attacker receipt (fees stay in pool)',
  );
  t.assert(mid.sqrtPrice !== before.sqrtPrice, 'pool sqrt price moved');
  t.assert(BigInt(mid.version) > BigInt(before.version), 'pool version advanced');

  // Second tx against the modified pool: swap half the USDC back to SUI.
  const half = usdcBal / 2n;
  const suiBefore = await fetchBalance(fork, attacker.address, CETUS.sui);
  const usdcCoins = await selectCoinObjects(fork.client, attacker.address, CETUS.usdc);
  const usdcCoinId = usdcCoins[0].objectId;
  const swap2 = new Transaction();
  const [usdcBalRem, suiBalOut2, receipt2] = swap2.moveCall({
    target: `${CETUS.package}::pool::flash_swap`,
    typeArguments: [CETUS.usdc, CETUS.sui],
    arguments: [
      swap2.object(CETUS.config),
      swap2.object(CETUS.pool),
      swap2.pure.bool(true), // a2b: USDC -> SUI
      swap2.pure.bool(true),
      swap2.pure.u64(half),
      swap2.pure.u128(mid.sqrtPrice / 2n),
      swap2.object('0x6'),
    ],
  });
  const [usdcIn] = swap2.splitCoins(swap2.object(usdcCoinId), [half]);
  const [usdcBalanceIn] = swap2.moveCall({
    target: '0x2::coin::into_balance',
    typeArguments: [CETUS.usdc],
    arguments: [usdcIn],
  });
  const [zeroSui] = swap2.moveCall({
    target: '0x2::balance::zero',
    typeArguments: [CETUS.sui],
    arguments: [],
  });
  swap2.moveCall({
    target: `${CETUS.package}::pool::repay_flash_swap`,
    typeArguments: [CETUS.usdc, CETUS.sui],
    arguments: [
      swap2.object(CETUS.config),
      swap2.object(CETUS.pool),
      usdcBalanceIn,
      zeroSui,
      receipt2,
    ],
  });
  const [suiCoin] = swap2.moveCall({
    target: '0x2::coin::from_balance',
    typeArguments: [CETUS.sui],
    arguments: [suiBalOut2],
  });
  const [usdcRemainder] = swap2.moveCall({
    target: '0x2::coin::from_balance',
    typeArguments: [CETUS.usdc],
    arguments: [usdcBalRem],
  });
  swap2.transferObjects([suiCoin, usdcRemainder], attacker.address);
  const r2 = await attacker.execute(swap2);
  t.assert(Boolean(r2?.digest), 'Cetus flash_swap a2b (second tx) executed');
  console.log(`swap2 ${half} USDC -> SUI digest=${r2.digest}`);
  await expectBalance(fork, attacker.address, CETUS.usdc, usdcBal - half);
  const suiAfter = await fetchBalance(fork, attacker.address, CETUS.sui);
  t.assert(suiAfter > suiBefore, 'attacker SUI increased from swap back (net of gas)');

  const after = await readPool(fork);
  console.log(
    `pool after swap2: v${after.version} coinA=${after.coinA} coinB=${after.coinB} sqrtPrice=${after.sqrtPrice}`,
  );
  t.assert(after.coinA > mid.coinA, 'pool USDC reserve increased on swap back');
  t.assert(BigInt(after.version) > BigInt(mid.version), 'pool version advanced again');
};
