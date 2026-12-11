// navi-l1.fork.js — ForkSUI acceptance scaffold for Navi L-1 (Gate 0 S4).
//
// Source of truth: ~/workspace/forksui/gate0/S3-S4-runbooks.md §3 (Navi leg)
// + ~/workspace/forksui/product/CONTRACTS.md (§B SDK, §D runner, §H stamp).
// IDs below are copied character-for-character from the runbook. Anything
// the runbook flags MISSING / fetch-at-pin is an env var here — never guessed.
//
// What this proves IF it passes on a checkpoint-pinned fork (runbook §3.5):
//   drain collateral reserve -> max liquidation aborts code 2 (ENotEnough,
//   sui::balance::split via pool::withdraw_balance) -> size sweep finds a
//   succeeding partial liquidation (the control: victim IS liquidatable,
//   only the size fences) -> max liquidation aborts code 2 again ->
//   supplier withdraw above remaining bound aborts 1506
//   (validation::validate_withdraw) while withdraw below the bound succeeds.
// Prior Navi evidence was an executed Move test suite on pinned source,
// NOT real mainnet objects. This file has NOT been run; a pass here is the
// first fork-proven form. Do not call it fork-proven before that run record
// exists (pinned checkpoint + engine digest + seed manifest + taint split).
//
// Guard: without FORKSUI_ACCEPTANCE=1 this throws a SKIP error. The runner
// has no skip status (a plain return renders [PASS]), so throwing is the
// only honest skip — it surfaces as [FAIL] with a SKIP detail, never a
// fake pass. Same for missing fetch-at-pin config: SETUP-BLOCKED, not pass.
//
// Stamp expectation: YELLOW. Funding (deal/ephemeral), coin-owner and
// feeder impersonation, and any warp are setup-phase cheatcodes; the
// liquidation/withdraw legs run from ephemeral own-funded actors with no
// cheatcode in the exploit phase. GREEN would mean setup taint was lost or
// mis-tagged; RED would mean a privileged step leaked into the exploit.
// Either is a failure of this acceptance, asserted below.
//
// Entry surface (runbook §3.2 trap): lending::deposit/withdraw/borrow/
// liquidation_call are abort-0 stubs in pinned source. Live surface is
// incentive_v3::entry_* (v1, non-SUI collateral). VERIFY at pin against the
// live v27 normalized modules: argument order below is the pinned-source
// order from the runbook, and return handling assumes borrow/withdraw/
// liquidation return a Coin<...> that must be transferred to the actor
// (deposit assumed to return nothing). If v27 differs (pause op 5 / rate
// limits / restricted-user gates were added), the tx fails loudly — record
// the fence, fix the one thing, count any seed discovery it caused.
//
// Run: see README-navi.md in this directory (exact rerun + seed tally).

import { Transaction } from '@mysten/sui/transactions';

// ---------------------------------------------------------------------------
// Seed manifest (runbook §3.1). Initial-manifest IDs are named on disk;
// pre-declared fetch-at-pin items come from env (see requiredConfig()).
// Put every ID here in forksui.toml seed_objects (and coin-owner / whale /
// feeder-holder addresses in seed_addresses) BEFORE first boot, or the
// discovery counts against the K1 tally (README-navi.md).
// ---------------------------------------------------------------------------

export const SEED_MANIFEST = {
  // #1 lending_core pinned v26 published-at. Live is v27 — full live ID is
  // MISSING on disk (truncated 0x81c40844…c18f / 0xb3e30ea2…bc0089);
  // NAVI_LENDING_PACKAGE must carry the full live package ID fetched at pin.
  lendingCorePinnedV26:
    '0x512f28261c1a293f49416d8885b8d5d32bde6dd68a99a0be36fe42b248e6833a',
  // #2 lending_core original-id (type-defining; Storage/Pool/Incentive types)
  lendingCoreOriginal:
    '0xd899cf7d2b5db716bd2cf55599fb0d5ee38a3061e7b6bb6eebf73fa5bc4c81ca',
  // #3 main-market Storage (shared, market_id 0). reserves/user_info are
  // dynamic-field closure risk — seed the object, never enumerate user_info.
  storage:
    '0xbb4e2f4b6205c2e2a2db47aeb4f830796ec7c005f88537ee775986639bc442fe',
  // #4 oracle pinned v5 published-at (original-id in comment). Live is v6,
  // full ID MISSING on disk (truncated 0xaadae801…739b5) -> NAVI_ORACLE_PACKAGE.
  // oracle original-id:
  // 0xca441b44943c16be0e6e23c5a955bb971537ea3289ae8016fbf33fffe1fd210f
  oraclePinnedV5:
    '0x4837ae94425107554c8847721cf9954c1ad8e10520433b9e37dc11c507148bea',
  // #5 PriceOracle (shared)
  priceOracle:
    '0x1568865ed9a0b5ec414220e8f79b3d04c77acc82358f6e5ae4635687392ffbef',
  // #6 OracleConfig (shared) — seed it; record whether it was ever touched.
  oracleConfig:
    '0x1afe1cb83634f581606cc73c4487ddd8cc39a944b951283af23f7d69d5589478',
  // #7 Incentive v3, market 0 (shared) — entry_* touches its pools/rules
  // dynamic fields (24 pools / 43 rules at 2026-12-04 census).
  incentiveV3:
    '0x62982dad27fb10bb314b3384d5de8d2ac2d72ab2dbeae5d801dbdb9efa816c80',
  // #11 Clock, #12 SUI system state (only *_v2 entries need 0x5; seeded so
  // its absence is never confused with a protocol abort).
  clock: '0x6',
  suiSystemState: '0x5',
};

// Reserve choice (runbook §3.1): primary collateral asset 10 USDC
// (census util 0.901, ltv 0.80, liq_ratio 0.35, bonus 0.08, cap 0.96;
// coin-type prefix on disk dba34672e30cb065b1f93e3ab55318768fd6fef66c15942c9f7cb846
// is TRUNCATED — full type via NAVI_COLLATERAL_TYPE from ReserveData at pin).
// Backup asset 34 USDSUI. Avoid SUI (asset 0) as collateral (v2 unstake
// muddies the abort; v1 aborts with PoolManagerKey); SUI is fine as debt.
// Re-apply filter ltv > 0 AND liq_ratio > 0 at pin; census numbers moved.
const DEFAULT_COLLATERAL_ASSET = 10;
const DEFAULT_DEBT_ASSET = 0;

// ---------------------------------------------------------------------------
// Config: every fetch-at-pin item + every amount is env, sized from live
// reserve reads at pin (runbook §3.3 step 1), never from census numbers.
// Abort condition: 0.35 * (1 + bonus) * V_c > cash_after_drain (+ treasury
// slice), with >= 20% margin. If infeasible with available coins, switch
// reserve or record infeasibility — do not shrink below the abort
// condition and call a success an abort reproduction.
// ---------------------------------------------------------------------------

function env(name) {
  const v = process.env[name];
  return v === undefined || v.trim() === '' ? undefined : v.trim();
}

function requiredConfig() {
  const missing = [];
  const req = (name) => {
    const v = env(name);
    if (v === undefined) missing.push(name);
    return v;
  };
  const amount = (name) => {
    const v = req(name);
    if (v === undefined) return undefined;
    if (!/^\d+$/.test(v) || BigInt(v) <= 0n) {
      throw new Error(
        `SETUP-BLOCKED navi-l1: ${name}=${JSON.stringify(v)} must be a ` +
          'positive integer in smallest units, sized from live reserve ' +
          'reads at pin (README-navi.md § sizing). Not a pass.',
      );
    }
    return BigInt(v);
  };
  const asset = (name, dflt) => {
    const v = env(name);
    if (v === undefined) return dflt;
    const n = Number(v);
    if (!Number.isInteger(n) || n < 0 || n > 255) {
      throw new Error(`SETUP-BLOCKED navi-l1: ${name}=${v} must be a u8 asset id.`);
    }
    return n;
  };

  const cfg = {
    // Live packages (fetch at pin; pinned IDs above are NOT the live call
    // target — L-1 survives v27 per runbook, but call the live latest).
    lendingPackage: req('NAVI_LENDING_PACKAGE'),
    oraclePackage: req('NAVI_ORACLE_PACKAGE'),
    // Shared objects with on-disk defaults; override if pin says otherwise
    // (a wrong/stale named ID replaced by hand counts 1 manual discovery).
    storage: env('NAVI_STORAGE') ?? SEED_MANIFEST.storage,
    priceOracle: env('NAVI_PRICE_ORACLE') ?? SEED_MANIFEST.priceOracle,
    incentiveV3: env('NAVI_INCENTIVE_V3') ?? SEED_MANIFEST.incentiveV3,
    // #8 IncentiveV2 object — required arg on every entry_* call even
    // though pinned code never uses it. Discover by type query at pin.
    incentiveV2: req('NAVI_INCENTIVE_V2'),
    // #9/#10 Pool objects — discover by type Pool<CoinType> + market
    // binding (verify_market_storage_pool aborts on wrong-market pool).
    collateralPool: req('NAVI_COLLATERAL_POOL'),
    debtPool: req('NAVI_DEBT_POOL'),
    collateralType: req('NAVI_COLLATERAL_TYPE'),
    debtType: req('NAVI_DEBT_TYPE'),
    collateralAsset: asset('NAVI_COLLATERAL_ASSET', DEFAULT_COLLATERAL_ASSET),
    debtAsset: asset('NAVI_DEBT_ASSET', DEFAULT_DEBT_ASSET),
    entryModule: env('NAVI_ENTRY_MODULE') ?? 'incentive_v3',
    // #13 actor coins: one whole coin object per actor, transferred in
    // setup by impersonating its current owner (seed coin + owner).
    // S1/V coins are collateral type; B/L coins are debt type. Each coin
    // must cover its actor's amounts below (splitCoins takes the exact
    // amount; L's coin must cover max + sweep attempts — aborted attempts
    // do not spend the coin, the succeeding partial does).
    coins: {
      supplier: { id: req('NAVI_S1_COIN_ID'), owner: req('NAVI_S1_COIN_OWNER') },
      victim: { id: req('NAVI_V_COIN_ID'), owner: req('NAVI_V_COIN_OWNER') },
      drainer: { id: req('NAVI_B_COIN_ID'), owner: req('NAVI_B_COIN_OWNER') },
      liquidator: { id: req('NAVI_L_COIN_ID'), owner: req('NAVI_L_COIN_OWNER') },
    },
    // Amounts (smallest units), sized at pin per README § sizing.
    amounts: {
      supplierDeposit: amount('NAVI_S1_DEPOSIT_AMOUNT'),
      victimDeposit: amount('NAVI_V_DEPOSIT_AMOUNT'), // V_c
      victimBorrow: amount('NAVI_V_BORROW_AMOUNT'), // HF ~1.1-1.2 pre-drop
      drainerDeposit: amount('NAVI_B_DEPOSIT_AMOUNT'),
      drainerBorrow: amount('NAVI_B_BORROW_DRAIN_AMOUNT'), // up to cap x S
      maxLiquidate: amount('NAVI_MAX_LIQUIDATE_AMOUNT'), // triggers 35% seize
      withdrawFrozen: amount('NAVI_WITHDRAW_FROZEN_AMOUNT'), // > bound -> 1506
      withdrawControl: amount('NAVI_WITHDRAW_CONTROL_AMOUNT'), // < bound -> ok
    },
    // Underwater route (runbook §3.3 step 4), in preference order:
    // feeder (privileged setup, taint-logged) | warp (expect oracle-
    // staleness fences) | none (victim already HF < 1 at pin — record why).
    underwater: env('NAVI_UNDERWATER') ?? 'feeder',
    feederCap: env('NAVI_FEEDER_CAP_ID'),
    feederHolder: env('NAVI_FEEDER_HOLDER'),
    feederPrice: env('NAVI_FEEDER_PRICE'), // raw u64 as oracle expects it
    feederAsset: asset('NAVI_FEEDER_ASSET', undefined),
    warpSeconds: env('NAVI_WARP_SECONDS'),
    gasMist: env('NAVI_ACTOR_GAS_MIST') ?? '100000000', // 0.1 SUI per actor
    sweepPercents: (env('NAVI_SWEEP_PERCENTS') ?? '75,50,25')
      .split(',')
      .map((s) => Number(s.trim())),
    pinCheckpoint: env('NAVI_PIN_CHECKPOINT'),
  };

  if (cfg.underwater === 'feeder') {
    for (const [name, v] of [
      ['NAVI_FEEDER_CAP_ID', cfg.feederCap],
      ['NAVI_FEEDER_HOLDER', cfg.feederHolder],
      ['NAVI_FEEDER_PRICE', cfg.feederPrice],
    ]) {
      if (v === undefined) missing.push(name);
    }
    if (cfg.feederPrice !== undefined && !/^\d+$/.test(cfg.feederPrice)) {
      throw new Error('SETUP-BLOCKED navi-l1: NAVI_FEEDER_PRICE must be a raw u64 integer.');
    }
  } else if (cfg.underwater === 'warp') {
    if (cfg.warpSeconds === undefined) missing.push('NAVI_WARP_SECONDS');
  } else if (cfg.underwater !== 'none') {
    throw new Error(
      `SETUP-BLOCKED navi-l1: NAVI_UNDERWATER=${cfg.underwater} ` +
        '(expected feeder | warp | none).',
    );
  }

  if (missing.length > 0) {
    throw new Error(
      'SETUP-BLOCKED navi-l1: missing fetch-at-pin config: ' +
        missing.join(', ') +
        '. Fetch each by the method in README-navi.md BEFORE first boot ' +
        '(pre-declared fetch-at-pin, not a manual discovery), seed them, ' +
        'and re-run. This is not a pass and not a Navi/ForkSUI kill.',
    );
  }

  const a = cfg.amounts;
  if (!(a.withdrawFrozen > a.withdrawControl)) {
    throw new Error(
      'SETUP-BLOCKED navi-l1: NAVI_WITHDRAW_FROZEN_AMOUNT must exceed ' +
        'NAVI_WITHDRAW_CONTROL_AMOUNT (frozen leg above the remaining ' +
        'bound, control below it — both halves required, runbook §3.3.9).',
    );
  }
  if (
    cfg.sweepPercents.some((p) => !Number.isFinite(p) || p <= 0 || p >= 100) ||
    cfg.sweepPercents.some((p, i) => i > 0 && p >= cfg.sweepPercents[i - 1])
  ) {
    throw new Error(
      'SETUP-BLOCKED navi-l1: NAVI_SWEEP_PERCENTS must be strictly ' +
        'descending percents in (0,100), e.g. 75,50,25.',
    );
  }
  return cfg;
}

// ---------------------------------------------------------------------------
// PTB builders — pinned-source argument order (runbook §3.2). VERIFY at pin.
// ---------------------------------------------------------------------------

function target(cfg, fn) {
  return `${cfg.lendingPackage}::${cfg.entryModule}::${fn}`;
}

function depositTx(cfg, { pool, asset, coinType, coinId, amount }) {
  const tx = new Transaction();
  const [coin] = tx.splitCoins(tx.object(coinId), [amount]);
  tx.moveCall({
    target: target(cfg, 'entry_deposit'),
    typeArguments: [coinType],
    arguments: [
      tx.object(SEED_MANIFEST.clock),
      tx.object(cfg.storage),
      tx.object(pool),
      tx.pure.u8(asset),
      coin,
      tx.pure.u64(amount),
      tx.object(cfg.incentiveV2),
      tx.object(cfg.incentiveV3),
    ],
  });
  return tx;
}

function borrowTx(cfg, actor, { pool, asset, coinType, amount }) {
  const tx = new Transaction();
  // Borrow-fee trap (runbook §3.2): pinned code borrows amount + fee and
  // deposits the fee — size amounts with headroom, record actuals.
  const [coin] = tx.moveCall({
    target: target(cfg, 'entry_borrow'),
    typeArguments: [coinType],
    arguments: [
      tx.object(SEED_MANIFEST.clock),
      tx.object(cfg.priceOracle),
      tx.object(cfg.storage),
      tx.object(pool),
      tx.pure.u8(asset),
      tx.pure.u64(amount),
      tx.object(cfg.incentiveV2),
      tx.object(cfg.incentiveV3),
    ],
  });
  tx.transferObjects([coin], actor.address);
  return tx;
}

function withdrawTx(cfg, actor, amount) {
  const tx = new Transaction();
  const [coin] = tx.moveCall({
    target: target(cfg, 'entry_withdraw'),
    typeArguments: [cfg.collateralType],
    arguments: [
      tx.object(SEED_MANIFEST.clock),
      tx.object(cfg.priceOracle),
      tx.object(cfg.storage),
      tx.object(cfg.collateralPool),
      tx.pure.u8(cfg.collateralAsset),
      tx.pure.u64(amount),
      tx.object(cfg.incentiveV2),
      tx.object(cfg.incentiveV3),
    ],
  });
  tx.transferObjects([coin], actor.address);
  return tx;
}

function liquidationTx(cfg, liquidator, victimAddress, liquidateAmount) {
  const tx = new Transaction();
  const [debtCoin] = tx.splitCoins(tx.object(cfg.coins.liquidator.id), [
    liquidateAmount,
  ]);
  const [seized] = tx.moveCall({
    target: target(cfg, 'entry_liquidation'),
    // Runbook order: <DebtCoinType, CollateralCoinType>.
    typeArguments: [cfg.debtType, cfg.collateralType],
    arguments: [
      tx.object(SEED_MANIFEST.clock),
      tx.object(cfg.priceOracle),
      tx.object(cfg.storage),
      tx.pure.u8(cfg.debtAsset),
      tx.object(cfg.debtPool),
      debtCoin,
      tx.pure.u8(cfg.collateralAsset),
      tx.object(cfg.collateralPool),
      tx.pure.address(victimAddress),
      tx.pure.u64(liquidateAmount),
      tx.object(cfg.incentiveV2),
      tx.object(cfg.incentiveV3),
    ],
  });
  tx.transferObjects([seized], liquidator.address);
  return tx;
}

async function step(label, promise) {
  const result = await promise;
  console.log(`navi-l1: ${label} ok digest=${result?.digest ?? '?'}`);
  return result;
}

// ---------------------------------------------------------------------------
// Acceptance
// ---------------------------------------------------------------------------

export default async (fork, t) => {
  if (process.env.FORKSUI_ACCEPTANCE !== '1') {
    throw new Error(
      'SKIP navi-l1: FORKSUI_ACCEPTANCE != 1 — acceptance not run. ' +
        'This is a skip, NOT a pass (runner has no skip status, so it ' +
        'renders as FAIL with this detail). See README-navi.md to run it.',
    );
  }
  const cfg = requiredConfig();

  const status = await fork.status();
  t.assert(status.forkedAtCheckpoint > 0, 'fork pinned to a mainnet checkpoint');
  t.assert(
    /^https?:\/\/(127\.0\.0\.1|localhost|\[::1\])(:|\/|$)/.test(status.rpcUrl),
    `fork RPC loopback-only (got ${status.rpcUrl}) — never point this at mainnet`,
  );
  if (cfg.pinCheckpoint !== undefined) {
    t.assert(
      String(status.forkedAtCheckpoint) === cfg.pinCheckpoint,
      `pinned checkpoint ${status.forkedAtCheckpoint} != NAVI_PIN_CHECKPOINT ${cfg.pinCheckpoint}`,
    );
  }
  console.log(
    `navi-l1: pin checkpoint=${status.forkedAtCheckpoint} epoch=${status.epoch} ` +
      `collateralAsset=${cfg.collateralAsset} debtAsset=${cfg.debtAsset} ` +
      `underwater=${cfg.underwater} — record engine digest + seed tally ` +
      'with this run (README-navi.md). Census values are stale; amounts ' +
      'must have been sized from live reads at this pin.',
  );

  // --- Setup phase: every cheatcode lives here (stamp YELLOW) -------------
  fork.phase('setup');
  const gas = BigInt(cfg.gasMist);
  const supplier = await fork.ephemeral(gas);
  const victim = await fork.ephemeral(gas);
  const drainer = await fork.ephemeral(gas);
  const liquidator = await fork.ephemeral(gas);

  // Fund actors: impersonate each coin's current owner, transfer the whole
  // coin object. Setup taint. (deal() only moves SUI; collateral/debt coins
  // move this way. Record strategy per coin in the tally.)
  for (const [label, coin, actor] of [
    ['supplier', cfg.coins.supplier, supplier],
    ['victim', cfg.coins.victim, victim],
    ['drainer', cfg.coins.drainer, drainer],
    ['liquidator', cfg.coins.liquidator, liquidator],
  ]) {
    const tx = new Transaction();
    tx.transferObjects([tx.object(coin.id)], actor.address);
    await step(
      `fund ${label} coin ${coin.id} from owner ${coin.owner}`,
      fork.as(coin.owner).execute(tx),
    );
  }

  // Positions, separate txs (runbook §3.3.3). Supplier distinct from victim
  // (freeze leg); drainer borrows the COLLATERAL asset up to cap -> cash
  // C_after_drain. Assert cash == computed value by live read at pin —
  // SDK has no reserve/pool-cash reader yet (gap, README), so log the
  // sizing inputs and verify cash externally before the exploit phase.
  const a = cfg.amounts;
  await step(
    'S1 deposit collateral',
    supplier.execute(
      depositTx(cfg, {
        pool: cfg.collateralPool,
        asset: cfg.collateralAsset,
        coinType: cfg.collateralType,
        coinId: cfg.coins.supplier.id,
        amount: a.supplierDeposit,
      }),
    ),
  );
  await step(
    'V deposit collateral V_c',
    victim.execute(
      depositTx(cfg, {
        pool: cfg.collateralPool,
        asset: cfg.collateralAsset,
        coinType: cfg.collateralType,
        coinId: cfg.coins.victim.id,
        amount: a.victimDeposit,
      }),
    ),
  );
  await step(
    'V borrow debt (HF ~1.1-1.2 pre-drop)',
    victim.execute(
      borrowTx(cfg, victim, {
        pool: cfg.debtPool,
        asset: cfg.debtAsset,
        coinType: cfg.debtType,
        amount: a.victimBorrow,
      }),
    ),
  );
  await step(
    'B deposit debt-asset collateral',
    drainer.execute(
      depositTx(cfg, {
        pool: cfg.debtPool,
        asset: cfg.debtAsset,
        coinType: cfg.debtType,
        coinId: cfg.coins.drainer.id,
        amount: a.drainerDeposit,
      }),
    ),
  );
  await step(
    'B borrow collateral asset to cap (drain pool cash)',
    drainer.execute(
      borrowTx(cfg, drainer, {
        pool: cfg.collateralPool,
        asset: cfg.collateralAsset,
        coinType: cfg.collateralType,
        amount: a.drainerBorrow,
      }),
    ),
  );

  // Make V underwater (runbook §3.3.4). Feeder route is privileged SETUP;
  // the liquidation itself stays permissionless. Never edit Storage/oracle
  // fields to force HF — that fakes the precondition.
  if (cfg.underwater === 'feeder') {
    const tx = new Transaction();
    tx.moveCall({
      // Harness form: oracle::update_token_price(&feeder, clock,
      // &mut price_oracle, asset, price). VERIFY module/function/price
      // scale against live oracle v6 normalized modules at pin.
      target: `${cfg.oraclePackage}::oracle::update_token_price`,
      arguments: [
        tx.object(cfg.feederCap),
        tx.object(SEED_MANIFEST.clock),
        tx.object(cfg.priceOracle),
        tx.pure.u8(cfg.feederAsset ?? cfg.collateralAsset),
        tx.pure.u64(BigInt(cfg.feederPrice)),
      ],
    });
    await step(
      'feeder price drop (setup, impersonated cap holder)',
      fork.as(cfg.feederHolder).execute(tx),
    );
  } else if (cfg.underwater === 'warp') {
    // Warp moves Clock only; expect oracle-staleness aborts on price reads.
    // A staleness abort below is a setup fence, not an L-1 kill.
    await fork.warp(Number(cfg.warpSeconds));
    console.log(`navi-l1: warped ${cfg.warpSeconds}s for interest accrual (setup)`);
  } else {
    console.log('navi-l1: underwater=none — victim must already be HF < 1 at pin');
  }

  // --- Exploit phase: permissionless, ephemeral actors, no cheatcodes ----
  // No warp/advance/impersonate/deal from here. Control that V is
  // liquidatable = the succeeding partial in the sweep below (SDK has no
  // HF/simulate reader yet — gap, README). Without that success, an abort
  // alone proves nothing and this test fails.
  fork.phase('exploit');

  // Max liquidation must abort code 2 ENotEnough (balance::split via
  // pool::withdraw_balance). Any other abort = setup fence (pause op 5,
  // rate limit, oracle stale, market binding): expectAbort(2) fails the
  // test with that abort shown — fix that one thing, count any seed
  // discovery, retry. Success = sizing error or L-1 fixed live:
  // contradiction, recheck math once, report verbatim with full numbers.
  const maxAbort = await t.expectAbort(
    liquidator.execute(liquidationTx(cfg, liquidator, victim.address, a.maxLiquidate)),
    2,
  );
  console.log(
    `navi-l1: max liquidation aborted code 2 as expected: ${String(maxAbort?.message ?? maxAbort)}`,
  );

  // Size sweep: decreasing liquidate_amount until one succeeds. That
  // success is the partial-drain + liquidatable control. Aborted attempts
  // must each be code 2 (same fence), not a different abort.
  let partialAmount;
  for (const pct of cfg.sweepPercents) {
    const amt = (a.maxLiquidate * BigInt(pct)) / 100n;
    if (amt <= 0n) continue;
    try {
      const res = await liquidator.execute(
        liquidationTx(cfg, liquidator, victim.address, amt),
      );
      partialAmount = amt;
      console.log(
        `navi-l1: sweep ${pct}% (${amt}) succeeded digest=${res?.digest ?? '?'} ` +
          '— partial liquidation, victim was liquidatable (control)',
      );
      break;
    } catch (err) {
      // Re-assert it was the ENotEnough fence, not a setup fence.
      await t.expectAbort(Promise.reject(err), 2);
      console.log(`navi-l1: sweep ${pct}% (${amt}) aborted code 2, sweeping down`);
    }
  }
  t.assert(
    partialAmount !== undefined,
    'size sweep found no succeeding partial liquidation down to ' +
      `${cfg.sweepPercents[cfg.sweepPercents.length - 1]}% of max — ` +
      'cash too low, victim not liquidatable, or a setup fence; ' +
      'inconclusive, not an L-1 pass (runbook §3.3.5-7)',
  );

  // Partial-drain stranding: collateral cash never replenishes, so max
  // liquidation aborts code 2 again with V still underwater.
  const secondAbort = await t.expectAbort(
    liquidator.execute(liquidationTx(cfg, liquidator, victim.address, a.maxLiquidate)),
    2,
  );
  console.log(
    `navi-l1: second max liquidation aborted code 2 after partial drain: ${String(secondAbort?.message ?? secondAbort)}`,
  );

  // Supplier freeze vs bank-run control — both halves required.
  const frozenAbort = await t.expectAbort(
    supplier.execute(withdrawTx(cfg, supplier, a.withdrawFrozen)),
    1506,
  );
  console.log(
    `navi-l1: supplier withdraw ${a.withdrawFrozen} aborted 1506 (frozen): ${String(frozenAbort?.message ?? frozenAbort)}`,
  );
  await step(
    `supplier withdraw ${a.withdrawControl} below bound (control)`,
    supplier.execute(withdrawTx(cfg, supplier, a.withdrawControl)),
  );

  // --- Stamp expectation: YELLOW ------------------------------------------
  // Setup cheatcodes (deal/ephemeral funding, coin-owner + feeder
  // impersonation, optional warp) + clean exploit phase = YELLOW.
  // Assert the taint split directly too, so a stamp-module change cannot
  // silently recolour this acceptance.
  const RED_KINDS = new Set([
    'impersonate',
    'deal',
    'warp',
    'advance',
    'epoch',
    'randomness',
    'validator-read',
  ]);
  const exploitTaint = (fork.taint ?? []).filter(
    (e) => e.phase !== 'setup' && RED_KINDS.has(String(e.kind).toLowerCase()),
  );
  t.assert(
    exploitTaint.length === 0,
    `no privileged taint in exploit phase, got: ${JSON.stringify(exploitTaint)}`,
  );
  const setupTaint = (fork.taint ?? []).filter((e) => e.phase === 'setup');
  t.assert(
    setupTaint.length > 0,
    'setup taint recorded (funding/feeder) — empty taint would fake GREEN',
  );

  let computeStamp;
  try {
    ({ computeStamp } = await import('../../dist/stamp/index.js'));
  } catch (err) {
    throw new Error(
      'navi-l1: cannot import dist/stamp/index.js — run `npm run build` ' +
        `first. Stamp unverified, not a pass. (${err?.message ?? err})`,
    );
  }
  const stamp = computeStamp(fork.taint);
  console.log(`navi-l1: stamp=${stamp.color} reasons=${JSON.stringify(stamp.reasons)}`);
  t.assert(
    stamp.color === 'YELLOW',
    `stamp must be YELLOW (setup cheatcodes only, permissionless exploit), ` +
      `got ${stamp.color}: ${stamp.summary} / ${stamp.reasons.join('; ')}`,
  );

  console.log(
    'navi-l1: PASS shape complete — max abort 2, partial control, second ' +
      'abort 2, withdraw 1506 vs control, stamp YELLOW. Attach seed tally ' +
      '(manual discoveries <= 3 required for S4 PASS / K1, runbook §3.4-3.5) ' +
      'and rerun from same checkpoint + manifest (persistence, §3.3.10) ' +
      'before calling L-1 fork-proven.',
  );
};
