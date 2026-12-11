// haedal-s2.fork.js — SuiForge acceptance scaffold: Haedal haWAL S2
// (missing validator allowlist), stake/adoption leg ONLY.
//
// Source runbook: ~/workspace/suiforge/gate0/S3-S4-runbooks.md §2 (S3).
// Companion: tests/acceptance/README-haedal.md (seeds, rerun, verdict).
//
// What this proves when it passes on a checkpoint-pinned fork:
//   a permissionless stake of WAL through Haedal to a Walrus pool that is
//   in NEITHER Haedal's `active_validators` NOR its `validators` succeeds,
//   the pool is adopted (its ID appears in the Haedal Staking object's
//   inline BCS, where the validators/active_validators vectors live),
//   haWAL is minted to the staker, and the adoption persists across later
//   transactions. Same for a committee-member control pool and a
//   100%-commission pool. Plus the single-PTB stake->instant-unstake exit
//   (window-dependent, see step 4).
//
// What this does NOT prove — epoch/rewards leg: NOT EXECUTED here.
//   Warp moves the Clock (0x6) only; it does not advance the Sui epoch,
//   and the Walrus epoch/committee is external system state driven by
//   Walrus storage nodes that do not exist on the fork. Calling warp an
//   "epoch advance", editing StakingInner fields, or booking rewards
//   from the fork's fictional validator set would be faking it
//   (runbook §2.4/§2.5, DECISION split gate). So this file never warps,
//   never calls robot::update_validator_rewards_v2, and reports the
//   rewards/dilution leg as UNMEASURED. A clean fence is the honest
//   Gate 0 outcome; do not soften it into a pass.
//
// Guard: nothing executes unless SUIFORGE_E2E=1 (same convention as
// test/*.test.mjs e2e). Without it this throws SKIP (like navi-l1) —
// the runner has no skip status, so it renders FAIL with that detail;
// a plain return would render [PASS] for a test that never ran.
// With SUIFORGE_E2E=1, missing actor env is a hard failure, not a skip.
//
// Actor modes / stamp expectation:
//   Preferred (YELLOW): SUIFORGE_HAEDAL_WAL_HOLDER is impersonated in the
//     SETUP phase only, to transfer WAL + gas SUI to a fresh address
//     created by this test. The stake sequence then runs from that fresh
//     address (non-impersonated Actor, like fork.ephemeral()), so the
//     exploit phase carries no cheatcodes. Stamp over this test's taint
//     delta must be YELLOW (setup impersonation; amounts/starting state
//     may differ from mainnet, path is real). Never GREEN: funding was
//     manufactured in setup.
//   Fallback (RED): SUIFORGE_HAEDAL_ACTOR stakes directly as an
//     impersonated existing address. Adoption path still proven, but
//     sender consent was manufactured inside the exploit phase, so the
//     stamp must be RED (payout path only). Use only if the fresh-actor
//     funding leg is blocked; record why in the verdict.
//
// Required env (with SUIFORGE_E2E=1):
//   SUIFORGE_HAEDAL_WAL_COIN_ID  Coin<WAL> object ID, >= 4x stake amount,
//                               owned by the holder/actor, seeded at boot
//   SUIFORGE_HAEDAL_WAL_HOLDER   (preferred) seeded address owning that
//                               coin + SUI coin objects for gas
//   SUIFORGE_HAEDAL_ACTOR        (fallback) seeded address owning both
// Optional env:
//   SUIFORGE_HAEDAL_TARGET_POOL      override primary pool (re-pin: if the
//                                   default was adopted since census)
//   SUIFORGE_HAEDAL_COMMITTEE_POOL   override committee control pool
//   SUIFORGE_HAEDAL_COMMISSION_POOL  override 100%-commission pool
//   SUIFORGE_HAEDAL_STAKE_WAL        whole WAL per stake (default 100)
//   SUIFORGE_HAEDAL_GAS_SUI_MIST     SUI dealt to fresh actor (default 1 SUI)
//
// Census warning: pool IDs / counts below are 2026-12-04 (Walrus epoch
// 45). Re-verify at the pinned checkpoint (README-haedal.md); the
// pre-state byte-scan below fails loudly if a target is already adopted,
// which is a re-pin signal, not an S2 kill.

import { randomBytes } from 'node:crypto';

// --- IDs copied character-for-character from S3-S4-runbooks.md §2.1 ------
export const HAEDAL = {
  // Call target for all PTBs (haWAL package, latest v6 at census).
  packageId:
    '0xd59779c4cbc3dc0bd53ce0a518116903623a6f2f30ee25bdfb5693691c82235d',
  // Type-defining original package (Staking object / haWAL coin identity).
  packageOriginalId:
    '0x8b4d553839b219c3fd47608a0cc3d5fcc572cb25d41b7df3833208586a8d2470',
  stakingId:
    '0x9e5f6537be1a5b658ec7eed23160df0b28c799563f6c41e9becc9ad633cb592b',
  aclId:
    '0x1ebcea35c059ce064deb7e511ded8027bca94b11782334d7f31d67f8a41e53a0',
  walrusStakingId:
    '0x10b9d30c28448939ce6c4d6c6e0ffce4a7f8a4ada8248bdad09ef8b70e4a3904',
  walrusSystemId:
    '0x2134d52768ea07e8c43570ef975eb3e4c27a39fa6396bef985b5abc58d03ddd2',
  clockId: '0x6',
  walCoinType:
    '0x356a26eb9e012a68958082340d4c4116e7f55615cf27affcff209cf0ae544f59::wal::WAL',
  pools: {
    // pinata-bot: non-committee, zero WAL at census — strongest variant.
    primary:
      '0x52e16768c9c122c9658e1fa46a17e1dd2b87d2cc66aec8890b4f3a3fc1f6c5ae',
    // rawcloud: backup non-committee (use via env override if primary
    // has been adopted at pin).
    backupNonCommittee:
      '0xa01f8a8cac91211bfe58bdd8f1d0ae319566ea875c60445365e933d1c4e74392',
    // BlockPI: committee member Haedal never adopted (control).
    committee:
      '0x3618bd515c0e269d124ae585198f61151d62dba153648d0497b5fec0d8ddcaea',
    // hoh.zone: 100% commission at census (dilution extreme; booking of
    // that dilution is the NOT EXECUTED epoch leg).
    commission100:
      '0xefebc18e4d76c027603b0bc9f4c3625c4c4a5bd0d7d5229ca9c5eecead7ce8fb',
    // In active_validators at census; rewards control for the fenced
    // epoch leg only — unused by the stake leg, kept for the verdict.
    control:
      '0x555f07999a9b95af4750c530e2a77c4733055975438ce627857ee75134320b3c',
  },
};

const WAL_DECIMALS = 1_000_000_000n; // 1 WAL in smallest units (runbook PTBs)
const SUI_COIN_TYPE_SUFFIX = '::sui::SUI';

function isAddress(v) {
  return typeof v === 'string' && /^0x[0-9a-fA-F]{1,64}$/.test(v.trim());
}

function normalizeId(v) {
  return `0x${v.trim().slice(2).toLowerCase().padStart(64, '0')}`;
}

function envAddress(name) {
  const v = process.env[name];
  if (v === undefined || v.trim() === '') return null;
  if (!isAddress(v)) {
    throw new Error(
      `haedal-s2: ${name}=${JSON.stringify(v)} is not a 0x Sui address/object ID`,
    );
  }
  return normalizeId(v);
}

function log(...args) {
  console.log('[haedal-s2]', ...args);
}

/**
 * Read one object's BCS content bytes via the fork client.
 * The gRPC core client returns content as BCS bytes only (no JSON), and
 * SuiForge has no Haedal Staking BCS schema — so adoption is evidenced by
 * byte-scan (below), not field decode. That limitation is a recorded
 * gap (README-haedal.md), not silently papered over.
 */
async function fetchObjectBytes(fork, objectId) {
  const core = fork.client?.core ?? fork.client;
  let obj = null;
  if (typeof core?.getObjects === 'function') {
    const res = await core.getObjects({ objectIds: [objectId] });
    obj = Array.isArray(res?.objects) ? res.objects[0] : null;
    if (obj instanceof Error) throw obj;
  } else if (typeof core?.getObject === 'function') {
    const res = await core.getObject({ objectId });
    obj = res?.object ?? res;
  } else {
    throw new Error(
      'haedal-s2: fork.client exposes neither core.getObjects nor core.getObject; ' +
        'cannot read Haedal Staking pre/post state (seed/read gap — record it)',
    );
  }
  if (!obj) {
    throw new Error(
      `haedal-s2: object ${objectId} not found on fork. Missing-object = ` +
        'seeding data point (runbook §2.1 dynamic-field caveat): seed it, ' +
        'count the manual seed discovery, rerun. Not an S2 kill.',
    );
  }
  let content = await obj.content; // PromiseLike<Uint8Array> in @mysten/sui 1.45
  if (content?.value instanceof Uint8Array) content = content.value;
  const bytes =
    content instanceof Uint8Array
      ? content
      : ArrayBuffer.isView(content)
        ? new Uint8Array(content.buffer, content.byteOffset, content.byteLength)
        : Array.isArray(content)
          ? Uint8Array.from(content)
          : null;
  if (!bytes || bytes.length === 0) {
    throw new Error(
      `haedal-s2: object ${objectId} returned no BCS content bytes ` +
        `(type=${obj.type ?? 'unknown'} version=${obj.version ?? 'unknown'}); ` +
        'cannot byte-scan for adoption — record as read-surface gap',
    );
  }
  return { bytes, version: obj.version, type: obj.type };
}

/**
 * Is a pool ID present in the Staking object's inline BCS?
 * `validators` and `active_validators` are inline vector<ID> fields, so
 * an adopted/active pool's 32 ID bytes appear verbatim; PoolInfo entries
 * live in the `pools` Table (dynamic fields, not inline), so presence
 * here specifically evidences vector membership. Absence pre-stake
 * proves the pool is in NEITHER vector. Caveat: byte-scan cannot say
 * which vector, and a coincidental 32-byte match elsewhere is
 * cryptographically negligible but not schema-proof — verdict must say
 * "byte-scan", not "decoded validators N->N+1".
 */
function stakingContainsPool(bytes, poolId) {
  const needle = normalizeId(poolId).slice(2);
  return Buffer.from(bytes).toString('hex').includes(needle);
}

/** Sum balanceChanges for (address, coinTypePredicate) from an execute result. */
function balanceDelta(result, address, predicate) {
  const changes = result?.balanceChanges ?? result?.balance_changes ?? [];
  let total = 0n;
  let seen = false;
  for (const c of Array.isArray(changes) ? changes : []) {
    const coinType = String(c?.coinType ?? c?.coin_type ?? '');
    const who = c?.address ?? c?.owner?.address ?? c?.owner;
    if (typeof who !== 'string' || normalizeId(who) !== normalizeId(address)) {
      continue;
    }
    if (!predicate(coinType)) continue;
    try {
      total += BigInt(c.amount);
      seen = true;
    } catch {
      // Unparseable amount: ignore here; caller treats !seen as unknown.
    }
  }
  return seen ? total : null;
}

const isWal = (coinType) =>
  coinType.toLowerCase().endsWith('::wal::wal');
const isSui = (coinType) => coinType.toLowerCase().endsWith(SUI_COIN_TYPE_SUFFIX);
// haWAL coin type string is NOT on disk (fetch at pin); identify the mint
// as the positive non-WAL, non-SUI balance change to the staker instead
// of guessing a type string.
const isMintedHawal = (coinType) => !isWal(coinType) && !isSui(coinType);

export default async (fork, t) => {
  if (process.env.SUIFORGE_E2E !== '1') {
    throw new Error(
      'SKIP haedal-s2: SUIFORGE_E2E != 1 — acceptance not run. ' +
        'This is a skip, NOT a pass (runner has no skip status, so it ' +
        'renders as FAIL with this detail). Set SUIFORGE_E2E=1 plus actor ' +
        'env (README-haedal.md) against a seeded, checkpoint-pinned ' +
        'loopback fork. Epoch/rewards leg: NOT EXECUTED (warp != epoch).',
    );
  }

  // Env validation before dynamic imports: misconfiguration under E2E
  // must fail with the env message even on an unbuilt tree.
  const walCoinId = envAddress('SUIFORGE_HAEDAL_WAL_COIN_ID');
  const holder = envAddress('SUIFORGE_HAEDAL_WAL_HOLDER');
  const directActor = envAddress('SUIFORGE_HAEDAL_ACTOR');
  if (!walCoinId || (!holder && !directActor)) {
    throw new Error(
      'haedal-s2: SUIFORGE_E2E=1 requires SUIFORGE_HAEDAL_WAL_COIN_ID and ' +
        'SUIFORGE_HAEDAL_WAL_HOLDER (preferred, YELLOW) or ' +
        'SUIFORGE_HAEDAL_ACTOR (fallback, RED). See README-haedal.md. ' +
        'Refusing to skip silently under E2E.',
    );
  }
  const mode = holder ? 'fresh-actor' : 'direct-actor';
  const expectedStamp = holder ? 'YELLOW' : 'RED';

  const stakeWalWhole = process.env.SUIFORGE_HAEDAL_STAKE_WAL ?? '100';
  if (!/^\d+$/.test(stakeWalWhole) || BigInt(stakeWalWhole) === 0n) {
    throw new Error(
      `haedal-s2: SUIFORGE_HAEDAL_STAKE_WAL must be a positive whole-WAL integer, got ${JSON.stringify(stakeWalWhole)}`,
    );
  }
  const stakeAmount = BigInt(stakeWalWhole) * WAL_DECIMALS;
  const gasMist = BigInt(
    process.env.SUIFORGE_HAEDAL_GAS_SUI_MIST ?? '1000000000',
  );

  const pools = {
    primary:
      envAddress('SUIFORGE_HAEDAL_TARGET_POOL') ?? HAEDAL.pools.primary,
    committee:
      envAddress('SUIFORGE_HAEDAL_COMMITTEE_POOL') ?? HAEDAL.pools.committee,
    commission100:
      envAddress('SUIFORGE_HAEDAL_COMMISSION_POOL') ??
      HAEDAL.pools.commission100,
  };

  // Dynamic imports after guard+env: a guard-off run must not require a
  // built dist/. Rerun instructions include `npm run build` first.
  const { Transaction } = await import('@mysten/sui/transactions');
  const { Actor, extractAbort } = await import('suiforge');
  const { computeStamp, formatStamp } = await import(
    '../../dist/stamp/index.js'
  );

  // Taint delta: stamp only what THIS test did, even on a shared fork.
  const taintStart = Array.isArray(fork.taint) ? fork.taint.length : 0;

  let status = null;
  try {
    status = await fork.status();
  } catch (err) {
    log(`status() unavailable (${err.message}); continuing, record pin manually`);
  }
  if (status) {
    log(
      `pinned forkedAtCheckpoint=${status.forkedAtCheckpoint} ` +
        `checkpoint=${status.checkpoint} epoch=${status.epoch} rpc=${status.rpcUrl}`,
    );
    t.assert(
      /^https?:\/\/(127\.0\.0\.1|localhost|\[::1\])(:|\/|$)/.test(
        status.rpcUrl ?? '',
      ),
      `fork RPC must be loopback (got ${status.rpcUrl}); never execute against mainnet`,
    );
  }

  // --- Pre-state: targets must be in neither Haedal vector ---------------
  const pre = await fetchObjectBytes(fork, HAEDAL.stakingId);
  log(
    `Haedal Staking pre: version=${pre.version} type=${pre.type} ` +
      `bcsBytes=${pre.bytes.length}`,
  );
  for (const [label, poolId] of Object.entries(pools)) {
    t.assert(
      !stakingContainsPool(pre.bytes, poolId),
      `${label} pool ${poolId} is ALREADY present in Haedal Staking BCS ` +
        'at this pin (adopted/active since census?). Re-pin or override ' +
        'via SUIFORGE_HAEDAL_*_POOL with a re-verified non-adopted pool; ' +
        'do not assert adoption of an already-adopted pool.',
    );
  }
  log('pre-state: all three target pools absent from Haedal Staking BCS');

  // --- Setup phase: fund the staker (impersonation confined here) -------
  fork.phase('setup');
  let staker;
  let stakerWalCoinId = walCoinId;
  if (mode === 'fresh-actor') {
    const freshAddress = `0x${randomBytes(32).toString('hex')}`;
    const holderActor = fork.as(holder); // impersonate: setup taint
    // Transfer exactly 4 stakes of WAL (steps 1-4) to the fresh address.
    const fundTx = new Transaction();
    const [wal] = fundTx.splitCoins(fundTx.object(walCoinId), [
      4n * stakeAmount,
    ]);
    fundTx.transferObjects([wal], freshAddress);
    const fundRes = await holderActor.execute(fundTx);
    log(
      `setup: transferred ${4n * stakeAmount} WAL-units holder->fresh ` +
        `${freshAddress} digest=${fundRes?.digest}`,
    );
    const gasRes = await holderActor.transferSui(freshAddress, gasMist);
    log(`setup: dealt ${gasMist} MIST gas digest=${gasRes?.digest}`);

    // Discover the fresh WAL coin object. Enumeration of a locally
    // created owner should see it; if it does not, that is a fork
    // enumeration gap to record/count — not something to fake around.
    const core = fork.client?.core ?? fork.client;
    const owned = await core.getOwnedObjects({
      address: freshAddress,
      limit: 50,
    });
    const walCoin = (owned?.objects ?? []).find((o) =>
      isWal(String(o?.type ?? o?.objectType ?? '')),
    );
    if (!walCoin) {
      throw new Error(
        `haedal-s2: fresh actor ${freshAddress} enumerates no Coin<WAL> ` +
          `after funding (saw ${(owned?.objects ?? []).length} objects). ` +
          'Seed-bounded enumeration gap or funding did not land; record ' +
          'verbatim, count any manual seed discovery, do not proceed.',
      );
    }
    stakerWalCoinId = walCoin.id ?? walCoin.objectId;
    // Fresh self-created address: empty-signature execute is fork
    // mechanics (same as fork.ephemeral()), not impersonating anyone.
    staker = new Actor(fork, freshAddress, false);
    log(`setup: fresh staker ${freshAddress} walCoin=${stakerWalCoinId}`);
  } else {
    // Deliberately NOT fork.as() yet: impersonation must be taint-logged
    // in the exploit phase (RED), not laundered through setup (YELLOW).
    // Stamp treats exploit-phase `execute` alone as permissionless, so
    // the impersonate entry itself has to land in exploit.
    log(
      `setup: DIRECT-ACTOR mode, staker=${directActor} (will impersonate ` +
        'in exploit phase; stamp expectation RED — record why ' +
        'fresh-actor mode was not used)',
    );
  }

  // --- Exploit phase: permissionless stake sequence ----------------------
  fork.phase('exploit');
  if (mode === 'direct-actor') {
    staker = fork.as(directActor); // impersonate @ exploit => RED stamp
  }

  async function stakeViaInterface(label, poolId) {
    const tx = new Transaction();
    const [wal] = tx.splitCoins(tx.object(stakerWalCoinId), [stakeAmount]);
    // interface::request_stake takes 4 PTB args:
    // (WalrusStaking, HaedalStaking, Coin<WAL>, target ID).
    // NO WalrusSystem, NO Clock (runbook §2.3 arg-order trap E1).
    tx.moveCall({
      target: `${HAEDAL.packageId}::interface::request_stake`,
      arguments: [
        tx.object(HAEDAL.walrusStakingId),
        tx.object(HAEDAL.stakingId),
        wal,
        tx.pure.id(poolId),
      ],
    });
    tx.setGasBudget(100_000_000n);
    const result = await staker.execute(tx);
    t.assert(Boolean(result?.digest), `${label}: stake executed with digest`);
    const walDelta = balanceDelta(result, staker.address, isWal);
    const minted = balanceDelta(result, staker.address, isMintedHawal);
    log(
      `${label}: pool=${poolId} digest=${result.digest} ` +
        `walDelta=${walDelta} mintedHaWAL=${minted}` +
        (minted && minted > 0n
          ? ` impliedRate=${(Number(stakeAmount) / Number(minted)).toFixed(6)} WAL/haWAL`
          : ''),
    );
    if (walDelta !== null) {
      t.assert(
        walDelta === -stakeAmount,
        `${label}: WAL delta ${walDelta} !== -${stakeAmount}`,
      );
    } else {
      log(`${label}: WARNING no WAL balanceChange returned; mint/adoption asserts carry the claim`);
    }
    t.assert(
      minted !== null && minted > 0n,
      `${label}: no positive haWAL mint in balanceChanges (got ${minted}); ` +
        'if balanceChanges are not returned by this fork build, record ' +
        'that read gap instead of weakening this assert silently',
    );
    // Event is corroboration only: execute responses may carry only an
    // eventsDigest. Never fail the leg on event-shape alone.
    try {
      t.expectEvent(result, 'UserStaked');
      log(`${label}: UserStaked event present`);
    } catch (err) {
      log(`${label}: UserStaked event not confirmable (${err.message})`);
    }
    return result;
  }

  // Step 1 — adoption: non-committee pool (the S2 claim).
  await stakeViaInterface('step1-adoption', pools.primary);
  const afterStep1 = await fetchObjectBytes(fork, HAEDAL.stakingId);
  t.assert(
    stakingContainsPool(afterStep1.bytes, pools.primary),
    'step1: primary pool ID not present in Haedal Staking BCS after stake; ' +
      'adoption not evidenced (byte-scan). Record abort/effects verbatim.',
  );
  log(
    `step1: primary pool adopted (Staking version ${pre.version} -> ${afterStep1.version})`,
  );

  // Step 2 — committee control: proves the missing check is Haedal's
  // allowlist, not Walrus committee membership.
  await stakeViaInterface('step2-committee-control', pools.committee);

  // Step 3 — 100%-commission pool stake. Dilution BOOKING is epoch-leg
  // (NOT EXECUTED); this step only proves the stake itself is accepted.
  await stakeViaInterface('step3-commission100', pools.commission100);

  // Persistence (what simulation could never show): in a separate later
  // read, after steps 2-3 sealed as their own transactions, step 1's
  // adoption is still in Staking state. No advanceCheckpoint/warp here:
  // either would taint the exploit phase and neither is needed.
  const persisted = await fetchObjectBytes(fork, HAEDAL.stakingId);
  for (const [label, poolId] of Object.entries(pools)) {
    t.assert(
      stakingContainsPool(persisted.bytes, poolId),
      `persistence: ${label} pool ${poolId} missing from Staking BCS on later re-read`,
    );
  }
  log(
    `persistence: all three pools present on later re-read ` +
      `(Staking version=${persisted.version})`,
  );

  // Step 4 — single-PTB exit fungibility. Must chain the CORE
  // walstaking:: functions: interface::request_stake transfers minted
  // haWAL to sender inside the call, so it is not a PTB result (trap E2).
  // Success depends on the Walrus next_committee == null window at pin;
  // abort 9 = window closed, NOT an S2 kill (runbook §2.3).
  let exitVerdict;
  try {
    const tx = new Transaction();
    const [wal] = tx.splitCoins(tx.object(stakerWalCoinId), [stakeAmount]);
    const hawal = tx.moveCall({
      target: `${HAEDAL.packageId}::walstaking::request_stake_coin`,
      arguments: [
        tx.object(HAEDAL.walrusStakingId),
        tx.object(HAEDAL.stakingId),
        wal,
        tx.pure.id(pools.primary),
      ],
    });
    const back = tx.moveCall({
      target: `${HAEDAL.packageId}::walstaking::request_unstake_instant`,
      arguments: [
        tx.object(HAEDAL.walrusSystemId),
        tx.object(HAEDAL.walrusStakingId),
        tx.object(HAEDAL.stakingId),
        tx.object(HAEDAL.clockId),
        hawal,
      ],
    });
    tx.transferObjects([back], staker.address);
    tx.setGasBudget(100_000_000n);
    const result = await staker.execute(tx);
    const walDelta = balanceDelta(result, staker.address, isWal);
    log(
      `step4-single-ptb-exit: digest=${result?.digest} walDelta=${walDelta} ` +
        '(simulation baseline: net -0.02% fee, i.e. 99.98 of 100 WAL back; ' +
        're-base at pin, do not assert the census number)',
    );
    if (walDelta !== null) {
      // Net must be a small loss (fee), never a gain and never a cliff.
      t.assert(
        walDelta < 0n && walDelta > -stakeAmount / 10n,
        `step4: net WAL delta ${walDelta} outside (-10% of stake, 0); ` +
          'exit did not return ~whole principal',
      );
    }
    exitVerdict = 'PASS';
  } catch (err) {
    const abort = extractAbort(err?.result) ?? {
      abortCode: err?.abortCode,
      description: err?.description,
    };
    if (abort?.abortCode === 9n) {
      exitVerdict =
        'WINDOW-CLOSED (abort 9; next_committee window — record its ' +
        'state at pin; not an S2 kill)';
      log(`step4-single-ptb-exit: ${exitVerdict}`);
    } else {
      throw new Error(
        `step4-single-ptb-exit failed with non-window abort/error: ${err.message}. ` +
          'An abort inside Walrus stake_with_pool contradicts the S2 ' +
          'bytecode trace — record code+module verbatim (runbook §2.3).',
      );
    }
  }

  // --- Epoch/rewards leg: fenced, NOT EXECUTED ---------------------------
  log(
    'epoch/rewards leg: NOT EXECUTED. Warp != epoch (Clock only); ' +
      'Walrus epoch/committee is external state with no storage nodes ' +
      'on the fork; robot::update_validator_rewards_v2 not called; ' +
      'rewards/dilution UNMEASURED (not zero). See README-haedal.md §Epoch fence.',
  );

  // --- Stamp --------------------------------------------------------------
  const delta = Array.isArray(fork.taint) ? fork.taint.slice(taintStart) : [];
  const stamp = computeStamp(delta, {
    // Pin age unknown to this scaffold; stale-pin YELLOW is the runner/
    // report layer's call. Fresh-actor mode is YELLOW regardless
    // (setup impersonation), direct-actor RED regardless.
  });
  log(`stamp (${mode}, taint delta ${delta.length} entries): ${formatStamp(stamp)}`);
  for (const reason of stamp.reasons) log(`  stamp reason: ${reason}`);
  t.assert(
    stamp.color === expectedStamp,
    `stamp ${stamp.color} !== expected ${expectedStamp} for ${mode} mode. ` +
      'GREEN would mean setup funding was not taint-logged (stamp lie); ' +
      'RED in fresh-actor mode means a cheatcode leaked into exploit. ' +
      `Reasons: ${stamp.reasons.join('; ') || '(none)'}`,
  );

  log(
    `VERDICT stake/adoption leg: PASS (mode=${mode}, stamp=${stamp.color}); ` +
      `single-PTB exit: ${exitVerdict}; epoch/rewards: NOT EXECUTED / ` +
      'UNMEASURED. Fill the full verdict template in README-haedal.md.',
  );
};
