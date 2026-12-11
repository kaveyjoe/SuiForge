// SuiForge proof vs REAL Cetus CLMM — benign add/remove liquidity only.
// IDs discovered/sourced on-chain via Sui GraphQL 2026-12-11, never guessed:
//  pool   : Pool<USDC,SUI> from prior Cetus swap proof, re-read at pin below
//           (tick bits 74598, spacing 60, fee_rate 2500, is_pause false,
//            sqrt_price 768642619790618838827, version 1140242098)
//  config : GlobalConfig, type-verified via GraphQL
//  CLMM   : v16 package (prior proof: older pkg aborts checked_package_version 10)
//           pool::{open_position,add_liquidity,add_liquidity_pay_amount,
//           repay_add_liquidity,remove_liquidity,collect_fee,collect_reward,
//           close_position} signatures read via GraphQL package query
//  vault  : RewarderGlobalVault, found via GraphQL objects(type=...) query
//  whale  : sender of a live OpenPositionEvent on this pool (2026-12-11);
//           GraphQL balances at pin: 4536.8 SUI, 21.998 USDC.
//           (First candidate 0x520e... refused: >1000 objects, dealCoin cap.)
//  tick encoding: live OpenPositionEvents show bits=tick for positive ticks
//           (e.g. 74580..74640 on this pool); range below straddles pin tick.
import { createFork, selectCoinObjects } from 'suiforge';
import { computeStamp, formatStamp } from 'suiforge/stamp';
import { Transaction } from '@mysten/sui/transactions';

const CHECKPOINT = 354861484; // epoch 1338, 2026-12-11T17:39:37.067Z (GraphQL)
const PIN_TS = '2026-12-11T17:39:37.067Z';
const POOL = '0xb8d7d9e66a60c239e7a60110efcf8de6c705580ed924d0dde141f4a0e2c90105';
const CONFIG = '0xdaa46292632c3c4d8f31f23ea0f9b36a28ff3677e9684980e4438403a67a3d8f';
const VAULT = '0xce7bceef26d3ad1f6d9b6f13a953f053e6ed3ca77907516481ce99ae8e588f2b';
const CLMM = '0x276cc3060ce52f746c711627dcc72fb859d75f0f31f6a0ed4cfe0ff32c7fdacd';
const USDC = '0xdba34672e30cb065b1f93e3ab55318768fd6fef66c15942c9f7cb846e2f900e7::usdc::USDC';
const SUI = '0x2::sui::SUI';
const CETUS = '0x06864a6f921804860930db6ddbe2e16acdf8504495ea7481637a1c8b9a8fe54b::cetus::CETUS';
const USDC_WHALE = '0x4eee676f84c12c493d0bb0c5156858d5a55b2f4c4484a27d8ab9e732447ce003';
// SUI whale from prior Cetus swap proof (holds spendable SUI coin objects;
// the USDC whale above holds 0 SUI coin objects - measured, deal() refused).
const WHALE = '0xc69be1643c03894535d653664282da5ef18ecce0c996c634d2cf012f0c66eb6f';
// Pin tick 74598, spacing 60. Range = pin tick rounded out to spacing,
// widened +-~210 ticks (~2.1% price band) so both legs are required and
// the position is in-range at the pin: 74400 and 74820 are 60-multiples.
const TICK_LOWER = 74400;
const TICK_UPPER = 74820;
const LIQUIDITY = 10_000_000_000n; // u128; ~2.49 USDC + ~4.38 SUI at pin price

const J = (v) => JSON.stringify(v, (_, x) => (typeof x === 'bigint' ? x.toString() : x));
// Execute result events shape: { events: [...] } (measured), each with
// eventType + json (protobuf-struct). Flatten scalar fields for the log.
function evList(r) { return Array.isArray(r.events) ? r.events : (r.events?.events ?? []); }
function flatJson(v, out = {}) {
  if (!v || typeof v !== 'object') return out;
  if (v.kind?.oneofKind === 'stringValue') return v.kind.stringValue;
  if (v.kind?.oneofKind === 'numberValue') return v.kind.numberValue;
  if (v.kind?.oneofKind === 'boolValue') return v.kind.boolValue;
  const fields = v.kind?.structValue?.fields ?? v.structValue?.fields;
  if (fields) { const o = {}; for (const [k, x] of Object.entries(fields)) o[k] = flatJson(x); return o; }
  return out;
}
function evSummary(r) {
  return evList(r).map((e) => ({ type: e.eventType ?? e.type, fields: flatJson(e.json) }));
}

const fork = await createFork({
  checkpoint: CHECKPOINT, port: 19187, dataDir: '.suiforge-cetus-lp/data', whale: WHALE,
  seedAddresses: [WHALE, USDC_WHALE], seedObjects: [POOL, CONFIG, VAULT, '0x6'],
});
console.log('fork status', J(await fork.status()));
console.log('pin', CHECKPOINT, PIN_TS, 'pool', POOL, 'config', CONFIG, 'vault', VAULT, 'clmm', CLMM);
console.log('tick range', TICK_LOWER, TICK_UPPER, 'liquidity', LIQUIDITY.toString());

fork.phase('setup');
const lp = await fork.ephemeral(10_000_000_000n); // 10 SUI, whale-transfer deal
console.log('lp actor', lp.address);
const dealUsdc = await fork.dealCoin(lp.address, USDC, 10_000_000n, { strategy: 'whale-transfer', from: USDC_WHALE });
console.log('deal USDC 10_000_000 micro', J(dealUsdc));

async function balances(label) {
  const s = await fork.balance(lp.address, SUI);
  const u = await fork.balance(lp.address, USDC);
  const c = await fork.balance(lp.address, CETUS);
  console.log(label, 'SUI', s.toString(), 'USDC', u.toString(), 'CETUS', c.toString());
  return { s, u, c };
}
const before = await balances('before open');

fork.phase('exploit');
// --- Tx1: open position + add liquidity, exact pay via receipt amounts ---
const usdcCoins = await selectCoinObjects(fork.client, lp.address, USDC);
console.log('usdc coin objects', J(usdcCoins));
if (!usdcCoins.length) throw new Error('no USDC coin object to split from');
const tx1 = new Transaction();
const [pos] = tx1.moveCall({
  target: `${CLMM}::pool::open_position`, typeArguments: [USDC, SUI],
  arguments: [tx1.object(CONFIG), tx1.object(POOL),
    tx1.pure.u32(TICK_LOWER), tx1.pure.u32(TICK_UPPER)],
});
const [receipt] = tx1.moveCall({
  target: `${CLMM}::pool::add_liquidity`, typeArguments: [USDC, SUI],
  arguments: [tx1.object(CONFIG), tx1.object(POOL), pos,
    tx1.pure.u128(LIQUIDITY), tx1.object('0x6')],
});
const [amtA, amtB] = tx1.moveCall({
  target: `${CLMM}::pool::add_liquidity_pay_amount`, typeArguments: [USDC, SUI],
  arguments: [receipt],
});
const [usdcPay] = tx1.splitCoins(tx1.object(usdcCoins[0].objectId), [amtA]);
const [suiPay] = tx1.splitCoins(tx1.gas, [amtB]);
const [balA] = tx1.moveCall({ target: '0x2::coin::into_balance', typeArguments: [USDC], arguments: [usdcPay] });
const [balB] = tx1.moveCall({ target: '0x2::coin::into_balance', typeArguments: [SUI], arguments: [suiPay] });
tx1.moveCall({
  target: `${CLMM}::pool::repay_add_liquidity`, typeArguments: [USDC, SUI],
  arguments: [tx1.object(CONFIG), tx1.object(POOL), balA, balB, receipt],
});
tx1.transferObjects([pos], lp.address);
const r1 = await lp.execute(tx1, { minGasCoinTotal: 6_000_000_000n });
console.log('open+add digest', r1.digest, 'status', J(r1.effects?.status));
console.log('open+add events', J(evSummary(r1)));
console.log('open+add balanceChanges', J(r1.balanceChanges ?? []));
console.log('open+add changedObjects', J(r1.effects?.changedObjects ?? []));
const afterOpen = await balances('after open+add');
console.log('delta open SUI', (afterOpen.s - before.s).toString(),
            'USDC', (afterOpen.u - before.u).toString());

const posChange = (r1.effects?.changedObjects ?? []).find(
  (c) => String(c.objectType).endsWith('::position::Position'));
const openEvent = evSummary(r1).find((e) => String(e.type).includes('OpenPositionEvent'));
const positionId = posChange?.objectId ?? openEvent?.fields?.position;
console.log('position NFT id', positionId, 'changedObject', J(posChange ?? null));
if (!positionId) throw new Error('position id not found in effects/events');

// Verify NFT owned by lp on fork (owned-objects read, seed-bounded).
try {
  const owned = await fork.client.core.getOwnedObjects({
    address: lp.address,
    type: '0x1eabed72c53feb3805120a081dc15963c204dc8d091542592abaf7a35689b2fb::position::Position',
  });
  console.log('owned Position objects', J(owned).slice(0, 2000));
} catch (e) {
  console.log('owned Position read failed', String(e).slice(0, 500));
}

// --- Tx2: remove all liquidity + collect fees + collect rewards ---
const tx2 = new Transaction();
const [remA, remB] = tx2.moveCall({
  target: `${CLMM}::pool::remove_liquidity`, typeArguments: [USDC, SUI],
  arguments: [tx2.object(CONFIG), tx2.object(POOL), tx2.object(positionId),
    tx2.pure.u128(LIQUIDITY), tx2.object('0x6')],
});
const [feeA, feeB] = tx2.moveCall({
  target: `${CLMM}::pool::collect_fee`, typeArguments: [USDC, SUI],
  arguments: [tx2.object(CONFIG), tx2.object(POOL), tx2.object(positionId), tx2.pure.bool(true)],
});
const [rewCetus] = tx2.moveCall({
  target: `${CLMM}::pool::collect_reward`, typeArguments: [USDC, SUI, CETUS],
  arguments: [tx2.object(CONFIG), tx2.object(POOL), tx2.object(positionId),
    tx2.object(VAULT), tx2.pure.bool(true), tx2.object('0x6')],
});
const [rewSui] = tx2.moveCall({
  target: `${CLMM}::pool::collect_reward`, typeArguments: [USDC, SUI, SUI],
  arguments: [tx2.object(CONFIG), tx2.object(POOL), tx2.object(positionId),
    tx2.object(VAULT), tx2.pure.bool(true), tx2.object('0x6')],
});
const outs = [];
for (const [bal, ty] of [[remA, USDC], [remB, SUI], [feeA, USDC], [feeB, SUI], [rewCetus, CETUS], [rewSui, SUI]]) {
  const [coin] = tx2.moveCall({ target: '0x2::coin::from_balance', typeArguments: [ty], arguments: [bal] });
  outs.push(coin);
}
tx2.transferObjects(outs, lp.address);
const r2 = await lp.execute(tx2);
console.log('remove+collect digest', r2.digest, 'status', J(r2.effects?.status));
console.log('remove+collect events', J(evSummary(r2)));
console.log('remove+collect balanceChanges', J(r2.balanceChanges ?? []));
const afterRemove = await balances('after remove+collect');
console.log('delta remove SUI', (afterRemove.s - afterOpen.s).toString(),
            'USDC', (afterRemove.u - afterOpen.u).toString(),
            'CETUS', (afterRemove.c - afterOpen.c).toString());
console.log('net roundtrip SUI', (afterRemove.s - before.s).toString(),
            'USDC', (afterRemove.u - before.u).toString(),
            'CETUS', (afterRemove.c - before.c).toString());

// --- Tx3: close the now-empty position NFT (separate tx; abort is data) ---
try {
  const tx3 = new Transaction();
  tx3.moveCall({
    target: `${CLMM}::pool::close_position`, typeArguments: [USDC, SUI],
    arguments: [tx3.object(CONFIG), tx3.object(POOL), tx3.object(positionId)],
  });
  const r3 = await lp.execute(tx3);
  console.log('close digest', r3.digest, 'status', J(r3.effects?.status));
  console.log('close events', J(evSummary(r3)));
  console.log('close balanceChanges', J(r3.balanceChanges ?? []));
} catch (e) {
  console.log('close_position aborted/failed', String(e).slice(0, 1000),
              'digest', e.digest ?? null, 'abortCode', e.abortCode?.toString() ?? null);
}
await balances('final');

console.log('taint', J(fork.taint));
console.log('journal', J(fork.journal));
const stamp = computeStamp(fork.taint, {
  pinnedAt: PIN_TS, now: Date.now(), journal: fork.journal,
  forkedAtCheckpoint: CHECKPOINT,
});
console.log('STAMP', formatStamp(stamp));
console.log('stamp detail', J(stamp));
await Promise.race([fork.close(), new Promise((r) => setTimeout(r, 5000))]);
process.exit(0);
