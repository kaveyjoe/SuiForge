// SuiForge proof vs REAL DeepBook V3 SUI/USDC pool — benign fill/matching.
// Two fresh BalanceManagers (distinct owners): maker ask 2 SUI inside the
// pinned spread, taker bid 1 SUI crossing it => partial fill of the maker.
// Package/pool IDs verified on-chain via GraphQL + DeepBook indexer.
import { Transaction } from '@mysten/sui/transactions';
import { selectCoinObjects } from 'suiforge';

const PKG = '0xbca0cefe720330e7bb4f2283438b68de6a0e656688db4ac90d61e71fe6151fe8'; // DeepBook v9
const ORIG = '0x2c8d603bc51326b8c13cef9dd07031a408a48dddb541963357661df5d3204809';
const POOL = '0xe05dafb5133bcffb8d59f4e12465dc0e9faeaa05e3e342a08fe135800e3e4407'; // SUI_USDC
const SUI = '0x2::sui::SUI';
const USDC = '0xdba34672e30cb065b1f93e3ab55318768fd6fef66c15942c9f7cb846e2f900e7::usdc::USDC';
const BM_TYPE = `${ORIG}::balance_manager::BalanceManager`;

// Inside pinned spread (indexer at pin: best bid 0.57687 / best ask 0.57730).
// Price scaled 1e6 (0.5771 USDC per SUI), multiple of tick_size=100.
const PRICE = 577_100n;
const MAKER_QTY = 2_000_000_000n; // 2 SUI ask
const TAKER_QTY = 1_000_000_000n; // 1 SUI bid (= min_size) => maker half-filled
const QUOTE_FILL = 577_100n;      // PRICE * 1 SUI, in USDC smallest units

const J = (x) => JSON.stringify(x, (k, v) => (typeof v === 'bigint' ? v.toString() : v));

// --- minimal BCS reader for DeepBook event structs (layouts cross-checked
// --- against mainnet GraphQL event JSON for the same event types) ---
function reader(bytes) {
  let o = 0;
  const take = (n) => { const b = bytes.slice(o, o + n); o += n; return b; };
  const uint = (n) => { let v = 0n; take(n).forEach((b, i) => { v |= BigInt(b) << BigInt(8 * i); }); return v; };
  return {
    id: () => '0x' + [...take(32)].map((b) => b.toString(16).padStart(2, '0')).join(''),
    u64: () => uint(8),
    u128: () => uint(16),
    bool: () => take(1)[0] !== 0,
    get offset() { return o; },
  };
}
function eventBytes(e) {
  const v = e.contents?.value ?? e.parsedJson ?? e.contents;
  if (Array.isArray(v)) return Uint8Array.from(v);
  if (v && typeof v === 'object') return Uint8Array.from(Object.values(v));
  return new Uint8Array();
}
function decodeFilled(e) {
  const r = reader(eventBytes(e));
  return {
    pool_id: r.id(), maker_order_id: r.u128(), taker_order_id: r.u128(),
    maker_client_order_id: r.u64(), taker_client_order_id: r.u64(),
    price: r.u64(), taker_is_bid: r.bool(),
    taker_fee: r.u64(), taker_fee_is_deep: r.bool(),
    maker_fee: r.u64(), maker_fee_is_deep: r.bool(),
    base_quantity: r.u64(), quote_quantity: r.u64(),
    maker_balance_manager_id: r.id(), taker_balance_manager_id: r.id(),
    timestamp: r.u64(),
  };
}
function decodePlaced(e) {
  const r = reader(eventBytes(e));
  return {
    balance_manager_id: r.id(), pool_id: r.id(), order_id: r.u128(),
    client_order_id: r.u64(), trader: r.id(), price: r.u64(), is_bid: r.bool(),
    placed_quantity: r.u64(), expire_timestamp: r.u64(), timestamp: r.u64(),
  };
}
function decodeCanceled(e) {
  const r = reader(eventBytes(e));
  return {
    balance_manager_id: r.id(), pool_id: r.id(), order_id: r.u128(),
    client_order_id: r.u64(), trader: r.id(), price: r.u64(), is_bid: r.bool(),
    original_quantity: r.u64(), base_asset_quantity_canceled: r.u64(), timestamp: r.u64(),
  };
}
const evList = (r) => r.events?.events ?? r.events ?? [];
const evType = (e) => e.eventType ?? e.type ?? '';

async function createBm(actor, deposits) {
  // deposits: [{coinType, amount, fromGas}] — USDC coin objects already in wallet
  const tx = new Transaction();
  const bm = tx.moveCall({ target: `${PKG}::balance_manager::new`, arguments: [] });
  for (const d of deposits) {
    let coin;
    if (d.fromGas) [coin] = tx.splitCoins(tx.gas, [d.amount]);
    else coin = await pickCoin(actor, d.coinType, d.amount, tx);
    tx.moveCall({ target: `${PKG}::balance_manager::deposit`, typeArguments: [d.coinType], arguments: [bm, coin] });
  }
  tx.moveCall({ target: '0x2::transfer::public_share_object', typeArguments: [BM_TYPE], arguments: [bm] });
  const r = await actor.execute(tx);
  const bmId = (r.effects?.changedObjects ?? [])
    .filter((c) => String(c.objectType).includes('::balance_manager::BalanceManager'))
    .map((c) => c.objectId)[0];
  console.log(`BM created ${bmId} digest=${r.digest}`);
  return bmId;
}
// Split `amount` from the actor's largest coin object of coinType (via fork client).
let forkRef;
async function pickCoin(actor, coinType, amount, tx) {
  const coins = await selectCoinObjects(forkRef.client, actor.address, coinType);
  console.log('wallet coins', coinType, J(coins.map((c) => ({ id: c.objectId ?? c.id, balance: c.balance }))));
  const big = coins[0];
  const [coin] = tx.splitCoins(tx.object(big.objectId ?? big.id), [amount]);
  return coin;
}

async function placeOrder(actor, bmId, { clientId, isBid, qty, expire }) {
  const tx = new Transaction();
  const proof = tx.moveCall({ target: `${PKG}::balance_manager::generate_proof_as_owner`, arguments: [tx.object(bmId)] });
  tx.moveCall({
    target: `${PKG}::pool::place_limit_order`,
    typeArguments: [SUI, USDC],
    arguments: [
      tx.object(POOL), tx.object(bmId), proof,
      tx.pure.u64(clientId),
      tx.pure.u8(0),        // order_type: no restriction
      tx.pure.u8(0),        // self_matching: allowed (distinct BMs, not triggered)
      tx.pure.u64(PRICE),
      tx.pure.u64(qty),
      tx.pure.bool(isBid),
      tx.pure.bool(false),  // pay_with_deep = false (no DEEP held; fee in base/quote)
      tx.pure.u64(expire),
      tx.object('0x6'),
    ],
  });
  return actor.execute(tx);
}

async function withdrawAll(actor, bmId, coinType, label) {
  const before = await forkRef.balance(actor.address, coinType);
  const tx = new Transaction();
  const out = tx.moveCall({ target: `${PKG}::balance_manager::withdraw_all`, typeArguments: [coinType], arguments: [tx.object(bmId)] });
  tx.transferObjects([out], actor.address);
  const r = await actor.execute(tx);
  const after = await forkRef.balance(actor.address, coinType);
  console.log(`${label} withdraw_all ${coinType} digest=${r.digest} wallet ${before} -> ${after} delta=${after - before}`);
  console.log(`${label} balanceChanges`, J(r.balanceChanges));
  console.log(`${label} gasUsed`, J(r.effects?.gasUsed));
  return { delta: after - before, r };
}

export default async (fork, t) => {
  forkRef = fork;
  const status = await fork.status();
  console.log('fork status', J(status));
  const expire = BigInt(status.timestampMs) + 86_400_000n;

  // ---- setup: fund two fresh actors from seeded whale (taint: deal) ----
  fork.phase('setup');
  const maker = await fork.ephemeral(5_000_000_000n); // 5 SUI
  const taker = await fork.ephemeral(3_000_000_000n); // 3 SUI gas
  const deal = await fork.dealCoin(taker.address, USDC, 5_000_000n); // 5 USDC, whale-transfer
  console.log('maker', maker.address, 'taker', taker.address, 'usdc deal', J(deal));
  console.log('taker USDC balance', (await fork.balance(taker.address, USDC)).toString());

  // ---- exploit phase: real DeepBook calls, no cheatcodes ----
  fork.phase('exploit');
  const makerBm = await createBm(maker, [{ coinType: SUI, amount: 3_000_000_000n, fromGas: true }]);
  const takerBm = await createBm(taker, [{ coinType: USDC, amount: 2_000_000n }]);
  t.assert(makerBm && takerBm && makerBm !== takerBm, 'two distinct balance managers');

  // Maker ask 2 SUI @ 0.5771 — inside spread, should rest (no fill yet).
  const rAsk = await placeOrder(maker, makerBm, { clientId: 1001n, isBid: false, qty: MAKER_QTY, expire });
  console.log('maker ask digest', rAsk.digest, 'events', evList(rAsk).map(evType).join(' | '));
  for (const e of evList(rAsk)) {
    if (evType(e).endsWith('::OrderPlaced')) console.log('maker OrderPlaced', J(decodePlaced(e)));
    if (evType(e).endsWith('::OrderFilled')) console.log('maker UNEXPECTED OrderFilled', J(decodeFilled(e)));
  }
  t.assert(!evList(rAsk).some((e) => evType(e).endsWith('::OrderFilled')), 'maker ask rested, no fill on placement');

  // Taker bid 1 SUI @ 0.5771 — crosses maker ask (best ask), partial fill.
  const rBid = await placeOrder(taker, takerBm, { clientId: 2002n, isBid: true, qty: TAKER_QTY, expire });
  console.log('taker bid digest', rBid.digest, 'events', evList(rBid).map(evType).join(' | '));
  const fills = evList(rBid).filter((e) => evType(e).endsWith('::OrderFilled')).map(decodeFilled);
  for (const f of fills) console.log('OrderFilled', J(f));
  for (const e of evList(rBid)) if (evType(e).endsWith('::OrderPlaced')) console.log('taker OrderPlaced', J(decodePlaced(e)));
  t.assert(fills.length === 1, `exactly one fill (got ${fills.length})`);
  const f = fills[0];
  t.assert(f.maker_balance_manager_id === makerBm, 'fill maker BM is ours');
  t.assert(f.taker_balance_manager_id === takerBm, 'fill taker BM is ours');
  t.assert(f.price === PRICE && f.base_quantity === TAKER_QTY && f.quote_quantity === QUOTE_FILL, 'fill price/base/quote exact');
  t.assert(f.taker_is_bid === true, 'taker is bid');
  console.log(`fees: maker_fee=${f.maker_fee} is_deep=${f.maker_fee_is_deep} taker_fee=${f.taker_fee} is_deep=${f.taker_fee_is_deep}`);

  // Cancel maker remainder (1 SUI unfilled => partial fill proven).
  const txC = new Transaction();
  const proofC = txC.moveCall({ target: `${PKG}::balance_manager::generate_proof_as_owner`, arguments: [txC.object(makerBm)] });
  txC.moveCall({ target: `${PKG}::pool::cancel_all_orders`, typeArguments: [SUI, USDC], arguments: [txC.object(POOL), txC.object(makerBm), proofC, txC.object('0x6')] });
  const rCancel = await maker.execute(txC);
  console.log('maker cancel digest', rCancel.digest, 'events', evList(rCancel).map(evType).join(' | '));
  const cancels = evList(rCancel).filter((e) => evType(e).endsWith('::OrderCanceled')).map(decodeCanceled);
  for (const c of cancels) console.log('OrderCanceled', J(c));
  t.assert(cancels.length === 1 && cancels[0].base_asset_quantity_canceled === MAKER_QTY - TAKER_QTY,
    'maker remainder 1 SUI canceled (partial fill)');

  // Exact BM balances via withdraw_all + wallet deltas.
  // Maker BM: SUI 3 - 1 sold = 2 (minus maker fee if charged in base);
  //           USDC 577100 (minus maker fee if charged in quote).
  // Taker BM: SUI 1 (minus taker fee if in base);
  //           USDC 2_000_000 - 577100 (minus taker fee if in quote).
  const mUsdc = await withdrawAll(maker, makerBm, USDC, 'maker');
  const mSui = await withdrawAll(maker, makerBm, SUI, 'maker');
  const tSui = await withdrawAll(taker, takerBm, SUI, 'taker');
  const tUsdc = await withdrawAll(taker, takerBm, USDC, 'taker');
  console.log(`DELTAS makerUSDC=${mUsdc.delta} makerSUI(net gas)=${mSui.delta} takerSUI(net gas)=${tSui.delta} takerUSDC=${tUsdc.delta}`);

  // USDC deltas are gas-free => exact BM USDC balances.
  // SUI deltas include net gas (negative here: storage rebate > cost);
  // add net gas back for the exact BM SUI balance.
  const netGas = (r) => { const g = r.effects.gasUsed; return BigInt(g.computationCost) + BigInt(g.storageCost) - BigInt(g.storageRebate); };
  const makerBmSui = mSui.delta + netGas(mSui.r);
  const takerBmSui = tSui.delta + netGas(tSui.r);
  console.log(`BM balances exact: maker SUI=${makerBmSui} USDC=${mUsdc.delta} | taker SUI=${takerBmSui} USDC=${tUsdc.delta}`);
  // Maker: deposited 3 SUI, sold 1, remainder canceled back => 2 SUI;
  // proceeds 577100 USDC, maker_fee=0 => exact.
  t.assert(makerBmSui === 2_000_000_000n, 'maker BM SUI exact 2');
  t.assert(mUsdc.delta === QUOTE_FILL - (f.maker_fee_is_deep ? 0n : f.maker_fee), 'maker BM USDC exact (proceeds - maker fee)');
  // Taker: bought 1 SUI exact; USDC 2_000_000 - 577100 - taker_fee(144,
  // charged in quote because pay_with_deep=false and taker_is_bid).
  t.assert(takerBmSui === TAKER_QTY, 'taker BM SUI exact 1');
  t.assert(tUsdc.delta === 2_000_000n - QUOTE_FILL - (f.taker_fee_is_deep ? 0n : f.taker_fee), 'taker BM USDC exact (deposit - quote - taker fee)');
  t.assert(f.maker_fee === 0n && f.taker_fee === 144n && !f.taker_fee_is_deep && !f.maker_fee_is_deep,
    'fees: maker 0, taker 144 in quote token, no DEEP');
  console.log('journal kinds', fork.journal.map((j) => `${j.phase ?? '-'}:${j.kind}`).join(' '));
  console.log('taint', J(fork.taint));
};
