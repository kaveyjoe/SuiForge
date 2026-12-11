// SuiForge proof vs REAL DeepBook V3 SUI/USDC pool — benign interaction.
// Package v9 / pool IDs verified on-chain via GraphQL + DeepBook indexer.
import { Transaction } from '@mysten/sui/transactions';

const PKG = '0xbca0cefe720330e7bb4f2283438b68de6a0e656688db4ac90d61e71fe6151fe8';
const ORIG = '0x2c8d603bc51326b8c13cef9dd07031a408a48dddb541963357661df5d3204809';
const POOL = '0xe05dafb5133bcffb8d59f4e12465dc0e9faeaa05e3e342a08fe135800e3e4407';
const SUI = '0x2::sui::SUI';
const USDC = '0xdba34672e30cb065b1f93e3ab55318768fd6fef66c15942c9f7cb846e2f900e7::usdc::USDC';
const BM_TYPE = `${ORIG}::balance_manager::BalanceManager`;

export default async (fork, t) => {
  const status = await fork.status();
  console.log('fork status', JSON.stringify(status));

  // ---- setup phase: fund fresh actor from seeded whale (taint: deal) ----
  fork.phase('setup');
  const actor = await fork.ephemeral(3_000_000_000n); // 3 SUI
  console.log('actor', actor.address, 'balance', (await fork.balance(actor.address)).toString());

  // ---- exploit phase: real DeepBook calls, no cheatcodes ----
  fork.phase('exploit');

  // 1. Read real pool state by executing view functions on the fork.
  for (const fn of ['pool_trade_params', 'vault_balances', 'mid_price', 'best_bid_price', 'best_ask_price']) {
    const tx = new Transaction();
    const args = [tx.object(POOL)];
    if (/mid|best/.test(fn)) args.push(tx.object('0x6'));
    tx.moveCall({ target: `${PKG}::pool::${fn}`, typeArguments: [SUI, USDC], arguments: args });
    const r = await actor.execute(tx);
    console.log(`read ${fn}: digest=${r.digest} status=${r.effects?.status?.status ?? r.effects?.status}`);
    t.assert(r.digest, `${fn} executed`);
  }

  // 2. Create BalanceManager + deposit 2 SUI + share, one PTB.
  const balBefore = await fork.balance(actor.address);
  const tx2 = new Transaction();
  const bm = tx2.moveCall({ target: `${PKG}::balance_manager::new`, arguments: [] });
  const [coin] = tx2.splitCoins(tx2.gas, [2_000_000_000n]);
  tx2.moveCall({ target: `${PKG}::balance_manager::deposit`, typeArguments: [SUI], arguments: [bm, coin] });
  tx2.moveCall({ target: '0x2::transfer::public_share_object', typeArguments: [BM_TYPE], arguments: [bm] });
  const r2 = await actor.execute(tx2);
  console.log('create BM + deposit 2 SUI digest', r2.digest);
  const created = (r2.effects?.changedObjects ?? []).filter(c=>String(c.objectType).includes('::balance_manager::BalanceManager')).map(c=>c.objectId);
  const J=(x)=>JSON.stringify(x,(k,v)=>typeof v==='bigint'?v.toString():v);
  console.log('r2 effects', J(r2.effects).slice(0,2500));
  const bmId = created[0];
  t.assert(bmId, 'balance manager created');
  const bmObj = await fork.client.core.getObjects({ objectIds: [bmId] });
  console.log('BM object', JSON.stringify(bmObj.objects[0]).slice(0, 500));
  t.assert(bmObj.objects[0].type.includes('BalanceManager'), 'BM type');
  const balAfterDeposit = await fork.balance(actor.address);
  console.log('actor SUI before/after deposit', balBefore.toString(), balAfterDeposit.toString());

  // 3. Place ask limit order: sell 1 SUI at 1.15 USDC (~2x last 0.577, tick=100).
  const expire = BigInt(status.timestampMs) + 86_400_000n;
  const tx3 = new Transaction();
  const proof = tx3.moveCall({ target: `${PKG}::balance_manager::generate_proof_as_owner`, arguments: [tx3.object(bmId)] });
  tx3.moveCall({
    target: `${PKG}::pool::place_limit_order`,
    typeArguments: [SUI, USDC],
    arguments: [
      tx3.object(POOL), tx3.object(bmId), proof,
      tx3.pure.u64(42n),        // client_order_id
      tx3.pure.u8(0),           // order_type: no restriction
      tx3.pure.u8(0),           // self_matching: allowed
      tx3.pure.u64(1_150_000n), // price (scaled 1e6)
      tx3.pure.u64(1_000_000_000n), // quantity 1 SUI = min_size
      tx3.pure.bool(false),     // is_bid = false (ask)
      tx3.pure.bool(false),     // pay_with_deep = false
      tx3.pure.u64(expire),
      tx3.object('0x6'),
    ],
  });
  const r3 = await actor.execute(tx3);
  console.log('place ask digest', r3.digest);
  console.log('place events', J(r3.events ?? []).slice(0, 1500));
  const orderEvent = (r3.events?.events ?? r3.events ?? []).find((e) => JSON.stringify(e).includes('OrderPlaced') || JSON.stringify(e).includes('order_id'));
  console.log('order event', J(orderEvent).slice(0, 800));

  // 4. Cancel all orders (multi-tx persistence: BM + order survive across txs).
  const tx4 = new Transaction();
  const proof4 = tx4.moveCall({ target: `${PKG}::balance_manager::generate_proof_as_owner`, arguments: [tx4.object(bmId)] });
  tx4.moveCall({
    target: `${PKG}::pool::cancel_all_orders`,
    typeArguments: [SUI, USDC],
    arguments: [tx4.object(POOL), tx4.object(bmId), proof4, tx4.object('0x6')],
  });
  const r4 = await actor.execute(tx4);
  console.log('cancel_all_orders digest', r4.digest);
  console.log('cancel events', J(r4.events ?? []).slice(0, 1000));

  // 5. Withdraw 2 SUI back from BM; assert exact recovery (minus gas only).
  const balBeforeWithdraw = await fork.balance(actor.address);
  const tx5 = new Transaction();
  const out = tx5.moveCall({
    target: `${PKG}::balance_manager::withdraw`,
    typeArguments: [SUI],
    arguments: [tx5.object(bmId), tx5.pure.u64(2_000_000_000n)],
  });
  tx5.transferObjects([out], actor.address);
  const r5 = await actor.execute(tx5);
  console.log('withdraw digest', r5.digest);
  const balFinal = await fork.balance(actor.address);
  console.log('actor SUI before withdraw / final', balBeforeWithdraw.toString(), balFinal.toString());
  t.assert(balFinal > balBeforeWithdraw + 1_900_000_000n, 'withdrew ~2 SUI back');
  console.log('journal', J(fork.journal).slice(0, 3000));
  console.log('taint', JSON.stringify(fork.taint));
};
