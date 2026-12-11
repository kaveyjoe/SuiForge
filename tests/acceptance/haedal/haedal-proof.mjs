// SuiForge proof vs REAL Haedal liquid staking (benign stake/unstake only).
// IDs sourced, never guessed:
//  original pkg 0xbde4...f47d + Staking 0x47b2...b2ca: official
//    haedallsd/haedal-protocol-interface README; Staking object type
//    verified on-chain via GraphQL (shared, pause_stake=false).
//  latest pkg 0x19e6...4967c (version 9 on-chain): Navi wallet-client
//    Haedal module default; function signatures read via GraphQL
//    package/module/function query 2026-12-11:
//    staking::request_stake_coin(&mut SuiSystemState, &mut Staking,
//      Coin<SUI>, address, &mut TxContext) -> Coin<HASUI>
//    staking::request_unstake_instant_coin(&mut SuiSystemState,
//      &mut Staking, Coin<HASUI>, &mut TxContext) -> Coin<SUI>
//  haSUI type: original pkg ::hasui::HASUI (9 decimals).
//  validator arg @0x0 = protocol-selected (interface README).
import { createFork } from 'suiforge';
import { computeStamp, formatStamp } from 'suiforge/stamp';
import { Transaction } from '@mysten/sui/transactions';

const CHECKPOINT = 354859925; // epoch 1338, 2026-12-11T17:33:26.217Z (GraphQL)
const PIN_TS = '2026-12-11T17:33:26.217Z';
const PKG = '0x19e6ea7f5ced4f090e20da794cc80349a03e638940ddb95155a4e301f5f4967c';
const ORIG = '0xbde4ba4c2e274a60ce15c1cfff9e5c42e41654ac8b6d906a57efa4bd3c29f47d';
const STAKING = '0x47b224762220393057ebf4f70501b6e657c3e56684737568439a04f80849b2ca';
const HASUI = `${ORIG}::hasui::HASUI`;
const SUI = '0x2::sui::SUI';
const WHALE = '0xc69be1643c03894535d653664282da5ef18ecce0c996c634d2cf012f0c66eb6f';
const J = (x) => JSON.stringify(x, (k, v) => (typeof v === 'bigint' ? v.toString() : v));

const fork = await createFork({
  checkpoint: CHECKPOINT, port: 19181, dataDir: '.suiforge-haedal/data', whale: WHALE,
  seedAddresses: [WHALE], seedObjects: [STAKING, '0x5', '0x6'],
});
const st = await fork.status();
console.log('fork status', J(st));
if (st.forkedAtCheckpoint !== CHECKPOINT) throw new Error('pin mismatch');

fork.phase('setup');
const user = await fork.ephemeral(4_000_000_000n); // 4 SUI dealt from whale (setup taint)
console.log('user', user.address);
const bal = async (label) => {
  const s = await fork.balance(user.address, SUI);
  const h = await fork.balance(user.address, HASUI);
  console.log(label, 'SUI', s.toString(), 'haSUI', h.toString());
  return { s, h };
};
const before = await bal('before');

fork.phase('exploit');
// 1. Stake 2 SUI -> haSUI
const stakeAmt = 2_000_000_000n;
const tx1 = new Transaction();
const [suiCoin] = tx1.splitCoins(tx1.gas, [stakeAmt]);
const [haCoin] = tx1.moveCall({
  target: `${PKG}::staking::request_stake_coin`,
  arguments: [tx1.object('0x5'), tx1.object(STAKING), suiCoin, tx1.pure.address('0x0')],
});
tx1.transferObjects([haCoin], user.address);
const r1 = await user.execute(tx1, { minGasCoinTotal: stakeAmt + 100_000_000n });
console.log('stake 2 SUI digest', r1.digest, 'status', J(r1.effects?.status));
console.log('stake events', J(r1.events ?? []).slice(0, 1500));
console.log('stake balanceChanges', J(r1.balanceChanges ?? []));
const afterStake = await bal('after stake');
const haReceived = afterStake.h - before.h;
console.log('haSUI received (smallest units)', haReceived.toString());
console.log('implied rate SUI per haSUI', Number(stakeAmt) / Number(haReceived));
console.log('SUI delta stake tx (incl gas)', (afterStake.s - before.s).toString());
const created = (r1.effects?.changedObjects ?? []).filter(
  (c) => String(c.objectType).includes('::hasui::HASUI'));
console.log('created haSUI objects', J(created));
const haCoinId = created[0]?.objectId;
if (!haCoinId || haReceived <= 0n) throw new Error('no haSUI received');

// 2. Instant unstake 25% of received haSUI -> SUI
const unstakeAmt = 1_000_000_000n; // 1 haSUI (~1.085 SUI); bytecode min: sui_amount >= 1 SUI (abort 8 below)
const tx2 = new Transaction();
const [haPart] = tx2.splitCoins(tx2.object(haCoinId), [unstakeAmt]);
const [suiOut] = tx2.moveCall({
  target: `${PKG}::staking::request_unstake_instant_coin`,
  arguments: [tx2.object('0x5'), tx2.object(STAKING), haPart],
});
tx2.transferObjects([suiOut], user.address);
const r2 = await user.execute(tx2);
console.log('instant unstake digest', r2.digest, 'status', J(r2.effects?.status),
  'haSUI in', unstakeAmt.toString());
console.log('unstake events', J(r2.events ?? []).slice(0, 1500));
console.log('unstake balanceChanges', J(r2.balanceChanges ?? []));
const afterUnstake = await bal('after instant unstake');
console.log('SUI delta unstake tx (net of gas)', (afterUnstake.s - afterStake.s).toString());
console.log('haSUI delta unstake tx', (afterUnstake.h - afterStake.h).toString());


// 3. Stake 1.5 SUI more, then delayed unstake 1 haSUI -> UnstakeTicket,
//    and attempt immediate claim to measure the epoch fence honestly.
const tx3 = new Transaction();
const [suiCoin3] = tx3.splitCoins(tx3.gas, [1_500_000_000n]);
const [haCoin3] = tx3.moveCall({
  target: `${PKG}::staking::request_stake_coin`,
  arguments: [tx3.object('0x5'), tx3.object(STAKING), suiCoin3, tx3.pure.address('0x0')],
});
tx3.transferObjects([haCoin3], user.address);
const r3 = await user.execute(tx3, { minGasCoinTotal: 1_600_000_000n });
console.log('stake2 1.5 SUI digest', r3.digest, 'balanceChanges', J(r3.balanceChanges ?? []));
const afterStake2 = await bal('after stake2');
const created3 = (r3.effects?.changedObjects ?? []).filter(
  (c) => String(c.objectType).includes('::hasui::HASUI'));
const haCoin3Id = created3[0]?.objectId;
console.log('stake2 haSUI coin', haCoin3Id, 'ha delta', (afterStake2.h - afterUnstake.h).toString());

const tx4 = new Transaction();
const [haPart4] = tx4.splitCoins(tx4.object(haCoin3Id), [1_000_000_000n]);
tx4.moveCall({
  target: `${PKG}::interface::request_unstake_delay`,
  arguments: [tx4.object(STAKING), tx4.object('0x6'), haPart4],
});
const r4 = await user.execute(tx4);
console.log('delayed unstake 1 haSUI digest', r4.digest, 'status', J(r4.effects?.status));
console.log('delayed events', J(r4.events ?? []).slice(0, 4000));
console.log('delayed balanceChanges', J(r4.balanceChanges ?? []));
const tickets = (r4.effects?.changedObjects ?? []).filter(
  (c) => String(c.objectType).includes('::staking::UnstakeTicket'));
console.log('unstake ticket objects', J(tickets));
const afterDelay = await bal('after delayed unstake');
const ticketId = tickets[0]?.objectId;
if (ticketId) {
  const tx5 = new Transaction();
  tx5.moveCall({
    target: `${PKG}::interface::claim_v2`,
    arguments: [tx5.object('0x5'), tx5.object(STAKING), tx5.object(ticketId)],
  });
  try {
    const r5 = await user.execute(tx5);
    console.log('immediate claim digest', r5.digest, 'balanceChanges', J(r5.balanceChanges ?? []));
  } catch (e) {
    console.log('immediate claim aborted as epoch fence expects:', String(e.message || e).slice(0, 400));
  }
  await bal('final');
}

console.log('taint', J(fork.taint));
const stamp = computeStamp(fork.taint, {
  pinnedAt: Date.parse(PIN_TS), now: Date.now(),
});
console.log('STAMP', formatStamp(stamp));
console.log('stamp detail', J(stamp));
await Promise.race([fork.close().catch((e)=>console.log('close note',String(e.message||e))), new Promise((r) => setTimeout(r, 5000))]);
process.exit(0);
