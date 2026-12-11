// SuiForge vs REAL Navi protocol — benign deposit -> withdraw (+borrow probe).
// BENIGN ONLY: own ephemeral account, own funds, no exploits/drains.
//
// IDs discovered 2026-12-11, never guessed:
// - package: Navi open-api GET /api/package -> packageId 0xb3e30e...0089
// - SUI pool/reserve: open-api GET /api/navi/pools (id 0, SUI)
// - storage/incentiveV2/incentiveV3/priceOracle: prior deposit proof config,
//   re-verified on-chain via Sui GraphQL object types at discovery time:
//   storage  ::storage::Storage, pool ::pool::Pool<SUI>,
//   oracle   ::oracle::PriceOracle, incentives ::incentive_v2/v3::Incentive,
//   reserve  dynamic_field::Field<u8, ::storage::ReserveData>
// - entry_withdraw_v2 / entry_borrow_v2 signatures verified via Sui GraphQL
//   package module function parameters (SUI asset 0 requires the v2
//   interface with &mut SuiSystemState 0x5, per Navi 2025-11-17 upgrade).
// Pin: checkpoint 354861165, epoch 1338, 2026-12-11T17:38:20.878Z (GraphQL).
import { Transaction } from '@mysten/sui/transactions';
import { expectBalance, fetchObjects, verifyObjectAtCheckpoint } from 'suiforge';

const PIN = 354861165;
const PKG = '0xb3e30ea20b048e468ec403bce5ae63769d7b3b3ff81dbed8e4a813167bbc0089';
const STORAGE = '0xbb4e2f4b6205c2e2a2db47aeb4f830796ec7c005f88537ee775986639bc442fe';
const POOL_SUI = '0x96df0fce3c471489f4debaaa762cf960b3d97820bd1f3f025ff8190730e958c5';
const ORACLE = '0x1568865ed9a0b5ec414220e8f79b3d04c77acc82358f6e5ae4635687392ffbef';
const INCENTIVE_V2 = '0xf87a8acb8b81d14307894d12595541a73f19933f88e1326d5be349c7a6f7559c';
const INCENTIVE_V3 = '0x62982dad27fb10bb314b3384d5de8d2ac2d72ab2dbeae5d801dbdb9efa816c80';
const ORACLE_PKG = '0xaadae8013396f705a170d758854f348ac2be137cdbeb96e44e92bc52d9f739b5';
const ORACLE_CONFIG = '0x1afe1cb83634f581606cc73c4487ddd8cc39a944b951283af23f7d69d5589478';
const SUPRA_HOLDER = '0xaa0315f0748c1f24ddb2b45f7939cff40f7a8104af5ccbc4a1d32f870c0b4105';
const PYTH_PRO_SUI = '0x89b2add829cb6fcd017153fff428bc9faec4d06d643ecfc435af5b55a9e987f0';
const SWITCHBOARD = '0x1fa7566f40f93cdbafd5a029a231e06664219444debb59beec2fe3f19ca08b7e';
const SUI_FEED = '0x2cab9b151ca1721624b09b421cc57d0bb26a1feb5da1f821492204b098ec35c9';
const WHALE = '0x3da9008becbe94a0e1e2971066bbb112c056ae0d48024a6be1f93340d68c0494';
const SUI = '0x2::sui::SUI';
const ONE = 1_000_000_000n;

const DEPOSIT = 2n * ONE;
const WITHDRAW1 = ONE / 2n; // 0.5 SUI, leaves 1.5 supplied as collateral
const BORROW = ONE / 10n; // 0.1 SUI probe vs 1.5 collateral (LTV 0.75)

function userDelta(res, addr) {
  let sum = 0n;
  for (const c of res?.balanceChanges ?? []) {
    if (String(c.address).toLowerCase() === addr.toLowerCase()) sum += BigInt(c.amount);
  }
  return sum;
}
function eventTypes(res) {
  const evs = res?.events?.events ?? res?.events ?? [];
  return (Array.isArray(evs) ? evs : []).map((e) => e.eventType ?? e.type ?? '?');
}

export default async (fork, t) => {
  const status = await fork.status();
  console.log('fork status:', JSON.stringify(status));
  t.assert(status.forkedAtCheckpoint === PIN, 'pinned checkpoint');

  // Object-level fidelity vs mainnet at pin (Wave 7 verify helper).
  for (const [name, id] of [['storage', STORAGE], ['pool', POOL_SUI], ['oracle', ORACLE]]) {
    try {
      const v = await verifyObjectAtCheckpoint(fork, id, PIN);
      console.log(`verify ${name}:`, JSON.stringify(v));
    } catch (e) {
      console.log(`verify ${name} FAILED:`, String(e).slice(0, 400));
    }
  }
  const poolFetch = await fetchObjects(fork.client, [POOL_SUI]).catch((e) => String(e));
  console.log('pool fetchObjects:', JSON.stringify(poolFetch, (k, v) =>
    v instanceof Map ? `Map(${v.size})` : typeof v === 'bigint' ? String(v) : v).slice(0, 600));

  fork.phase('setup');
  const user = await fork.ephemeral(); // 0.01 SUI deal from whale
  await fork.deal(user.address, 5n * ONE, { from: WHALE });
  const funded = await fork.balance(user.address, SUI);
  console.log('user', user.address, 'funded balance MIST', funded.toString());
  t.assert(funded === 5n * ONE + 10_000_000n, 'funded = 5 SUI deal + 0.01 ephemeral');

  fork.phase('exploit'); // benign steps; phase name is the stamp's, steps must count
  let expected = funded;
  const step = async (label, tx, principalSigned) => {
    const before = await fork.balance(user.address, SUI);
    const res = await user.execute(tx);
    const delta = userDelta(res, user.address);
    const after = await fork.balance(user.address, SUI);
    console.log(`${label}: digest=${res?.digest} status=${JSON.stringify(res?.effects?.status ?? '')}`);
    console.log(`${label}: balanceChange(user)=${delta} MIST, balance ${before} -> ${after} (delta ${after - before}), implied gas+fees=${principalSigned - delta} MIST`);
    console.log(`${label}: events=${JSON.stringify(eventTypes(res))}`);
    console.log(`${label}: balanceChanges=${JSON.stringify(res?.balanceChanges ?? [])}`);
    t.assert(Boolean(res?.digest), `${label} executed`);
    t.assert(after - before === delta, `${label} balance delta == balanceChanges sum`);
    expected += delta;
    return { res, delta };
  };

  // 1) Deposit 2 SUI
  {
    const tx = new Transaction();
    const [coin] = tx.splitCoins(tx.gas, [DEPOSIT]);
    tx.moveCall({
      target: `${PKG}::incentive_v3::entry_deposit`,
      typeArguments: [SUI],
      arguments: [tx.object('0x6'), tx.object(STORAGE), tx.object(POOL_SUI),
        tx.pure.u8(0), coin, tx.pure.u64(DEPOSIT),
        tx.object(INCENTIVE_V2), tx.object(INCENTIVE_V3)],
    });
    const { res } = await step('deposit 2.0 SUI', tx, -DEPOSIT);
    t.assert(eventTypes(res).some((e) => e.includes('PoolDeposit')), 'PoolDeposit event');
  }

  // Real mainnet PTB shape: refresh SUI price first (validity window is
  // PriceOracle.update_interval = 15000 ms; without this, withdraw/borrow
  // abort 1502 invalid_price in calculator::calculate_value — observed in
  // run-20261211T173542-0gmc at pin 354859978).
  const oraclePrologue = (tx) => {
    tx.moveCall({
      target: `${ORACLE_PKG}::oracle_pro::update_single_price_v3`,
      arguments: [tx.object('0x6'), tx.object(ORACLE_CONFIG), tx.object(ORACLE),
        tx.object(SUPRA_HOLDER), tx.object(PYTH_PRO_SUI), tx.object(SWITCHBOARD),
        tx.pure.address(SUI_FEED)],
    });
  };
  const withdrawTx = (amount) => {
    const tx = new Transaction();
    oraclePrologue(tx);
    tx.moveCall({
      target: `${PKG}::incentive_v3::entry_withdraw_v2`,
      typeArguments: [SUI],
      arguments: [tx.object('0x6'), tx.object(ORACLE), tx.object(STORAGE),
        tx.object(POOL_SUI), tx.pure.u8(0), tx.pure.u64(amount),
        tx.object(INCENTIVE_V2), tx.object(INCENTIVE_V3), tx.object('0x5')],
    });
    return tx;
  };

  // 2) Withdraw 0.5 SUI (the headline leg; oracle + system-state path)
  {
    const { res, delta } = await step('withdraw_v2 0.5 SUI', withdrawTx(WITHDRAW1), WITHDRAW1);
    t.assert(delta > 0n && delta < WITHDRAW1, 'withdraw net positive, below principal (gas)');
    t.assert(eventTypes(res).length > 0, 'withdraw emitted events');
  }

  // 3) Borrow probe 0.1 SUI — only clean if oracle state allows; an abort is
  //    captured verbatim as documented evidence, not a test failure.
  let borrowOk = false;
  let repaid = false;
  try {
    const tx = new Transaction();
    oraclePrologue(tx);
    tx.moveCall({
      target: `${PKG}::incentive_v3::entry_borrow_v2`,
      typeArguments: [SUI],
      arguments: [tx.object('0x6'), tx.object(ORACLE), tx.object(STORAGE),
        tx.object(POOL_SUI), tx.pure.u8(0), tx.pure.u64(BORROW),
        tx.object(INCENTIVE_V2), tx.object(INCENTIVE_V3), tx.object('0x5')],
    });
    const { delta } = await step('borrow_v2 0.1 SUI probe', tx, BORROW);
    borrowOk = true;
    t.assert(delta > BORROW / 2n, 'borrow net received > half principal');
  } catch (e) {
    console.log('borrow_v2 probe ABORTED:', String(e).slice(0, 600));
    console.log('borrow abort digest:', e?.digest, 'abortCode:', String(e?.abortCode), 'description:', e?.description);
    console.log('borrow abort effects:', JSON.stringify(e?.result?.effects?.status ?? '').slice(0, 600));
    if (e?.result) expected += userDelta(e.result, user.address); // gas still paid
  }

  // 4) Repay the probe loan if it opened (benign close-out; partial ok)
  if (borrowOk) {
    try {
      const tx = new Transaction();
      oraclePrologue(tx);
      const [coin] = tx.splitCoins(tx.gas, [BORROW]);
      tx.moveCall({
        target: `${PKG}::incentive_v3::entry_repay`,
        typeArguments: [SUI],
        arguments: [tx.object('0x6'), tx.object(ORACLE), tx.object(STORAGE),
          tx.object(POOL_SUI), tx.pure.u8(0), coin, tx.pure.u64(BORROW),
          tx.object(INCENTIVE_V2), tx.object(INCENTIVE_V3)],
      });
      await step('repay 0.1 SUI', tx, -BORROW);
      repaid = true;
    } catch (e) {
      console.log('repay ABORTED:', String(e).slice(0, 600));
      console.log('repay abort digest:', e?.digest, 'abortCode:', String(e?.abortCode), 'description:', e?.description);
      if (e?.result) expected += userDelta(e.result, user.address);
    }
  }

  // 5) Final withdraw: most of remaining supply, keeping a buffer supplied
  //    (and keeping collateral >> debt if the loan is still open).
  const finalWithdraw = borrowOk && !repaid ? ONE / 2n : (14n * ONE) / 10n; // 0.5 or 1.4
  {
    const { delta } = await step(`withdraw_v2 final ${finalWithdraw} MIST`, withdrawTx(finalWithdraw), finalWithdraw);
    t.assert(delta > 0n, 'final withdraw net positive');
  }

  const finalBalance = await fork.balance(user.address, SUI);
  console.log(`final balance ${finalBalance} MIST; expected from balanceChanges sum ${expected} MIST`);
  console.log(`principal summary: funded=${funded} deposit=${DEPOSIT} withdraw1=${WITHDRAW1} borrowOk=${borrowOk} repaid=${repaid} finalWithdraw=${finalWithdraw}`);
  await expectBalance(fork, user.address, SUI, expected);
  t.assert(finalBalance === expected, 'final balance exact');
};
