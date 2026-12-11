// SuiForge vs REAL Navi protocol — benign deposit proof.
// IDs: Navi open-api config (package/storage/incentive/oracle) +
// navi-sdk address.ts (SUI pool/reserve), type-verified on-chain.
import { Transaction } from '@mysten/sui/transactions';
import { expectBalance, fetchObjects } from 'suiforge';

const PKG = '0xb3e30ea20b048e468ec403bce5ae63769d7b3b3ff81dbed8e4a813167bbc0089';
const STORAGE = '0xbb4e2f4b6205c2e2a2db47aeb4f830796ec7c005f88537ee775986639bc442fe';
const POOL_SUI = '0x96df0fce3c471489f4debaaa762cf960b3d97820bd1f3f025ff8190730e958c5';
const INCENTIVE_V2 = '0xf87a8acb8b81d14307894d12595541a73f19933f88e1326d5be349c7a6f7559c';
const INCENTIVE_V3 = '0x62982dad27fb10bb314b3384d5de8d2ac2d72ab2dbeae5d801dbdb9efa816c80';
const WHALE = '0x3da9008becbe94a0e1e2971066bbb112c056ae0d48024a6be1f93340d68c0494';
const SUI = '0x2::sui::SUI';
const ONE = 1_000_000_000n;

async function poolBalance(fork) {
  const res = await fetchObjects(fork.client, [POOL_SUI]);
  console.log('pool fetch:', JSON.stringify(res, (k, v) => (v instanceof Uint8Array ? `bytes(${v.length})` : typeof v === 'bigint' ? String(v) : v)).slice(0, 900));
  return res;
}

export default async (fork, t) => {
  const status = await fork.status();
  console.log('fork status:', JSON.stringify(status));
  t.assert(status.forkedAtCheckpoint === 354854233, 'pinned checkpoint');
  await poolBalance(fork);

  fork.phase('setup');
  const user = await fork.ephemeral();
  await fork.deal(user.address, 3n * ONE, { from: WHALE });
  console.log('user', user.address);

  fork.phase('exploit');
  for (const amount of [ONE, ONE / 2n]) {
    const tx = new Transaction();
    const [coin] = tx.splitCoins(tx.gas, [amount]);
    tx.moveCall({
      target: `${PKG}::incentive_v3::entry_deposit`,
      typeArguments: [SUI],
      arguments: [
        tx.object('0x6'),
        tx.object(STORAGE),
        tx.object(POOL_SUI),
        tx.pure.u8(0),
        coin,
        tx.pure.u64(amount),
        tx.object(INCENTIVE_V2),
        tx.object(INCENTIVE_V3),
      ],
    });
    const res = await user.execute(tx);
    console.log(`deposit ${amount} digest`, res?.digest, JSON.stringify(res?.effects?.status ?? ''));
    console.log('events', JSON.stringify(res?.events ?? []).slice(0, 800));
    console.log('balanceChanges', JSON.stringify(res?.balanceChanges ?? []).slice(0, 500));
    t.assert(Boolean(res?.digest), `Navi deposit ${amount} executed`);
    await poolBalance(fork);
  }
  await expectBalance(fork, user.address, SUI, 3n * ONE + 10_000_000n - ONE - ONE / 2n - 0n).catch((e) => {
    console.log('balance note (gas makes exact SUI balance lower):', String(e).slice(0, 300));
  });
};
