// Wave 11C track D evidence: cross-asset Navi position on locally forked
// mainnet state; healthy liquidation aborts 1606 (fence). By SuiZero.
import { fetchObjects, objectContentBytes, contentUidOffset, selectCoinObjects } from 'suiforge';
import { ONE, SUI, USDC, CETUS, depositSuiTx, borrowUsdcTx, liquidationTx,
  cetusSwapSuiToUsdcTx, deltaFor, eventTypes, abortInfo } from '../../common.mjs';
export default async (fork, t) => {
  const status = await fork.status();
  console.log('fork status:', JSON.stringify(status));
  fork.phase('setup');
  const user = await fork.ephemeral(); await fork.deal(user.address, 15n * ONE);
  const liq = await fork.ephemeral(); await fork.deal(liq.address, 12n * ONE);
  console.log('user', user.address, 'liq', liq.address);
  fork.phase('exploit');
  const { objects } = await fetchObjects(fork, [CETUS.pool]);
  const o = objects.get(CETUS.pool); const b = await objectContentBytes(o);
  const off = contentUidOffset(b, CETUS.pool);
  const v = new DataView(b.buffer, b.byteOffset + off + 32);
  const sqrt = v.getBigUint64(44, true) + (v.getBigUint64(52, true) << 64n);
  let r = await liq.execute(cetusSwapSuiToUsdcTx(5n * ONE, liq.address, sqrt * 2n));
  console.log('liq swap 5 SUI->USDC', r.digest, 'usdc', String(await fork.balance(liq.address, USDC)));
  r = await user.execute(depositSuiTx(10n * ONE));
  console.log('deposit 10 SUI', r.digest, 'delta', String(deltaFor(r, user.address, SUI)));
  t.assert(Boolean(r.digest), 'deposit executed');
  r = await user.execute(borrowUsdcTx(4_200_000n));
  console.log('borrow 4,200,000 USDC', r.digest, 'delta', String(deltaFor(r, user.address, USDC)),
    eventTypes(r).map(e => e.split('::').pop()));
  t.assert(deltaFor(r, user.address, USDC) === 4_200_000n, 'borrow exact');
  const coins = await selectCoinObjects(fork, liq.address, USDC);
  let abort = null;
  try {
    r = await liq.execute(liquidationTx(coins[0].objectId, user.address, 1_000_000n));
    console.log('liquidation UNEXPECTED SUCCESS', r.digest,
      'liq SUI delta', String(deltaFor(r, liq.address, SUI)),
      'liq USDC delta', String(deltaFor(r, liq.address, USDC)));
  } catch (e) { abort = abortInfo(e); console.log('liquidation abort', JSON.stringify(abort)); }
  t.assert(abort?.abortCode === '1606', 'healthy liquidation aborts 1606');
};
