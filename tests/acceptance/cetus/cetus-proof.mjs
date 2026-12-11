// SuiForge proof vs REAL Cetus CLMM (benign swap only, no exploit).
// IDs discovered on-chain via Sui GraphQL 2026-12-11, never guessed:
//  pool   : recent Cetus pool events -> shared Pool<USDC,SUI> object
//  config : Cetus integration constant, type-verified GlobalConfig via GraphQL
//  CLMM   : v16 package from CetusProtocol/cetus-contracts (official repo);
//           older db5c... package aborts checked_package_version code 10
//  flash_swap/repay_flash_swap signatures read via GraphQL package query
import { createFork } from 'suiforge';
import { computeStamp, formatStamp } from 'suiforge/stamp';
import { Transaction } from '@mysten/sui/transactions';

const CHECKPOINT = 354854510; // epoch 1338, 2026-12-11T17:11:49.969Z (GraphQL)
const POOL = '0xb8d7d9e66a60c239e7a60110efcf8de6c705580ed924d0dde141f4a0e2c90105';
const CONFIG = '0xdaa46292632c3c4d8f31f23ea0f9b36a28ff3677e9684980e4438403a67a3d8f';
const CLMM = '0x276cc3060ce52f746c711627dcc72fb859d75f0f31f6a0ed4cfe0ff32c7fdacd';
const USDC = '0xdba34672e30cb065b1f93e3ab55318768fd6fef66c15942c9f7cb846e2f900e7::usdc::USDC';
const SUI = '0x2::sui::SUI';
const WHALE = '0xc69be1643c03894535d653664282da5ef18ecce0c996c634d2cf012f0c66eb6f';
const MAX_SQRT_PRICE = 79226673515401279992447579055n;

const fork = await createFork({
  checkpoint: CHECKPOINT, port: 19161, dataDir: '.suiforge-cetus/data', whale: WHALE,
  seedAddresses: [WHALE], seedObjects: [POOL, CONFIG],
});
const st = await fork.status();
console.log('fork status', JSON.stringify(st));

fork.phase('setup');
const trader = await fork.ephemeral(2_000_000_000n); // 2 SUI dealt from whale (setup taint)
console.log('trader', trader.address);
console.log('before SUI', (await fork.balance(trader.address, SUI)).toString(),
            'USDC', (await fork.balance(trader.address, USDC)).toString());

fork.phase('exploit');
async function swapSuiToUsdc(amountMist) {
  const tx = new Transaction();
  const [balA, balB, receipt] = tx.moveCall({
    target: `${CLMM}::pool::flash_swap`, typeArguments: [USDC, SUI],
    arguments: [tx.object(CONFIG), tx.object(POOL), tx.pure.bool(false), tx.pure.bool(true),
      tx.pure.u64(amountMist), tx.pure.u128(MAX_SQRT_PRICE), tx.object('0x6')],
  });
  const [payCoin] = tx.splitCoins(tx.gas, [amountMist]);
  const [payBal] = tx.moveCall({ target: '0x2::coin::into_balance', typeArguments: [SUI], arguments: [payCoin] });
  const [zeroA] = tx.moveCall({ target: '0x2::balance::zero', typeArguments: [USDC], arguments: [] });
  tx.moveCall({
    target: `${CLMM}::pool::repay_flash_swap`, typeArguments: [USDC, SUI],
    arguments: [tx.object(CONFIG), tx.object(POOL), zeroA, payBal, receipt],
  });
  const [outCoin] = tx.moveCall({ target: '0x2::coin::from_balance', typeArguments: [USDC], arguments: [balA] });
  const [leftCoin] = tx.moveCall({ target: '0x2::coin::from_balance', typeArguments: [SUI], arguments: [balB] });
  tx.transferObjects([outCoin, leftCoin], trader.address);
  return trader.execute(tx, { minGasCoinTotal: amountMist + 100_000_000n });
}

const r1 = await swapSuiToUsdc(1_000_000_000n);
console.log('swap1 1 SUI digest', r1.digest);
console.log('after swap1 SUI', (await fork.balance(trader.address, SUI)).toString(),
            'USDC', (await fork.balance(trader.address, USDC)).toString());
const r2 = await swapSuiToUsdc(500_000_000n);
console.log('swap2 0.5 SUI digest', r2.digest);
console.log('after swap2 SUI', (await fork.balance(trader.address, SUI)).toString(),
            'USDC', (await fork.balance(trader.address, USDC)).toString());
console.log('taint', JSON.stringify(fork.taint));
const stamp = computeStamp(fork.taint, {
  pinTimestampMs: Date.parse('2026-12-11T17:11:49.969Z'), judgedAtMs: Date.now(),
});
console.log('STAMP', formatStamp(stamp));
console.log('stamp detail', JSON.stringify(stamp));
await Promise.race([fork.close(), new Promise((r) => setTimeout(r, 5000))]);
process.exit(0);
