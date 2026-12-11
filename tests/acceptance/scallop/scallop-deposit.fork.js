// SuiForge vs REAL Scallop lending — benign SUI deposit (mint -> sSUI)
// + withdraw (burn sSUI -> redeem) proof, plus an oracle-dependent
// borrow probe (expected to abort on stale xOracle prices on the fork).
//
// IDs sourced, never guessed:
//  - Official SDK @scallop-io/sui-scallop-sdk@6.0.1 (npm; repo
//    github.com/scallop-io/sui-scallop-sdk): addressId
//    695fcdc084f790c04eb068dc -> GET https://sui.apis.scallop.io/addresses/<id>
//    (core.packages.protocol.id, core.market, core.version,
//     core.oracles.xOracle, core.coinDecimalsRegistry, scoin.id,
//     scoin.coins.ssui.{treasury,coinType}).
//  - Move-call shapes from SDK src/txBuilders/core/moveCalls.ts
//    (mint/mint_entry, redeem/redeem_entry, open_obligation,
//     deposit_collateral, borrow: arg order + type args) and
//    src/txBuilders/sCoin/moveCalls.ts (mint_s_coin / burn_s_coin:
//    [treasury, coin], typeArgs [sCoinType, underlyingType]);
//    quick.ts supplyQuick = supply + mintSCoin, withdrawQuick =
//    burnSCoin + withdraw.
//  - Object types verified on-chain via Sui GraphQL mainnet:
//    market  = 0xefe8…::market::Market (Shared)
//    version = 0xefe8…::version::Version (Shared)
//    treasury= 0x80ca…::s_coin_converter::SCoinTreasury<SCALLOP_SUI,SUI> (Shared)
//    xOracle = 0x1478…::x_oracle::XOracle (Shared)
//    registry= 0xca5a…::coin_decimals_registry::CoinDecimalsRegistry (Shared)
//    protocol pkg 0x560a… is the LATEST upgrade (v20; types originate at
//    original 0xefe8…); scoin pkg 0x80ca… v1, module s_coin_converter.
//
// Oracle dependence: mint/redeem take only (version, market, coin, clock)
// — no oracle argument (SDK moveCalls.ts) — so deposit/withdraw need no
// price. Borrow takes (…, coinDecimalsRegistry, amount, xOracle, clock)
// and evaluates collateral/debt value from xOracle prices, which are
// frozen at the pin on the fork (docs/limitations.md §11): the probe
// below records the exact outcome/abort instead of assuming it.
import { Transaction } from '@mysten/sui/transactions';
import { fetchBalance, selectCoinObjects } from 'suiforge';

const PKG = '0x560a9732944dbed51a46036558e452431c25392765e7e3da02506bc6a226c825'; // protocol latest
const SCOIN_PKG = '0x80ca577876dec91ae6d22090e56c39bc60dce9086ab0729930c6900bc4162b4c';
const VERSION = '0x07871c4b3c847a0f674510d4978d5cf6f960452795e8ff6f189fd2088a3f6ac7';
const MARKET = '0xa757975255146dc9686aa823b7838b507f315d704f428cbadad2f4ea061939d9';
const TREASURY_SSUI = '0x5c1678c8261ac9eec024d4d630006a9f55c80dc0b1aa38a003fcb1d425818c6b';
const XORACLE = '0x93d5bf0936b71eb27255941e532fac33b5a5c7759e377b4923af0a1359ad494f';
const REGISTRY = '0x200abe9bf19751cc566ae35aa58e2b7e4ff688fc1130f8d8909ea09bc137d668';
const WHALE = '0x3da9008becbe94a0e1e2971066bbb112c056ae0d48024a6be1f93340d68c0494';
const SUI = '0x2::sui::SUI';
const SSUI = '0xaafc4f740de0dd0dde642a31148fb94517087052f19afb0f7bed1dc41a50c77b::scallop_sui::SCALLOP_SUI';
const USDC = '0xdba34672e30cb065b1f93e3ab55318768fd6fef66c15942c9f7cb846e2f900e7::usdc::USDC';
const PIN = 354859942;
const ONE = 1_000_000_000n;

const norm = (t) => t.replace(/^0x0+/, '0x');
function deltaFor(res, addr, coinType) {
  let total = 0n;
  for (const bc of res?.balanceChanges ?? []) {
    const owner = bc.address ?? bc.owner?.AddressOwner ?? bc.owner?.address ?? bc.owner;
    if (owner === addr && norm(bc.coinType) === norm(coinType)) total += BigInt(bc.amount);
  }
  return total;
}
function logRes(label, res) {
  console.log(label, 'digest', res?.digest, JSON.stringify(res?.effects?.status ?? ''));
  const evs = res?.events?.events ?? res?.events ?? [];
  console.log(label, 'eventTypes', JSON.stringify(evs.map((e) => e.eventType ?? e.type)));
  console.log(label, 'balanceChanges', JSON.stringify(res?.balanceChanges ?? []).slice(0, 900));
  console.log(label, 'gasUsed', JSON.stringify(res?.effects?.gasUsed ?? '', (k, v) => (typeof v === 'bigint' ? String(v) : v)));
}

export default async (fork, t) => {
  const status = await fork.status();
  console.log('fork status:', JSON.stringify(status));
  t.assert(status.forkedAtCheckpoint === PIN, 'pinned checkpoint');

  fork.phase('setup');
  const user = await fork.ephemeral(); // 0.01 SUI default funding
  await fork.deal(user.address, 3n * ONE, { from: WHALE });
  console.log('user', user.address);
  const sui0 = await fetchBalance(fork, user.address, SUI);
  console.log('SUI after setup', sui0.toString());
  t.assert(sui0 === 3n * ONE + 10_000_000n, 'setup funding exact 3.01 SUI');

  fork.phase('exploit');

  // ---- 1. Deposit 1 SUI: mint -> MarketCoin, mint_s_coin -> sSUI ----
  const dep = new Transaction();
  const [coin] = dep.splitCoins(dep.gas, [ONE]);
  const [marketCoin] = dep.moveCall({
    target: `${PKG}::mint::mint`,
    typeArguments: [SUI],
    arguments: [dep.object(VERSION), dep.object(MARKET), coin, dep.object('0x6')],
  });
  const [sCoin] = dep.moveCall({
    target: `${SCOIN_PKG}::s_coin_converter::mint_s_coin`,
    typeArguments: [SSUI, SUI],
    arguments: [dep.object(TREASURY_SSUI), marketCoin],
  });
  dep.transferObjects([sCoin], user.address);
  const depRes = await user.execute(dep);
  logRes('deposit', depRes);
  t.assert(Boolean(depRes?.digest), 'Scallop deposit executed');
  const ssuiMinted = deltaFor(depRes, user.address, SSUI);
  const suiDepDelta = deltaFor(depRes, user.address, SUI);
  console.log('sSUI minted (balanceChange)', ssuiMinted.toString());
  console.log('SUI delta deposit (incl gas)', suiDepDelta.toString());
  t.assert(ssuiMinted > 0n, 'sSUI receipt minted');
  t.assert(suiDepDelta < -ONE, 'SUI spent = 1 SUI deposit + gas');
  const ssuiBal = await fetchBalance(fork, user.address, SSUI);
  const sui1 = await fetchBalance(fork, user.address, SUI);
  console.log('balances after deposit: SUI', sui1.toString(), 'sSUI', ssuiBal.toString());
  t.assert(ssuiBal === ssuiMinted, 'sSUI balance exact = minted');
  t.assert(sui1 === sui0 + suiDepDelta, 'SUI balance exact after deposit');

  // ---- 2. Withdraw all sSUI: burn_s_coin -> MarketCoin, redeem -> SUI ----
  const sCoins = await selectCoinObjects(fork.client, user.address, SSUI);
  console.log('sSUI coin objects', JSON.stringify(sCoins, (k, v) => (typeof v === 'bigint' ? String(v) : v)).slice(0, 500));
  t.assert(sCoins.length >= 1, 'sSUI coin object enumerable');
  const wd = new Transaction();
  let sArg = wd.object(sCoins[0].objectId);
  if (sCoins.length > 1) {
    wd.mergeCoins(sArg, sCoins.slice(1).map((c) => wd.object(c.objectId)));
  }
  const [marketCoin2] = wd.moveCall({
    target: `${SCOIN_PKG}::s_coin_converter::burn_s_coin`,
    typeArguments: [SSUI, SUI],
    arguments: [wd.object(TREASURY_SSUI), sArg],
  });
  const [suiOut] = wd.moveCall({
    target: `${PKG}::redeem::redeem`,
    typeArguments: [SUI],
    arguments: [wd.object(VERSION), wd.object(MARKET), marketCoin2, wd.object('0x6')],
  });
  wd.transferObjects([suiOut], user.address);
  const wdRes = await user.execute(wd);
  logRes('withdraw', wdRes);
  t.assert(Boolean(wdRes?.digest), 'Scallop withdraw executed');
  const ssuiBurned = deltaFor(wdRes, user.address, SSUI);
  const suiWdDelta = deltaFor(wdRes, user.address, SUI);
  console.log('sSUI burned (balanceChange)', ssuiBurned.toString());
  console.log('SUI delta withdraw (out - gas)', suiWdDelta.toString());
  t.assert(ssuiBurned === -ssuiMinted, 'all minted sSUI burned exact');
  const ssuiAfter = await fetchBalance(fork, user.address, SSUI);
  const sui2 = await fetchBalance(fork, user.address, SUI);
  console.log('balances after withdraw: SUI', sui2.toString(), 'sSUI', ssuiAfter.toString());
  t.assert(ssuiAfter === 0n, 'sSUI balance zero after withdraw');
  t.assert(sui2 === sui1 + suiWdDelta, 'SUI balance exact after withdraw');
  // Redeemed principal: out = delta + gas; gas from effects.
  const g = wdRes.effects.gasUsed;
  const gasWd = BigInt(g.computationCost) + BigInt(g.storageCost) - BigInt(g.storageRebate);
  const redeemed = suiWdDelta + gasWd;
  console.log('redeemed SUI principal (delta+gas)', redeemed.toString(), 'withdraw gas', gasWd.toString());
  console.log('round-trip vs 1 SUI deposited:', (redeemed - ONE).toString(), 'MIST');
  t.assert(redeemed > ONE - 1_000_000n, 'redeemed ~1 SUI (interest/rounding only)');

  // ---- 3. Oracle probe: open obligation, deposit 0.5 SUI collateral,
  //         borrow 0.1 USDC. Borrow reads xOracle prices frozen at pin.
  //         Record exact outcome; success or abort both documented.
  try {
    // Single PTB: open -> deposit collateral -> borrow -> return.
    // If borrow aborts on stale xOracle prices, the whole PTB aborts and
    // the exact abort is recorded; collateral is not left behind.
    const probe = new Transaction();
    const [obligation, obligationKey, hotPotato] = probe.moveCall({
      target: `${PKG}::open_obligation::open_obligation`,
      arguments: [probe.object(VERSION)],
    });
    const [coll] = probe.splitCoins(probe.gas, [ONE / 2n]);
    probe.moveCall({
      target: `${PKG}::deposit_collateral::deposit_collateral`,
      typeArguments: [SUI],
      arguments: [probe.object(VERSION), obligation, probe.object(MARKET), coll],
    });
    const [borrowed] = probe.moveCall({
      target: `${PKG}::borrow::borrow`,
      typeArguments: [USDC],
      arguments: [
        probe.object(VERSION), obligation, obligationKey,
        probe.object(MARKET), probe.object(REGISTRY), probe.pure.u64(100_000n),
        probe.object(XORACLE), probe.object('0x6'),
      ],
    });
    probe.moveCall({
      target: `${PKG}::open_obligation::return_obligation`,
      arguments: [probe.object(VERSION), obligation, hotPotato],
    });
    probe.transferObjects([obligationKey, borrowed], user.address);
    try {
      const probeRes = await user.execute(probe);
      logRes('borrow-probe', probeRes);
      console.log('BORROW PROBE: EXECUTED, USDC delta',
        deltaFor(probeRes, user.address, USDC).toString());
    } catch (e) {
      console.log('BORROW PROBE: ABORTED/FAILED:', String(e).slice(0, 2000));
    }
  } catch (e) {
    console.log('BORROW PROBE SETUP FAILED:', String(e).slice(0, 1500));
  }

  const suiFinal = await fetchBalance(fork, user.address, SUI);
  console.log('final SUI balance', suiFinal.toString());
};
