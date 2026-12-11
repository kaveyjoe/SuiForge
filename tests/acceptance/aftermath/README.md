# SuiForge vs real Aftermath weighted AMM — proof (benign swaps)

Run (fresh data dir required; a leftover fork on the port resumes mutated
state): `npm install suiforge@0.1.0 @mysten/sui@1.45.2 && npx suiforge engine pull && rm -rf .suiforge-aftermath && node aftermath-proof.mjs`
Proven here against the local tree (`file:../reviews/ForkSUI`), engine
mainnet-v1.85.3. Full output: `proof-output.txt`. PoC: `aftermath-proof.mjs`.

## Why Aftermath (design difference vs Cetus CLMM)
Aftermath Pools is a constant-function **weighted multi-asset** AMM
(2–8 assets per pool; geometric-mean "uncorrelated" or stable invariant),
not a tick/CLMM design: no tick ranges, positions, or sqrt-price. Price
comes from reserve ratios and pool weights. This pool is 2-asset
SUI/USDC at **20/80 weights, flatness 0** (uncorrelated/geometric-mean).
Turbos was not used: it is also CLMM, so it would not add a design axis.

## Pin & IDs (all discovered on-chain via Sui GraphQL, 2026-12-11)
- Checkpoint **354860400**, epoch **1338**, 2026-12-11T17:35:19.419Z
- Pool `0xb0cc…e181` = `Pool<0xd1a3…::af_lp::AF_LP>`, name "SUI/USDC"
  (shared; found from a recent successful `swap::swap_exact_in` tx
  `6nfrBnHNeeSyKyMmj4NjNn6djGVLMn7n1ete3mHEzW6e` whose `SwapEventV2`
  named this pool_id for SUI→USDC; type/contents/weights/fees and the
  two `BalanceKey` dynamic-field reserves read via GraphQL)
- AMM package: type origin `0xefe1…a38c`, latest published-at
  `0xe520…9cf` **v6** (GraphQL package query; the live tx called v6).
  Event type origin is `0xc404…e0dd::events::SwapEventV2`.
- Shared objects + argument pattern copied from that tx's
  `transactionJson` inputs and type-verified by GraphQL object reads:
  PoolRegistry `0xfcc7…77ae`, ProtocolFeeVault `0xf194…e13b4`
  (total_protocol_fee 5e14/1e18 = 0.05%), Treasury `0x28e4…71ce`,
  InsuranceFund `0xf0c4…14e3b`, ReferralVault `0x35d3…9278`.
- Call: `swap::swap_exact_in<AF_LP, CoinIn, CoinOut>(pool, registry,
  feeVault, treasury, insurance, referral, coinIn, amountOutMin=1,
  1e18)` — final u64 copied from the live tx pattern (semantics not
  independently documented; referrer in emitted event is null).
  Signature read via GraphQL package query.
- Seeds: whale `0xc69b…eb6f` (109.9 SUI coin balance at discovery) +
  the 6 shared objects above. Pool reserve dynamic fields were not
  seeded explicitly; engine lazy-fetch served them.
- Reserves at pin: 20,859,645,501,154 MIST (20,859.65 SUI) /
  48,038,864,460 micro-USDC (48,038.86 USDC). Weighted spot =
  (48038.86446/0.8)/(20859.6455/0.2) = **0.575739 USDC/SUI**.
  Pool `fees_swap_in` = 0.25% each side, `fees_swap_out` = 0.

## Result (exact, from fork balances + SwapEventV2 + balanceChanges)
| Step | SUI (MIST) | USDC (micro) |
|---|---|---|
| Before (3 SUI dealt, setup) | 3,000,000,000 | 0 |
| Swap1: 1 SUI→USDC, digest `EkAVavi5Z7rzcycgh3Vvq3fZxi5hw74oe1Vd6sbEwTaz` | 1,997,587,525 | **573,995** |
| Swap2 back: 286,997 micro-USDC→SUI, digest `7pQPufSrNGfnmvynGPSL8UNquY9VppiFUH2urkYsfhQy` | 2,492,191,124 | 286,998 |

- Swap1: exec price 0.573995 USDC/SUI, **−0.303% vs weighted spot**
  (≈ 0.25% pool swap-in fee + 0.05% protocol fee + ~0.003% impact;
  no-fee geometric-mean output would be 575,722 micro). Event
  `amountsIn=999,500,000` (1 SUI − 500,000 MIST protocol fee;
  dev wallet `0x1fb0…3777` +100,000 MIST in balanceChanges, remainder
  to treasury/insurance dynamic fields). Reserves after exactly
  20,860,645,001,154 / 48,038,290,465. Net gas 2,412,475 MIST
  (computation 100,000; storage 23,058,400 − rebate 20,745,925).
- Swap2: gross out 497,016,212 MIST for 286,997 micro in
  (event `amountsIn=286,856`, protocol fee 141 micro, dev +28);
  exec 0.577440 USDC/SUI, +0.301% vs post-swap1 spot 0.575705 —
  symmetric fee drag. Net gas 2,412,613 MIST. Reserves after exactly
  20,860,147,984,942 / 48,038,577,321.
- Both swaps emitted `SwapEventV2` with reserves matching the exact
  balance deltas; multi-tx persistence on the same pool proven.

## Stamp (truthful quote)
> 🟡 YELLOW — real path, but setup cheatcodes/stale pin — amounts/timing may differ; re-pin + rerun
>   - setup-phase deal — setup deal was a real whale-funded transfer (funds real, sender consent manufactured by impersonation) — amounts may differ from what an attacker can obtain
>   - no exploit-phase steps recorded — nothing is proven yet
>   - pin freshness was not supplied — cannot verify the pin is fresh; re-pin + rerun

Known stamp wording gap (same as Cetus track): the structured journal
does record both exploit-phase executes with digests/targets, but
`computeStamp(taint)` counts 0 exploit steps. YELLOW itself is correct:
setup deal from a real whale, consent manufactured.

## Proven / not proven
Proven: real Aftermath weighted-pool state at the pinned checkpoint
executes real `swap_exact_in` both directions on fork; exact deltas,
protocol-fee split visible in balanceChanges, event reserves reconcile
to the unit; fee/impact arithmetic matches the 20/80 geometric-mean
design. Not proven: add/remove liquidity, multi-asset (>2) or stable
pools, router/aggregator routes, referral path (null referrer),
mainnet submission (fork only, by design).
