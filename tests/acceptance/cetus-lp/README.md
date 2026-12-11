# SuiForge vs real Cetus CLMM — proof (benign add/remove liquidity, position NFT lifecycle)

Run (local tree): fresh project with `"suiforge": "file:../reviews/ForkSUI"`,
`npm install --ignore-scripts && npx suiforge engine pull && node cetus-lp-proof.mjs`
Full output: `proof-output.txt`. PoC: `cetus-lp-proof.mjs`. Config: `suiforge.toml`.

## Pin & IDs (all discovered/sourced on-chain via Sui GraphQL, 2026-12-11)
- Checkpoint **354861484**, epoch **1338**, 2026-12-11T17:39:37.067Z.
  Fork status read back `forkedAtCheckpoint: 354861484` (exact pin).
- Pool `0xb8d7d9e66a60c239e7a60110efcf8de6c705580ed924d0dde141f4a0e2c90105`
  = `Pool<USDC,SUI>` (from prior Cetus swap proof, re-read at pin:
  version 1140242098, digest `3FjrFaDQkeideK5kxvJ2MhsRfnLBQAEJpwd7fQPszB1i`,
  tick bits 74598, tick_spacing 60, fee_rate 2500, is_pause false,
  current_sqrt_price 768642619790618838827). Tick/position dynamic fields
  were NOT seeded explicitly; engine lazy-fetch served them.
- GlobalConfig `0xdaa46292632c3c4d8f31f23ea0f9b36a28ff3677e9684980e4438403a67a3d8f`
  (type-verified via GraphQL).
- RewarderGlobalVault `0xce7bceef26d3ad1f6d9b6f13a953f053e6ed3ca77907516481ce99ae8e588f2b`
  (found via GraphQL `objects(filter:{type:…::rewarder::RewarderGlobalVault})`).
- CLMM package v16 `0x276cc3060ce52f746c711627dcc72fb859d75f0f31f6a0ed4cfe0ff32c7fdacd`.
  Signatures for `pool::{open_position, add_liquidity, add_liquidity_pay_amount,
  repay_add_liquidity, remove_liquidity, collect_fee, collect_reward,
  close_position}` read via GraphQL package query. There is no
  `open_position_with_liquidity` in this package (query returned null);
  open + add + exact-pay repay are composed in one PTB instead.
- Whales (setup deals, both whale-transfer): SUI whale
  `0xc69be1643c03894535d653664282da5ef18ecce0c996c634d2cf012f0c66eb6f`
  (prior swap proof; holds spendable SUI coin objects) dealt 10 SUI;
  USDC whale `0x4eee676f84c12c493d0bb0c5156858d5a55b2f4c4484a27d8ab9e732447ce003`
  (sender of a live OpenPositionEvent on this pool; GraphQL balances at pin
  4536.8 SUI / 21.998 USDC) dealt 10 USDC via `dealCoin(..., whale-transfer)`,
  digest `qta7KJ5ame3ppyfoKqs8Swpia8xDQNyG5uJxJ5wPfNj`.
  Measured dead ends: first USDC candidate `0x520e…de87` holds 0 SUI coin
  objects (deal refused) and >1000 objects total (dealCoin enumeration cap).

## Tick range & size
Pin tick 74598, spacing 60. Range **74400–74820**: both 60-multiples,
straddling the pin tick (~±210 ticks, ~2.1% price band), so the position is
in-range and both legs are required. Tick encoding bits=tick for positive
ticks, confirmed from live OpenPositionEvents on this pool (e.g. 74580–74640).
Liquidity **10,000,000,000** (u128). Exact pay amounts are read in-PTB from
`add_liquidity_pay_amount(receipt)` and split dynamically — no overpay/refund.

## Result (exact, from fork balances + balanceChanges + journal gas)
LP actor `0x78bbd650379ac668eb3bfdc8e903907e5c9bcb53d70de0a5c0ae72508cf0cc7c`
(ephemeral). Position NFT `0x0eae772ed4f6edeace1ff80c597aaa0efe3b7112310b9a915930d3c38f4aa6a7`.

| Step | SUI (MIST) | USDC (micro) | CETUS |
|---|---|---|---|
| Before open | 10,000,000,000 | 10,000,000 | 0 |
| Open+add, digest `EAP8FqJLBwVNfmDYtgxSEgQPKGFUeNU6j7gbB5t82ZUC` | 5,875,881,478 | 7,356,829 | 0 |
| Remove+collect, digest `CDRex1rk38Wtr7T2Q1FkNq2UVKtP7HircYxfnWKAn2ma` | 9,983,630,002 | 9,999,999 | 0 |
| Close position, digest `A6x4raoZ7HGvTzEdcxveVAGCiucY23zb2n9r932gAW5t` | 9,992,746,510 | 9,999,999 | 0 |

- Open leg paid: **2,643,171 micro-USDC** and **4,114,797,555 MIST**
  (SUI delta −4,124,118,522 = leg + 9,320,967 gas).
- Events: `OpenPositionEvent{pool, position, tick_lower.bits=74400,
  tick_upper.bits=74820}`, `AddLiquidityV2Event`. NFT ownership verified two
  ways: changedObjects outputOwner = LP actor, and `getOwnedObjects`
  returns exactly that Position object (version 1140242099) for the actor.
- Remove leg returned: **2,643,170 micro-USDC** and **4,114,797,554 MIST**
  (SUI delta +4,107,748,524 = leg − 7,049,030 gas) — exactly 1 micro-USDC
  and 1 MIST of rounding kept by the pool.
- `collect_fee` in the same tx: `CollectFeeEvent{amount_a:"0", amount_b:"0"}`
  (no swaps/time elapsed on fork). `collect_reward` for CETUS and for SUI
  both executed (`CollectRewardV2Event` ×2), returning 0 (CETUS balance 0).
  `RemoveLiquidityV2Event` also fired. (V2 event scalar fields do not decode
  through the execute-result JSON shape; amounts above are from
  balanceChanges/balances, not event fields.)
- `close_position` succeeded (`ClosePositionEvent`), net +9,116,508 MIST
  storage rebate. Roundtrip net: **−7,253,490 MIST, −1 micro-USDC, 0 CETUS**
  (= 9,320,967 + 7,049,030 − 9,116,508 gas/rebate + 1 MIST rounding).

## Stamp (verbatim)
```
STAMP 🟡 YELLOW — real path, but setup cheatcodes/stale pin — amounts/timing may differ; re-pin + rerun
  - setup-phase deal — setup deal was a real whale-funded transfer (funds real, sender consent manufactured by impersonation) — amounts may differ from what an attacker can obtain (deal 10000000000 MIST 0xc69be1643c03894535d653664282da5ef18ecce0c996c634d2cf012f0c66eb6f -> 0x78bbd650379ac668eb3bfdc...) (×2)
```
Truthful: `counts: {setupCheatcodes: 2, exploitSteps: 3, exploitDigests:
[EAP8…, CDRex…, A6x4…]}` — the two setup deals (10 SUI + 10 USDC, both
whale-transfer) and all three exploit-phase executes are counted; no
"nothing proven" wording. YELLOW is for the setup deals only (pin was
~2 minutes old at run time).

## Proven / not proven
Proven: real Cetus pool state at the pinned checkpoint executes the full
position lifecycle on fork — open_position, add_liquidity with exact
receipt-amount repay, NFT ownership, remove_liquidity (full), collect_fee,
collect_reward (CETUS + SUI legs), close_position — with exact multi-tx
balance deltas and 1-unit-per-leg rounding.
Not proven: fee/reward accrual over time or after swaps (collected 0 by
construction — no warp, no intervening swap); partial remove; out-of-range
(single-leg) positions; aggregator/partner LP routes; mainnet submission
(fork only, by design).
