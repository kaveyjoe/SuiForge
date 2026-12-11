# SuiForge vs Cetus aggregator route — retry proof (benign swap)

**Verdict: PASS (current aggregator route). No engine crash reproduced.**
Prior claim (limitations §12): aggregator `swap_b2a` partner route crashed
the fork engine silently twice (exit 13). This retry, on the Wave7-merged
local tree, did not crash on either attempt.

Run (fresh project `~/workspace/suiforge-proof-aggregator/`, local tree via
`suiforge: file:../reviews/ForkSUI`, engine 1.85.3-f396059cfb6f pulled):
`npm i && npx suiforge engine pull && node aggregator-proof.mjs sdk`
(also needs `@cetusprotocol/aggregator-sdk@1.7.6` + `bn.js` for route `sdk`).
Full output: `proof-output.txt` (both attempts). PoC: `aggregator-proof.mjs`.

## Pin & IDs (discovered/sourced 2026-12-11, never guessed)
- Checkpoint **354860000**, epoch 1338, 2026-12-11T17:33:44.047Z (Sui GraphQL).
- Pool `0x51e883ba…cd2ab` Pool<USDC,SUI> fee_rate 500, tick_spacing 10;
  GlobalConfig `0xdaa46292…3d8f`; Partner `0x639b5e43…58b`
  ("aggregator-default", ref_fee_rate 1) — Wave7 example IDs, re-verified
  on-chain via GraphQL (type + contents) this run.
- Attempt 1 package `0x3a7fa58a…ff10` (CetusAggregatorV2 "latest" in the
  aggregator-sdk README table; `cetus::swap_b2a` signature GraphQL-verified).
- Attempt 2 packages from the live router quote (`publishedAt`) + built PTB:
  adapter `0x256bdef5…35d1` (`cetus::swap`, GraphQL-verified, SwapContext
  arg), router `0xffd4058a…84e9` (`router::new_swap_context_v3` /
  `confirm_swap_v3`).
- Seeds (closure attempted, minimal): whale address + pool/config/partner/
  Clock objects only. Tick dynamic fields not seeded; lazy fetch served them.

## Attempt 1 — stale `swap_b2a`: clean abort, engine alive
`0x3a7f…::cetus::swap_b2a(config,pool,partner,Coin<SUI>,clock)`, 1 SUI:
aborted `checked_package_version` code 10 (config module), digest
`913wT99g8kcgtG1gfoAmimNvKJrs8qciFwtZ9tHv1B78`, script exit 2, **no crash**:
recovery `fork.status()` OK, same engine pid 60356, checkpoint advanced
354860000→354860002. Cause: README aggregator package is stale vs CLMM
package_version 16 — a linkage trap (limitations §13), not an engine crash.
This likely also explains the historical failure mode being misread, but
the original silent exit-13 was not reproduced and remains unexplained.

## Attempt 2 — current SDK aggregator route: PASS
Official SDK `findRouters(providers=[CETUS], includePools=[pool])` +
`routerSwap(slippage 5%)`; PTB: `new_swap_context_v3` → `cetus::swap`
(partner) → `confirm_swap_v3`. Quote live, execution at pin.

| Step | SUI (MIST) | USDC (micro) | digest |
|---|---|---|---|
| Before | 2,000,000,000 | 0 | — |
| Swap1 1 SUI in (quote out 576,430) | 998,576,557 | **575,620** | `9UWEok1MShMSwf5CmciNTCkXQxD3ma4qWfErUeMHSasC` |
| Swap2 0.5 SUI in (quote out 288,233) | 497,153,114 | **863,429** (+287,809) | `Xr2PAamEu6eVE6XPfozaR795kgmzapFXnhXXPW3NgK6` |

Exact: SwapEvent amount_in/amount_out = 1,000,000,000/575,620 and
500,000,000/287,809, matching balanceChanges; net gas 1,423,443 MIST each
beyond input. Executed out < live quote by ~0.14% (pin-vs-quote drift).
Engine pid 64041 throughout; script exit 0.

## Stamp (truthful quote)
🟡 YELLOW — "real path, but setup cheatcodes/stale pin — amounts/timing may
differ; re-pin + rerun"; reasons: setup-phase deal (real whale transfer,
consent manufactured), "no exploit-phase steps recorded" (known ephemeral
journal wording gap — two swaps did execute), "pin freshness was not
supplied". Taint journal: exactly one setup deal entry.

## Proven / not proven
Proven: current Cetus aggregator partner route executes on fork against
real pool/config/partner state at pin, twice, exact deltas/events/digests,
multi-tx persistence; stale-package route aborts cleanly without crashing
the engine (recovery verified). Not proven: multi-hop/multi-DEX aggregator
routes (single CETUS hop, pool-restricted by design for seed closure);
FlowX aggregator; the historical silent exit-13 crash (not reproduced);
mainnet submission (fork only, by design).
