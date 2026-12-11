# SuiForge vs real Cetus CLMM — proof (benign swap)

Run: `npm install suiforge@0.1.0 && npx suiforge engine pull && node cetus-proof.mjs`
Full output: `run-final.log`. PoC: `cetus-proof.mjs`.

## Pin & IDs (all discovered on-chain via Sui GraphQL, 2026-12-11)
- Checkpoint **354854510**, epoch **1338**, 2026-12-11T17:11:49.969Z
- Pool `0xb8d7…0105` = `Pool<USDC,SUI>` (shared; found via recent Cetus pool
  events; type/contents read via GraphQL: fee_rate 2500, tick_spacing 60,
  is_pause false, tick bits 74590)
- GlobalConfig `0xdaa4…3d8f` (integration constant, type-verified via GraphQL)
- CLMM package v16 `0x276c…acd` (CetusProtocol/cetus-contracts official repo).
  Older `0xdb5c…117f` aborts `checked_package_version` code 10 — measured.
- Aggregator `swap_b2a` route crashed the fork engine silently (partner path);
  direct `pool::flash_swap` + `repay_flash_swap` used instead. Signatures
  read via GraphQL package query.
- Seeds: whale address + pool + config objects only. Tick dynamic fields
  (600 under pool tick-manager UID, enumerated via GraphQL) were NOT seeded
  explicitly; engine lazy-fetch served them during execution.

## Result (exact, from fork object state)
| Step | SUI (MIST) | USDC (micro) |
|---|---|---|
| Before | 2,000,000,000 | 0 |
| Swap1: 1 SUI in, digest `45gPciVYXarMLJjgRfh56S7tuXfW3dZrqBcZRaAWybws` | 997,588,702 | **574,956** |
| Swap2: 0.5 SUI in, digest `3E5tSWL7R5YR4DxPcXH3Mvr82eJi7asyp9o6ME9uLv63` | 495,177,404 | **862,434** |

Swap2 added exactly 287,478 micro-USDC (half of swap1 output, same price
band). SUI deltas = amount in + gas (2,411,298 and 2,411,298 MIST net gas
each beyond swap input... measured: 1,002,411,298 and 502,411,298 total).

## Stamp
🟡 YELLOW — setup-phase deal (2 SUI manufactured from seeded whale).
Known stamp wording gap: ephemeral exploit-phase executes are journal-only,
so stamp also says "no exploit-phase steps recorded" despite two executed
swaps. Taint journal contains exactly one setup deal entry.

## Proven / not proven
Proven: real Cetus pool state at pinned checkpoint executes real
flash_swap/repay on fork; exact multi-tx balance deltas; price consistent
across two swaps; calculate_swap_result read path executes.
Not proven: aggregator partner route (engine crash, documented above);
add/remove liquidity; tick-crossing large swaps; mainnet submission
(fork only, by design).
