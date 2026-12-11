# SuiForge vs real Haedal liquid staking — proof (benign)

Run: fresh project `~/workspace/suiforge-proof-haedal/`
(`suiforge` via `file:../reviews/ForkSUI`, `@mysten/sui@1.45.2`),
`SUIFORGE_ENGINE=<sui-fork binary> node haedal-proof.mjs`.
Full output: `proof-output.txt`. PoC: `haedal-proof.mjs`. Seeds: `suiforge.toml`.

## Pin & IDs (sourced, never guessed)
- Checkpoint **354859925**, epoch **1338**, 2026-12-11T17:33:26.217Z
  (Sui GraphQL mainnet; fork status matched exactly).
- Original package `0xbde4ba4c2e274a60ce15c1cfff9e5c42e41654ac8b6d906a57efa4bd3c29f47d`
  and Staking object `0x47b224762220393057ebf4f70501b6e657c3e56684737568439a04f80849b2ca`:
  official `haedallsd/haedal-protocol-interface` README. Staking type
  verified on-chain via GraphQL (shared object, `pause_stake=false`,
  `pause_unstake=false`, haSUI supply 31,005,043,023,940,235 units).
- Latest package `0x19e6ea7f5ced4f090e20da794cc80349a03e638940ddb95155a4e301f5f4967c`
  (on-chain version 9): Navi wallet-client Haedal module default.
  Signatures read via GraphQL package query:
  `staking::request_stake_coin(&mut SuiSystemState, &mut Staking, Coin<SUI>, address) -> Coin<HASUI>`,
  `staking::request_unstake_instant_coin(&mut SuiSystemState, &mut Staking, Coin<HASUI>) -> Coin<SUI>`,
  `interface::request_unstake_delay(&mut Staking, &Clock, Coin<HASUI>)`,
  `interface::claim_v2(&mut SuiSystemState, &mut Staking, UnstakeTicket)`.
- haSUI type: original package `::hasui::HASUI` (9 decimals).
  Validator argument `@0x0` = protocol-selected (interface README).
- Seeds: whale address + Staking + `0x5` + `0x6` only; pool/table
  dynamic fields were served by engine lazy-fetch during execution.

## Result: PASS (exact, from fork balances/balanceChanges/events)
Setup: fresh actor dealt 4 SUI from seeded whale.
| Step | Digest | SUI (MIST) | haSUI (units) |
|---|---|---:|---:|
| Before | — | 4,000,000,000 | 0 |
| Stake 2 SUI (`UserStaked` st_amount=1,843,295,307) | `67NQipcnvBPTmtvbQcRHHmtcoMxhsYG4NGqQa8wqEpnE` | 1,998,560,968 | **1,843,295,307** |
| Instant unstake 1 haSUI (`UserInstantUnstaked` sui_amount=1,085,013,340 gross) | `4bMTLE1DvpaCtTUTNFFeUNiTmNqZvrVMFstXB1Kd9Ddm` | 3,082,267,740 | 843,295,307 |
| Stake 1.5 SUI | `3gkmaJe4SCXApahyg4RnnBubrH6g7TdroLoHkorkRvHi` | 1,580,828,708 | 2,225,766,787 |
| Delayed unstake 1 haSUI -> `UnstakeTicket` `0xd9397c43…0c032` (`UserNormalUnstaked`, sui_amount=1,085,013,340) | `Em3VCKbWMeW7PmdUj6bc1yNYL4Vm4P2PnYQ6YLMk8y3v` | 1,579,078,086 | 1,225,766,787 |
| Immediate `claim_v2` attempt | `5xJmuShuVZxznJ1sq1NwATCNwPr5gzFu3fUUcPBdDHj1` | 1,578,976,489 | 1,225,766,787 |

- Exchange rate at pin: **1 haSUI = 1.085013340 SUI** gross
  (2 SUI -> 1.843295307 haSUI; second stake at identical rate,
  1.5 SUI -> 1,382,471,480 units).
- Instant unstake net SUI delta +1,083,706,772 MIST = 1,085,013,340 gross
  − 217,002 service fee (0.02%) − 1,089,566 gas.
- Stake gas 1,439,032 MIST each; delayed-unstake gas 1,750,622 MIST.
- Epoch fence measured, not assumed: immediate `claim_v2` aborted
  code 6 in `staking::claim_coin_v2` (ticket not yet claimable;
  interface README: claim at epoch+1 or +2). Fork has no epoch
  advance (docs/limitations.md §3), so ticket redemption is unproven.
- Earlier probe (not in final output): instant unstake below
  1 SUI-equivalent aborts code 8 — bytecode requires
  `sui_amount >= 1 SUI` and `<= get_total_sui`.

## Stamp (verbatim)
```
🔴 RED — payout path only — privileged exploit steps, not proven permissionless
  - exploit-phase validator-read — validator state was read inside the exploit — the fork validator set is fictional (DECISION §3 N2) (validator-read: execute touches input object 0x5 (SuiSystemState)) (×4)
  - setup-phase deal — setup deal was a real whale-funded transfer (funds real, sender consent manufactured by impersonation) — amounts may differ from what an attacker can obtain (deal 4000000000 MIST 0xc69be1643c03894535d653664282da5ef18ecce0c996c634d2cf012f0c66eb6f -> 0x30e83c67039856bd941ae582...)
```
RED is inherent and truthful here, not a failure of the benign proof:
every Haedal stake/unstake entry point takes `&mut SuiSystemState`
(`0x5`) as a PTB input, which the stamp journals as exploit-phase
validator-read (limitations §2: system state is a pin-frozen snapshot,
committee of one, no reward accrual). Amounts above are exact for the
pinned state; validator delegation/reward behaviour past the pin is
not proven.

## Proven / not proven
Proven: real Haedal Staking state at pinned checkpoint executes real
stake -> haSUI mint at exact rate, instant unstake -> SUI with exact
fee/gas accounting, delayed unstake -> UnstakeTicket, multi-tx
persistence, epoch fence on claim.
Not proven: ticket claim after epoch advance (no epoch advance on
fork), reward accrual/exchange-rate drift, validator rotation,
mainnet submission (fork only, by design).

> **0.1.1 regrade note:** the verbatim stamp above is the pre-0.1.1
> rule. Exploit-phase `validator-read` (0x5) now stamps YELLOW, not
> RED — canonical protocols pass SuiSystemState permissionlessly;
> fictional validator set may skew rates/rewards/amounts. The same
> benign sequence now stamps YELLOW, never GREEN.
