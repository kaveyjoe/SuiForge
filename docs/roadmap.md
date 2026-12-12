# Roadmap and evidence status

SuiForge executes transactions against a **locally forked Sui mainnet
state**. This page separates what is demonstrated from what is planned.
Roadmap items are intentions, not promises or proven capabilities.

## Demonstrated vs proven

| Capability | Assessment |
|---|---|
| Historical checkpoint pinning | Demonstrated |
| Epoch and Clock initialization | Demonstrated |
| Real framework Move execution | Demonstrated |
| PTB execution | Demonstrated |
| Multi-transaction persistence | Demonstrated |
| Move abort behavior | Demonstrated |
| Cheatcode detection (taint + stamp) | Demonstrated |
| Protocol-level fidelity | Demonstrated: 11 acceptance proofs PASS (Navi deposit+withdraw, Cetus swap+LP, aggregator, DeepBook fill, Haedal, Scallop, Suilend, Aftermath — see [protocol-fidelity.md](protocol-fidelity.md)) |
| Complete execution provenance | Demonstrated after Wave 7 (structured journal, truthful stamp counts); schema-v2 run records with integrity hash-chain since 0.1.2 |
| Deal whale-funding | Demonstrated live (whale coin total −(amount+gas) exactly) |
| Move publish + upgrade on fork | Demonstrated live with pinned compiler |
| Deterministic replay from record alone | Partial — record carries pin/seeds/engine/config; upstream checkpoint retention still required (N10) |

## Sequencing

- **0.1.1 — provenance + protocol proofs:** structured journal,
  truthful stamp (incl. 0x5 validator-read YELLOW), report schema v1,
  claim discipline, limitations audit, 8 further protocol acceptance
  proofs. (Wave 7 + finalization.)
- **0.1.2 — multi-network + adversarial hardening:** mainnet/testnet/
  devnet forks (only mainnet stamps GREEN; devnet fenced by the pinned
  engine's protocol ceiling), DenyList/Bridge fidelity grading,
  run-record schema v2 integrity hash-chain, per-test provenance
  stamps, custom-client/attached YELLOW caps. (Waves 8 + 9.)
- **0.2 — protocol forking depth:** liquidation, flash-loan and
  cross-protocol composability proofs at the same exact-delta +
  independent-verification bar.
- **0.3 — cheatcodes:** deal/warp/advance/as already exist; object
  overrides, epoch/config controls and randomness control are missing
  and must be fenced honestly if added (the fork cannot advance epochs
  or run DKG — see fidelity non-guarantees).
- **0.4 — security testing:** reproducible exploits, invariants, PTB
  fuzzing, ownership checks, shared-object contention modelling.
- **1.0:** CI as a release gate, deterministic replay, gas analysis,
  traces, stable APIs.
