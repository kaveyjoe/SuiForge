# Acceptance scaffolds

Guarded, opt-in fork tests against real protocols. They are excluded
from default test discovery and only run when explicitly targeted with
`SUIFORGE_E2E=1` set, a running fork, and the seeds the scaffold names.

Without the env guard a scaffold throws SKIP — a skip is never a pass.

## Wave 11 exploit reproduction + security evidence proofs (2026-12-12, By SuiZero)

Real-fork proof demos for the 0.1.5 `suiforge/exploit` + `suiforge/evidence`
surface, executed against locally forked Sui mainnet state. Exact state,
exact execution — not exact network, time, randomness, or economics.
Manufactured setup caps every stamp at YELLOW; only mainnet can stamp GREEN.

| Proof | Pin | Stamp | Result |
|---|---|---|---|
| [wave11-exploit-evidence](wave11-exploit-evidence/) | 355050000 | YELLOW | Liquidation boundary bracket 2.999/3.000 SUI exact; PTB fuzz 24 iters 0 counterexamples; invariants 10 checks 0 findings; ownership 7 shared objects; contention ordering-sensitive; scenario replay byte-identical; evidence bundle verify exit 0 / tampered exit 1 |
| [wave11-flash-loan-scallop](wave11-flash-loan-scallop/) | 355050000 | YELLOW | Real Scallop flash loan 10 SUI exact, fee 0 MIST at pin read in-PTB, under-repay by 1 MIST aborts 1283; bundle verify exit 0 / tampered exit 1 |
| [wave11-liquidation-boundary](wave11-liquidation-boundary/) | 355072900 | RED run / YELLOW evidence | Cross-asset position creation proven; liquidation execution FENCED (1606 healthy / 1502 stale-price; founder-accepted for 0.1.5, documented not faked) |
