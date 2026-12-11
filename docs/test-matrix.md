# Sui mainnet-fork test matrix

Every Sui test type we could enumerate, verified against ForkSUI 0.1.0 by a
30-engineer audit (2026-12-11). Status means exactly:

- **SUPPORTED** — executed evidence exists (e2e fork run or acceptance digest).
- **PARTIAL** — mechanism exists, surface/helper/evidence incomplete; fence named.
- **MISSING** — no ForkSUI surface yet; may still work via raw SDK/PTB.
- **IMPOSSIBLE-UPSTREAM** — the pinned `sui-fork` engine cannot do it;
  multi-angle attempts and the fence are named. Never claimed as support.

> Fidelity contract: **exact state, exact execution — not exact network,
> time, randomness, or economics.** See [fidelity.md](fidelity.md).

## Move / PTB / objects

| Test type | Status | Evidence / fence |
|---|---|---|
| Multi-tx state persistence | SUPPORTED | e2e transfer + snapshot/revert @354795672 |
| Publish package on fork + call it | SUPPORTED | move-counter e2e, packageId/digest in BUILD-REPORT |
| Single MoveCall, SplitCoins→call/transfer, gas input | SUPPORTED | e2e + unit |
| Multi-MoveCall / result chaining / NestedResult / MakeMoveVec / MergeCoins | PARTIAL | raw PTB works; no helpers, unit-only |
| Bare `tx.object(id)` offline build | PARTIAL | needs resolved ref; auto-resolution not wired into execute |
| Owned objects (seeded / by-id) | SUPPORTED | explicit `seedObjects` exact; address seeding can silently return empty at old pins (upstream retention, reproduced 2026-12-11) |
| Shared mutable / immutable / initialSharedVersion | SUPPORTED | lazy fetch + e2e clock |
| Wrapped / Receiving / party objects | MISSING | no helpers |
| Dynamic fields read/list/closure | MISSING | enumeration silently empty unseeded; no helper yet |
| Move unit/scenario (`sui move test`) integration | MISSING | use upstream tooling; ForkSUI is fork-e2e only |

## Coins / capabilities

| Test type | Status | Evidence / fence |
|---|---|---|
| SUI split/merge/transfer, deal, ephemeral | SUPPORTED | e2e |
| Arbitrary-coin funding (`dealCoin`) | PARTIAL | strategy planner + tests; executor not wired |
| `coinWithBalance` offline | PARTIAL | broken by construction offline; use explicit coins |
| SIP-58 address balance | PARTIAL | readable + gas top-up; not spendable/splittable |
| Coin metadata | PARTIAL | synthesized proxy; decimals may be omitted |
| TreasuryCap/AdminCap helpers | MISSING | impersonate holder + raw PTB |

## Events / aborts / clock / randomness / epoch

| Test type | Status | Evidence / fence |
|---|---|---|
| Events assertion | PARTIAL | type-substring match only |
| Abort assertion | SUPPORTED | code match; non-abort errors rejected (no false brick proof) |
| Clock warp forward | SUPPORTED | +3600s exact e2e; forward-only |
| Randomness 0x8 | IMPOSSIBLE-UPSTREAM | object absent on fork; treat any randomness-dependent exploit as RED/unproven |
| Epoch advance | IMPOSSIBLE-UPSTREAM | warp +25h leaves epoch unchanged (multi-angle); staking rewards/epoch-gated logic unprovable |
| Deny list / JWK | IMPOSSIBLE-UPSTREAM | system objects absent-fenced |

## Staking / oracle / flash loan

| Test type | Status | Evidence / fence |
|---|---|---|
| Liquid staking stake leg (Haedal) | SUPPORTED | 100 WAL → 99.671446914 haWAL on fork |
| Staking rewards / unstake-after-epoch | IMPOSSIBLE-UPSTREAM | epoch fence |
| Oracle-priced borrow (Navi) | PARTIAL | deposits executed; borrow fenced by stale oracle abort 1502; keeper-refresh helpers exist, no live refresh executed |
| Flash loan | PARTIAL | template + unit tests; zero real-lender fork runs |

## Auth / gas / sponsored

| Test type | Status | Evidence / fence |
|---|---|---|
| Multisig / zkLogin impersonation | SUPPORTED | empty-signature execute; RED in exploit phase |
| Real signing / auth-failure PoCs | IMPOSSIBLE-UPSTREAM | fork skips sigverify by design |
| Sponsored tx | PARTIAL | bytes sender/gas-owner parsed and tainted; no sponsor API |
| Gas selection / address-balance top-up | SUPPORTED | unit + e2e |
| Storage rebate attribution | PARTIAL | rebate to gas owner not attributed in reports |

## Linkage / Display / Kiosk / upgrade

| Test type | Status | Evidence / fence |
|---|---|---|
| Package linkage execution | PARTIAL | inherited from engine; no original/latest resolver, superseded-ID trap |
| Display / Kiosk / TransferPolicy / royalties | MISSING | no helpers |
| Package upgrade | PARTIAL | cap preflight + policy checks unit-tested; no live upgrade e2e, no CLI |
| Templates (attacker/fake-coin/flash-loan) | PARTIAL | compile/unit only; only counter publish-executed |

## Protocol integrations

| Integration | Status | Evidence / fence |
|---|---|---|
| Navi lending | PARTIAL | deposit proven; borrow oracle-fenced; liquidation scaffold only |
| Haedal haWAL stake | SUPPORTED | fork digest above |
| DeepBook / AMM-DEX swap+LP | MISSING | untested; no presets claimed |
| Bridges / wrapped assets / Seal | MISSING | untested + external-service fenced |

## Stamp integrity

| Check | Status | Evidence / fence |
|---|---|---|
| Impersonated execute in exploit → RED | SUPPORTED | adversarial stamp tests 31/31 |
| Tx-bytes sender/gas-owner laundering | SUPPORTED | parsed + tainted at execute |
| Stored-stamp tampering | SUPPORTED | report recomputes stamp from journal |
| Stale-pin YELLOW | PARTIAL | stamp logic supports it; CLI does not yet pass pin age |

Full audit detail: `GAP-AUDIT.md` in the repository root of the workspace
copy; per-area reports under `audit/` in the development tree.
