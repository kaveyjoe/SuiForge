# Fork fidelity — what "exact" means, and what it does not

SuiForge is an execution-and-state fork, not a network fork. "Exact" only
ever with its object: exact state, exact execution — not exact network,
time, randomness, or economics.

That sentence is the contract. This document expands it: the guarantees
(G1–G9), the explicit non-guarantees (N1–N12), how the
GREEN/YELLOW/RED mainnet-equivalence stamp is graded from the cheatcode
taint journal, and the precise conditions under which a fork pass may be
read as a mainnet pass. The same non-guarantees are printed in the footer
of every exported report. If anything in this document conflicts with a
shorter claim elsewhere (a README headline, a CLI banner, a template),
this document and the report footer win.

The lie SuiForge never tells:

> "If your PoC works here, it works on mainnet, for the same amounts,
> across epochs, with the same randomness and ordering."

## Guarantees

- **G1 — Real execution.** Transactions run in Mysten's Move VM
  (Simulacrum, inside the pinned `sui-fork` engine) at the pinned
  checkpoint's protocol version. This is not a reimplementation, not
  `devInspect`, and not simulation of a single transaction: writes
  persist and later transactions see them.
- **G2 — Byte-identical starting objects.** An object fetched by ID at
  the pin has the mainnet ID, version, digest, owner, and contents at
  that checkpoint, via checkpoint-pinned lazy fetch — never "latest".
  Note the boundary: this guarantee is about objects referenced by ID.
  Enumeration is seed-bounded (N8).
- **G3 — Persistent multi-transaction writes.** Local transactions
  persist across the run (and across stop/start on the same
  `.suiforge/data/`), and each is sealed in a local checkpoint, so
  exploit sequences spanning many transactions behave as sequential
  on-chain transactions would — under author-chosen ordering (N1).
- **G4 — Mainnet ownership/capability semantics given an asserted
  sender.** Impersonation skips signature verification only. Object
  ownership, capability checks, shared-object versioning, and Move input
  checks are all still enforced by the real VM.
- **G5 — Impersonate any address**, including multisig, zkLogin, and
  UpgradeCap holders — because no signature is checked at all. This is
  a capability, and simultaneously non-guarantee N7: consent is
  manufactured.
- **G6 — Faithful gas metering in units, and Clock control.** Gas is
  metered by the real VM; the Clock object (`0x6`) timestamp can be
  warped forward. SUI-denominated cost is a different matter (N5), and
  warp does not advance the epoch (N3).
- **G7 — Deterministic replay** given the same pinned checkpoint, the
  same seed manifest, and the same engine digest. All three are recorded
  in the run record; a rerun command is exact only together with them.
- **G8 — Package publish/upgrade with real compatibility checks and
  linkage.** Publishing onto the fork runs the real publish path against
  mainnet framework linkage (`0x1`/`0x2` and your mainnet dependencies).
  Upgrade is available as a library function (`upgradePackage`),
  live-proven on fork in Wave 7; there is no CLI upgrade command. Custom upgrade policies (timelock/multisig
  drivers) are not supported.
- **G9 — Attacker-package publish and cross-transaction interaction with
  real protocols.** A package you publish on the fork can call, and be
  called by, the real mainnet packages and shared objects at the pin,
  across as many transactions as the PoC needs. Demonstrated end-to-end
  by `examples/move-counter/` (publish, create, increment, abort,
  Clock warp, real-SUI deposit).

## Non-guarantees

Printed in every report. Read before you file.

- **N1 — No consensus/ordering.** No Mysticeti, no shared-object races,
  no congestion cancellation, no equivocation. Ordering is serial and
  author-chosen. Absence of a race on the fork proves nothing, and a
  PoC that depends on winning a race has not proven it can.
- **N2 — Committee of one; system state frozen at pin.** The fork
  committee has size 1 with local keys, but `0x5` is fetched real at
  the pin: staking pools, exchange rates, and total stake start as
  mainnet values, then freeze and diverge; no rewards accrue.
  Anything depending on the real committee or reward flow is unproven.
- **N3 — No epoch advance exposed** in the pinned engine (upstream
  Simulacrum supports it; `sui-fork` does not expose it). Warping the Clock past
  epoch end does **not** move `ctx.epoch()`, rotate validators or JWKs,
  activate the deny-list, change the reference gas price, or distribute
  rewards. Measured in Gate 0: +25 h warp, epoch unchanged. A bug whose
  trigger is an epoch boundary cannot be proven end-to-end on the fork
  today; say so in the report, never fake it.
- **N4 — Randomness (`0x8`) exists, deterministic, no DKG**
  (measured 2026-12-11 @354854510: `new_generator` +
  `generate_u64_in_range` execute; identical results across fresh
  forks at the same pin). A fork "win" proves the payout path, not
  exploitability under live randomness.
- **N5 — Gas near-exact at pin; congestion pricing absent.** Real VM
  metering at the pin's reference gas price; what mainnet congestion
  would charge is not a fork fact.
- **N6 — Owned-object locking / fast-path timing is not reproduced.**
  Latency- or lock-contention-dependent behaviour is out of scope.
- **N7 — Impersonation manufactures consent.** Signature auth only:
  multisig thresholds, zkLogin proofs, and sponsor signatures are
  bypassed; Move input/ownership/capability checks and Move-level
  Clock timelocks still enforce.
  Reports must list impersonated addresses; the taint journal records
  them, split by setup vs. exploit phase. If the log does not name them,
  the report is incomplete.
- **N8 — Enumeration and balances are seed-bounded.** The boot-time seed
  manifest bounds what enumeration/balance reads can see. An unseeded
  address enumerates **silently empty** — measured in Gate 0, an address
  holding many SUI coins on mainnet returned an empty object list with
  no error. Empty means "not seeded", not "holds nothing". Objects
  referenced by ID are still lazy-fetched byte-identically (G2), but
  enumeration is authoritative only for seeded addresses/objects.
  SuiForge's balance proxy (`suiforge/proxy`) converts this into a loud
  `UnseededAddressError` for addresses outside the caller-declared seed
  set; raw client reads do not. SDK balance assertions/reads, owned-
  object enumeration, missing-object reads and dynamic-field walks are
  instrumented: unseeded reads warn, journal as `unseeded-read` /
  `dynamic-field-limit`, and every run record + report carries a
  `STATE_COMPLETENESS` indicator (`seeded-enumerated` / `incomplete` /
  `unknown` — never unqualified "complete"). Balance assertions on
  unseeded addresses warn by default and throw in strict-seeds mode,
  so a false-zero cannot pass as a drain proof. See
  [troubleshooting.md](troubleshooting.md#empty-enumeration-or-zero-balance-for-an-address-that-holds-funds).
- **N9 — Post-fork versions, digests, and checkpoints are fork-local
  artifacts**, not mainnet identifiers. Never quote them as mainnet
  facts.
- **N10 — Retention window, no archive knob.** Upstream retention is
  roughly 2-5 epochs; no archive/custom endpoint config exists today,
  so aged pins become unforkable and unactionable. Pin recently,
  re-pin before filing. Engine protocol-version ceiling (1.85.3)
  applies to newer pins.
- **N11 — External systems are not forked:** bridges, the Walrus
  epoch/committee, oracle keepers, Seal key servers, anything
  off-chain. Oracle prices in particular go stale at the pin — see
  [troubleshooting.md](troubleshooting.md#move-abort-1502--invalid_price-stale-oracle).
- **N12 — The fork keeps mainnet chain identity** — a replay footgun.
  Sui transaction data carries no chain-id, so a transaction built for
  the fork is replay-shaped for mainnet. This is why SuiForge refuses
  non-loopback endpoints and never loads real keys; see
  [security.md](security.md).

## The mainnet-equivalence stamp

Every `suiforge test` / `suiforge run` prints a stamp, stores it in the
run record JSON (`record.stamp`), and puts it at the top of the exported
report. The stamp is computed from the cheatcode taint journal alone
(`src/stamp/`): it answers "what does this passing fork PoC prove about
mainnet?", not "did the test pass?".

Phase tagging is the author's claim: `fork.phase('setup')` for arranging
state, `fork.phase('exploit')` for the attack itself. The stamp grades
that claim against the journalled transition timeline: transitions are
recorded immutably with `phaseFrom`/`phaseTo`, entries carry the
`phaseSeq` of the transition that established their bound phase, and
`logTaint`/`logJournal` refuse phase relabels and forged transitions.
With a journal supplied, an exploit step counts only when a transition
to `exploit` is proven before it (labels alone never make GREEN), and a
setup-labelled cheatcode contradicting the timeline stamps RED. The
stamp still cannot verify that you tagged honestly in the first place
— flipping to `setup` for a cheatcode and back is journalled and
disclosed (flip-flop count in stamp, record and report), and an
interleaved cheatcode stamps RED, but a cheatcode genuinely confined
to a setup window grades YELLOW by design.

### Grading rules

| Stamp | Condition | Reading |
|---|---|---|
| 🟢 **GREEN** | Mainnet fork; exploit phase is plain `execute` only — permissionless, own funded account, no cheatcodes — and the pin is recorded and fresh (≤ 24 h old by default). | Evidence at the pinned checkpoint, subject to the non-guarantees below — not a mainnet guarantee. |
| 🟡 **YELLOW** | Cheatcodes confined to setup (`impersonate` / `deal` / `warp` / `advance`, and likewise `epoch` / `randomness` / `validator-read` in setup), and/or a stale pin (> 24 h), and/or no exploit steps recorded yet, and/or a validator/system-state read inside the exploit (`validator-read`, 0x5 SuiSystemState — canonical protocols pass 0x5 permissionlessly, but the fork validator set is fictional so staking rates/rewards/amounts may differ; re-pin + rerun), and/or a non-mainnet fork network (testnet/devnet prove nothing about mainnet). | Real path, but starting state, amounts, or timing may differ from mainnet today. Re-pin and rerun; explain how setup state is obtainable permissionlessly. |
| 🟢 **GREEN** | Exploit phase is plain `execute` only — permissionless, own funded account, no cheatcodes — and the pin is recorded and fresh (≤ 24 h old by default). | Evidence at the pinned checkpoint, subject to the non-guarantees below — not a mainnet guarantee. |
| 🟡 **YELLOW** | Cheatcodes confined to setup (`impersonate` / `deal` / `warp` / `advance`, and likewise `epoch` / `randomness` / `validator-read` in setup), and/or a stale pin (> 24 h), and/or no exploit steps recorded yet, and/or a validator/system-state read inside the exploit (`validator-read`, 0x5 SuiSystemState — canonical protocols pass 0x5 permissionlessly, but the fork validator set is fictional so staking rates/rewards/amounts may differ; re-pin + rerun), and/or a **custom RPC client** was used (`opts.client` / `fork.client` assignment; journal kind `custom-client`, record field `customClientUsed`) or **raw client access** was taken (`fork.rawClient()`; journal kind `raw-client` — the client is otherwise private, `fork.client` read is `undefined`) — its evidence is client-asserted / outside `Actor.execute` journal-taint, not clean engine evidence, so the stamp is capped at YELLOW and the report discloses it; rerun with the stock client and instrumented reads for GREEN. | Real path, but starting state, amounts, or timing may differ from mainnet today. Re-pin and rerun; explain how setup state is obtainable permissionlessly. |
| 🔴 **RED** | A privileged step inside the exploit phase itself: impersonation, deal, warp, advance, epoch, or randomness. | Payout path only. Not proven permissionless. |

Details that matter:

- **Network-aware.** The stamp summary names the fork network
  (`mainnet fork — …`, `testnet fork — …`). Only mainnet can stamp
  GREEN; testnet/devnet cap at YELLOW, and an unknown/invalid recorded
  network fails closed to YELLOW. Omitting `opts.network` is the legacy
  call with the historical summary — the CLI and report always pass it.
- **Fail-closed.** An entry whose phase is not explicitly `setup` is
  treated as exploit-phase. An unrecognised exploit-phase kind is RED —
  GREEN means exploit `execute` only. A malformed journal entry is RED.
  An unrecognised *setup* kind is YELLOW, never silently GREEN.
- **Housekeeping is neutral.** `snapshot` / `revert` never downgrade the
  stamp and never count as exploit steps; they rewind only the fork.
- **Impersonated execution is taint.** `execute()` from an impersonated
  actor (`fork.as(addr)`) is recorded; an ephemeral actor spending funds
  dealt to a fresh address is the permissionless sequence and its
  `execute` is not tainted (the `deal` that funded it is, in whatever
  phase you dealt).
- **Detail markers count.** A journal detail carrying `randomness:` or
  `validator-read:` taints its phase even if the entry kind is
  `execute` (`randomness:` in exploit is RED; `validator-read:` in
  exploit is YELLOW, per the 0x5 rule above).
- **Journal-aware counting.** Exploit-phase executions in the
  structured journal (`opts.journal`) count as exploit steps with
  digests — ephemeral executes are journal-only and correctly absent
  from taint. The legacy taint-only `computeStamp(taint)` call cannot
  see them; its no-steps reason now says so and names `opts.journal`
  instead of claiming nothing was proven. Pass the journal.
- **Stale pin.** Pin age is measured from the checkpoint's own age when
  known, else from when it was pinned; the default budget is 24 h. An
  unparseable pin time is YELLOW, not ignored.
- **Reasons are printed.** Every downgrade lists its triggers (deduped,
  with counts), in CLI output, the run record, and the report header.
- **Transitive dependence (Wave 10).** Post-execution evidence —
  system objects in effects/object changes, system-package events —
  grades like the direct touch. Called-package linkage reaching
  `0x3`/`0xb` caps YELLOW (`dependency-unknown`: capability proven,
  path unproven). Linkage that cannot be established for an opaque
  package call is disclosed on the stamp (`disclosures`) without
  capping GREEN on opacity alone; traceless reads such as
  `ctx.epoch()` inside a package remain undetectable
  (docs/limitations.md §6).

### When does fork-pass mean mainnet-pass?

Only in the GREEN case, and even then with qualifiers the taint journal
alone cannot remove:

- GREEN says the exploit phase needed nobody's permission and no
  cheatcodes, at a fresh pin. It does **not** exclude dependence on
  author-chosen ordering (N1), frozen randomness if the protocol reads
  `0x8` without that being journalled (N4), epoch-boundary behaviour
  (N3), or indicative SUI costs (N5). If your exploit's success depends
  on any of those, GREEN overstates it — say so in the report's
  does-not-prove section.
- YELLOW is the normal stamp for a good PoC that needed arranging
  (funding an attacker from a whale, impersonating a position holder to
  set up, refreshing a stale oracle in setup). It is fileable when the
  report explains how each setup step maps to something an attacker can
  actually obtain, and after a re-pin + rerun at a fresh checkpoint.
- RED proves the payout path exists if the privileged step were
  available. That is useful evidence — it localises the bug — but it is
  not a permissionless exploit proof. Move the privileged step to setup
  if it is genuinely setup, replace it with a permissionless equivalent,
  or file it honestly as path-only.

A finding counts when the exploit phase needs nobody's permission.
Freezing or bricking counts as impact; it does not need to extract
funds. But the stamp grades *permission*, not impact — a RED freeze and
a GREEN drain are graded on who had to consent, not on how much moved.

## Worked boundaries

- **Liquid staking / validator rewards:** N2 + N3. Stake/unstake
  mechanics against real objects are fork-provable (Haedal proof
  below); reward accrual across an epoch is not, today. Passing `0x5`
  to stake/unstake stamps YELLOW, not RED — it is a canonical
  permissionless argument; the amounts are pin-exact but
  rate/reward behaviour past the pin is unproven.
- **Oracle-dependent protocols (e.g. lending):** prices are frozen at
  the pin and go stale against validity windows (N11). Refreshing them
  in setup is YELLOW; needing a price move inside the exploit is RED
  territory unless the move is permissionlessly obtainable.
- **Randomness consumers:** payout path provable, exploitability not
  (N4). Expect RED if randomness is read/set in the exploit phase.
- **Race / MEV-shaped bugs:** absence on the fork proves nothing (N1).
  A fork PoC can show the state transition is possible; ordering
  feasibility needs a separate argument.
- **Timelock / multisig-gated paths:** impersonating the gate is RED
  (N7). Warping past a timelock in setup is YELLOW and needs a
  reachability argument (the wait is real time on mainnet).

## Coverage matrix

Status means: **SUPPORTED** — executed evidence exists; **PARTIAL** —
mechanism exists, surface/evidence incomplete, fence named; **MISSING** —
no SuiForge surface yet (may work via raw SDK/PTB);
**IMPOSSIBLE-UPSTREAM** — the pinned `sui-fork` engine cannot do it,
never claimed as support.

## Move / PTB / objects

| Test type | Status | Evidence / fence |
|---|---|---|
| Multi-tx state persistence | SUPPORTED | e2e transfer + snapshot/revert @354795672 |
| Publish package on fork + call it | SUPPORTED | move-counter e2e (counter = 42) |
| Single MoveCall, SplitCoins→call/transfer, gas input | SUPPORTED | e2e + unit |
| Multi-MoveCall / result chaining / NestedResult / MakeMoveVec / MergeCoins | PARTIAL | raw PTB works; no helpers, unit-only |
| Bare `tx.object(id)` in execute | PARTIAL | auto-resolves against fork state in `actor.execute`; e2e bare `tx.object(0x6)` executed @354795672 (mutability derived from MoveCall params); owned/Receiving unit-proven |
| Owned objects (seeded / by-id) | SUPPORTED | explicit `seedObjects` exact; address seeding can silently return empty at old pins (upstream retention, reproduced 2026-12-11) |
| Shared mutable / immutable / initialSharedVersion | SUPPORTED | lazy fetch + e2e clock |
| Wrapped / Receiving / party objects | MISSING | no helpers |
| Dynamic fields read/list/closure | PARTIAL | helpers shipped; singular read e2e-proven (0x5 u64=2 field @354795672); enumeration is local-writes-only (0x5/DenyList mainnet children enumerate empty even seeded; probe @354826136), by-name read is the mainnet path |
| Move unit/scenario (`sui move test`) integration | MISSING | use upstream tooling; SuiForge is fork-e2e only |

## Coins / capabilities

| Test type | Status | Evidence / fence |
|---|---|---|
| SUI split/merge/transfer, deal, ephemeral | SUPPORTED | e2e |
| Arbitrary-coin funding (`dealCoin`) | PARTIAL | executor wired (whale-transfer + TreasuryCap mint unit-proven; SUI delegation e2e @354795672); arbitrary-coin real-fork e2e pending |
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
| Randomness 0x8 | PARTIAL | object exists and executes, deterministic across fresh forks @354854510 (measured 2026-12-11); no DKG, values frozen/predictable; exploit-phase use stamps RED |
| Epoch advance | PARTIAL | not exposed by pinned sui-fork (Simulacrum supports it upstream); warp +25h leaves epoch unchanged; epoch-gated logic unprovable today |
| Deny list / JWK | PARTIAL | system objects pin-frozen snapshots (0x7 read path empty-map measured); rotation/activation unprovable |

## Staking / oracle / flash loan

| Test type | Status | Evidence / fence |
|---|---|---|
| Liquid staking stake/unstake (Haedal) | SUPPORTED | stake/instant+delayed unstake exact @354859925, rate 1 haSUI = 1.085013340 SUI, claim abort 6 epoch fence (tests/acceptance/haedal); earlier 100 WAL → 99.671446914 haWAL |
| Staking rewards / unstake-after-epoch | PARTIAL | epoch fence (unexposed upstream capability); rates start real at pin, then freeze; delayed-unstake ticket claim unproven |
| Oracle-priced borrow | PARTIAL | Navi borrow/repay executed with mainnet oracle prologue @354861165 (abort 1502 without it); Suilend borrow oracle-clean via permissionless Pyth refresh @354861236; Scallop borrow abort 1025 stale xOracle @354859942 (no refresh attempted) |
| Flash loan | PARTIAL | template + unit tests; zero real-lender fork runs |

## Auth / gas / sponsored

| Test type | Status | Evidence / fence |
|---|---|---|
| Multisig / zkLogin impersonation | SUPPORTED | empty-signature execute; RED in exploit phase |
| Real signing / auth-failure PoCs | PARTIAL | impersonation skips sigverify; normally signed txs verify normally, auth-failure PoCs possible for non-impersonated senders |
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
| Navi lending | PARTIAL | deposit @354854233; deposit/withdraw/borrow/repay exact @354861165 (tests/acceptance/navi-withdraw), live-mainnet dry-run deposit exact match, frozen-oracle abort 1502 without prologue; liquidation/health-boundary unproven |
| Haedal liquid staking | SUPPORTED | stake/instant+delayed unstake @354859925 (tests/acceptance/haedal), rate 1.085013340, claim abort 6 epoch fence |
| Cetus CLMM swap + LP | PARTIAL | flash_swap x2 @354854510 + swap/swap-back GraphQL-verified (docs/protocol-fidelity.md); position NFT lifecycle open/add/remove/collect/close @354861484 (tests/acceptance/cetus-lp); tick-crossing/fee-accrual-at-size unproven |
| Cetus aggregator route | PARTIAL | current SDK partner route PASS x2 exact @354860000 (tests/acceptance/aggregator); stale package abort 10 `checked_package_version`, engine alive; historical silent exit-13 not reproduced; multi-hop/multi-DEX unproven |
| DeepBook order book | PARTIAL | BM + limit order place/cancel/withdraw @354854979; crossing partial fill exact @354860595 (tests/acceptance/deepbook-fill), taker fee 144 quote units; market/swap/DEEP-fee/self-match unproven |
| Scallop lending | PARTIAL | deposit/withdraw sSUI exact @354859942 (tests/acceptance/scallop); borrow abort 1025 stale oracle; borrow-success/liquidation unproven |
| Suilend lending | PARTIAL | obligation deposit/borrow 1 USDC/repay/withdraw oracle-clean via Pyth refresh @354861236 (tests/acceptance/suilend); liquidation/interest-accrual unproven |
| Aftermath weighted AMM | PARTIAL | 20/80 weighted swap both ways exact @354860400 (tests/acceptance/aftermath); LP/multi-asset/stable pools unproven |
| Bridges / wrapped assets / Seal | MISSING | untested + external-service fenced |

## Stamp integrity

| Check | Status | Evidence / fence |
|---|---|---|
| Impersonated execute in exploit → RED | SUPPORTED | adversarial stamp tests 31/31 |
| Tx-bytes sender/gas-owner laundering | SUPPORTED | parsed + tainted at execute |
| Stored-stamp tampering | SUPPORTED | report recomputes stamp from journal |
| Stale-pin YELLOW | SUPPORTED | pin age wired at both CLI stamp and report-regeneration sites; unknown age fails closed YELLOW |
| Post-write record tampering (edit/delete/reorder journal or taint; edit pin/seed-manifest/tests) | SUPPORTED | schema-v2 sha256 hash-chain + whole-record digest; read refuses, regeneration forces RED + integrity watermark |
| Pre-v2 record without a chain | SUPPORTED (fenced) | readable, stamp graded as before, marked unverified-legacy in every report; chain-stripped record still claiming suiforge >= 0.1.2 fails closed RED (SFR-10) |
| Wholly forged self-consistent record | NOT PREVENTED | no signing key — chain detects post-write edits only against a digest trusted out-of-band; see [security.md](security.md) Rail 5 |

## See also

- [security.md](security.md) — why loopback-only, replay hazard,
  impersonation consent.
- [troubleshooting.md](troubleshooting.md) — seeding, stale oracle,
  balance APIs, epoch, and other measured failure modes.
- [troubleshooting.md](troubleshooting.md#faq) — devstack vs. SuiForge,
  simulation vs. fork, epoch, deal, publish.
- [architecture.md](architecture.md) — how the pieces fit together.
