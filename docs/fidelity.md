# Fork fidelity — what "exact" means, and what it does not

ForkSUI is an execution-and-state fork, not a network fork. "Exact" only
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

The lie ForkSUI never tells:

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
  `.forksui/data/`), and each is sealed in a local checkpoint, so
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
  Upgrade is available as a library function (`upgradePackage`); in
  0.1.0 it is unit-tested but has no live end-to-end run yet, and there
  is no CLI upgrade command. Custom upgrade policies (timelock/multisig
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
- **N2 — Validator set is fictional from block zero** (one local test
  validator). Validator reads, staking rewards, exchange rates, and
  total stake are fork artifacts. This hits liquid-staking protocols
  immediately: anything reading `0x5` (the system state) for committee
  or reward data is reading fiction.
- **N3 — No epoch advance** in the stock engine. Warping the Clock past
  epoch end does **not** move `ctx.epoch()`, rotate validators or JWKs,
  activate the deny-list, change the reference gas price, or distribute
  rewards. Measured in Gate 0: +25 h warp, epoch unchanged. A bug whose
  trigger is an epoch boundary cannot be proven end-to-end on the fork
  today; say so in the report, never fake it.
- **N4 — Randomness (`0x8`) has no DKG** on the fork: frozen,
  predictable, or operator-set. A fork "win" against a randomness
  consumer proves the payout path, not exploitability.
- **N5 — SUI-denominated costs are indicative only.** Reference gas
  price and the storage fund are committee economics (see N2/N3). Gas
  *units* are faithful (G6); what they cost in SUI on mainnet is not a
  fork fact.
- **N6 — Owned-object locking / fast-path timing is not reproduced.**
  Latency- or lock-contention-dependent behaviour is out of scope.
- **N7 — Impersonation manufactures consent.** Multisig thresholds,
  zkLogin proofs, sponsors, and timelocks are bypassed by construction.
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
  ForkSUI's balance proxy (`forksui/proxy`) converts this into a loud
  `UnseededAddressError` for addresses outside the caller-declared seed
  set; raw client reads do not. See
  [troubleshooting.md](troubleshooting.md#empty-enumeration-or-zero-balance-for-an-address-that-holds-funds).
- **N9 — Post-fork versions, digests, and checkpoints are fork-local
  artifacts**, not mainnet identifiers. Never quote them as mainnet
  facts.
- **N10 — Reproducibility depends on upstream checkpoint retention** and
  engine/protocol-version match. An aged pin may stop being fetchable
  without an archive provider. Pin recently, and re-pin before filing.
- **N11 — External systems are not forked:** bridges, the Walrus
  epoch/committee, oracle keepers, Seal key servers, anything
  off-chain. Oracle prices in particular go stale at the pin — see
  [troubleshooting.md](troubleshooting.md#move-abort-1502--invalid_price-stale-oracle).
- **N12 — The fork keeps mainnet chain identity** — a replay footgun.
  Sui transaction data carries no chain-id, so a transaction built for
  the fork is replay-shaped for mainnet. This is why ForkSUI refuses
  non-loopback endpoints and never loads real keys; see
  [security.md](security.md).

## The mainnet-equivalence stamp

Every `forksui test` / `forksui run` prints a stamp, stores it in the
run record JSON (`record.stamp`), and puts it at the top of the exported
report. The stamp is computed from the cheatcode taint journal alone
(`src/stamp/`): it answers "what does this passing fork PoC prove about
mainnet?", not "did the test pass?".

Phase tagging is the author's claim: `fork.phase('setup')` for arranging
state, `fork.phase('exploit')` for the attack itself. The stamp grades
that claim; it cannot verify that you tagged honestly. Tagging
privileged steps as setup when they are part of the attack produces a
better stamp and a worse report — reviewers will read the journal.

### Grading rules

| Stamp | Condition | Reading |
|---|---|---|
| 🟢 **GREEN** | Exploit phase is plain `execute` only — permissionless, own funded account, no cheatcodes — and the pin is fresh (≤ 24 h old by default). | Fork pass = mainnet pass **at the pinned checkpoint**, subject to the non-guarantees below. |
| 🟡 **YELLOW** | Cheatcodes confined to setup (`impersonate` / `deal` / `warp` / `advance`, and likewise `epoch` / `randomness` / `validator-read` in setup), and/or a stale pin (> 24 h), and/or no exploit steps recorded yet. | Real path, but starting state, amounts, or timing may differ from mainnet today. Re-pin and rerun; explain how setup state is obtainable permissionlessly. |
| 🔴 **RED** | A privileged step inside the exploit phase itself: impersonation, deal, warp, advance, epoch, randomness, or validator reads. | Payout path only. Not proven permissionless. |

Details that matter:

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
  `execute`.
- **Stale pin.** Pin age is measured from the checkpoint's own age when
  known, else from when it was pinned; the default budget is 24 h. An
  unparseable pin time is YELLOW, not ignored.
- **Reasons are printed.** Every downgrade lists its triggers (deduped,
  with counts), in CLI output, the run record, and the report header.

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
  mechanics against real objects are fork-provable; reward accrual
  across an epoch is not, today.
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

## See also

- [security.md](security.md) — why loopback-only, replay hazard,
  impersonation consent.
- [troubleshooting.md](troubleshooting.md) — seeding, stale oracle,
  balance APIs, epoch, and other measured failure modes.
- [faq.md](faq.md) — devstack vs. ForkSUI, simulation vs. fork, epoch,
  deal, publish.
- [architecture.md](architecture.md) — how the pieces fit together.
- [fidelity-audit.md](fidelity-audit.md) — a dated wording audit against
  this contract (historical snapshot; see its header note).
