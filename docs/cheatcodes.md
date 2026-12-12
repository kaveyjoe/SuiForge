# SuiForge cheatcodes

SuiForge borrows Foundry's workflow shape; it is not a proven Foundry
equivalent, and the mechanism differs. Ethereum
cheatcodes work because Anvil owns the EVM and can rewrite storage, balances,
and `block.timestamp` at will. SuiForge wraps Mysten's `sui-fork` engine
running real Move execution against real mainnet state at a pinned
checkpoint — so every cheatcode here is either a real transaction the fork
accepts, a Clock/checkpoint operation the engine exposes, or an honest
refusal. There is no storage rewriting and no conjured balance.

> Exact state, exact execution — not exact network, time, randomness, or
> economics.

Signatures are in [sdk-reference.md](sdk-reference.md); configuration and
seeding in [configuration.md](configuration.md); CLI in
[cli-reference.md](cli-reference.md).

## Foundry mapping

| Foundry / Anvil | SuiForge | Honest difference |
| --- | --- | --- |
| `anvil --fork-url … --fork-block-number N` | `suiforge init --checkpoint N`, seed in `suiforge.toml`, `suiforge start` — or `createFork({checkpoint, seedAddresses, seedObjects})` | The pin is a checkpoint **plus a seed manifest**. Enumeration/balance reads are bounded by what was seeded at boot; an unseeded address reads silently empty (see [Seeding](#seeding-is-not-a-cheatcode)). RPC is loopback-only, enforced. |
| `vm.prank(addr)` / `vm.startPrank(addr)` | `const actor = fork.as(addr)` | Explicit actor object, no ambient prank state (ambient state is async-unsafe). Empty-signature execution: signature verification is skipped, Move input checks / ownership / capability semantics are **not**. Any address can be impersonated — multisig, zkLogin, UpgradeCap holders — which is exactly why it is taint-logged: consent was manufactured. |
| `vm.deal(addr, amount)` | `await fork.deal(addr, amountMist)` / `await fork.ephemeral(amountMist?)` | **Not magic minting.** SUI is really transferred out of a seeded whale's coin objects by impersonation. No whale seeded ⇒ clear error, never a fake balance. Address-balance SUI cannot be split, so a whale can read rich and still be unable to deal. For arbitrary coins use `fork.dealCoin` (whale-transfer or verified TreasuryCap mint; see [Deal](#deal-is-a-transfer-not-a-mint--forkdeal--forkephemeral)). |
| `vm.warp(timestamp)` | `await fork.warp(seconds)` / `suiforge warp <seconds>` | Relative, not absolute. Moves the Clock object (`0x6`) only: epoch, validators, rewards, reference gas price, and deny-list do **not** move. Warping past epoch end does not advance the epoch. Oracle prices get staler, not fresher. |
| `vm.roll(blockNumber)` | `await fork.advanceCheckpoint()` / `suiforge advance` | Seals one new local checkpoint without moving the Clock. No jumping to an arbitrary number; post-fork checkpoint numbers are fork-local artifacts. There is no epoch-advance cheatcode at all. |
| `vm.snapshot()` / `vm.revert(id)` | `const id = await fork.snapshot(); await fork.revert(id)` | Owned-engine mode only (`createFork` without `rpcUrl`): stop engine → copy data dir → restart. In attach mode it throws rather than guessing. Slower than Anvil's in-memory snapshot; the snapshot is kept after revert, so reverting again works. |
| `vm.expectRevert()` | `await expectAbort(actor.execute(tx), code?)` / `t.expectAbort(...)` | Distinguishes Move aborts (`TransactionAbortError`, result attached) from RPC/validation errors. Optional abort-code or description-substring match. Takes a promise (the `t.` form also takes a thunk). |
| `vm.expectEmit()` | `expectEvent(result, typeIncludes)` / `t.expectEvent(...)` | Matches an event-type substring in the executed result. If the fork response carries no events at all, it throws saying so (with `eventsDigest` when present) instead of claiming nothing fired. |
| `assertEq(addr.balance, x)` | `await expectBalance(fork, addr, coinType, expected)` / `t.expectBalance(...)`, `fork.balance(...)` | Reads through the balance surface that works on the fork (stock `getBalance`/`getCoins` throw against `sui-fork`). Still seed-bounded: unseeded reads empty — but no longer silently: balance assertions on unseeded (or seed-status-unknown) addresses warn, are journalled as `unseeded-read`, and land in `fork.stateCompleteness` / the run record's `STATE_COMPLETENESS` indicator; strict mode (`strictSeeds: true`, `SUIFORGE_STRICT_SEEDS=1`, or per-call `{ strict: true }`) throws instead of passing a false-zero. `{ allowUnseeded: true }` acknowledges a genuinely seed-bounded assertion (still tracked). For a read that throws instead of returning a false zero, use `BalanceProxy` from `suiforge/proxy`. |
| `forge test` | `suiforge test [dir]` | Discovers `*.fork.js` / `*.fork.mjs` / `*.fork.ts`, runs sequentially against one fork, per-test snapshot isolation when the fork is SDK-owned. Phase tagging (setup vs exploit) is the author's explicit claim — the runner never guesses it. |
| `forge script` | `suiforge run <file>` | Default-export `async (fork) => {}`. Writes the same run record + stamped report as `test`. |
| Deploy in a test (`new Attacker()`) | `publishPackage(fork, actor, dir)` / `suiforge publish <dir> --as <addr>`; `upgradePackage(...)` for upgrades | Real Move compilation (Sui CLI as compiler only, never `sui client publish`) + publish PTB on the fork. Package ID is fork-local; linkage is against real mainnet framework/dependencies at the pin. Records go to `.suiforge/Pub.fork.toml`, never `Published.toml`. |
| `vm.etch(addr, code)` | — | **No equivalent.** You cannot replace a mainnet package's bytecode. Publish your own package and call the real one; impersonate an UpgradeCap holder and upgrade on the fork if you need changed protocol code (taint-logged, and it proves the upgrade path, not permissionless exploitability). |
| `vm.mockCall` / `vm.mockFunction` | — | **No equivalent.** Calls execute real Move against real objects. If a dependency's behaviour is the thing you need to change, that is a different (privileged) experiment — record it as such. |
| `vm.store` / `vm.load` (storage slots) | — | **No equivalent.** Sui state is objects, not slots, and SuiForge does not rewrite object contents. Arrange state with real transactions (impersonated setup if needed, taint-logged). |
| `vm.ffi`, `vm.env*`, `vm.readFile` | Plain Node.js | Tests are ordinary Node modules; use `node:fs`, `process.env`, etc. directly. Nothing is sandboxed — and nothing you do outside the SDK is journal-logged unless you record it (see [Recording steps SuiForge cannot see](#recording-steps-suiforge-cannot-see)). |
| `vm.recordLogs` / traces | `fork.journal`, run record + report | Every SDK action is journal-logged (kind, detail, digest, net gas when reported). There is no step-level Move trace or `forge -vvvv` equivalent. |
| `deal(token, addr, amount)` (ERC-20) | `fork.dealCoin(addr, coinType, amount, opts?)` | Whale-transfer of real `Coin<T>` first, TreasuryCap mint (new supply) as fallback, explicit `DealError` otherwise — never a faked balance. One `deal` taint entry under the current phase (setup YELLOW, exploit RED). SUI delegates to `fork.deal()` and can never mint. |

## The cheatcodes, one by one

### Impersonation — `fork.as(address)`

Returns an `Actor` whose `execute()` submits transactions with empty
signatures. The fork skips signature verification; everything else is real:
object ownership, capability checks, shared-object versioning, gas metering.
That is what makes impersonation useful for setup (arrange a victim position,
move a cap, refresh an oracle as the feeder) and dangerous as proof
(consent was manufactured — multisig and zkLogin holders included).

Taint: `impersonate` entry under the current phase, deduplicated per
(phase, address). Every transaction the impersonated actor executes also
adds an `execute` taint entry under the phase current at execution time.
An ephemeral actor's executions add no taint entry.

Gas: the actor needs enumerable SUI coin objects to pay gas. Seed the
address (or its coins) at boot, or fund it with `deal()` first. Address
balance tops up gas payment, but at least one coin object is required.

### Deal is a transfer, not a mint — `fork.deal` / `fork.ephemeral`

`deal(address, amountMist, {from?})` impersonates the source (default: the
configured whale) and split+transfers real SUI out of its coin objects,
returning the digest. `ephemeral(amountMist = 0.01 SUI)` creates a fresh
random address and deals to it — the standard "attacker with own funds"
actor. Both throw clearly when there is no source/whale; neither invents a
balance.

Consequences to plan around:

- The whale must be **seeded** (`seed_addresses`) so its coin objects
  enumerate, and must hold coin objects totalling **more** than the amount
  dealt (gas headroom). SUI held as address balance is visible in balance
  reads but cannot be split — the error names coin-object total vs amount.
- Dealing moves real fork state: the whale's balance drops. Amounts you can
  deal are bounded by what the whale actually held at the pin, which is the
  point — an attacker balance in the PoC is one that existed on mainnet.
- Taint: one `deal` entry per deal, under the current phase. Setup-phase
  deal is the normal pattern (YELLOW); deal inside the exploit phase means
  the attacker balance was manufactured mid-exploit (RED).

`dealCoin(address, coinType, amount, opts?)` is the arbitrary-coin form:
whale-transfer of real `Coin<T>` objects first, TreasuryCap mint as
fallback (cap type/owner verified; minted supply diverges from mainnet),
explicit `DealError` when neither works. Same taint rule — one `deal`
entry under the current phase, so exploit-phase dealCoin stamps RED.

### Warp and advance — Clock and checkpoints

`warp(seconds)` advances the Clock timestamp (fractions allowed, rounded to
ms). It does **not** advance the epoch, rotate validators, distribute
rewards, update the reference gas price, or refresh oracle prices — a
protocol reading `Clock` sees the new time; a protocol reading epoch,
validator set, or a price feed sees pin-time (or fictional-validator) state.
Warping is therefore the right tool for timelocks, vesting, and expiry, and
the wrong tool for epoch-based logic or stale oracles (re-pin fresh or
replicate the keeper update in setup; `suiforge/oracle` plans this).

`advanceCheckpoint()` seals a new local checkpoint without moving the Clock
— for logic that keys off checkpoint sequence rather than time. Each
executed transaction also seals locally; explicit advance is for when you
need a checkpoint boundary with no transaction of your own.

Taint: `warp` / `advance` entries under the current phase. CLI
`suiforge warp` / `suiforge advance` act on the running fork outside any
test's phase tagging — inside a test, use the SDK methods so the step is
recorded.

### Snapshot / revert

Owned-engine mode only. `snapshot()` stops the engine, copies the data dir
to `<dataDir>.snapshots/<id>`, restarts, and returns the id; `revert(id)`
replaces the data dir with the copy and restarts (snapshot kept). This is
what `suiforge test` uses for per-test isolation when it booted the fork
itself; attached forks cannot snapshot, so attached test runs share state —
loudly warned per test and disclosed in the record/report, never silently
(isolation is still requested unless `--no-isolation` is passed).

Taint: `snapshot` / `revert` entries — housekeeping in either
phase, and they do not count as exploit steps. The journal and taint arrays
themselves are **not** reverted: they are the record of everything that
happened, including across reverts. A cheatcode used before a revert still
counts toward the stamp even though its state effects were rolled back —
if you explore with impersonation and then revert to run the clean exploit,
do the exploration in a separate run, or the journal will (correctly) say
the run used it.

### Publish / upgrade on the fork

`publishPackage` / `upgradePackage` (and `suiforge publish`) compile real
Move and execute real publish/upgrade PTBs as the given actor. If the actor
is impersonated (the CLI always impersonates `--as`), the impersonation and
the impersonated execute are taint-logged under the current phase — publish
in setup. The published package exists only on the fork; calling it against
real mainnet objects is the normal attacker-package pattern, and those calls
from an ephemeral actor in the exploit phase are permissionless steps.

### Assertions are not cheatcodes

`expectAbort`, `expectEvent`, `expectBalance`, and the impact assertions
(`expectDrain`, `expectFrozen`, `expectBricked`, `measureDelta`,
`expectDrainBy`) only observe. They add no taint. What they read is still
seed-bounded and pin-time — an assertion over unseeded state proves nothing,
which is why `expectBalance`'s failure message says so.

### Seeding is not a cheatcode

Seeding decides what of mainnet state is loaded for enumeration at boot; it
does not change state. But it bounds what reads can see: an unseeded address
enumerates silently empty, balances read empty, and gas-coin selection finds
nothing. Referencing an object by ID lazy-fetches it exactly without
seeding. Empty means "not seeded", never "holds nothing" — see
[configuration.md](configuration.md#seeding--the-correctness-surface).
Seeding more never taints a run; seeding too little silently falsifies one.

## Phases: setup vs exploit

Every run has two phases. `setup` arranges the starting state (fund the
attacker, publish the attacker package, warp to the interesting time,
impersonate a position holder). `exploit` is the sequence claimed to be
permissionless against mainnet state. `fork.currentPhase` starts at `'setup'`;
`fork.phase('exploit')` switches it. The runner never switches for you —
the split is your explicit claim, and the stamp holds you to it.

```js
export default async (fork, t) => {
  fork.phase('setup');
  const attacker = await fork.ephemeral(1_000_000_000n); // deal: setup taint
  await fork.warp(3600);                                  // warp: setup taint

  fork.phase('exploit');
  const result = await attacker.execute(exploitTx);       // permissionless
  await expectBalance(fork, attacker.address, '0x2::sui::SUI', 2_000_000_000n);
};
```

Rules of thumb:

- Switch to `exploit` at the first step you claim anyone could do, and do
  not switch back. Switching back does not help anyway: a setup-labelled
  cheatcode interleaved between exploit steps stamps RED (phase-flip
  guard).
- Every actual transition is journalled immutably (`kind: 'phase'`,
  `phaseFrom`/`phaseTo`); a redundant `fork.phase()` call journals
  nothing. Entries carry `phaseSeq` (the transition that established
  their bound phase). `logTaint`/`logJournal` cannot relabel an entry
  into another phase or forge a transition — both throw. When a
  journal is supplied, GREEN requires a journalled transition to
  `exploit` proven before the first exploit step: phase labels alone
  never prove a step, and a setup-labelled cheatcode contradicting
  the transition timeline (no bound-phase `phaseSeq` proof) stamps
  RED. Transition/flip-flop counts, setup-dependent evidence
  (setup cheatcodes + setup executions, separated from exploit
  evidence) and every privileged action individually are disclosed
  in the stamp (`counts`/`phaseProvenance`), the run record
  (`phaseProvenance`) and the report summary — GREEN and YELLOW
  included, even with an author-supplied report summary.
- If a step needs someone else's consent, funds, or timing, it is not an
  exploit step. Either arrange it in setup and accept YELLOW, or accept RED
  and word the report as "payout path only".
- Read-only checks (`status`, `balance`, assertions) are not taint-logged
  and can happen in either phase — but remember reads are seed-bounded and
  pin-time.

## Concurrency: operations serialize, phase binds at submission

State-mutating operations on one `Fork` — `actor.execute()`,
`fork.deal()`, `fork.dealCoin()`, `fork.ephemeral()`, `fork.warp()`,
`fork.advanceCheckpoint()`, `fork.snapshot()`, `fork.revert()`, and
`publishPackage()` / `upgradePackage()` from `suiforge/move` — run
under a per-Fork FIFO mutex. Submitting several without awaiting
(`Promise.all([...])`) is safe: they execute one at a time, in
submission order, each seeing the previous one's completed state.
A deal's coin enumeration cannot race another deal spending the same
coin objects, a warp cannot move the Clock between an execute's gas
selection and its submission, and a snapshot waits for a pending
execute before stopping the engine. Journal/taint `seq` order is
therefore the order operations were submitted in.

Each operation's phase is bound **at submission** (when you call it),
not when it reaches the front of the queue. Flipping phase while an
operation is queued neither downgrades a queued exploit-phase
operation to setup nor upgrades a queued setup operation to exploit:

```js
fork.phase('exploit');
const execP = attacker.execute(tx); // exploit, even if queued
fork.phase('setup');
const warpP = fork.warp(60);        // setup, runs after the execute
await Promise.all([execP, warpP]);  // setup warp between exploit
                                    // steps still stamps RED
```

`fork.phase()` itself is synchronous and unlocked: it relabels only
future submissions. Internal compositions (`ephemeral` → `deal` →
`execute`, `dealCoin` → `deal`/`execute`, publish/upgrade →
`execute`) run inline under the outer operation's hold and inherit
its bound phase. The lock is released on throw, Move abort, and RPC
error alike; queued operations then proceed.

Limits: there is no cancellation — a queued operation runs even if
you stop awaiting it, and argument validation happens when it reaches
the front of the queue. Submitting an operation from *inside* a
running operation's callback (e.g. a transaction build plugin) and
awaiting it there rejects with a nested-operation error instead of
deadlocking; submit it after the outer operation completes. Reads
(`status`, `balance`, object/dynamic-field fetches), `fork.as()`,
`fork.phase()`, and `fork.close()` are not serialized — a read can
observe state mid-operation, and `close()` is a teardown escape
hatch, so do not call it with operations pending. The mutex is
per `Fork` instance in one process: a second `Fork` attached to the
same fork RPC, direct RPC calls, and CLI cheatcodes bypass it.

## The taint journal

`fork.taint` is the phase-tagged record of every privileged step, and the
sole input to the stamp. Entry shape:

```ts
interface TaintEntry {
  kind: 'impersonate' | 'warp' | 'deal' | 'advance'
      | 'snapshot' | 'revert' | 'execute'
  phase: 'setup' | 'exploit'
  detail: string
  at: string  // ISO-8601
}
```

What gets recorded, and when:

| Step | Kind | Phase |
| --- | --- | --- |
| `fork.as(addr)` | `impersonate` (deduped per phase+address) | current |
| Impersonated `actor.execute(tx)` | `execute` | at submission |
| Ephemeral `actor.execute(tx)` | — (journal only) | — |
| `fork.deal(...)` (incl. inside `ephemeral`) | `deal` | at submission |
| `fork.warp(...)` | `warp` | at submission |
| `fork.advanceCheckpoint()` | `advance` | at submission |
| `fork.snapshot()` / `fork.revert(id)` | `snapshot` / `revert` | at submission |
| `fork.logTaint(kind, detail)` | as given | current |

`fork.journal` is the wider record: every action (attach/create, phase
switches, executes with digest and net gas, deals, warps, publishes via
`suiforge/move`, close) as `{kind, detail, at, digest?, gasUsed?}`. The run
record written by `suiforge test`/`run` carries both arrays, the pin, the
seeds, and the stamp; `suiforge report` renders them.

Two integrity notes. First, on a live `Fork` the provenance storage is
private: `fork.taint` / `fork.journal` return a fresh **frozen snapshot
copy** per read (entries frozen, nested journal fields deep-frozen) and
`fork.currentPhase` is getter-only. `push`/`splice`/`delete` on a view,
assigning `fork.currentPhase = 'setup'`, or replacing the properties
throws in strict mode — history grows only via `fork.logTaint` /
`fork.logJournal`, and the phase moves only via `fork.phase(p)`. A
retained view does not grow; re-read the property for the current log.
Second,
the standalone `TaintJournal` class (exported from `suiforge`) is the
append-only, validated form for recording steps yourself: copies out,
unknown kinds throw, serialization round-trips, and it additionally accepts
the `epoch` / `randomness` / `bridge-read` (RED in exploit — 0x9's
committee/limiter is fictional) and `validator-read` / `denylist-read`
(YELLOW in exploit — canonical 0x5 / 0x403 arguments; DenyList is
real seeded state with updates frozen at the pin) kinds. `Fork` does
not use it internally. `Actor.execute` auto-journals all five
fidelity kinds when a PTB detectably touches them (object inputs
`0x5`/`0x7`/`0x8`/`0x9`/`0x403`, framework/bridge-package targets).

### Recording steps SuiForge cannot see

Some privileged steps happen outside the SDK cheatcodes: refreshing an
oracle by impersonating the feeder through your own PTB, reading validator
state, relying on fork randomness (`0x8` has no DKG on the fork), or an
epoch transition you arranged by other means. If the SDK did not record it,
the stamp cannot see it — so record it:

```js
fork.logTaint('impersonate', 'feeder cap holder refreshed oracle in setup');
// or, with the wider kind vocabulary via a TaintJournal you maintain:
// journal.record('randomness', 'read 0x8 inside exploit');
```

The stamp also recognises detail markers: privilege riding on an entry's
detail text counts in that entry's phase, whatever the entry kind is.
Markers exist for every privileged kind (`impersonate:`, `deal:`, `warp +…`,
`advanceCheckpoint`, `epoch transition`, `randomness:`, `validator-read:`,
`denylist-read:`, `bridge-read:`, …; a colon/`=` or the SDK's own
phrasing is required, so prose merely
mentioning randomness does not false-positive). So
`fork.logTaint('execute', 'randomness: read 0x8')` in the exploit phase is
RED, as it should be — and so is the SDK's own impersonated-execute entry
(see below).

## Stamp rules, exactly as computed

`computeStamp(taint, opts?)` from `suiforge/stamp` (see
[sdk-reference.md](sdk-reference.md#suiforgestamp--mainnet-equivalence-stamp))
is deliberately fail-closed: a stamp must never claim more than the journal
proves.

- 🟢 **GREEN** — at least one exploit-phase step, every exploit-phase step
  is plain `execute` (snapshot/revert housekeeping aside), no setup
  cheatcodes, the pin is fresh, the seed manifest is verified, and the
  engine is the pinned build. Evidence at the pinned checkpoint on a
  locally forked state — not a mainnet guarantee, and subject to the
  fidelity non-guarantees. Note what this
  requires in practice: funding the attacker with `deal`/`ephemeral` is a
  setup cheatcode, so the common pattern stamps YELLOW, not GREEN. GREEN is
  for exploits run entirely from an already-funded, seeded account with no
  arrangement at all.
- 🟡 **YELLOW** — real path, but the starting state, amounts, or timing may
  differ from mainnet today. Triggers: any cheatcode confined to setup
  (`impersonate`, `deal`, `warp`, `advance`, `epoch`, `randomness`,
  `validator-read`, `denylist-read`, `bridge-read`, or an
  unrecognised setup kind); a validator/system-state or deny-list
  read inside the exploit (`validator-read`, 0x5 — canonical
  protocols pass 0x5 permissionlessly, but the fork validator set is
  fictional so staking rates/rewards/amounts may differ;
  `denylist-read`, 0x403 — real seeded state, but deny-list
  updates/activation are frozen at the pin so who is denied may
  differ; re-pin + rerun either way); pin freshness that is
  stale or not positively verifiable (age over `staleAfterMs`, default 24h,
  or an unparseable/negative/infinite/far-future pin age — when both
  `pinnedAt`/`checkpointAgeMs` are supplied the staler source wins; the
  CLI captures the pinned checkpoint's timestamp at acquire, persists it
  in the run record, and judges age at run start, so stale or unknown
  pins downgrade CLI stamps and regenerated reports alike); or
  **no exploit-phase steps recorded**
  (nothing is proven yet — an empty journal is YELLOW, never GREEN;
  counting is journal-aware when `opts.journal` is passed, and the
  legacy taint-only call's reason names that blind spot).
- 🔴 **RED** — payout path only, not proven permissionless. Triggers: any
  privileged kind in the exploit phase (`impersonate`, `deal`, `warp`,
  `advance`, `epoch`, `randomness`, `bridge-read` — 0x9's bridge
  committee/limiter is fictional — including detail markers, but not
  `validator-read`/`denylist-read`, which are YELLOW above); a
  setup-labelled cheatcode
  **interleaved between exploit steps**
  (phase flipping cannot launder a mid-exploit cheatcode — setup entries
  after the last exploit step stay YELLOW, since they cannot have affected
  the proven sequence); any **unrecognised** exploit-phase kind (GREEN means
  exploit `execute` only — what cannot be classified cannot be verified
  permissionless); or a malformed journal/entry (non-array journal,
  non-string detail, missing/unparseable timestamp, or unknown extra fields
  such as `impersonated: true`).

Execution tiers (SFR-04): every execute is journalled with a tier —
`asserted-sender-impersonation` (empty signatures, consent
manufactured; never permissionless, never GREEN-eligible),
`fresh-attacker-controlled` (ephemeral actor, owned-object inputs),
`permissionless-entry` (ephemeral actor, shared/system inputs only),
or `real-signed-tx` (`fork.signedEphemeral()`/`fork.signedActor()`:
a real Ed25519 signature over the exact tx bytes, verified before
submission and submitted to the fork RPC — the highest evidence).
GREEN is eligible only for fresh/permissionless/signed exploit steps;
a tier claim contradicting the `impersonated`/`signed` fields fails
closed. Cheatcodes in an earlier test whose state was **not reverted**
contaminate later tests' starting state: a later clean test caps at
YELLOW, never GREEN — splitting impersonation into a setup test does
not make the exploit permissionless.

Mechanics worth knowing:

- Only an explicit `phase: 'setup'` is setup. Any other phase value is
  treated as exploit (fail-closed).
- Kinds are normalised (trim, lowercase, `_` → `-`) before classification.
- `snapshot`/`revert` never downgrade and never count as exploit steps, in
  either phase. Plain `execute` never downgrades — but an **impersonated**
  actor's execute entry carries the detail `impersonated execute as 0x…`,
  which the stamp recognises as impersonation privilege in that phase.
  Creating the actor in setup and spending it in the exploit phase is
  therefore **RED**, not YELLOW: the exploit transactions themselves needed
  manufactured consent. Impersonate in setup to arrange state, then run the
  exploit from an ephemeral actor.
- Reasons are deduped per trigger with a `(×N)` count, RED reasons first.
  `formatStamp` renders the colour, summary, and reasons, and renders an
  unknown colour as RED.
- The stamp judges the journal plus the recorded network, not the chain:
  it cannot see unrecorded privilege, unseeded reads, or stale oracles.
  It is network-aware — only a mainnet fork can stamp GREEN; testnet/devnet
  runs cap at YELLOW with the network named. A GREEN stamp over unseeded
  state is still worthless — the stamp is one line of the report, not the
  whole proof.

## What has no cheatcode, and what to do instead

- **Epoch advance / validator rotation / staking rewards.** Not available:
  warp moves the Clock only, and the fork validator set is fictional from
  the start. Epoch-dependent logic can be exercised only at the pin's epoch;
  word reports that way. Recording an `epoch` step stamps RED and a
  `validator-read` step stamps YELLOW (via `TaintJournal`/detail
  markers) if you rely on one.
- **Randomness.** `0x8` on the fork has no DKG; values are frozen/
  predictable, not mainnet's future randomness. A randomness-dependent
  exploit cannot be proven permissionless on the fork — at best it shows the
  payout path for a given outcome (RED if recorded in exploit).
- **Oracle freshness.** Prices are pin-time and go stale as the Clock moves.
  Re-pin fresh, replicate the keeper update PTB in setup, or impersonate the
  feeder in setup (YELLOW) — `suiforge/oracle` detects staleness and plans
  the refresh. Never warp to fix staleness; warp makes it worse.
- **Arbitrary-coin funding, storage rewriting, code replacement, call
  mocking.** No equivalents, by design (see the mapping table). Arrange the
  state with real transactions and record the privilege.
- **Consensus behaviour.** No shared-object races, congestion cancellation,
  or equivocation: ordering is serial and author-chosen. Absence of a race
  on the fork proves nothing about mainnet ordering.
