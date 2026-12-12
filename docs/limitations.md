# Limitations

SuiForge executes transactions against a **locally forked Sui state**
(mainnet by default; testnet/devnet via `network`): real objects at a
pinned checkpoint, real Move execution, persistent local writes. It
is not the live network, and it is not a network fork. Only mainnet
forks carry the mainnet-equivalence stamp — see §23.

> **Exact state, exact execution — not exact network, time,
> randomness, or economics.**

This page is the honest list, audited against the engine, the SDK, and
real protocol runs (Navi, Cetus, DeepBook acceptance proofs under
`tests/acceptance/`). The [mainnet-equivalence stamp](fidelity.md)
enforces this line for dependence SuiForge can detect; this page names
the dependence it cannot.

## Summary

| # | Limit | What it means for your PoC |
|---|---|---|
| 1 | No consensus, no races, no MEV | Ordering is yours; contention is unproven |
| 2 | Committee of one; system state frozen at pin | Staking/validator behavior diverges from pin |
| 3 | No epoch advance exposed | Epoch-gated bugs cannot be proven end-to-end |
| 4 | Randomness exists, deterministic, no DKG | Payout path proven, live exploitability not |
| 5 | Impersonation skips signature auth only | Move checks still enforce; consent manufactured |
| 6 | Journal/stamp blind spots | Raw client and transitive reads escape detection |
| 7 | Seeding is eager, one-shot, immutable | Changing seeds means a fresh fork |
| 8 | Enumeration, balances, return values are bounded | Empty/zero can mean "not seeded", values unreadable |
| 9 | Dynamic-field helpers are bounded | By-name works; enumeration local-writes-only |
| 10 | `deal` is a transfer with hard caps | Funding needs a seeded whale; bounds named |
| 11 | Oracles measured, off-chain systems untested | Stale-price aborts expected; permissionless refresh live-run (Navi/Suilend), not universal |
| 12 | Protocol depth is partial | 11 protocol proofs PASS; liquidation, flash loans, composability unproven |
| 13 | Package linkage traps | Original vs latest ID; superseded packages abort |
| 14 | Chain identity is mainnet's | Fork-built transactions are replay-shaped |
| 15 | Platform and binary trust | Linux engine; ambient binaries fail closed; git deps fetch |
| 16 | Gas near-exact, economics indicative | Congestion pricing absent |
| 17 | Retention window, no archive knob | Aged pins become unforkable |
| 18 | Protocol-version ceiling | Engine 1.85.3 vs newer pins |
| 19 | Time only moves when driven | Warp forward-only; Clock/checkpoint diverge |
| 20 | Determinism is bounded | Same pin+seeds replay; artifacts differ |
| 21 | Snapshot, upgrade, compiler limits | Stop-copy-restart; pin recorded, not enforced |
| 22 | Test harness is unsandboxed | Stamp judges the journal, not the chain |
| 23 | Multi-network bounds | Testnet/devnet prove nothing about mainnet; devnet resets; protocol ceiling bites first off-mainnet |

## 1. No consensus, no races, no MEV

There is no consensus on the fork. Ordering is serial and chosen by
the test author; shared-object contention, congestion cancellation,
and equivocation do not occur. Unproven by construction:

- **Sandwich / backrun feasibility** — the state transition can be
  shown; winning the ordering against live searchers cannot.
- **Liquidation races** — being first to a liquidation on mainnet is
  a contention claim, not an execution claim.
- **Shared-object contention** — hot pools/registries behave as if
  you have them to yourself.

"No race on the fork" proves nothing about mainnet.

## 2. Committee of one; system state frozen at pin

The fork committee has size 1 with local keys. That is the fictional
part. `SuiSystemState` (`0x5`) itself is fetched real at the pin:
staking pools, exchange rates, and total stake **start** as mainnet
values, then freeze and diverge as local execution proceeds — they do
not track mainnet, and no rewards accrue. Validator/staking reads are
taint-journaled (`validator-read`), but detection is not fidelity:
anything depending on the real committee, rotation, or reward flow is
unproven. Stamp grading (0.1.1): an exploit-phase `validator-read`
stamps **YELLOW, not RED** — canonical permissionless protocols pass
`0x5` as an ordinary argument (Navi `withdraw_v2`, Haedal stake,
Suilend rebalance; measured benign runs stamped RED under the old
rule), so it is not manufactured consent. It is never GREEN: the
fictional validator set means staking rates/rewards/amounts may
differ, and the reason says re-pin + rerun. Randomness and epoch in
exploit stay RED. System objects generally (`0x5`, `0x7` authenticator/JWK
state, deny-list) are pin-frozen snapshots, not live system state.

The same grading now covers the other two system objects a PTB can
name. **DenyList (`0x403`) is YELLOW in exploit** (`denylist-read`,
detected from the `0x403` object input and `0x2::deny_list` /
`0x2::coin::deny_list_*` / `0x2::coin_regulation` calls): it is real
seeded state at the pin and regulated-coin paths pass it
permissionlessly, like `0x5` — but deny-list updates and activation
are frozen at the pin (no epoch advance, §3), so who is denied may
differ from mainnet today; never GREEN. **Bridge (`0x9`) is RED in
exploit** (`bridge-read`, detected from the `0x9` object input and
bridge-package `0xb::*` / `0x2::bridge` calls): the fork bridge
committee/limiter is fictional and no cross-chain messages arrive,
so bridge-dependent amounts/approvals prove the payout path only,
like randomness/epoch. In setup both are YELLOW; a setup-labelled
`denylist-read` interleaved between exploit steps stays YELLOW and
an interleaved `bridge-read` is RED (phase flipping launders
neither). Transitive dependence is instrumented post-execution
(Wave 10, §6): system objects in effects/object changes and
system-package events grade like the direct touch, and
called-package linkage to `0x3`/`0xb` caps YELLOW
(`dependency-unknown`). Traceless reads remain invisible (§6);
record known ones with `logTaint('denylist-read' | 'bridge-read', …)`.

## 3. No epoch advance exposed

`warp` moves the Clock object (`0x6`) only. `ctx.epoch()`, validator
rotation, JWKs, deny-list activation, reference gas price, and reward
distribution do not move. Epoch-gated bugs cannot be proven
end-to-end today. This is an exposure gap, not a law of physics:
upstream Simulacrum supports epoch advancement, but the pinned
`sui-fork` engine does not expose it to SuiForge.

## 4. Randomness (`0x8`) exists, deterministic, no DKG

Measured 2026-12-11 at checkpoint 354854510: the Random object
**exists and executes** on the fork — `0x2::random::new_generator` +
`generate_u64_in_range` succeeded, and two fresh forks at the same pin
produced identical results (identical balances to the MIST). There is
no distributed key generation behind it: values are frozen and
predictable. A "win" against fork randomness proves the payout path
executes, not exploitability under live randomness. Detected Random
use is taint-journaled (`randomness`); exploit phase stamps RED. Note
the read path cannot see it: object reads of `0x5`–`0x8` returned an
empty objects map in the same probe while execution against `0x8`
succeeded (§8).

## 5. Impersonation skips signature auth only

`fork.as(address)` executes with an empty signature. Precisely what
is and is not bypassed:

- **Bypassed:** signature verification — multisig thresholds, zkLogin
  proofs, sponsor signatures. Consent is manufactured and journaled;
  exploit phase stamps RED, setup stamps YELLOW with a required
  permissionless-reachability explanation.
- **Still enforced:** Move input checks, object ownership, capability
  possession, shared-object versioning — the real VM runs. A Move-level
  Clock timelock still enforces; only a signature-level timelock is
  bypassed.
- **Bounds:** sponsored transactions are supported only as pre-built
  bytes (sender/gas-owner parsed and tainted); there is no sponsor
  API. Gas coin objects are still required. Conversely, normally
  signed transactions verify normally, so auth-failure PoCs are
  possible for non-impersonated senders.

## 6. Journal and stamp blind spots

The stamp judges the taint journal. Know its edges:

- Impersonation taint is **deduplicated per address + phase** and
  recorded after execution; fidelity-signal taint (randomness /
  validator / epoch / denylist / bridge) is journaled before sending.
- **The RPC client is private; raw access is disclosed and capped
  (SFR-01).** `fork.client` is write-only (reading it is
  `undefined`) — it used to hand out the live stock client, so
  anything executed/read through it was invisible to journal, taint
  and stamp beside a clean GREEN. Instrumented reads
  (`fork.balance(s)`/`getObject(s)`/`ownedObjects`/`coins`/
  `gasCoins`/`listDynamicFields`/`balanceProxy`) and `Actor.execute`
  are the supported surface. The one raw escape hatch,
  `fork.rawClient()`, is journal-logged (`raw-client`,
  `customClient: true`), latched (`rawClientUsed` +
  `customClientUsed`), disclosed in the report, and caps the stamp
  at **YELLOW**. Injecting a custom client (`opts.client`, or
  assigning `fork.client = …`) is likewise journal-logged
  (`custom-client`), latched, disclosed, and YELLOW-capped: its
  evidence is client-asserted, not engine-verified, and must never
  look identical to a stock-client run. The taint/journal views are frozen snapshots (mutation such
  as `fork.taint.length = 0` throws) — that stops casual
  history-rewriting, but the stamp is still a reporting discipline,
  not a tamper-proof ledger against a malicious in-process author
  (§22).
- Detection runs in `Actor.execute`: direct PTB touches pre-send,
  plus post-execution transitive evidence (Wave 10) — system
  objects (`0x5`/`0x7`/`0x8`/`0x9`/`0x403`, not Clock `0x6`) in
  effects/object changes and events from system packages
  (`0x3`, `0xb`, `0x2::random`/`deny_list`/`bridge`/
  `authenticator_state`) grade exactly like the direct touch, and
  the stamp grades the same evidence from the journal alone.
  Called-package linkage is fetched from the fork
  (MovePackageService `getPackage`, whose linkage is transitive;
  graph-walked, cycle-safe, cached per client) and recorded as
  `dependencyProvenance` on the journal entry: linkage reaching
  `0x3` (sui_system) or `0xb` (bridge) is capability, not proof
  this execution took that path, so it caps **YELLOW**
  (`dependency-unknown`), never RED. Linkage to `0x2` proves
  nothing (every package links the framework; randomness and
  deny-list live inside `0x2`, so linkage cannot distinguish
  them). When linkage cannot be established for an opaque
  (non-framework) package call, provenance is `unknown` and the
  stamp **discloses** it (`stamp.disclosures`, printed by
  `formatStamp`/reports) without capping GREEN on opacity alone:
  every real protocol call is an opaque package, so capping would
  make GREEN unreachable and destroy the stamp's distinction for a
  possibility the GREEN summary already fences. Specific evidence
  caps; mere opacity discloses.
- **What remains undetectable:** traceless transitive reads —
  `ctx.epoch()` / `epoch_timestamp_ms()` inside a package, and
  read-only framework logic that emits no event and mutates no
  system object. The bound is narrower than it looks: Move cannot
  fabricate `&Random`/`&SuiSystemState`/`&DenyList`/`&Bridge` from
  an address, so those reads require the object as a PTB input
  (directly detected); the invisible residue is epoch/time and
  pure computation over already-passed values. A pure-address
  `0x8`/`0x403`/`0x9` input that is never called is likewise not
  flagged. Authors who know a package reads epoch transitively
  must `logTaint('epoch', …)`.
- **Ephemeral executes are journal-only:** journal-aware stamp
  counting (`opts.journal`, used by CLI + report) counts them as
  exploit steps with digests — proven across the protocol proofs.
  The legacy taint-only `computeStamp(taint)` call cannot see them;
  since 0.1.1 its no-steps reason says "from taint alone (pass
  opts.journal…)" instead of claiming nothing was proven. Callers
  who omit the journal still get YELLOW, never a false GREEN.
- Phases are author-declared and can flip back; taint is cumulative
  and never un-recorded. Tagging attack steps as setup produces a
  better stamp and a worse report.
- Report regeneration is deterministic from the journal, but the
  journal is only as complete as the paths above.

## 7. Seeding is eager, one-shot, immutable

The seed manifest is written once at fork creation. Changing seeds
means a fresh data directory and losing local state — there is no
incremental re-seed. Within that bound, lazy fetch by object ID is
broader than the manifest suggests: execution against unseeded IDs
often works (Cetus tick dynamic fields were served unseeded), so
"not seeded" does not mean "not executable". It does mean
enumeration and balance reads are bounded (§8). Cold start needs the
upstream network; there is no offline mode. One fork instance per
data directory (single-instance locking); local state grows without
pruning.

Seed the right thing: **objects for protocol state**
(`seed_objects`), **addresses for coin/balance/gas state**
(`seed_addresses`). Blanket "prefer objects" advice is wrong —
address seeding is how whale balances become spendable.

## 8. Enumeration, balances, return values are bounded

- **Unseeded addresses enumerate silently empty** at the engine level.
  Empty means "not seeded", not "holds nothing". Object-version
  history reads can likewise return silent nulls.
- **The engine speaks gRPC only** — no GraphQL, no JSON-RPC. Stock
  `getBalance` / `getCoins` are absent upstream, not merely broken.
- **SDK balance helpers can silently return 0** for unseeded
  addresses (`fetchBalance` / `expectBalance`). The balance proxy
  (`suiforge/proxy`) fails loudly only against the caller-declared
  seed set — and `addSeedAddress` can declare a lie. SIP-58 address
  balance fallback under-reports; `getCoinInfo` may omit decimals for
  non-SUI coins.
- **Return values are blind.** View functions execute (DeepBook
  `mid_price`, `vault_balances` all succeeded) but their return
  values are not exposed by fork execute/dry-run; values must be
  cross-checked off-fork (indexer/GraphQL) or inferred from state
  deltas and events. Execution success and read completeness are
  separate claims — a pool can take deposits while field-level reads
  of the same ID return an empty map (measured on Navi and on
  `0x5`–`0x8`).

## 9. Dynamic-field helpers are bounded

- **Read by name is the mainnet path** and returns exact value BCS —
  with exact name type + BCS required, `Wrapper<Name>` handling, and
  value-slicing limits on large values.
- **Enumeration is local-writes-only** (measured): mainnet-only fields
  enumerate empty even when parent and children are seeded.
- Closure walking is capped (depth 8, 5,000 nodes); listing is capped
  at 100 pages. Nested Table/Bag/ObjectTable UID extraction from value
  BCS is not implemented. "These are all the fields" is unprovable
  unless fields were written locally or resolved by name.

## 10. `deal` is a transfer with hard caps

`deal` / `dealCoin` transfer real coin objects from a seeded whale;
consent is manufactured, funds are real. Bounds: coin enumeration cap
1,000, merge cap 64, whale balance must be **strictly greater** than
the amount, exact coin type required, address balance cannot be split
arbitrarily. The `TreasuryCap` mint fallback requires an address-owned
cap, verified — and minting diverges total supply from mainnet, which
the journal records. A failed deal records no taint. Setup funding
stamps YELLOW, never GREEN. Disclosure: current stamp/report wording
still calls setup balances "manufactured" in places, contradicting
the transfer-is-real semantics above — wording bug, known.

## 11. Oracles measured; off-chain systems untested

Measured oracle behavior: price-reading legs abort on stale prices
while non-price legs execute — Navi withdraw abort `1502
invalid_price` (15-second validity window) without its oracle
prologue, Scallop borrow abort `1025` in `price::get_price` against
pin-frozen xOracle state. Permissionless refresh **has** now been
live-executed on the fork, twice, by replicating the mainnet keeper
PTB: Navi `oracle_pro::update_single_price_v3` prologue made
withdraw/borrow/repay exact @354861165, and Suilend reserve prices
refreshed from seeded Pyth PriceInfoObjects made borrow
oracle-clean @354861236. That is protocol-specific, not universal:
Scallop refresh was not attempted, signed payloads expire (a payload
valid at the pin may be unusable by execution time), and
impersonating a feeder still stamps YELLOW/RED by phase. Helpers
detect staleness and build refresh PTBs; whether a given protocol's
refresh is permissionless keeper work is a per-protocol fact to
verify, never assume.

Bridges, Walrus committees, and Seal key servers are a different
category: not measured at all, external-service fenced, no presets
claimed. Do not generalize the oracle results to them. The one
bridge surface that is graded is detection: a PTB that detectably
touches the Bridge object (`0x9`) or the bridge package (`0xb`)
journals `bridge-read` — RED in exploit, YELLOW in setup (§2) —
because the fork committee/limiter behind it is fictional.

## 12. Protocol depth is partial

Proven Dec 11, 2026 (acceptance folders, all PASS, exact deltas):
Navi deposit ×2 and deposit/withdraw/borrow/repay @354861165
(live-mainnet dry-run deposit exact match; frozen-oracle abort 1502
without prologue); Cetus direct-pool `flash_swap` ×2 and position
NFT lifecycle open/add/remove/collect/close @354861484; DeepBook
balance-manager + limit order place/cancel/withdraw and crossing
partial fill @354860595 (taker fee 144 quote units); Haedal
stake/instant+delayed unstake @354859925 (rate 1.085013340, claim
abort 6 epoch fence); Scallop deposit/withdraw sSUI @354859942
(borrow abort 1025 stale oracle); Suilend obligation
deposit/borrow 1 USDC/repay/withdraw oracle-clean via Pyth refresh
@354861236; Aftermath 20/80 weighted AMM swap both ways @354860400;
Cetus aggregator current SDK partner route @354860000. Not proven:

- Price impact, depth, and fees **at size**; tick-crossing swaps;
  LP fee/reward accrual over time. Aggregator: the current SDK route
  passes and a stale-package route aborts cleanly (code 10
  `checked_package_version`, engine alive) — the earlier claim that
  the aggregator route crashed the engine silently (exit 13) was
  **not reproduced** on retry and is withdrawn as a current claim;
  the historical exit remains unexplained. Multi-hop/multi-DEX
  aggregator routes unproven.
- Market/swap orders, DEEP-denominated fees, self-match prevention.
- Liquidation, health-factor boundary, interest accrual under warp
  (interest is time-coupled; warp moves Clock, not accrual reality);
  Scallop borrow success.
- Flash loans against a real lender: template + unit tests, zero
  real-lender fork runs; cross-protocol flash-loan composability
  likewise zero-run. Composability seed closure grows with every
  protocol added; PTB command caps bound single-transaction shapes.
- Discovery depends on indexers/registries off-fork; IDs must be
  verified on-chain, never guessed.

## 13. Package linkage traps

Execution inherits engine linkage; there is no original/latest ID
resolver. Calling a superseded package ID aborts (measured: older
Cetus CLMM package aborts `checked_package_version` code 10; the
current v16 package works). Verify the live package version for every
protocol integration; a correct-looking ID can be a dead version.

## 14. Chain identity is the forked network's — replay footgun

The fork keeps the forked network's chain identity (mainnet by default), and Sui transaction data
carries no chain-id: a transaction built for the fork is
replay-shaped for mainnet. This is why SuiForge refuses non-loopback
endpoints and never loads real keys. Never point real keys at a fork,
never `sui client publish` against one (it believes the fork is
mainnet and can overwrite your real `Published.toml`), and treat any
fork-built signed bytes as mainnet-dangerous. See
[security](security.md).

## 15. Platform and binary trust

The pulled engine is a Linux ELF (x86-64/arm64, digest-pinned,
sha256-verified before execution). On macOS/Windows, ambient
discovered binaries (project/home/PATH) **fail closed** against the
pin; the only route is a native build via explicit `SUIFORGE_ENGINE`,
which is recorded by source + sha256 but **unverified by pin** — you
are trusting that binary. Windows behavior is otherwise unverified.
Move publish/upgrade needs a `sui` CLI as compiler only; the compiler
pin (1.85.3) is **recorded, not enforced**, unless strictness is opted
into.

**Move builds are not network-free when `Move.toml` declares git
dependencies.** `sui move build` clones/fetches git dependencies
(including `dev-dependencies`, `dep-replacements`, and git deps of
local path dependencies) into the Move package cache before
compiling; `--no-tree-shaking` only stops tree-shaking RPC calls. A
cold cache can also make the compiler resolve the implicit
edition-2024 framework. SuiForge scans `Move.toml` transitively
through local path dependencies before building
(`buildPackage`/`publishPackage`/`upgradePackage`/`suiforge publish`),
warns prominently on stderr and journals the warning on the fork,
and **refuses before compiling when `SUIFORGE_OFFLINE=1`** (or
`opts.offline`). Bounds: git dependencies *of* a git dependency are
invisible until it is fetched; an unscannable manifest or
unrecognized dependency form warns and fails closed offline, but a
clean scan proves only that no *declared* git dependency exists —
not that a cold-cache compile touches no network. Vendor git
dependencies as local path dependencies for a provably fetch-free
declared graph.

## 16. Gas near-exact; economics indicative

Gas metering is the real VM at the pin's reference gas price, so
units and SUI cost at the pin are near-exact. Mainnet congestion
pricing does not exist on the fork, so cost under contention is
unproven. An identical transaction produces an identical digest;
checkpoint and object-version artifacts after the pin are fork-local
and must never be quoted as mainnet identifiers.

## 17. Retention window; no archive knob

Reproducibility depends on upstream checkpoint retention — roughly
2–5 epochs on standard infrastructure. There is **no archive or
custom upstream endpoint configuration knob** today: once a pin ages
out of retention it is unforkable, and that is currently unactionable
from SuiForge. Pin recently, re-pin before filing; a stale pin
(> 24 h) stamps YELLOW at both CLI and report sites. Address seeding
at old pins can silently return empty for the same reason (measured).

## 18. Protocol-version ceiling

The engine is pinned to `sui-fork` 1.85.3, which supports protocol
versions up to 145. A checkpoint from a newer protocol version fails
to fork — upstream panics, and SuiForge translates that into a named
error (network, both protocol versions, remedy). This bites
testnet/devnet first, because they upgrade ahead of mainnet: measured
2026-12-12, mainnet (protocol 145) booted at latest, testnet latest
(epoch 1310, protocol 146) did not but a pin in epoch 1309 (protocol
144) did, and devnet's then-current incarnation was protocol 146 from
epoch 0, so no checkpoint in it booted. Engine, compiler, and SDK
pins move together; upgrading them is a deliberate, re-verified act,
not a config tweak.

## 19. Time only moves when driven

Fork time advances only when transactions or warps drive it; warp is
forward-only. Clock time and local checkpoint height diverge from any
mainnet relationship — a warped Clock with a barely-advanced
checkpoint is a state mainnet never had. Time-gated logic can be
exercised; time's passage as mainnet experiences it cannot.

## 20. Determinism is bounded

Same pin + same seed manifest + same engine digest replays the same
execution (measured: identical randomness results across fresh
forks). But validator keys are OsRng-generated per instance and
checkpoint artifacts differ between runs, so byte-identical artifacts
are not promised — state and balances are the replay contract, not
digests of local checkpoints.

## 21. Snapshot, upgrade, and harness bounds

Snapshot/revert is stop-copy-restart, SDK-owned-engine mode only
(attach mode throws — SuiForge does not stop/copy a fork it did not
boot, and an RPC-only attach has no dataDir to copy); it does **not**
revert taint/journal — reverting state does not revert the record.
In attach mode isolation is still requested by default and its
failure is warned on every test and disclosed in the run
record/report (`attached`, `isolationEnabled`, per-test isolation
requested vs achieved); only `--no-isolation` opts out, explicitly.
Attached stamps cap at YELLOW: pre-attach state and cheatcodes are
not in the run's journal, so the starting state is unproven.
Per-test provenance slices the global journal/taint per test:
per-test stamps are authoritative, and the labelled aggregate stamp
never reads exploit steps from separately-reverted tests as one
GREEN continuous sequence (aggregate caps at YELLOW). Legacy records
without provenance/attached fields still render and grade under the
old whole-journal rules, labelled unknown in the report.
Upgrade-on-fork supports only the three built-in policy byte sets,
unit-tested, no live upgrade e2e, no CLI. There is no `vm.etch`
equivalent (no arbitrary code injection at an address); publish a
package instead. `tx.object(id)` auto-resolution, gas-coin handling
(50M budget, price 100, 256-coin cap), coin selection, and PTB size
all have bounds documented in the [SDK reference](sdk-reference.md).

## 22. Test harness is unsandboxed (in-process trust boundary)

Fork tests are `import()`ed into the runner/CLI process and handed
the live `Fork` object; they run as ordinary Node code with your
filesystem, network and credentials. SuiForge does not sandbox them,
and there is no worker/child-process isolation mode: a same-user
child process would provide crash isolation only (identical
filesystem/network/credential access) while needing an IPC proxy for
the whole Fork/Actor/Transaction API — the appearance of a sandbox
without the boundary. The stamp judges the journal the harness
recorded, not the chain state independently, and frozen
taint/journal views do not make it proof against a malicious PoC
author (`fork.rawClient()` — journalled and YELLOW-capped —
public journal APIs, or a hand-written record all remain available
in-process).

Plainly: **only run PoCs you trust, or run untrusted ones in a
disposable container/VM / separate unprivileged user with no
credentials reachable and egress denied except the loopback engine.**
A reviewer must rerun a submitted PoC themselves, with the stock
client, in a clean environment; the report alone proves nothing
about how it was produced. See [security](security.md#trust-boundary-custom-rpc-clients-and-in-process-pocs).

## 23. Multi-network bounds (testnet/devnet)

`network = "mainnet" | "testnet" | "devnet"` (config, `init
--network`, `createFork({ network })`) forks that network's state
through the same engine. Upstream `sui-fork` also accepts a custom
GraphQL URL; SuiForge fences to the three named networks so every
report can name the chain it proves things about. Bounds:

- **No mainnet equivalence off-mainnet.** GREEN is a
  mainnet-equivalence claim, so testnet/devnet stamps cap at YELLOW
  with the network named in the summary; reports title the stamp
  accordingly and link the pinned checkpoint on that network's
  explorer. A testnet PoC is evidence about testnet packages,
  balances and protocol version — nothing about mainnet.
- **Protocol ceiling (§18).** Testnet/devnet run ahead of mainnet's
  protocol; when they pass the pinned engine's maximum, latest does
  not boot. On testnet, pin a checkpoint from before the upgrade
  (checkpoint numbers are network-specific). On devnet there may be
  no such pin (next bullet).
- **Devnet resets.** Devnet periodically wipes all state and restarts
  from genesis on the newest protocol. Pins, seeds, whales and
  package IDs from a previous incarnation simply stop existing, so a
  devnet report may be unreproducible through no fault of the author.
  Treat devnet forks as disposable exploration, never as submission
  evidence.
- **Pin longevity differs.** Testnet pins age out of upstream
  retention like mainnet's (§17); devnet pins die at reset regardless
  of age. Re-pin and re-run before quoting any non-mainnet result.
- **Whales and seeds are per-network.** There is no default whale on
  any network. On testnet/devnet, fund an address from the faucet
  (`https://faucet.testnet.sui.io` / `https://faucet.devnet.sui.io`),
  seed it at fork start, and pass it as `whale` — testnet SUI is
  worthless and devnet SUI evaporates at reset. Mainnet protocol
  packages/objects do not exist on testnet/devnet and vice versa;
  seed availability is whatever that network actually has at the pin.
- **Gas price differs.** Reference gas price is 100 on mainnet and
  1000 on testnet/devnet (observed 2026-12-12); auto-gas defaults to
  the fork network's RGP, `gasPrice` overrides. Costs on
  testnet/devnet say nothing about mainnet economics.
- **Verification is per-network.** `verifyObjectAtCheckpoint` queries
  `graphql.<network>.sui.io` for the fork's network and refuses a
  cross-network comparison. Public GraphQL endpoints are
  rate-limited read sources, never transaction endpoints; the
  loopback-only rule is unchanged on every network.

## What this means for a submission

State the pin, the seeds, the setup taint, and the stamp — then claim
exactly what the exploit phase executed against that state. If the
result depends on ordering, the real committee, epoch movement, live
randomness, someone else's signature, unseeded enumeration, complete
dynamic-field listing, return values you could not read, an aged pin,
or an off-chain actor, the fork has not proven that part. Say so;
triagers trust the PoC that names its own limits.

See also: [fidelity](fidelity.md) for guarantees, stamp rules, and the
coverage matrix; [security](security.md) for safety rails;
[troubleshooting](troubleshooting.md) for the failure modes these
limits produce in practice.
