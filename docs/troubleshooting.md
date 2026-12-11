# Troubleshooting — measured failure modes

Every entry here is a failure that was actually observed while building
and dogfooding SuiForge 0.1.0 (Gate 0 measurements and the product e2e),
not a hypothetical. Format: symptom → what is really happening → fix.
When in doubt, run `suiforge doctor` first — it checks Node, the engine
binary (presence, format/arch, version), config, and port, and names
the broken piece instead of letting it fail downstream.

Exit codes throughout: `0` ok, `1` test failure, `2` usage,
`3` infrastructure, `4` seed/abort.

## Empty enumeration or zero balance for an address that holds funds

**Symptom.** `getOwnedObjects` returns
`{"objects":[],"cursor":null,"hasNextPage":false}` for an address that
holds many coins on mainnet. Or a balance read returns `0`. Or
`deal()` / gas selection reports "no SUI coin objects" for a rich whale.

**What is happening.** Enumeration and balance reads on the fork are
bounded by the **boot-time seed manifest** (`seed_addresses` /
`seed_objects` in `suiforge.toml`, passed to the engine as
`--address` / `--object` at start). An unseeded address enumerates
**silently empty** — no error, indistinguishable from "holds nothing"
(fidelity N8). This is the single most dangerous fork behaviour: a PoC
can assert a zero balance or a complete drain that is simply a lie.

**Fix.**

- Seed everything your PoC enumerates or reads balances for, at init
  time, in `suiforge.toml`. Prefer seeding **object IDs** over addresses:
  seeding a whale address can mean thousands of objects; seed the
  specific coin/pool/vault objects you need. Referencing an object by ID
  works without seeding (lazy-fetched byte-identically at the pin) —
  it is *enumeration* that is seed-bounded.
- Changing seeds against an existing `.suiforge/data/` does not re-fork
  in place. Stop the fork, remove `.suiforge/data/` (or use a fresh
  project directory), and start again so the new manifest takes effect.
- Use reads that fail loudly. The balance proxy (`suiforge/proxy`,
  `BalanceProxy`) throws `UnseededAddressError` for any address outside
  the caller-declared seed set instead of returning a false zero; a
  zero/empty answer is only ever returned for a seeded address. Note
  the seed set is caller-declared — pass the same addresses you booted
  the fork with, and `addSeedAddress()` for fresh/ephemeral addresses
  created on the fork.
- Rule of thumb: if a read comes back empty, suspect seeding first,
  protocol second. Never report a balance or a drain based on an
  unseeded read.

## Move abort 1502 / `invalid_price` (stale oracle)

**Symptom.** A borrow/liquidation (or any price-reading call) aborts
with code `1502` / `invalid_price`, even though the same call works on
mainnet. Observed in Gate 0: a Navi borrow aborted 1502 with the asset
price ~6,137 s old against a 15 s validity window. Deposits executed;
the price-dependent leg was fenced.

**What is happening.** Oracle keepers are not forked (fidelity N11).
Prices are frozen at the pinned checkpoint and age against the fork
Clock; any validity window shorter than the pin's age (plus your warps)
is already expired. Warping makes staleness **worse**, never better.

**Fix.** In order of honesty:

1. **Re-pin fresh.** Pin a checkpoint where prices are within their
   validity window and run the price-dependent leg promptly, without
   warping first. If the whole PoC fits in the window, this keeps the
   stamp cleanest.
2. **Replicate the keeper update in setup.** If you know the keeper PTB
   shape (Pyth/Supra inputs), replay it in the setup phase at pin-time
   values, re-read prices, and assert age ≤ validity before tagging the
   exploit phase.
3. **Impersonate the feeder cap holder in setup only.** Update stale
   prices to pin-time mainnet values and record the source. This is a
   setup cheatcode: stamp YELLOW, and the report must say so.

Never fake a price, and never refresh inside the exploit phase and call
it permissionless. The oracle helper (`suiforge/oracle`:
`checkStaleness`, `isStaleOracleAbort`, `planOracleRefresh`,
`ORACLE_SEED_CLOSURE_CHECKLIST`) detects staleness and plans the refresh
with its stamp impact; it does not fetch or invent prices. Seed closure
for oracle-dependent targets: live oracle package version, PriceOracle +
OracleConfig shared objects, feeder cap + holder address at the pin,
keeper PTB shape, per-asset validity window, asset-id → coin-type
mapping.

## Stock `getBalance` / `getCoins` throw against the fork

**Symptom.** `@mysten/sui` `getBalance` / `getCoins` throw client-side
against the fork — measured as
`Cannot read properties of undefined (reading 'includes')`, seeded and
unseeded alike — while other reads work.

**What is happening.** The stock balance surface is broken against
`sui-fork`; `listBalances` / `getAllBalances` work. This is an upstream
gap, not your bug, and not a seeding problem (it throws even for seeded
addresses).

**Fix.** Read balances through the surface that works:

- SDK helpers: `expectBalance(fork, addr, coinType, expected)`,
  `fork.balance(addr, coinType)`, and `selectGasCoins` (which enumerates
  coin objects and decodes balances from BCS content). These are still
  seed-bounded — see the first entry.
- Or the balance proxy (`suiforge/proxy`): `BalanceProxy` synthesizes
  `getBalance` / `listBalances` / `getCoinInfo` (plus
  `getAllBalances` / `getCoins` / `getCoinMetadata` aliases) on top of
  `listBalances`, with full pagination and loud unseeded-address errors.
  It is a library wrapper you wire around your client, not a
  transparent HTTP proxy in the CLI path. Known limits: `getCoinInfo`
  metadata for non-SUI coins is synthesized (name/symbol from the struct
  name, **no fabricated decimals** — supply `opts.coinMetadata` if you
  know them; `synthesized: true` says so), and if the client exposes no
  balance method at all, the `getOwnedObjects` fallback cannot see
  SIP-58 address balances and can under-report.

## Warped past epoch end, but `ctx.epoch()` did not move

**Symptom.** `suiforge warp 90000` (+25 h) succeeds, the Clock advances,
but epoch, validator set, reference gas price, and rewards are
unchanged. Staking/reward assertions do not move.

**What is happening.** This is expected behaviour, measured in Gate 0:
the stock engine has **no epoch advance** (fidelity N3). Warp moves the
Clock object (`0x6`) only. It does not rotate validators or JWKs,
activate the deny-list, change RGP, or distribute rewards — and the
validator set is fictional anyway (N2), so reward/exchange-rate reads
are fork artifacts regardless.

**Fix.** There is no flag to turn on. Restructure the PoC so the
provable leg does not need an epoch boundary (stake/unstake mechanics,
adoption, accounting aborts), and state plainly in the report that the
epoch/rewards leg is unproven on the fork. Never simulate an epoch
transition by warping and asserting as if rewards distributed. See
[the FAQ below](#can-i-advance-the-epoch) and
[fidelity.md](fidelity.md).

## Engine pull succeeded, but the binary will not run (macOS / wrong arch)

**Symptom.** `suiforge engine pull` installs `.suiforge/bin/sui-fork`,
then start fails with `exec format error` (or the binary simply is not
runnable), especially on macOS — including Apple silicon.

**What is happening.** The upstream engine is a **Linux ELF**. On amd64,
pull extracts the digest-pinned linux/x86-64 binary; on arm64 it uses
the `mainnet-v1.85.3-arm64` tag, which is still Linux (aarch64) — and
Both amd64 and arm64 engine digests are pinned and verified on pull. A Linux ELF cannot run natively on
macOS, Apple silicon included. Pull deliberately does not fail after a
verified install just because the binary is not runnable on this host;
`suiforge doctor` is what flags runnability (it sniffs ELF arch vs. host
and names the mismatch).

**Fix.**

- Run SuiForge where the engine runs: a Linux machine, Linux VM, or CI.
  The Node CLI/SDK themselves are cross-platform; the engine binary is
  the constraint. No Docker is required for the engine on Linux.
- Or supply a native `sui-fork` build for your platform and point
  SuiForge at it: `SUIFORGE_ENGINE=/path/to/sui-fork`. A named-but-broken
  path is reported broken rather than silently replaced.
- Wrong-arch on Linux (x86-64 binary on arm64 host or vice versa):
  re-pull so the matching image is used, and check `suiforge doctor` /
  `suiforge engine status` output before debugging anything else.

## Port already in use

**Symptom.** `suiforge start` fails to bind (default port `9000`), or
`doctor` reports the port taken. Exit code `3` (infrastructure).

**What is happening.** Either a fork is already running on that port
(possibly pinned at a different checkpoint — SuiForge refuses to silently
adopt a fork pinned elsewhere), or a non-fork process holds it.
`doctor` distinguishes the two: it probes the port and, if taken, asks
the local binary for `sui-fork status` on loopback to see whether a fork
answers.

**Fix.**

- Already your fork: `suiforge status` to inspect, `suiforge stop` to stop
  it (idempotent), then start again. If it is pinned at the wrong
  checkpoint, stop it first — that refusal is protecting your pin.
- Another process: change `port` in `suiforge.toml` (each project
  directory has its own `.suiforge/` state, so two forks side by side is
  just two ports, e.g. `9000` / `9001`), or stop the other process.
- Do not work around this by binding a non-loopback interface. There is
  no such option, by design (see [security.md](security.md)).

## `Published.toml` guard tripped, or publish refuses

**Symptom.** Publishing fails with
`REFUSING — compilation created/modified .../Published.toml`, or you
cannot find where the fork publish was recorded, or `sui` is not found.

**What is happening.** SuiForge publishes by compiling with
`sui move build` (compiler only, `--no-tree-shaking --build-env
mainnet`), submitting its own Publish PTB over loopback, and recording
to `.suiforge/Pub.fork.toml`. It hash-guards your real `Published.toml`
before/after compilation. If the guard trips, something in the build
touched your mainnet deployment record — exactly the corruption that
`sui client publish` against a fork would cause (the CLI believes the
fork is mainnet).

**Fix.**

- Restore `Published.toml` from version control (`git checkout --
  Published.toml`), verify `git status` is clean, and report the trip —
  it should never happen through SuiForge's own path.
- Never run `sui client publish` / `sui client upgrade` against a fork
  yourself. Use `suiforge publish <move-dir> --as <seeded-addr>`; fork
  records live in `.suiforge/Pub.fork.toml` only.
- No `sui` CLI found: install it, put it on `PATH`, or set
  `SUIFORGE_SUI=/path/to/sui`. It is needed only as a compiler, only for
  publishing. Older CLIs without `--build-env` are retried without the
  flag automatically; real compile errors are surfaced, not retried
  away.
- Publish gas: publishing is computation-heavy (measured ~1.03 SUI of
  computation at gas price 100 for the move-counter example). The
  publisher actor needs enough total SUI (coin objects + address
  balance); seed/fund it accordingly. See also the deal entry below —
  address-balance SUI cannot be split, which surprises people here.

## `invalid read_mask path: transaction.transaction` (stock SDK execute)

**Symptom.** Executing via the stock `@mysten/sui` core
`executeTransaction` against the fork fails with
`invalid read_mask path: transaction.transaction` (also observed:
`transaction.effects`), SDK 1.45.2.

**What is happening.** The stock client's default read mask asks for
paths the fork's gRPC service rejects. Measured in Gate 0: raw gRPC
execution with empty signatures and no (or a valid) read mask works;
the stock default does not.

**Fix.** Execute through SuiForge: `actor.execute(tx)` issues the gRPC
`executeTransaction` itself with `signatures: []` and an explicit valid
read mask (`digest`, `effects`, `events`, `balance_changes`,
`checkpoint`, `timestamp`), and handles gas selection. If you must call
the service directly, pass your own `readMask` with valid paths or omit
it — do not use the stock default against the fork.

## `MainnetRefusalError`: non-loopback RPC endpoint

**Symptom.** `createFork({ rpcUrl: 'https://fullnode.mainnet.sui.io:443' })`
(or any LAN/mainnet URL) throws `MainnetRefusalError` before anything
runs.

**What is happening.** Working as designed. The fork keeps mainnet chain
identity and Sui transactions carry no chain-id, so fork transactions
sent to a real network would be replayable there. Only `127.0.0.1`,
`localhost`, and `::1` are allowed; there is no override.

**Fix.** Attach to your running fork
(`rpcUrl: 'http://127.0.0.1:9000'`), or omit `rpcUrl` and let the SDK
start and own the engine. If you genuinely need mainnet reads, do them
with a separate read-only client in your own code — never as the fork's
transaction endpoint, and never with real keys near fork tooling. See
[security.md](security.md).

## `deal()` cannot fund: whale reads rich but holds no coin objects

**Symptom.** `fork.deal(addr, amount)` / `fork.ephemeral()` fails:
source holds `X` MIST in SUI coin objects, cannot deal `Y` plus gas —
even though the whale's total balance looks plenty.

**What is happening.** `deal` is not minting. It impersonates a seeded
whale and split+transfers from its SUI **coin objects**. SUI held as
SIP-58 address balance is included in total-balance reads but cannot be
split or transferred this way. A whale can read rich and still be
unable to deal. Enumeration is also seed-bounded: an unseeded whale
enumerates empty (first entry).

**Fix.** Seed a whale holding large SUI coin objects (seed the specific
coin objects, not just the address), deal less, or pass an explicit
`{ from }` source that holds coin objects. There is no silent fake
balance fallback — by design. For arbitrary coins, see
[the FAQ below](#can-deal-mint-arbitrary-coins).

## Snapshot/revert throws in attach mode

**Symptom.** `fork.snapshot()` / `fork.revert(id)` throw when the SDK
attached to an already-running fork (`rpcUrl` given).

**What is happening.** Snapshot/revert is stop → copy data directory →
restart, which requires an SDK-owned engine. In attach mode the fork
belongs to `suiforge start`; SuiForge throws rather than guessing. The
test runner likewise only isolates per-test when snapshot/revert exist,
and warns loudly when isolation was requested but unavailable.

**Fix.** Use owned mode (`createFork({ checkpoint, seedAddresses, … })`
without `rpcUrl`) when you need snapshot/revert or per-test isolation.
Note snapshot copies live beside the data dir (`<dataDir>.snapshots/`),
and revert keeps the snapshot so you can revert repeatedly.

## Fork state did not change after editing `suiforge.toml`

**Symptom.** You changed `checkpoint`, `network`, or the seed lists, ran
`suiforge start`, and the fork still shows the old pin/seeds.

**What is happening.** `.suiforge/data/` persists across stop/start —
that is what makes warm resume and multi-session PoCs work. Config
changes do not re-fork existing data in place, and starting against a
port where a fork pinned elsewhere is already running is refused.

**Fix.** `suiforge stop`, remove `.suiforge/data/` (keep `bin/` — no need
to re-pull the engine), then `suiforge start`. Verify with
`suiforge status --json` that `forkedAtCheckpoint` is the pin you
intended before trusting any result.

## FAQ

Short answers, with the honest caveat attached. The long versions live
in [fidelity.md](fidelity.md), [security.md](security.md), and
the entries above.

## How is SuiForge different from Mysten's devstack?

They are different tools for different jobs, built on the same engine.
SuiForge wraps Mysten's `sui-fork` engine directly — it does not
reimplement it and does not depend on devstack.

- **devstack** is Mysten's app-development stack: local dev environment,
  Vite/wallet-oriented tooling for building dApps against a fork.
- **SuiForge** is a security-research tool: checkpoint-pinned fork,
  impersonation cheatcodes with a taint journal, a forge-style test
  runner, a GREEN/YELLOW/RED mainnet-equivalence stamp, and report
  export with a mandatory fidelity footer. Its job is turning a
  suspected mainnet vulnerability into a reproducible multi-transaction
  PoC that states exactly where the fork differs from mainnet.

SuiForge deliberately does not compete on generic dApp features: no watch
mode, no hosted forks, no GraphQL clone, no JSON-RPC shim, no wallet
connectivity claims. If you are building an app, devstack owns that
lane. If you are proving a bug against real mainnet state, that is
SuiForge's wedge. The two complement each other; "built on `sui-fork`"
is printed on the tin.

## How is this different from simulation / `devInspect`?

Simulation answers "what would this one transaction do against current
state?" A fork answers "what happens over this sequence of transactions
against mainnet state at a pinned checkpoint, when writes persist?"

- **State:** simulation reads latest; SuiForge pins a checkpoint and
  fetches byte-identical starting objects at that pin, never "latest".
- **Writes:** simulation discards effects; fork transactions persist,
  seal into local checkpoints, and are visible to later transactions.
  Multi-transaction exploits (setup → trigger → extract, liquidation
  after a drain, freeze-then-probe) need this.
- **Sender:** simulation can assert a sender for one call; SuiForge
  impersonates any address across a whole sequence with empty
  signatures — and taint-logs it, so the report can split privileged
  setup from permissionless exploit.
- **Your own code:** you can publish an attacker package onto the fork
  and have it interact with real protocol objects across transactions.
  Simulation of a package that does not exist on mainnet is not the
  same thing.

The trade: a fork is heavier than a simulate call, enumeration is
seed-bounded, and the fidelity non-guarantees apply (no consensus, no
epoch advance, fictional validators, frozen randomness). See
[fidelity.md](fidelity.md). For a single-call sanity check, simulation
is fine. For a bounty PoC that must show real fund movement or a freeze,
permissionlessly, over multiple transactions — that is what the fork is
for.

## Is SuiForge on npm? How do I install it?

**Not yet.** As of 0.1.0, SuiForge is **unpublished**: nothing has been
published to npm (and no name availability should be assumed from the
package name in `package.json`). `npm install -D suiforge` will not get
you this code today.

What works now, from a checkout of the repository:

```bash
npm install
npm run build
node bin/suiforge engine pull   # pinned, sha256-verified, no Docker
node bin/suiforge init --checkpoint 354795672
node bin/suiforge start
```

A packed tarball (`suiforge-0.1.0.tgz`, produced by `npm pack`) also
installs cleanly into a fresh directory — that path was executed and
verified — after which the same commands are `npx suiforge …`. When/if
the package is published, the intended shape is a single npm package
`suiforge` (bin + library, with `./test`, `./move`, `./stamp`, `./proxy`,
`./oracle`, `./engine` subpath exports). Until then, treat any registry
package of that name as not this project.

Requirements: Node.js ≥ 20, network access on first run (engine pull +
lazy mainnet state fetch), no Docker for the engine. A `sui` CLI is
needed only if you publish Move packages, and then as a compiler only.

## Does it work on macOS?

The CLI and SDK are Node.js and run anywhere Node ≥ 20 runs. The
**engine binary is the constraint**: upstream `sui-fork` ships as a
Linux ELF (`mysten/sui-tools:mainnet-v1.85.3`; the `-arm64` variant is
linux/aarch64, still Linux; both arches are digest-pinned). A Linux
ELF cannot run natively on macOS, Apple silicon included, so
`suiforge engine pull` on a Mac installs a binary that will not execute
there. `suiforge doctor` flags this honestly instead of failing
mysteriously.

Options today: run SuiForge on a Linux machine, in a Linux VM, or in CI;
or supply a native `sui-fork` build for your platform via
`SUIFORGE_ENGINE=/path/to/sui-fork`. There is no native macOS engine
binary in 0.1.0, and this document will not pretend otherwise.

## Can I advance the epoch?

No. The stock engine has no epoch advance (fidelity N3). `suiforge warp`
/ `fork.warp(seconds)` moves the Clock object (`0x6`) only: `ctx.epoch()`
does not move, validators/JWKs do not rotate, the deny-list does not
activate, the reference gas price does not change, and rewards do not
distribute — measured with a +25 h warp, epoch unchanged. The validator
set is fictional from block zero anyway (N2), so staking rewards and
exchange rates on the fork are artifacts regardless of warp.

Consequence: bugs whose trigger is an epoch boundary (reward
distribution, validator rotation, Walrus epoch/committee changes) cannot
be proven end-to-end on the fork today. Prove the leg that does not need
the boundary, and say in the report that the epoch leg is unproven.
Never fake it by warping and asserting as if an epoch turned.

## Can `deal` mint arbitrary coins?

No — and that is deliberate. Foundry's `vm.deal` conjures a balance;
Sui has no equivalent cheatcode, because the fork executes real Move
against real state. Funding an address means moving coins that exist or
minting through a real `TreasuryCap<T>`; pretending otherwise would
manufacture balances a report cannot stand behind.

What 0.1.0 actually does:

- `fork.deal(addr, amountMist)` transfers **SUI** by impersonating a
  seeded whale (or `{ from }`) and split+transferring from its SUI
  **coin objects**. No whale seeded ⇒ clear error, never a silent fake
  balance. SUI held as address balance cannot be split this way, so a
  whale can read rich and still be unable to deal — seed large coin
  objects. `fork.ephemeral()` likewise funds a fresh address from the
  configured whale.
- `fork.dealCoin(addr, coinType, amount)` executes that strategy chain:
  whale transfer of real `Coin<T>` first, TreasuryCap mint second
  (new supply, setup taint), explicit `DealError` last. It never fakes
  a balance, and an exploit-phase dealCoin stamps RED, not YELLOW.
- If you need a hostile/fake coin, publish one: `templates/fake-coin/`
  is a mintable coin with the TreasuryCap to the publisher, published
  onto the fork with `suiforge publish`. Minting via an impersonated
  TreasuryCap owner is possible as an ordinary PTB, but it is
  impersonation taint and supply divergence — setup phase, YELLOW stamp,
  and the report must say so. SUI itself has no TreasuryCap and can
  never be minted this way.

## Can I publish (and upgrade) my own Move package on the fork?

Yes — publish is a first-class, executed path, not a placeholder.
`suiforge publish <move-dir> --as <seeded-addr>` (or `publishPackage`
from `suiforge/move`):

- Compiles with the Sui CLI as **compiler only**
  (`sui move build --dump-bytecode-as-base64 --no-tree-shaking
  --build-env mainnet`). It never runs `sui client publish`/`upgrade`:
  the CLI believes the fork is mainnet and could overwrite your real
  `Published.toml` `[mainnet]` entry. SuiForge hash-guards
  `Published.toml` across compilation and throws if it changed.
- Submits the Publish PTB itself over the loopback fork endpoint
  (empty signatures, impersonating `--as`), transferring the UpgradeCap
  to the actor. Linkage is against real mainnet framework/dependencies,
  so your package can call real protocol objects across transactions.
- Records the publish in `.suiforge/Pub.fork.toml` only. The package ID
  is a fork-local artifact (N9).
- Demonstrated end-to-end by `examples/move-counter/` (publish, create,
  increment, abort, Clock warp, SUI deposit) against the pinned fork.
  Templates for attacker packages, a fake coin, and a flash-loan
  receiver ship in `templates/` as starting points.

Upgrade: `upgradePackage` (library, `suiforge/move`) implements the
canonical authorize → upgrade → commit PTB with original/latest ID
discipline (calls target `latestId`; type identity stays at
`originalId`). In 0.1.0 it is unit-tested with **no live end-to-end run
yet**, there is no CLI upgrade command, and custom upgrade policies
(timelock/multisig drivers) are not supported. Plan PoCs accordingly:
publish is proven, upgrade is implemented-but-unproven-live.

You need a `sui` CLI for compilation (on `PATH` or `SUIFORGE_SUI`), and
the publisher actor needs enough SUI — publish computation measured
~1.03 SUI at gas price 100 for a one-module package, so fund/seed the
actor generously.

## Why does my balance/enumeration read come back empty?

Seeding. Enumeration and balance reads are bounded by the boot-time seed
manifest; an unseeded address enumerates silently empty. Empty means
"not seeded", not "holds nothing". Seed the addresses/objects your PoC
enumerates in `suiforge.toml` (object IDs preferred), restart from a
clean `.suiforge/data/`, and prefer loud reads (`BalanceProxy` throws
`UnseededAddressError` instead of returning a false zero). Full entry:
[the entry above](#empty-enumeration-or-zero-balance-for-an-address-that-holds-funds).

## Why did my transaction abort with 1502 / `invalid_price`?

Stale oracle. Keepers are not forked, prices freeze at the pin, and
validity windows (e.g. 15 s) expire against the fork Clock. Re-pin
fresh, replicate the keeper update in setup, or impersonate the feeder
in setup only (YELLOW). Warping makes it worse. Full entry:
[the entry above](#move-abort-1502--invalid_price-stale-oracle).

## What does the GREEN/YELLOW/RED stamp mean? Can I file a YELLOW?

The stamp grades, from the taint journal alone, what a passing fork PoC
proves about mainnet. GREEN: exploit phase permissionless, no
cheatcodes, no detected randomness/system/epoch dependence, fresh pin —
evidence at the pinned checkpoint, subject to ordering/randomness/epoch/
cost non-guarantees (transitive reads inside a called package are
undetectable from the PTB).
YELLOW: cheatcodes confined to setup and/or a stale pin — real path,
amounts/timing may differ. RED: privileged steps inside the exploit —
payout path only.

Yes, YELLOW is fileable — it is the normal stamp for a PoC that needed
arranging — provided you re-pin and rerun fresh and explain how each
setup step is permissionlessly obtainable. RED must be labelled
path-only. Grading rules and fail-closed details:
[fidelity.md](fidelity.md#the-mainnet-equivalence-stamp).

## Is it safe to point SuiForge at mainnet "just to read"?

No. SuiForge refuses every non-loopback transaction endpoint with
`MainnetRefusalError`, with no override — because the fork keeps mainnet
chain identity and fork transactions are replay-shaped for mainnet. Do
mainnet reads with a separate read-only client in your own code, keep
real keys away from fork tooling entirely, and never expose the fork RPC
beyond loopback. See [security.md](security.md).

## Which checkpoint should I pin?

A recent one, explicitly — SuiForge never forks "latest". Pin in
`suiforge.toml` (`checkpoint = N`), commit that file (the pin + seed
manifest are part of the proof's reproducibility), and re-pin + rerun
before filing: pins older than 24 h stamp YELLOW, oracle prices go
stale against validity windows, and aged pins may stop being fetchable
without an archive provider (N10). If you change the pin, restart from a
clean `.suiforge/data/` so the new pin actually takes effect.

## Still stuck

1. `suiforge doctor` — Node, engine binary/format/version, config, port.
2. `suiforge status --json` — epoch, checkpoint, `forkedAtCheckpoint`.
3. `.suiforge/engine.log` — engine startup failures land here; start
   errors include its tail.
4. Re-check the three silent liars, in order: seeding (empty ≠ zero),
   stale oracle (1502), epoch (warp ≠ epoch). Most "protocol bugs" on a
   fork are one of these three.
