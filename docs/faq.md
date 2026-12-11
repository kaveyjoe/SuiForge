# FAQ

Short answers, with the honest caveat attached. The long versions live
in [fidelity.md](fidelity.md), [security.md](security.md), and
[troubleshooting.md](troubleshooting.md).

## How is ForkSUI different from Mysten's devstack?

They are different tools for different jobs, built on the same engine.
ForkSUI wraps Mysten's `sui-fork` engine directly — it does not
reimplement it and does not depend on devstack.

- **devstack** is Mysten's app-development stack: local dev environment,
  Vite/wallet-oriented tooling for building dApps against a fork.
- **ForkSUI** is a security-research tool: checkpoint-pinned fork,
  impersonation cheatcodes with a taint journal, a forge-style test
  runner, a GREEN/YELLOW/RED mainnet-equivalence stamp, and report
  export with a mandatory fidelity footer. Its job is turning a
  suspected mainnet vulnerability into a reproducible multi-transaction
  PoC that states exactly where the fork differs from mainnet.

ForkSUI deliberately does not compete on generic dApp features: no watch
mode, no hosted forks, no GraphQL clone, no JSON-RPC shim, no wallet
connectivity claims. If you are building an app, devstack owns that
lane. If you are proving a bug against real mainnet state, that is
ForkSUI's wedge. The two complement each other; "built on `sui-fork`"
is printed on the tin.

## How is this different from simulation / `devInspect`?

Simulation answers "what would this one transaction do against current
state?" A fork answers "what happens over this sequence of transactions
against mainnet state at a pinned checkpoint, when writes persist?"

- **State:** simulation reads latest; ForkSUI pins a checkpoint and
  fetches byte-identical starting objects at that pin, never "latest".
- **Writes:** simulation discards effects; fork transactions persist,
  seal into local checkpoints, and are visible to later transactions.
  Multi-transaction exploits (setup → trigger → extract, liquidation
  after a drain, freeze-then-probe) need this.
- **Sender:** simulation can assert a sender for one call; ForkSUI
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

## Is ForkSUI on npm? How do I install it?

**Not yet.** As of 0.1.0, ForkSUI is **unpublished**: nothing has been
published to npm (and no name availability should be assumed from the
package name in `package.json`). `npm install -D forksui` will not get
you this code today.

What works now, from a checkout of the repository:

```bash
npm install
npm run build
node bin/forksui engine pull   # pinned, sha256-verified, no Docker
node bin/forksui init --checkpoint 354795672
node bin/forksui start
```

A packed tarball (`forksui-0.1.0.tgz`, produced by `npm pack`) also
installs cleanly into a fresh directory — that path was executed and
verified — after which the same commands are `npx forksui …`. When/if
the package is published, the intended shape is a single npm package
`forksui` (bin + library, with `./test`, `./move`, `./stamp`, `./proxy`,
`./oracle`, `./engine` subpath exports). Until then, treat any registry
package of that name as not this project.

Requirements: Node.js ≥ 20, network access on first run (engine pull +
lazy mainnet state fetch), no Docker for the engine. A `sui` CLI is
needed only if you publish Move packages, and then as a compiler only.

## Does it work on macOS?

The CLI and SDK are Node.js and run anywhere Node ≥ 20 runs. The
**engine binary is the constraint**: upstream `sui-fork` ships as a
Linux ELF (`mysten/sui-tools:mainnet-v1.85.3`; the `-arm64` variant is
linux/aarch64, still Linux, and its digests are not pinned yet). A Linux
ELF cannot run natively on macOS, Apple silicon included, so
`forksui engine pull` on a Mac installs a binary that will not execute
there. `forksui doctor` flags this honestly instead of failing
mysteriously.

Options today: run ForkSUI on a Linux machine, in a Linux VM, or in CI;
or supply a native `sui-fork` build for your platform via
`FORKSUI_ENGINE=/path/to/sui-fork`. There is no native macOS engine
binary in 0.1.0, and this document will not pretend otherwise.

## Can I advance the epoch?

No. The stock engine has no epoch advance (fidelity N3). `forksui warp`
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
- Arbitrary-coin dealing has no uniform equivalent. A pure planning
  layer (`planDeal`, exported from the SDK) describes the strategy
  chain — whale transfer of real `Coin<T>` first, TreasuryCap mint
  second, explicit failure last — but in 0.1.0 the executor wired into
  `deal()` is the SUI whale-transfer path only. Do not read the planner
  as a shipped arbitrary-coin `dealCoin`.
- If you need a hostile/fake coin, publish one: `templates/fake-coin/`
  is a mintable coin with the TreasuryCap to the publisher, published
  onto the fork with `forksui publish`. Minting via an impersonated
  TreasuryCap owner is possible as an ordinary PTB, but it is
  impersonation taint and supply divergence — setup phase, YELLOW stamp,
  and the report must say so. SUI itself has no TreasuryCap and can
  never be minted this way.

## Can I publish (and upgrade) my own Move package on the fork?

Yes — publish is a first-class, executed path, not a placeholder.
`forksui publish <move-dir> --as <seeded-addr>` (or `publishPackage`
from `forksui/move`):

- Compiles with the Sui CLI as **compiler only**
  (`sui move build --dump-bytecode-as-base64 --no-tree-shaking
  --build-env mainnet`). It never runs `sui client publish`/`upgrade`:
  the CLI believes the fork is mainnet and could overwrite your real
  `Published.toml` `[mainnet]` entry. ForkSUI hash-guards
  `Published.toml` across compilation and throws if it changed.
- Submits the Publish PTB itself over the loopback fork endpoint
  (empty signatures, impersonating `--as`), transferring the UpgradeCap
  to the actor. Linkage is against real mainnet framework/dependencies,
  so your package can call real protocol objects across transactions.
- Records the publish in `.forksui/Pub.fork.toml` only. The package ID
  is a fork-local artifact (N9).
- Demonstrated end-to-end by `examples/move-counter/` (publish, create,
  increment, abort, Clock warp, SUI deposit) against the pinned fork.
  Templates for attacker packages, a fake coin, and a flash-loan
  receiver ship in `templates/` as starting points.

Upgrade: `upgradePackage` (library, `forksui/move`) implements the
canonical authorize → upgrade → commit PTB with original/latest ID
discipline (calls target `latestId`; type identity stays at
`originalId`). In 0.1.0 it is unit-tested with **no live end-to-end run
yet**, there is no CLI upgrade command, and custom upgrade policies
(timelock/multisig drivers) are not supported. Plan PoCs accordingly:
publish is proven, upgrade is implemented-but-unproven-live.

You need a `sui` CLI for compilation (on `PATH` or `FORKSUI_SUI`), and
the publisher actor needs enough SUI — publish computation measured
~1.03 SUI at gas price 100 for a one-module package, so fund/seed the
actor generously.

## Why does my balance/enumeration read come back empty?

Seeding. Enumeration and balance reads are bounded by the boot-time seed
manifest; an unseeded address enumerates silently empty. Empty means
"not seeded", not "holds nothing". Seed the addresses/objects your PoC
enumerates in `forksui.toml` (object IDs preferred), restart from a
clean `.forksui/data/`, and prefer loud reads (`BalanceProxy` throws
`UnseededAddressError` instead of returning a false zero). Full entry:
[troubleshooting.md](troubleshooting.md#empty-enumeration-or-zero-balance-for-an-address-that-holds-funds).

## Why did my transaction abort with 1502 / `invalid_price`?

Stale oracle. Keepers are not forked, prices freeze at the pin, and
validity windows (e.g. 15 s) expire against the fork Clock. Re-pin
fresh, replicate the keeper update in setup, or impersonate the feeder
in setup only (YELLOW). Warping makes it worse. Full entry:
[troubleshooting.md](troubleshooting.md#move-abort-1502--invalid_price-stale-oracle).

## What does the GREEN/YELLOW/RED stamp mean? Can I file a YELLOW?

The stamp grades, from the taint journal alone, what a passing fork PoC
proves about mainnet. GREEN: exploit phase permissionless, no
cheatcodes, fresh pin — fork pass = mainnet pass at the pinned
checkpoint, subject to ordering/randomness/epoch/cost non-guarantees.
YELLOW: cheatcodes confined to setup and/or a stale pin — real path,
amounts/timing may differ. RED: privileged steps inside the exploit —
payout path only.

Yes, YELLOW is fileable — it is the normal stamp for a PoC that needed
arranging — provided you re-pin and rerun fresh and explain how each
setup step is permissionlessly obtainable. RED must be labelled
path-only. Grading rules and fail-closed details:
[fidelity.md](fidelity.md#the-mainnet-equivalence-stamp).

## Is it safe to point ForkSUI at mainnet "just to read"?

No. ForkSUI refuses every non-loopback transaction endpoint with
`MainnetRefusalError`, with no override — because the fork keeps mainnet
chain identity and fork transactions are replay-shaped for mainnet. Do
mainnet reads with a separate read-only client in your own code, keep
real keys away from fork tooling entirely, and never expose the fork RPC
beyond loopback. See [security.md](security.md).

## Which checkpoint should I pin?

A recent one, explicitly — ForkSUI never forks "latest". Pin in
`forksui.toml` (`checkpoint = N`), commit that file (the pin + seed
manifest are part of the proof's reproducibility), and re-pin + rerun
before filing: pins older than 24 h stamp YELLOW, oracle prices go
stale against validity windows, and aged pins may stop being fetchable
without an archive provider (N10). If you change the pin, restart from a
clean `.forksui/data/` so the new pin actually takes effect.
