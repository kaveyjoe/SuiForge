<div align="center">

# ForkSUI

### Exact Sui mainnet forks for security research — the way Anvil forks Ethereum

**Real mainnet state at a pinned checkpoint. Real Mysten Move execution.
Persistent multi-transaction writes. Impersonation, Clock warp, Move
publish-on-fork, and a report draft that says exactly what your PoC proves —
and what it does not.**

[![Version](https://img.shields.io/badge/version-0.1.0-blue)](CHANGELOG.md)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Node](https://img.shields.io/badge/node-%3E%3D20-brightgreen)](package.json)

*ForkSUI by [SuiZero](https://suizero.xyz), built by Bibek Kandel
([@kaveyjoe](https://github.com/kaveyjoe)).*

</div>

> **Exact state, exact execution — not exact network, time, randomness, or economics.**

That sentence is the fidelity contract. It is printed in the CLI banner and
in the footer of every exported report, because it is the line between a
fork PoC a triager can trust and one that oversells itself. ForkSUI is an
execution-and-state fork, not a network fork. In this project, "exact" only
ever appears with its object.

**Not simulation. Not `devInspect`. Not a fresh-genesis localnet.**

---

## Table of contents

- [Why ForkSUI exists](#why-forksui-exists)
- [How it compares](#how-it-compares)
- [The fidelity contract](#the-fidelity-contract)
- [Install](#install)
- [Five-minute quickstart](#five-minute-quickstart)
- [Move testing on the fork](#move-testing-on-the-fork)
- [Writing a fork PoC](#writing-a-fork-poc)
- [Cheatcodes](#cheatcodes)
- [The mainnet-equivalence stamp](#the-mainnet-equivalence-stamp)
- [Seeding — read before trusting an empty result](#seeding--read-before-trusting-an-empty-result)
- [Architecture](#architecture)
- [CLI summary](#cli-summary)
- [SDK summary](#sdk-summary)
- [Configuration](#configuration)
- [Safety rails](#safety-rails)
- [Limitations and non-guarantees](#limitations-and-non-guarantees)
- [Verified in 0.1.0](#verified-in-010)
- [Documentation](#documentation)
- [Roadmap](#roadmap)
- [Contributing](#contributing)
- [License and acknowledgements](#license-and-acknowledgements)

---

## Why ForkSUI exists

A Sui security finding counts when it is demonstrated, not asserted: real
fund movement, a freeze, or a brick — permissionlessly, against the real
deployed contracts. Until now the practical options for showing that were
simulation (`devInspect` / dry-run: one transaction, no persisted writes, no
multi-step sequences) or a fresh localnet (real execution, but none of the
mainnet state your bug actually lives in).

ForkSUI closes that gap. It wraps Mysten's own `sui-fork` engine — it does
not reimplement it — and adds the layer a hunter actually touches:

- **Checkpoint-pinned mainnet state**, lazy-fetched byte-identically
  (object ID, version, digest, owner, contents), never "latest".
- **Persistent local writes.** Every transaction executes in Mysten's Move
  VM and is sealed in a local checkpoint, so exploit sequences spanning many
  transactions behave like they would on chain.
- **Impersonation of any address** — multisig, zkLogin, and UpgradeCap
  holders included. Signature verification is skipped; Move input checks,
  ownership, and capability semantics are not.
- **Clock warp, checkpoint advance, deal, snapshot/revert**, and assertions
  (`expectAbort`, `expectEvent`, `expectBalance`, impact assertions for
  drains/freezes/bricks).
- **Move publish- and upgrade-on-fork**, so your attacker package runs
  against real protocol objects in the same test.
- **A taint journal and a GREEN/YELLOW/RED mainnet-equivalence stamp**, so
  the report itself separates "what I arranged with cheatcodes" from "what
  anyone could do permissionlessly".
- **Report export** with the pinned checkpoint, exact rerun command,
  transaction journal, balance table, and a proves / does-not-prove section.

## How it compares

| | Simulation / `devInspect` | Fresh localnet / dev stack | **ForkSUI** |
|---|---|---|---|
| State | Live mainnet, read at call time | Fresh genesis; you deploy everything | **Mainnet state at a pinned checkpoint** |
| Execution | Simulated, single transaction | Real Move VM | **Real Move VM (Mysten Simulacrum)** |
| Writes persist across transactions | No | Yes | **Yes — each tx sealed in a local checkpoint** |
| Multi-transaction exploit sequences | No | Only against your own deployment | **Against real deployed protocol objects** |
| Impersonate any mainnet address | Sender can be spoofed for simulation | Your own accounts only | **Yes, with taint logging** |
| Publish your Move package into the environment | No | Yes | **Yes, onto the fork** |
| Reproducibility | State moves under you | Deterministic, but not mainnet | **Checkpoint + seed manifest + pinned engine digest** |
| Built for | Quick read/simulate checks | dApp development | **Security PoCs and bounty reports** |

Mysten's devstack is the broader local development environment, and
ForkSUI complements it rather than competing with it: ForkSUI is a
security-research layer on top of Mysten's `sui-fork` engine, focused on
pinned-state reproduction, cheatcode honesty, and report export. If you
are building a dApp, start with Mysten's tooling. If you are proving a
mainnet vulnerability, that is what ForkSUI is for.

## The fidelity contract

### What "exact" guarantees

- **Real execution.** Transactions run in Mysten's Move VM at the pinned
  checkpoint's protocol version — not a reimplementation, not simulation.
- **Byte-identical starting objects**, checkpoint-pinned and lazy-fetched.
- **Persistent multi-transaction writes**, each sealed in a local checkpoint.
- **Mainnet ownership/capability semantics** given an asserted sender.
- **Faithful gas metering in units**, and Clock (`0x6`) timestamp control.
- **Deterministic replay** given checkpoint + seed manifest + engine digest.

### What it does not guarantee

The lie ForkSUI never tells: *"If your PoC works here, it works on mainnet,
for the same amounts, across epochs, with the same randomness and
ordering."* The full list is under
[Limitations and non-guarantees](#limitations-and-non-guarantees) and in
[docs/fidelity.md](docs/fidelity.md). The short version: no consensus, no
epoch advance, a fictional validator set, no DKG randomness, seed-bounded
enumeration, and impersonation that manufactures consent — all labelled,
all stamped, none hidden behind the word "exact".

## Install

> **Status:** ForkSUI 0.1.0 is **not yet published to npm**. Until it is,
> install from source. (`npm install forksui` does not work yet — do not
> let any guide tell you otherwise.)

**Requirements**

- Node.js ≥ 20
- Network access on first run (engine pull; lazy mainnet state fetch)
- No Docker — `forksui engine pull` extracts the native `sui-fork` binary
  from the digest-pinned `mysten/sui-tools` image layer over the Docker Hub
  registry API and verifies its sha256
- A `sui` CLI on `PATH` (or `FORKSUI_SUI=/path/to/sui`) **only** if you
  publish Move packages — and then as a compiler only
- Linux x86-64 for the pulled engine binary (see the macOS note under
  [Limitations](#limitations-and-non-guarantees))

```bash
git clone https://github.com/kaveyjoe/ForkSUI.git
cd ForkSUI
npm install
npm run build

# Pull the pinned engine (sui-fork 1.85.3, sha256-verified, no Docker)
node bin/forksui engine pull

# Sanity-check your environment
node bin/forksui doctor
```

Once ForkSUI is published to npm, the same flow becomes
`npm install -D forksui` and `npx forksui …`. The commands below use
`node bin/forksui` from the repository root; substitute `forksui` if the
binary is on your `PATH`.

## Five-minute quickstart

```bash
# 1. Pin a checkpoint and write forksui.toml
node bin/forksui init --checkpoint 354795672

# 2. Start the fork (loopback only; prints the fidelity banner)
node bin/forksui start

# 3. Inspect it — epoch 1338 at this pin
node bin/forksui status
node bin/forksui status --json

# 4. Warp the Clock forward one hour (epoch does NOT advance — see below)
node bin/forksui warp 3600

# 5. Run the shipped examples (*.fork.js modules)
node bin/forksui test examples

# 6. Export a report draft from the last run record
node bin/forksui report --out report.md

# 7. Stop the fork
node bin/forksui stop
```

Every command accepts `--json` (machine-readable stdout; the fidelity
banner moves to stderr). Exit codes: `0` ok, `1` test failure, `2` usage,
`3` infrastructure, `4` seed/abort.

Two habits that matter from day one:

- **The checkpoint pin is part of the PoC.** `354795672` above is the pin
  the shipped examples were verified at. For your own hunt, pin a recent
  checkpoint and record it — a PoC that only works at an old pin may
  already be fixed or drained on mainnet today, and the stamp treats a
  stale pin as YELLOW at best.
- **Seed what you read.** Enumeration and balances are seed-bounded (see
  [Seeding](#seeding--read-before-trusting-an-empty-result)). An empty
  result on an unseeded address means "not seeded", not "holds nothing".

A longer guided tour is in [docs/walkthrough.md](docs/walkthrough.md).

## Move testing on the fork

ForkSUI publishes your own Move package onto the fork and drives it against
real mainnet state in the same test — the attacker-package workflow:

```bash
node bin/forksui publish examples/move-counter --as <seeded-address>
# or run the complete worked example:
node bin/forksui test examples/move-counter
```

Publishing is compiler-only (`sui move build`) plus a ForkSUI-submitted
Publish PTB, recorded in `.forksui/Pub.fork.toml`. It **never** runs
`sui client publish` and never touches your real `Published.toml` — the Sui
CLI believes the fork *is* mainnet (the fork keeps mainnet chain identity)
and can overwrite your `[mainnet]` entry. Upgrade-on-fork is implemented
and unit-tested; it does not have a live end-to-end run yet in 0.1.0, and
custom upgrade policies are not supported.

The shipped [`examples/move-counter/`](examples/move-counter/) example is
the smallest end-to-end proof, executed against the fork at checkpoint
`354795672` (epoch 1338): publish a brand-new package, create a shared
`Counter`, increment it to **42**, assert `EZeroAmount` aborts, warp the real
mainnet Clock `0x6` by 3600 s and assert the delta from object state, and
deposit 0.001 SUI split from the impersonated actor's actual mainnet coin
objects into the new package's vault. Verified output from the 0.1.0 e2e
run (package ID and digest are fork-local artifacts and will differ on
your run):

```text
[move-counter] published packageId=0x5842c9f88ae499ef154b1dd61575641feb32adc2107d4bb6f56b0c5751c12e82 digest=3eXh6r4eXs9kursdbWvGnqDijuyMxfYT3h4Ck4gXVfMq
[move-counter] OK value=42 vault=1000000 MIST clockDeltaMs=3600000
```

Starter packages for common PoC shapes live in
[`templates/`](templates/) (`attacker-package`, `flash-loan`, `fake-coin`):
copy one, rename it, put your exploit entry points in `sources/`, and
publish it with `forksui publish`. The publish subsystem is real and
e2e-verified; the templates are starting points, not finished exploits.

## Writing a fork PoC

A fork test is a `*.fork.js` / `*.fork.mjs` module whose default export is
`async (fork, t) => {}`. Run a directory with `forksui test [dir]`, or a
single module with `forksui run <file>`.

```js
// my-poc.fork.js — run with: forksui test .
import { Transaction } from '@mysten/sui/transactions';
import { expectAbort, expectBalance } from 'forksui';

export default async (fork, t) => {
  const status = await fork.status();
  t.assert(status.forkedAtCheckpoint > 0, 'fork is pinned');

  // --- Privileged setup: taint-logged as setup -------------------------
  fork.phase('setup');
  const attacker = await fork.ephemeral(); // fresh address, funded via deal

  // --- Exploit: from here, nobody's permission may be needed -----------
  fork.phase('exploit');
  const tx = new Transaction();
  tx.moveCall({
    target: '0xPACKAGE::module::function',
    arguments: [tx.object('0xSHARED_OBJECT')],
  });
  const result = await attacker.execute(tx);

  await expectBalance(fork, attacker.address, '0x2::sui::SUI', 1_000_000_000n);
  await expectAbort(attacker.execute(tx)); // second call aborts: drained
};
```

Phase tagging is the author's claim, and the stamp holds you to it:
cheatcodes inside the exploit phase turn the run RED. Run records land in
`.forksui/runs/*.json`; `forksui report` turns one into Markdown with the
pinned checkpoint, exact rerun command, transaction journal, taint split,
balance table, a proves / does-not-prove section, an angles-tried scaffold,
and the fidelity footer. Human-verify the draft before filing — ForkSUI
never submits anything for you.

See [`examples/basic.fork.js`](examples/basic.fork.js) (read-only smoke
test) and [`examples/impersonate-warp.fork.js`](examples/impersonate-warp.fork.js)
(impersonation, deal, warp).

## Cheatcodes

| Foundry / Anvil | ForkSUI | Honest difference |
|---|---|---|
| `vm.prank(addr)` / `--sender` | `fork.as(addr)` | Explicit actor object, no ambient prank state (async-unsafe). Skips signatures only; can impersonate multisig/zkLogin/UpgradeCap holders — consent is manufactured, and the taint journal says so. |
| `vm.deal(addr, amount)` | `fork.deal(addr, amountMist)` | **Not magic minting.** SUI is transferred from a seeded whale (or `opts.from`) by impersonation, drawn from coin objects. No whale seeded ⇒ clear error, never a silent fake balance. Arbitrary-coin `deal` has no uniform equivalent. |
| `vm.warp(timestamp)` | `fork.warp(seconds)` | Moves Clock `0x6` only. Epoch, validators, JWKs, deny-list, reference gas price, and rewards do **not** move. |
| `vm.roll(blockNumber)` | `fork.advanceCheckpoint()` | Seals a new local checkpoint. Post-fork checkpoint numbers are fork-local artifacts. |
| `vm.snapshot()` / `vm.revert()` | `fork.snapshot()` / `fork.revert(id)` | Owned-engine mode only (stop → copy data dir → restart). In attach mode it throws rather than guessing. |
| `vm.expectRevert()` | `expectAbort(promise, code?)` | Distinguishes Move aborts from execution errors; optional abort-code match. |
| `vm.expectEmit()` | `expectEvent(result, typeIncludes)` | Matches event type substring in the execution result. |
| `assertEq(balance)` | `expectBalance(fork, addr, coinType, expected)` | Reads through the balance surface that works on the fork; still seed-bounded. |
| `vm.etch` / `vm.mockCall` | — | **No faithful Sui equivalent.** ForkSUI will not fake one. |
| `anvil --fork-url --fork-block-number` | `forksui init --checkpoint N && forksui start` | Checkpoint-pinned, never "latest"; the seed manifest is part of the pin. |
| `forge test` | `forksui test [dir]` | Discovers `*.fork.js` / `*.fork.mjs`; each default-exports `async (fork, t) => {}`. |

Every cheatcode — impersonate, warp, deal, advance, snapshot, revert,
execute — is written to the **taint journal** with a setup-vs-exploit phase
tag. Full reference: [docs/cheatcodes.md](docs/cheatcodes.md).

## The mainnet-equivalence stamp

Every `forksui test` / `run` prints a stamp computed from the cheatcode
taint journal. It is stored in the run-record JSON (`record.stamp`) and at
the top of the exported report:

- 🟢 **GREEN** — exploit steps permissionless, own funded account, no
  cheatcodes in the exploit phase: fork pass = mainnet pass at the pinned
  checkpoint (subject to the fidelity non-guarantees).
- 🟡 **YELLOW** — cheatcodes in setup only (deal/warp/impersonate-setup)
  or a stale pin: real path, but amounts/timing may differ; re-pin and
  rerun.
- 🔴 **RED** — impersonation, epoch, randomness, or validator reads inside
  the exploit: payout path only, not proven permissionless.

The stamp fails closed: an exploit step it cannot classify is RED. A stamp
must never claim more than the journal proves.

## Seeding — read before trusting an empty result

Seeding is a correctness surface, not a performance knob. Enumeration and
balance reads on the fork are bounded by the boot-time seed manifest:

- **An unseeded address enumerates silently empty.** Measured: 
  `getOwnedObjects` for an address holding many SUI coins on mainnet
  returned `{"objects":[],"cursor":null,"hasNextPage":false}` — no error.
  Empty means "not seeded", **not** "holds nothing". Never report a balance
  or a drain based on an unseeded read.
- **Referencing an object by ID works without seeding** — unseeded objects
  are lazy-fetched exactly. Prefer seeding object IDs over addresses:
  seeding a whale address can mean thousands of objects; seed the specific
  coin/object you need.
- **The stock balance APIs are broken against the fork.** `getBalance` /
  `getCoins` from `@mysten/sui` throw against `sui-fork` (measured, seeded
  and unseeded). ForkSUI ships a compat balance proxy (`forksui/proxy`)
  that synthesizes those reads on top of the surface that works and
  refuses — loudly, with `UnseededAddressError` — to answer for an address
  outside the declared seed set. The SDK's `expectBalance` /
  `selectGasCoins` helpers read through the same working surface.
- Seed everything your PoC enumerates or reads balances for, at `init`
  time, in `forksui.toml`. If a read comes back empty, suspect seeding
  first, protocol second.

## Architecture

ForkSUI owns the researcher layer; Mysten's engine owns execution. Nothing
in ForkSUI reimplements the Move VM, and nothing in the engine knows about
taint, stamps, or reports.

```mermaid
flowchart TB
    subgraph researcher["Researcher layer (ForkSUI, MIT)"]
        CLI["CLI<br/>init · start · test · publish · report · doctor"]
        SDK["SDK + cheatcodes<br/>as · deal · warp · snapshot · expect*"]
        RUNNER["Test runner<br/>*.fork.js discovery"]
        TAINT["Taint journal<br/>setup vs. exploit"]
        STAMP["Stamp<br/>GREEN / YELLOW / RED"]
        REPORT["Report export<br/>rerun command · proves / does-not-prove"]
        PROXY["Balance compat proxy<br/>seed-guarded"]
        MOVE["Move publish / upgrade<br/>compiler-only build + Publish PTB"]
    end
    subgraph engine["Execution layer (Mysten, Apache-2.0)"]
        FORK["sui-fork 1.85.3 (pinned, sha256-verified)<br/>Simulacrum Move VM · lazy state fetch"]
    end
    MAINNET[("Sui mainnet state<br/>at pinned checkpoint")]

    CLI --> SDK
    RUNNER --> SDK
    SDK --> TAINT --> STAMP --> REPORT
    SDK --> PROXY
    CLI --> MOVE
    SDK -->|"loopback gRPC only<br/>empty-signature impersonation"| FORK
    MOVE --> FORK
    FORK -->|"checkpoint-pinned lazy fetch"| MAINNET
```

Engine pin:

| | |
|---|---|
| Engine | Mysten `sui-fork 1.85.3` |
| Image tag | `mysten/sui-tools:mainnet-v1.85.3` (arm64: `mainnet-v1.85.3-arm64`) |
| Manifest digest | `sha256:14b9567daae9a0551a5a3e80023fb530dc6c67fd78a43fc55d02ac5491c3fa14` |
| Layer digest (amd64) | `sha256:7733b197e9174a4d0d83624e4addd543bd38423f1a6ccf8da37dc0878a5b4e16` |
| SDK dependency | `@mysten/sui 1.45.2` |

`forksui engine pull` verifies the layer sha256 against the pin before
extracting the binary. Engine discovery order: `$FORKSUI_ENGINE`,
`.forksui/bin/sui-fork`, `~/.forksui/bin/sui-fork`, `sui-fork` on `PATH`.
Design detail: [docs/architecture.md](docs/architecture.md).

## CLI summary

```text
forksui init [--checkpoint N] [--port P] [--network X] [--force]
forksui start | stop | status
forksui warp <seconds>
forksui advance
forksui test [dir] [--no-isolation]
forksui run <file>
forksui publish <dir> --as <addr>
forksui report [--out <file>]        # --out - prints to stdout
forksui doctor
forksui engine pull | status
```

Global flags: `--json`, `--help`, `--version`. Exit codes: `0` ok,
`1` test/script failure, `2` usage (including bad config), `3`
infrastructure, `4` seed/abort. Full reference:
[docs/cli-reference.md](docs/cli-reference.md).

## SDK summary

```js
import { createFork, expectAbort, expectBalance } from 'forksui';
import { Transaction } from '@mysten/sui/transactions';

// Attach to a running fork (loopback only — mainnet URLs are refused),
// or omit rpcUrl to have the SDK start and own the engine.
const fork = await createFork({
  rpcUrl: 'http://127.0.0.1:9000',
  whale: '0x…', // seeded, funded address deal()/ephemeral() draw from
});

console.log(await fork.status()); // { epoch, checkpoint, timestampMs, … }

const attacker = await fork.ephemeral(); // fresh address, funded via deal
const whale = fork.as('0x…');            // impersonated sender

fork.phase('exploit');
const tx = new Transaction();
tx.moveCall({
  target: '0xPACKAGE::module::function',
  arguments: [tx.object('0xSHARED_OBJECT')],
});
const result = await attacker.execute(tx); // digest, effects, balanceChanges

await fork.warp(3600);                     // Clock +1h (epoch unchanged)
await fork.advanceCheckpoint();
await expectAbort(attacker.execute(tx));
await expectBalance(fork, attacker.address, '0x2::sui::SUI', 1_000_000_000n);

await fork.close();
```

Package exports: `forksui` (SDK), `forksui/test` (runner), `forksui/move`
(publish/upgrade, PTB helpers), `forksui/stamp`, `forksui/proxy` (balance
compat proxy), `forksui/oracle` (oracle-staleness helpers and seed-closure
checklist), `forksui/engine`. Snapshot/revert requires an SDK-owned engine
(started via `createFork` without `rpcUrl`); in attach mode it throws
rather than guessing. Full reference:
[docs/sdk-reference.md](docs/sdk-reference.md).

## Configuration

One flat file, `forksui.toml`, written by `forksui init`:

```toml
network = "mainnet"
checkpoint = 354795672
port = 9000
seed_addresses = ["0x…"]   # addresses whose owned objects you will enumerate
seed_objects = ["0x…"]     # individual object IDs (preferred — see Seeding)
whale = "0x…"              # funded address deal()/ephemeral() draw from
```

Unknown keys are an error, not ignored — a typo like `seed_adresses` must
never silently unseed a fork. State lives under `.forksui/` (`data/`,
`state.json`, `runs/`, `bin/`, `Pub.fork.toml`); add it to your
`.gitignore` (the shipped one already does). Nothing in `.forksui/` is a
mainnet deployment record. Environment overrides: `FORKSUI_ENGINE` (engine
binary path), `FORKSUI_SUI` (Move compiler path). Full reference:
[docs/configuration.md](docs/configuration.md).

## Safety rails

- **Loopback only.** The SDK and CLI refuse any non-loopback RPC endpoint
  (`MainnetRefusalError`). Pointing ForkSUI at
  `https://fullnode.mainnet.sui.io:443` is an error and zero transactions
  are sent. This is covered by a permanent test.
- **No real keys.** Impersonation needs no keystore and ForkSUI never loads
  one. Because the fork keeps mainnet chain identity, a transaction built
  for the fork is replay-shaped for mainnet — keep real keys away from
  fork tooling entirely.
- **Never `sui client publish` / `sui client upgrade` against a fork.**
  Use `forksui publish`; it records to `.forksui/Pub.fork.toml` and leaves
  your real `Published.toml` untouched (hash-guarded in tests).
- **Fork labelling.** The start banner, the stamp, and every report carry
  the fidelity line, so fork artifacts can't quietly pass as mainnet facts.

See [docs/security.md](docs/security.md) and [SECURITY.md](SECURITY.md).

## Limitations and non-guarantees

Honest list; none of these are hidden behind the word "exact":

1. **No consensus.** No Mysticeti, no shared-object races, no congestion
   cancellation, no equivocation. Ordering is serial and author-chosen.
   Absence of a race on the fork proves nothing.
2. **Validator set is fictional from block zero** (one local test
   validator). Validator reads, staking rewards, exchange rates, and total
   stake are fork artifacts. This hits liquid-staking protocols
   immediately.
3. **No epoch advance.** Warping past epoch end does **not** move
   `ctx.epoch()`, rotate validators or JWKs, activate the deny-list, change
   the reference gas price, or distribute rewards. Measured: +25 h warp,
   epoch unchanged. Protocols whose bug needs an epoch boundary cannot be
   proven end-to-end on the fork today — say so in the report; never fake it.
4. **Randomness (`0x8`) has no DKG** on the fork: frozen / predictable /
   operator-set. A fork "win" proves the payout path, not exploitability.
5. **SUI-denominated costs are indicative only** (reference gas price and
   storage fund are committee economics).
6. **Owned-object locking / fast-path timing is not reproduced.**
7. **Impersonation manufactures consent.** Multisig thresholds, zkLogin
   proofs, sponsors, and timelocks are bypassed by construction. Reports
   must list impersonated addresses — the taint journal does this for you,
   split by setup vs. exploit phase.
8. **Enumeration and balances are seed-bounded.** Unseeded addresses
   enumerate silently empty; the balance proxy refuses unseeded reads, but
   it cannot discover what the engine was booted with — declare the same
   seed set. `getCoinInfo` metadata is synthesized: SUI is exact, other
   coins get no fabricated decimals (supply them via options if you know
   them).
9. **`deal` is whale-funded transfer, not minting**, SUI only, drawn from
   coin objects — address balance cannot be split, so a whale whose SUI
   sits mostly in address balance funds less than its total suggests.
   `ephemeral()` likewise needs a configured whale.
10. **Snapshot/revert requires an SDK-owned engine** (stop → copy data dir
    → restart; attach mode throws).
11. **Upgrade-on-fork is unit-tested, not yet live-e2e-verified**, and
    custom upgrade policies are not supported.
12. **macOS:** the pulled engine binary is a Linux ELF (the upstream image
    is Linux), so on a Mac run ForkSUI in CI or a Linux VM, or set
    `FORKSUI_ENGINE` to a native `sui-fork` build. `forksui doctor` flags
    this honestly instead of failing mysteriously. The arm64 engine pull
    uses the `-arm64` image tag; arm64 digests are not pinned yet, so
    layers are checked against their own manifest rather than a fixed pin.
13. **Post-fork versions, digests, package IDs, and checkpoints are
    fork-local artifacts**, not mainnet facts.
14. **Reproducibility depends on upstream checkpoint retention** and
    engine/protocol-version match. Aged pins may need an archive provider.
15. **External systems are not forked:** bridges, Walrus epoch/committee,
    oracle keepers, Seal key servers, anything off-chain. (Oracle-dependent
    PoCs need the seed-closure and staleness helpers in `forksui/oracle`;
    a stale oracle aborting on the fork is a fence to report, not a bug
    in your PoC.)
16. **The fork keeps mainnet chain identity** — a replay footgun. The
    safety rails exist because of this; never point real keys at a fork.
17. **No GraphQL clone, no JSON-RPC shim, no hosted forks, no watch mode.**
    ForkSUI is a security-research tool, not a generic dApp dev stack.

## Verified in 0.1.0

Numbers below are measured, on the stated machine, not guarantees for
yours. Full evidence: [BUILD-REPORT.md](BUILD-REPORT.md).

- **300 unit tests pass** (304 total, 4 e2e-guarded skipped), strict
  TypeScript, including the mainnet-refusal safety test.
- **39/39 end-to-end tests pass** against a real mainnet fork pinned at
  checkpoint `354795672` (epoch 1338): impersonation, multi-transaction
  persistence, warp, Move publish-on-fork (counter = 42), report + stamp.
- **Clean-directory install + quickstart executed** from the packed
  tarball: init → start → warp → test (YELLOW stamp) → report → stop →
  doctor, plus a checksum-verified engine pull with no Docker.
- **Benchmarks** (x86-64 VM, this build machine): cold boot **2.60 s** at
  **54.7 MiB RSS**, warm resume 1.91 s, status median 321 ms, warp median
  920 ms, peak RSS 66.6 MiB.

## Documentation

Start at [docs/index.md](docs/index.md).

| Guide | What it covers |
|---|---|
| [Walkthrough](docs/walkthrough.md) | Zero to a stamped fork PoC report |
| [CLI reference](docs/cli-reference.md) | Every command, flag, and exit code |
| [SDK reference](docs/sdk-reference.md) | `createFork`, actors, assertions, subpath exports |
| [Cheatcodes](docs/cheatcodes.md) | Foundry mapping and honest differences |
| [Configuration](docs/configuration.md) | `forksui.toml`, seeding, environment variables |
| [Fidelity](docs/fidelity.md) | Guarantees, non-guarantees, and how to word a report |
| [Security](docs/security.md) | Loopback rails, key hygiene, replay footgun |
| [Troubleshooting](docs/troubleshooting.md) | Empty reads, stale oracles, engine problems |
| [FAQ](docs/faq.md) | Short answers, including "is this mainnet?" (no) |
| [Architecture](docs/architecture.md) | Engine boundary, taint, stamp, report pipeline |

## Roadmap

Direction, not promises — items land when they are verified, not when they
are announced:

- Publish to npm (`npm install -D forksui`) once the release is cut.
- Native macOS engine story and a pinned arm64 engine digest.
- Live end-to-end verification of upgrade-on-fork, then custom policies.
- Epoch-advance investigation with upstream — the single biggest fidelity
  gap for staking/rewards protocols.
- More acceptance PoCs against real protocols, guarded and never
  fake-passing.

## Contributing

Issues and pull requests are welcome — especially fidelity reports: if
ForkSUI ever lets a fork artifact pass as a mainnet fact, that is a bug in
ForkSUI, and we want to know. Read [CONTRIBUTING.md](CONTRIBUTING.md)
first; security reports go through [SECURITY.md](SECURITY.md), not public
issues.

## License and acknowledgements

ForkSUI is [MIT-licensed](LICENSE) — © 2026 SuiZero team.

ForkSUI is built on Mysten Labs' `sui-fork` engine and `@mysten/sui` SDK,
both Apache-2.0; see [NOTICE.md](NOTICE.md) for attribution. ForkSUI is an
independent SuiZero project and is **not affiliated with, endorsed by, or
sponsored by Mysten Labs**. "Sui" and related marks belong to their owners.

---

<div align="center">

**Exact state, exact execution — not exact network, time, randomness, or economics.**

*Prove it on the fork. Stamp it honestly. Then file it.*

</div>
