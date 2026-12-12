<div align="center">

<img src="https://raw.githubusercontent.com/suizero/SuiForge/main/assets/logo.png" alt="SuiForge — anvil and droplet logo" width="340" />

# SuiForge

### The Sui Mainnet & Testnet Fork Testing Framework

**Fork. Execute. Simulate. Verify.**

*Open-source developer infrastructure*

[![npm version](https://img.shields.io/npm/v/suiforge.svg)](https://www.npmjs.com/package/suiforge)
[![GitHub release](https://img.shields.io/github/v/release/suizero/SuiForge)](https://github.com/suizero/SuiForge/releases)
[![npm downloads](https://img.shields.io/npm/dm/suiforge.svg)](https://www.npmjs.com/package/suiforge)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Node](https://img.shields.io/badge/node-%3E%3D22-brightgreen.svg)](package.json)
[![ESM](https://img.shields.io/badge/module-ESM-blue.svg)](package.json)

**Real mainnet and testnet state at a pinned checkpoint.
Real Mysten Move execution. Persistent multi-transaction writes.
Impersonation, Clock warp, Move publish-on-fork — and a report draft
that states exactly what your proof of concept proves, and what it
does not.**

Fork **mainnet or testnet** end-to-end: `network = "mainnet" | "testnet"`
(devnet also wired, bounded by resets and the pinned engine's protocol
ceiling). Mainnet is the flagship — only mainnet carries the GREEN
equivalence stamp; testnet caps at YELLOW and proves nothing about
mainnet (see
[Limitations](docs/limitations.md#23-multi-network-bounds-testnetdevnet)).

```bash
npm install -D suiforge
```

*SuiForge by [SuiZero](https://suizero.xyz).*

</div>

---

> [!IMPORTANT]
> **Exact state, exact execution — not exact network, time, randomness, or economics.**

That sentence is the fidelity contract. It appears in the CLI banner and
in the footer of every exported report, because it is the line between a
fork PoC a triager can trust and one that oversells itself. SuiForge is
an execution-and-state fork, not a network fork. In this project,
"exact" only ever appears with its object.

**Not simulation. Not `devInspect`. Not a fresh-genesis localnet.**

## Contents

- [Why SuiForge](#why-suiforge)
- [Who it is for](#who-it-is-for)
- [Features](#features)
- [How it compares](#how-it-compares)
- [Install](#install)
- [Quickstart](#quickstart)
- [Writing a fork PoC](#writing-a-fork-poc)
- [Exploit reproduction](#exploit-reproduction)
- [Security evidence](#security-evidence)
- [Cheatcodes](#cheatcodes)
- [The mainnet-equivalence stamp](#the-mainnet-equivalence-stamp)
- [Architecture](#architecture)
- [CLI reference](#cli-reference)
- [SDK reference](#sdk-reference)
- [Safety rails](#safety-rails)
- [Limitations](#limitations)
- [Documentation](#documentation)
- [Roadmap](#roadmap)
- [Contributing](#contributing)
- [Security](#security)
- [License and acknowledgements](#license-and-acknowledgements)

---

## Why SuiForge

A Sui security finding counts when it is demonstrated, not asserted:
real fund movement, a freeze, or a brick — permissionlessly, against
the real deployed contracts.

The usual tools stop one step short of that demonstration:

- **Simulation (`devInspect`)** reads live mainnet state, but executes a
  single transaction with no persisted writes. Multi-step exploits
  cannot be sequenced, and the state moves under you between runs.
- **A fresh localnet** gives real Move execution, but none of the
  mainnet state your bug lives in — no real pools, vaults, caps, or
  balances.

SuiForge closes that gap. It wraps Mysten's own `sui-fork` engine — it
does not reimplement it — and adds the layer a researcher actually
touches: checkpoint pinning, seeding discipline, cheatcodes with a
taint journal, a mainnet-equivalence stamp, and report export.

## Who it is for

| Audience | What SuiForge gives them |
|---|---|
| **Bug bounty hunters** | A reproducible, checkpoint-pinned PoC with a stamp and a report draft a triager can rerun |
| **Smart contract auditors** | Real deployed state and real execution to confirm or kill a candidate finding before it is filed |
| **Security researchers** | Impersonation, warp, snapshot/revert, and impact assertions for multi-transaction exploit sequences |
| **Protocol developers** | A way to test against live protocol objects — including publishing your own Move package onto the fork — before touching mainnet |

Building a dApp from scratch? Start with Mysten's local development
tooling. Proving something about deployed mainnet contracts? That is
what SuiForge is for.

## Features

| Capability | Detail |
|---|---|
| **Checkpoint-pinned fork** | Mainnet state lazy-fetched byte-identically (object ID, version, digest, owner, contents) at a pinned checkpoint — never "latest" |
| **Multi-network** | `network = "mainnet" \| "testnet" \| "devnet"` forks that chain's state end-to-end (per-network GraphQL verification, explorer links, gas price, Move build env). Only mainnet carries the GREEN equivalence stamp — testnet/devnet cap at YELLOW and prove nothing about mainnet; devnet resets and the pinned engine's protocol ceiling bound them (see [Limitations](docs/limitations.md#23-multi-network-bounds-testnetdevnet)) |
| **Persistent writes** | Every transaction executes in Mysten's Move VM and is sealed in a local checkpoint; multi-transaction sequences carry state across local checkpoints |
| **Impersonation** | Act as any address — multisig, zkLogin, and UpgradeCap holders included. Signature verification is skipped; Move input checks, ownership, and capability semantics are not |
| **Funding cheatcodes** | `deal` (SUI) and `dealCoin` (any coin type): whale-funded transfer first, verified TreasuryCap mint as fallback — never a fake balance |
| **Time control** | Clock warp (`warp`) and checkpoint advance, journalled like every cheatcode |
| **Snapshot / revert** | Stop-copy-restart snapshots on an SDK-owned engine for branching exploit attempts |
| **Move publish-on-fork** | Compiler-only build plus a SuiForge Publish PTB; your attacker package runs against real protocol objects in the same test. Upgrade helpers included (unit-tested) |
| **Object auto-resolution** | Bare `tx.object(id)` resolves owner kind and mutability against fork state at build time |
| **Dynamic fields** | List, read-by-name, and closure helpers — with enumeration honestly fenced as local-writes-only (see [Limitations](#limitations)) |
| **Assertions** | `expectAbort`, `expectEvent`, `expectBalance`, and impact assertions (`expectDrain`, `expectFrozen`, `expectBricked`, balance-delta measurement) |
| **Taint journal + stamp** | Every privileged operation recorded by phase (setup vs. exploit); every run stamped GREEN, YELLOW, or RED |
| **Report export** | Markdown draft with pinned checkpoint, exact rerun command, transaction journal, balance table, and a proves / does-not-prove section |
| **Digest-pinned engine** | `sui-fork 1.85.3` for Linux x86-64 and arm64: manifest, layer, and binary sha256 pinned and verified on pull and before ambient execution |
| **Oracle helpers** | Price-staleness checks against fork time, stale-oracle abort detection, refresh planning, seed-closure checklist |

## How it compares

| | Simulation / `devInspect` | Fresh localnet / dev stack | Raw `sui-fork` | **SuiForge** |
|---|---|---|---|---|
| State | Live mainnet, read at call time | Fresh genesis; you deploy everything | Mainnet state, lazy-fetched | **Mainnet state at a pinned checkpoint** |
| Execution | Simulated, single transaction | Real Move VM | Real Move VM (Simulacrum) | **Real Move VM (Simulacrum)** |
| Writes persist | No | Yes | Yes | **Yes — each tx sealed in a local checkpoint** |
| Multi-tx sequences | No | Against your own deployment | Yes | **Against real deployed protocol objects** |
| Impersonate any address | Sender spoofed for simulation | Your own accounts only | Engine-level | **Yes, taint-logged by phase** |
| Publish your Move package | No | Yes | Manual | **Yes, onto the fork, with records** |
| Cheatcodes + assertions | No | Test-framework dependent | No | **Yes, with honest differences documented** |
| Equivalence stamp / report | No | No | No | **GREEN/YELLOW/RED stamp + report draft** |
| Reproducibility | State moves under you | Deterministic, not mainnet | Depends on operator discipline | **Checkpoint + seed manifest + pinned engine digest** |
| Built for | Quick read/simulate checks | dApp development | Engine consumers | **Security PoCs and bounty reports** |

SuiForge complements Mysten's tooling as a security-research layer on
Mysten's `sui-fork` engine; it does not replace the engine or the
broader local development environment.

---

## Install

```bash
npm install -D suiforge
npx suiforge --version
```

**Requirements**

| Requirement | Detail |
|---|---|
| Node.js | ≥ 22 (24 recommended), ESM only |
| Network | Required on first run (engine pull, lazy state fetch) |
| Docker | Not required — the engine is pulled over the registry API and sha256-verified |
| Platform | Linux x86-64 or arm64 for the pulled engine. On macOS, use a Linux VM/CI or a native build via `SUIFORGE_ENGINE`; `suiforge doctor` flags this |
| `sui` CLI | Only if you publish Move packages, and then as a compiler only |
| TypeScript (optional) | Types ship for every `exports` subpath; CI typechecks a consumer against the packed tarball with `moduleResolution: "NodeNext"`. Install `@types/node` if you typecheck with `skipLibCheck: false` (the declarations reference Node globals such as `Buffer`) |

From source instead:

```bash
git clone https://github.com/suizero/SuiForge.git
cd SuiForge
npm install
npm run build
node bin/suiforge doctor
```

## Quickstart

Zero to a stamped fork run:

```bash
# 1. Pull the pinned engine binary (sui-fork 1.85.3, sha256-verified, no Docker)
npx suiforge engine pull

# 2. Pin a checkpoint and write suiforge.toml + .suiforge/ layout
npx suiforge init --checkpoint 354795672

# 3. Check your environment before blaming the fork
npx suiforge doctor

# 4. Start the fork (loopback only; prints the fidelity banner)
npx suiforge start

# 5. Inspect it — epoch 1338 at this pin
npx suiforge status

# 6. Run fork tests (*.fork.js / *.fork.mjs)
npx suiforge test

# 7. Export the stamped report draft
npx suiforge report --out report.md

# 8. Stop the fork
npx suiforge stop
```

Every command accepts `--json` for machine-readable output. Exit codes:
`0` ok, `1` test failure, `2` usage (including bad config),
`3` infrastructure, `4` seed/abort.

Two habits from day one:

> [!NOTE]
> **The checkpoint pin is part of the PoC.** Pin a recent checkpoint for
> your own hunt and record it — a PoC that only works at an old pin may
> already be fixed on mainnet, and the stamp treats a stale pin as
> YELLOW at best.

> [!WARNING]
> **Seed what you read.** Enumeration and balances are seed-bounded; an
> empty result on an unseeded address means "not seeded", not "holds
> nothing". Prefer `seed_objects` (object IDs) over `seed_addresses`.

Full guide: [docs/quickstart.md](docs/quickstart.md).

## Writing a fork PoC

A fork test is a `*.fork.js` module whose default export is
`async (fork, t) => {}`. Run it with `suiforge test [dir]` or
`suiforge run <file>`.

```js
// my-poc.fork.js — run with: suiforge test .
import { Transaction } from '@mysten/sui/transactions';
import { expectAbort, expectBalance } from 'suiforge';

export default async (fork, t) => {
  fork.phase('setup');                     // privileged arrangement
  const attacker = await fork.ephemeral(); // fresh, funded via deal

  fork.phase('exploit');                   // permissionless from here
  const tx = new Transaction();
  tx.moveCall({
    target: '0xPACKAGE::module::function',
    arguments: [tx.object('0xSHARED_OBJECT')], // auto-resolved on fork
  });
  await attacker.execute(tx);

  await expectBalance(fork, attacker.address, '0x2::sui::SUI', 1_000_000_000n);
  await expectAbort(attacker.execute(tx)); // second call aborts: drained
};
```

Phase tagging is the author's claim, and the stamp holds you to it:
cheatcodes inside the exploit phase turn the run RED. Run records land
in `.suiforge/runs/*.json`; `suiforge report` turns one into Markdown.
Human-verify the draft before filing — SuiForge never submits anything
for you.

**Examples**

| Example | Shows |
|---|---|
| [`examples/basic.fork.js`](examples/basic.fork.js) | The smallest useful fork test; passes against any freshly started fork |
| [`examples/impersonate-warp.fork.js`](examples/impersonate-warp.fork.js) | Impersonation and Clock warp |
| [`examples/move-counter/`](examples/move-counter/) | Move publish-on-fork: publish, counter, abort assertions, Clock warp, real-SUI deposit — executed green at checkpoint `354795672` |

**Templates** — publishable onto a fork via `suiforge publish`:
[`templates/attacker-package/`](templates/attacker-package/),
[`templates/flash-loan/`](templates/flash-loan/) (hot-potato receiver
skeleton), [`templates/fake-coin/`](templates/fake-coin/) (mintable
hostile-token coin).

> [!CAUTION]
> Publishing is compiler-only (`sui move build`) plus a SuiForge Publish
> PTB recorded in `.suiforge/Pub.fork.toml`. It **never** runs
> `sui client publish` and never touches your real `Published.toml` —
> the Sui CLI believes the fork *is* mainnet and can overwrite your
> `[mainnet]` entry. Never point real keys at a fork.

## Exploit reproduction

A finding counts when it is demonstrated, not asserted. `suiforge/exploit`
(0.1.5) mechanises the demonstration against locally forked Sui mainnet
state at a pinned checkpoint:

- **Liquidation boundaries** — `findLiquidationBoundary` brackets
  last-safe / first-liquidatable against the protocol's own predicate,
  with per-probe evidence and monotonicity checks. Demonstrated on Navi
  (pin 355078000: last-safe 2.999 SUI / first-liquidatable 3.000 SUI debt
  vs 4 SUI collateral). Liquidation *execution* is fenced, not faked:
  boundary proven, execution unreachable honestly at current pins
  (Navi 15s price validity vs interest-decay timescale).
- **Oracle manipulation records** — price/staleness/confidence changes
  recorded with before/after values and taint caps (setup YELLOW,
  exploit RED). An override is manufactured state; it proves payout
  logic given that price, not that an attacker can produce it.
- **Flash-loan execution** — protocol-agnostic borrow → logic → repay
  PTB composition with repayment/fee/profit accounting. Demonstrated
  against the real Scallop lender on fork (pin 355078000: 10 SUI exact,
  fee 0 MIST at pin, under-repay by 1 MIST aborts atomically, YELLOW).
- **Cross-object transitions, invariants, reproducible scenarios** —
  watched-set diffs, per-step invariant checks with minimal reproducing
  sequences, and declarative scenarios that replay deterministically.
- **PTB fuzzing, ownership checks, shared-object contention** — seeded
  structured PTB mutation with shrinking; owner/capability/shared
  classification and unauthorized-mutation harness; interleaving explorer
  for order-sensitive outcomes (sequential ordering model, not consensus).

See the [exploit reproduction guide](docs/exploit-reproduction.md).

## Security evidence

`suiforge/evidence` (0.1.5) seals a run into a content-addressed,
Ed25519-signed evidence bundle: hash-chained provenance journal, engine
identity (sui-fork version, binary SHA-256, pin trust), and reproducible
inputs (checkpoint pin, config, seeds, transaction digests). Verify
offline, independently:

```sh
suiforge verify <bundle.json>
```

The stamp is recomputed from the bundle's own journal — labels alone
never make GREEN, and any tampered journal, input, engine identity, or
stamp fails verification. Tamper-evidence is relative to a pinned bundle
id / signer fingerprint: it proves the bundle was not altered after
sealing, not that the run happened. See
[security evidence](docs/security-evidence.md).

---

## Cheatcodes

Familiar names, honest differences. Every cheatcode is written to the
taint journal, tagged by the phase it ran in.

| Foundry / Anvil | SuiForge | Honest difference |
|---|---|---|
| `vm.prank(addr)` | `fork.as(addr)` | Explicit actor, no ambient state. Skips signatures only; consent is manufactured and the journal says so |
| `vm.deal(addr, amount)` | `fork.deal(addr, mist)` / `fork.dealCoin(addr, type, amount)` | Not magic minting: whale-funded transfer from coin objects; `dealCoin` falls back to a verified TreasuryCap mint. No whale/cap ⇒ clear error, never a fake balance |
| `vm.warp(ts)` | `fork.warp(seconds)` | Clock `0x6` only. Epoch, validators, and rewards do not move |
| `vm.roll(n)` | `fork.advanceCheckpoint()` | Seals a local checkpoint; numbers are fork-local |
| `vm.snapshot/revert` | `fork.snapshot()` / `fork.revert(id)` | SDK-owned engine only; attach mode throws |
| `vm.expectRevert()` | `expectAbort(promise, code?)` | Move aborts distinguished from execution errors |
| `vm.expectEmit()` | `expectEvent(result, typeIncludes)` | Event-type substring match |
| `vm.etch` / `vm.mockCall` | — | No faithful Sui equivalent. SuiForge will not fake one |
| `forge test` | `suiforge test [dir]` | Discovers `*.fork.js` / `*.fork.mjs` |

Full reference: [docs/cheatcodes.md](docs/cheatcodes.md).

## The mainnet-equivalence stamp

Computed from the taint journal on every run, stored in the run
record, and printed at the top of every report. The stamp is
fail-closed: anything unclassifiable stamps RED, and a RED stamp
always watermarks the report.

| Stamp | Meaning | What to do |
|---|---|---|
| 🟢 **GREEN** | Exploit permissionless; no cheatcodes in the exploit phase; no detected randomness/system/epoch dependence (execute auto-journals `0x8` / `0x5` / epoch touches); fresh pin | Fileable evidence at the pinned checkpoint — not a mainnet guarantee. Transitive reads inside a called package are undetectable from the PTB |
| 🟡 **YELLOW** | Cheatcodes confined to setup, and/or a stale or unknown-age pin, and/or no exploit steps recorded yet, and/or a validator/system-state read inside the exploit (`validator-read`, 0x5 SuiSystemState — canonical protocols pass 0x5 permissionlessly, but the fork validator set is fictional so staking rates/rewards/amounts may differ; re-pin + rerun) | Real path, but starting state, amounts, or timing may differ from mainnet today. Re-pin, rerun, and explain how setup state is obtainable permissionlessly |
| 🔴 **RED** | Impersonation, deal, warp, advance, epoch, or randomness inside the exploit phase — or anything unclassifiable | The run depended on manufactured consent or fork artifacts. Rework it until the exploit phase is permissionless |

A stamp must never claim more than the journal proves. Rules exactly
as computed: [docs/cheatcodes.md](docs/cheatcodes.md) and
[docs/fidelity.md](docs/fidelity.md).

## Architecture

SuiForge owns the researcher layer; Mysten's engine owns execution.

```mermaid
flowchart TB
    subgraph researcher["Researcher layer (SuiForge, MIT)"]
        CLI["CLI<br/>init · start · test · publish · report · doctor"]
        SDK["SDK + cheatcodes<br/>as · deal · warp · snapshot · expect*"]
        TAINT["Taint journal<br/>setup vs. exploit"]
        STAMP["Stamp<br/>GREEN / YELLOW / RED"]
        REPORT["Report export"]
        MOVE["Move publish / upgrade<br/>compiler-only + Publish PTB"]
    end
    subgraph engine["Execution layer (Mysten, Apache-2.0)"]
        FORK["sui-fork 1.85.3 (pinned, sha256-verified)<br/>Simulacrum Move VM · lazy state fetch"]
    end
    MAINNET[("Sui mainnet state<br/>at pinned checkpoint")]
    CLI --> SDK
    SDK --> TAINT --> STAMP --> REPORT
    CLI --> MOVE
    SDK -->|"loopback only"| FORK
    MOVE --> FORK
    FORK -->|"checkpoint-pinned lazy fetch"| MAINNET
```

**Pinned versions** — engine: Mysten `sui-fork 1.85.3`
(`mysten/sui-tools:mainnet-v1.85.3`, arm64 `mainnet-v1.85.3-arm64`;
manifest, layer, and binary sha256 pinned for both architectures and
verified on pull and before ambient execution). SDK: `@mysten/sui
1.45.2`. Move compiler pin is probed and recorded on publish.

Design detail: [docs/architecture.md](docs/architecture.md).

## CLI reference

```text
suiforge init [--checkpoint N] [--port P] [--network mainnet|testnet|devnet] [--force]
suiforge start | stop | status
suiforge warp <seconds>          suiforge advance
suiforge test [dir] [--no-isolation]
suiforge run <file>
suiforge publish <dir> --as <addr>
suiforge report [--out <file>]   # --out - prints to stdout
suiforge doctor
suiforge engine pull | status
```

| Command | Purpose |
|---|---|
| `init` | Write `suiforge.toml` and the `.suiforge/` layout, pinning a checkpoint |
| `start` / `stop` / `status` | Fork lifecycle; `start` prints the fidelity banner, `stop` is idempotent |
| `warp <seconds>` | Advance the fork Clock (epoch unchanged) |
| `advance` | Seal one local checkpoint |
| `test [dir]` | Discover and run `*.fork.js` / `*.fork.mjs` tests |
| `run <file>` | Run a single module exporting `async (fork) => {}` |
| `publish <dir> --as <addr>` | Publish a Move package onto the fork — never mainnet |
| `report` | Regenerate the Markdown report from the latest run |
| `doctor` | Check Node, engine binary and digest, config semantics, port, compiler |
| `engine pull` / `engine status` | Download the pinned engine / show binary and pin status |

Global flags: `--json`, `--help`, `--version`. Configuration is one
flat `suiforge.toml` (unknown keys are an error); state lives under
`.suiforge/` (`data/`, `runs/`, `bin/`). Full reference:
[docs/cli-reference.md](docs/cli-reference.md) and
[docs/configuration.md](docs/configuration.md).

## SDK reference

```js
import { createFork } from 'suiforge';
import { Transaction } from '@mysten/sui/transactions';

const fork = await createFork({ rpcUrl: 'http://127.0.0.1:9000', whale: '0x…' });
const attacker = await fork.ephemeral();

fork.phase('exploit');
const tx = new Transaction();
tx.moveCall({
  target: '0xPACKAGE::module::function',
  arguments: [tx.object('0xSHARED')], // auto-resolved against fork state
});
await attacker.execute(tx);
await fork.close();
```

| Import | Contents |
|---|---|
| `suiforge` | `createFork`, actors, cheatcodes, assertions, dynamic-field helpers |
| `suiforge/test` | Test runner for `*.fork.js` modules |
| `suiforge/move` | Move publish/upgrade-on-fork and PTB helpers |
| `suiforge/stamp` | Mainnet-equivalence stamp computation |
| `suiforge/proxy` | Synthesized balance reads over the fork surface, with loud unseeded-address errors |
| `suiforge/oracle` | Oracle staleness checks, refresh planning, seed-closure checklist |
| `suiforge/engine` | Engine acquisition, lifecycle, seed-manifest helpers |
| `suiforge/report` | Run-record and Markdown report export |

Full reference: [docs/sdk-reference.md](docs/sdk-reference.md).

## Safety rails

SuiForge is built so that fork artifacts cannot pass as mainnet facts,
and mainnet assets cannot be reached by accident:

- **Loopback only.** Non-loopback RPC is refused
  (`MainnetRefusalError`) and zero transactions are sent. Covered by a
  permanent test.
- **No real keys.** Impersonation needs no keystore and SuiForge never
  loads one. The fork keeps mainnet chain identity, so fork
  transactions are replay-shaped — keep real keys away entirely.
- **Engine integrity.** Ambient engine binaries (project, home, or
  `PATH`) must match the pinned sha256 or fail closed — a planted
  `.suiforge/bin/sui-fork` never executes, not even for `doctor`.
  Explicitly configured binaries are recorded by source and digest.
- **Filesystem safety.** Symlink-planted write targets refuse;
  snapshot/revert stages and swaps; `Published.toml` can never be a
  record target, directly or by alias.
- **Config validation.** Semantic config errors are hard failures
  before any write; `stop` is never trapped by a config that went bad
  after start.
- **Fork labelling.** Banner, stamp, and reports carry the fidelity
  line, so a fork result cannot be mistaken for a mainnet fact.

See [docs/security.md](docs/security.md) and [SECURITY.md](SECURITY.md).

## Limitations

The honest list — none of it hidden behind the word "exact". Full
detail: [docs/limitations.md](docs/limitations.md); guarantees,
non-guarantees, and the coverage matrix:
[docs/fidelity.md](docs/fidelity.md).

1. **No consensus** — no races, congestion, or equivocation; ordering
   is serial and author-chosen. Absence of a race on the fork proves
   nothing.
2. **Validator set is fictional** — one local validator; staking
   rewards, exchange rates, and validator reads are fork artifacts.
3. **No epoch advance** — warp moves the Clock (`0x6`) only;
   `ctx.epoch()`, validator rotation, JWKs, deny-list, reference gas
   price, and reward distribution do not move. Epoch-gated bugs cannot
   be proven end-to-end today.
4. **Randomness (`0x8`) has no DKG** — frozen and predictable. A fork
   win proves the payout path, not exploitability.
5. **Impersonation manufactures consent** — multisig, zkLogin, sponsor,
   and timelock checks are bypassed by construction, and journalled.
6. **Enumeration and balances are seed-bounded** — unseeded addresses
   enumerate silently empty at the engine level; stock balance APIs
   (`getBalance` / `getCoins`) do not work against the fork, so seed
   what you read and use the SDK helpers / balance proxy.
   Dynamic-field enumeration is local-writes-only; by-name read is the
   mainnet path.
7. **`deal` is transfer, not minting** — drawn from coin objects and
   needs a seeded whale; address balance cannot be split.
8. **Snapshot/revert** is stop-copy-restart, SDK-owned-engine mode
   only (attach mode throws). Upgrade-on-fork is unit-tested, not yet
   live-e2e-verified; custom upgrade policies are not supported.
9. **macOS** — the pulled engine is a Linux ELF (both architectures
   digest-pinned). Use a Linux VM/CI or a native build via
   `SUIFORGE_ENGINE`; `suiforge doctor` flags it.
10. **External systems are not forked** — bridges, Walrus
    epoch/committee, oracle keepers, Seal key servers, anything
    off-chain. No DeepBook/AMM/bridge/Seal presets are claimed;
    those integrations are untested.
11. **Post-fork IDs, digests, and checkpoints are fork-local
    artifacts**, SUI-denominated costs are indicative only, and
    reproducibility depends on upstream checkpoint retention — an aged
    pin may need an archive provider.

---

## Documentation

Start at [docs/index.md](docs/index.md).

| Guide | Covers |
|---|---|
| [Documentation index](docs/index.md) | Map of the full documentation set |
| [Quickstart](docs/quickstart.md) | Zero to a stamped fork PoC report |
| [CLI reference](docs/cli-reference.md) | Every command, flag, and exit code |
| [SDK reference](docs/sdk-reference.md) | `createFork`, actors, assertions, subpath exports |
| [Cheatcodes](docs/cheatcodes.md) | Foundry mapping and honest differences |
| [Configuration](docs/configuration.md) | `suiforge.toml`, seeding, environment variables |
| [Fidelity](docs/fidelity.md) | Guarantees, non-guarantees, coverage matrix |
| [Limitations](docs/limitations.md) | The 23 hard limits, and what each means for your PoC |
| [Performance](docs/performance.md) | Measured scaling at 10k journal entries / seeds, benchmark harnesses, performance bounds |
| [Security](docs/security.md) | Loopback rails, key hygiene, replay footgun |
| [Architecture](docs/architecture.md) | Engine boundary, taint, stamp, report pipeline |
| [Troubleshooting](docs/troubleshooting.md) | Empty reads, stale oracles, engine problems, FAQ |

Project documents: [CHANGELOG.md](CHANGELOG.md) ·
[CONTRIBUTING.md](CONTRIBUTING.md) · [SECURITY.md](SECURITY.md) ·
[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) · [NOTICE.md](NOTICE.md)

## Roadmap

Direction, not promises — items land when verified, not when
announced:

- Native macOS engine story.
- Live e2e verification of upgrade-on-fork and arbitrary-coin
  `dealCoin`, then custom upgrade policies.
- Epoch-advance investigation with upstream — the biggest fidelity
  gap for staking and rewards protocols.
- Table/Bag/ObjectTable UID extraction from dynamic-field values.
- More acceptance PoCs against real protocols, guarded and never
  fake-passing.

## Contributing

Issues and pull requests are welcome — especially fidelity reports.
If SuiForge ever lets a fork artifact pass as a mainnet fact, that is
a bug in SuiForge, and it is the most valuable kind of report this
project can receive.

Read [CONTRIBUTING.md](CONTRIBUTING.md) first. Please keep the
project's honesty rules: claims are verified against deployed code
and live execution before they are documented, and limitations are
stated where users will actually read them.

## Security

Found a vulnerability in SuiForge itself — for example, a way for a
fork artifact to reach mainnet, or for a planted binary or symlink to
execute? Report it privately through [SECURITY.md](SECURITY.md),
not in a public issue.

## License and acknowledgements

SuiForge is [MIT-licensed](LICENSE) — © 2026 SuiZero.

Built on Mysten Labs' `sui-fork` engine and `@mysten/sui` SDK, both
Apache-2.0; see [NOTICE.md](NOTICE.md) for attribution. SuiForge is
an independent SuiZero project, **not affiliated with, endorsed by,
or sponsored by Mysten Labs**. "Sui" and related marks belong to
their owners.

---

<div align="center">

**SuiForge** — The Sui Mainnet & Testnet Fork Testing Framework

**Fork. Execute. Simulate. Verify.**

*Exact state, exact execution — not exact network, time, randomness, or economics.*

*Prove it on the fork. Stamp it honestly. Then file it.*

By [SuiZero](https://suizero.xyz)

</div>
