<div align="center">

# SuiForge

### The Sui Mainnet Testing Framework

**Fork. Execute. Simulate. Verify.**

*Open-source developer infrastructure*

[![Version](https://img.shields.io/badge/version-0.1.0-blue)](CHANGELOG.md)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Node](https://img.shields.io/badge/node-%3E%3D20-brightgreen)](package.json)
[![CI](https://github.com/kaveyjoe/SuiForge/actions/workflows/ci.yml/badge.svg)](https://github.com/kaveyjoe/SuiForge/actions/workflows/ci.yml)

*SuiForge by [SuiZero](https://suizero.xyz), built by Bibek Kandel
([@kaveyjoe](https://github.com/kaveyjoe)).*

**Real mainnet state at a pinned checkpoint. Real Mysten Move execution.
Persistent multi-transaction writes. Impersonation, Clock warp, Move
publish-on-fork, and a report draft that says exactly what your PoC
proves — and what it does not.**

</div>

> **Exact state, exact execution — not exact network, time, randomness, or economics.**

That sentence is the fidelity contract. It is printed in the CLI banner
and in the footer of every exported report, because it is the line
between a fork PoC a triager can trust and one that oversells itself.
SuiForge is an execution-and-state fork, not a network fork. In this
project, "exact" only ever appears with its object.

**Not simulation. Not `devInspect`. Not a fresh-genesis localnet.**

---

## Why SuiForge exists

A Sui security finding counts when it is demonstrated, not asserted:
real fund movement, a freeze, or a brick — permissionlessly, against the
real deployed contracts. Simulation (`devInspect`) gives one transaction
with no persisted writes; a fresh localnet gives real execution with
none of the mainnet state your bug lives in.

SuiForge wraps Mysten's own `sui-fork` engine — it does not reimplement
it — and adds the layer a hunter actually touches:

- **Checkpoint-pinned mainnet state**, lazy-fetched byte-identically
  (object ID, version, digest, owner, contents), never "latest".
- **Persistent local writes.** Every transaction executes in Mysten's
  Move VM and is sealed in a local checkpoint, so multi-transaction
  exploit sequences behave as they would on chain.
- **Impersonation of any address** — multisig, zkLogin, and UpgradeCap
  holders included. Signature verification is skipped; Move input
  checks, ownership, and capability semantics are not.
- **Cheatcodes with honesty built in:** Clock warp, checkpoint advance,
  `deal` / `dealCoin`, snapshot/revert, assertions (`expectAbort`,
  `expectEvent`, `expectBalance`, impact assertions) — every one
  written to a taint journal tagged setup vs. exploit.
- **Move publish- and upgrade-on-fork**, so your attacker package runs
  against real protocol objects in the same test.
- **A GREEN/YELLOW/RED mainnet-equivalence stamp** on every run and
  report, separating "what I arranged with cheatcodes" from "what
  anyone could do permissionlessly".
- **Report export** with the pinned checkpoint, exact rerun command,
  transaction journal, balance table, and a proves / does-not-prove
  section. Human-verify the draft before filing — SuiForge never
  submits anything for you.

## How it compares

| | Simulation / `devInspect` | Fresh localnet / dev stack | **SuiForge** |
|---|---|---|---|
| State | Live mainnet, read at call time | Fresh genesis; you deploy everything | **Mainnet state at a pinned checkpoint** |
| Execution | Simulated, single transaction | Real Move VM | **Real Move VM (Mysten Simulacrum)** |
| Writes persist | No | Yes | **Yes — each tx sealed in a local checkpoint** |
| Multi-tx sequences | No | Against your own deployment | **Against real deployed protocol objects** |
| Impersonate any address | Sender spoofed for simulation | Your own accounts only | **Yes, taint-logged** |
| Publish your Move package in | No | Yes | **Yes, onto the fork** |
| Reproducibility | State moves under you | Deterministic, not mainnet | **Checkpoint + seed manifest + pinned engine digest** |
| Built for | Quick read/simulate checks | dApp development | **Security PoCs and bounty reports** |

Mysten's devstack is the broader local development environment;
SuiForge complements it as a security-research layer on Mysten's
`sui-fork` engine. Building a dApp? Start with Mysten's tooling.
Proving a mainnet vulnerability? That is what SuiForge is for.

## Install

> **Status:** SuiForge 0.1.0 is **not yet published to npm**. Until it
> is, install from source. (`npm install suiforge` does not work yet.)

**Requirements:** Node.js ≥ 20 · network on first run (engine pull,
lazy state fetch) · no Docker · Linux x86-64/arm64 for the pulled
engine (macOS: Linux VM/CI or a native build via `SUIFORGE_ENGINE`) ·
a `sui` CLI only if you publish Move packages, and then as a compiler
only.

```bash
git clone https://github.com/kaveyjoe/SuiForge.git
cd SuiForge
npm install
npm run build

# Pull the pinned engine (sui-fork 1.85.3, sha256-verified, no Docker)
node bin/suiforge engine pull

# Sanity-check your environment
node bin/suiforge doctor
```

Once published, the same flow becomes `npm install -D suiforge` and
`npx suiforge …`. Commands below use `node bin/suiforge` from the repo
root; substitute `suiforge` if the binary is on your `PATH`.

## Quickstart

```bash
node bin/suiforge init --checkpoint 354795672   # pin + suiforge.toml
node bin/suiforge start                         # loopback only
node bin/suiforge status                        # epoch 1338 at this pin
node bin/suiforge warp 3600                     # Clock +1h (epoch unchanged)
node bin/suiforge test examples/basic.fork.js   # shipped smoke example
node bin/suiforge report --out report.md        # stamped report draft
node bin/suiforge stop
```

Every command accepts `--json`. Exit codes: `0` ok, `1` test failure,
`2` usage (including bad config), `3` infrastructure, `4` seed/abort.

Two habits from day one:

- **The checkpoint pin is part of the PoC.** Pin a recent checkpoint
  for your own hunt and record it — a PoC that only works at an old pin
  may already be fixed on mainnet, and the stamp treats a stale pin as
  YELLOW at best.
- **Seed what you read.** Enumeration and balances are seed-bounded; an
  empty result on an unseeded address means "not seeded", not "holds
  nothing". Prefer `seed_objects` (object IDs) over `seed_addresses`.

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
  fork.phase('setup');                    // privileged arrangement
  const attacker = await fork.ephemeral(); // fresh, funded via deal

  fork.phase('exploit');                  // permissionless from here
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
Examples: [`examples/basic.fork.js`](examples/basic.fork.js),
[`examples/impersonate-warp.fork.js`](examples/impersonate-warp.fork.js),
[`examples/move-counter/`](examples/move-counter/) (Move
publish-on-fork: publish, counter = 42, abort, Clock warp, real-SUI
deposit — executed green at checkpoint `354795672`).

Publishing is compiler-only (`sui move build`) plus a SuiForge Publish
PTB recorded in `.suiforge/Pub.fork.toml`. It **never** runs
`sui client publish` and never touches your real `Published.toml` —
the Sui CLI believes the fork *is* mainnet and can overwrite your
`[mainnet]` entry. Starter packages: [`templates/`](templates/)
(`attacker-package`, `flash-loan`, `fake-coin`).

## Cheatcodes

| Foundry / Anvil | SuiForge | Honest difference |
|---|---|---|
| `vm.prank(addr)` | `fork.as(addr)` | Explicit actor, no ambient state. Skips signatures only; consent is manufactured and the journal says so. |
| `vm.deal(addr, amount)` | `fork.deal(addr, mist)` / `fork.dealCoin(addr, type, amount)` | Not magic minting: whale-funded transfer from coin objects; `dealCoin` falls back to a verified TreasuryCap mint. No whale/cap ⇒ clear error, never a fake balance. |
| `vm.warp(ts)` | `fork.warp(seconds)` | Clock `0x6` only. Epoch, validators, rewards do not move. |
| `vm.roll(n)` | `fork.advanceCheckpoint()` | Seals a local checkpoint; numbers are fork-local. |
| `vm.snapshot/revert` | `fork.snapshot()` / `fork.revert(id)` | SDK-owned engine only; attach mode throws. |
| `vm.expectRevert()` | `expectAbort(promise, code?)` | Move aborts distinguished from execution errors. |
| `vm.expectEmit()` | `expectEvent(result, typeIncludes)` | Event-type substring match. |
| `vm.etch` / `vm.mockCall` | — | No faithful Sui equivalent. SuiForge will not fake one. |
| `forge test` | `suiforge test [dir]` | Discovers `*.fork.js` / `*.fork.mjs`. |

Full reference: [docs/cheatcodes.md](docs/cheatcodes.md).

## The mainnet-equivalence stamp

Computed from the taint journal on every run; stored in the run record
and printed at the top of every report:

- 🟢 **GREEN** — exploit permissionless, no cheatcodes in the exploit
  phase, no detected randomness/system/epoch dependence (execute
  auto-journals `0x8`/`0x5`/epoch touches), fresh pin. Transitive reads
  inside a called package are undetectable from the PTB, so GREEN is
  evidence at the pinned checkpoint, not a mainnet guarantee.
- 🟡 **YELLOW** — cheatcodes in setup only, or a stale/unknown pin:
  real path, but amounts/timing may differ; re-pin and rerun.
- 🔴 **RED** — impersonation, epoch, randomness, or validator reads
  inside the exploit, or anything unclassifiable (fail-closed).

A stamp must never claim more than the journal proves. Rules exactly
as computed: [docs/cheatcodes.md](docs/cheatcodes.md),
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
    SDK -->|"loopback gRPC only"| FORK
    MOVE --> FORK
    FORK -->|"checkpoint-pinned lazy fetch"| MAINNET
```

Engine pin: Mysten `sui-fork 1.85.3`
(`mysten/sui-tools:mainnet-v1.85.3`, arm64 `mainnet-v1.85.3-arm64`;
manifest, layer, and binary sha256 pinned for both arches and verified
on pull and before ambient execution), SDK `@mysten/sui 1.45.2`.
Design detail: [docs/architecture.md](docs/architecture.md).

## CLI and SDK

```text
suiforge init [--checkpoint N] [--port P] [--network X] [--force]
suiforge start | stop | status
suiforge warp <seconds>          suiforge advance
suiforge test [dir] [--no-isolation]
suiforge run <file>
suiforge publish <dir> --as <addr>
suiforge report [--out <file>]   # --out - prints to stdout
suiforge doctor
suiforge engine pull | status
```

```js
import { createFork, expectAbort } from 'suiforge';
import { Transaction } from '@mysten/sui/transactions';

const fork = await createFork({ rpcUrl: 'http://127.0.0.1:9000', whale: '0x…' });
const attacker = await fork.ephemeral();
fork.phase('exploit');
const tx = new Transaction();
tx.moveCall({ target: '0xPACKAGE::module::function', arguments: [tx.object('0xSHARED')] });
await attacker.execute(tx);
await fork.close();
```

Exports: `suiforge`, `suiforge/test`, `suiforge/move`, `suiforge/stamp`,
`suiforge/proxy`, `suiforge/oracle`, `suiforge/engine`,
`suiforge/report`. Configuration is one flat `suiforge.toml` (unknown
keys are an error); state lives under `.suiforge/`. References:
[docs/cli-reference.md](docs/cli-reference.md),
[docs/sdk-reference.md](docs/sdk-reference.md),
[docs/configuration.md](docs/configuration.md).

## Safety rails

- **Loopback only.** Non-loopback RPC is refused
  (`MainnetRefusalError`); zero transactions are sent. Covered by a
  permanent test.
- **No real keys.** Impersonation needs no keystore and SuiForge never
  loads one. The fork keeps mainnet chain identity, so fork
  transactions are replay-shaped — keep real keys away entirely.
- **Engine integrity.** Ambient engine binaries must match the pinned
  sha256 or fail closed; a planted `.suiforge/bin/sui-fork` never
  executes, not even for `doctor`.
- **Filesystem safety.** Symlink-planted write targets refuse;
  `Published.toml` can never be a record target.
- **Fork labelling.** Banner, stamp, and reports carry the fidelity
  line, so fork artifacts can't pass as mainnet facts.

See [docs/security.md](docs/security.md) and [SECURITY.md](SECURITY.md).

## Limitations and non-guarantees

Honest list; none hidden behind the word "exact" (full list and
coverage matrix in [docs/fidelity.md](docs/fidelity.md)):

1. **No consensus** — no races, congestion, or equivocation; ordering
   is serial and author-chosen.
2. **Validator set is fictional** — staking rewards, exchange rates,
   and validator reads are fork artifacts.
3. **No epoch advance** — warp does not move `ctx.epoch()`, rotate
   validators/JWKs, or distribute rewards (measured: +25 h, unchanged).
4. **Randomness (`0x8`) has no DKG** — frozen/predictable; a fork win
   proves the payout path, not exploitability.
5. **Impersonation manufactures consent** — multisig, zkLogin, sponsor,
   and timelock checks are bypassed by construction and journalled.
6. **Enumeration and balances are seed-bounded** — unseeded addresses
   enumerate silently empty; dynamic-field enumeration is
   local-writes-only (by-name read is the mainnet path).
7. **`deal` is transfer, not minting** — drawn from coin objects;
   address balance cannot be split.
8. **Snapshot/revert needs an SDK-owned engine**; upgrade-on-fork is
   unit-tested, not yet live-e2e-verified; no custom upgrade policies.
9. **macOS:** pulled engine is a Linux ELF — use a Linux VM/CI or a
   native build via `SUIFORGE_ENGINE`; `suiforge doctor` flags it.
10. **External systems are not forked** — bridges, Walrus committee,
    oracle keepers, Seal key servers. No DeepBook/AMM/bridge/Seal
    presets are claimed.
11. **Post-fork IDs, digests, and checkpoints are fork-local
    artifacts**, and reproducibility depends on upstream checkpoint
    retention.

## Documentation

Start at [docs/index.md](docs/index.md).

| Guide | Covers |
|---|---|
| [Quickstart](docs/quickstart.md) | Zero to a stamped fork PoC report |
| [CLI reference](docs/cli-reference.md) | Every command, flag, and exit code |
| [SDK reference](docs/sdk-reference.md) | `createFork`, actors, assertions, subpath exports |
| [Cheatcodes](docs/cheatcodes.md) | Foundry mapping and honest differences |
| [Configuration](docs/configuration.md) | `suiforge.toml`, seeding, environment variables |
| [Fidelity](docs/fidelity.md) | Guarantees, non-guarantees, coverage matrix |
| [Security](docs/security.md) | Loopback rails, key hygiene, replay footgun |
| [Troubleshooting](docs/troubleshooting.md) | Empty reads, stale oracles, engine problems, FAQ |
| [Architecture](docs/architecture.md) | Engine boundary, taint, stamp, report pipeline |

## Roadmap

Direction, not promises — items land when verified:

- Publish to npm (`npm install -D suiforge`) once the release is cut.
- Native macOS engine story.
- Live e2e verification of upgrade-on-fork and arbitrary-coin
  `dealCoin`, then custom upgrade policies.
- Epoch-advance investigation with upstream — the biggest fidelity
  gap for staking/rewards protocols.
- More acceptance PoCs against real protocols, guarded and never
  fake-passing.

## Contributing

Issues and pull requests welcome — especially fidelity reports: if
SuiForge ever lets a fork artifact pass as a mainnet fact, that is a
bug in SuiForge. Read [CONTRIBUTING.md](CONTRIBUTING.md) first;
security reports go through [SECURITY.md](SECURITY.md).

## License and acknowledgements

SuiForge is [MIT-licensed](LICENSE) — © 2026 SuiZero team.

Built on Mysten Labs' `sui-fork` engine and `@mysten/sui` SDK, both
Apache-2.0; see [NOTICE.md](NOTICE.md). SuiForge is an independent
SuiZero project, **not affiliated with, endorsed by, or sponsored by
Mysten Labs**. "Sui" and related marks belong to their owners.

---

<div align="center">

**Exact state, exact execution — not exact network, time, randomness, or economics.**

*Prove it on the fork. Stamp it honestly. Then file it.*

</div>
