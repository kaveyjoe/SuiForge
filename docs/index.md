# SuiForge documentation

**SuiForge — The Sui Mainnet & Testnet Fork Testing Framework.**
**Fork. Execute. Simulate. Verify.**

Open-source developer infrastructure by [SuiZero](https://suizero.xyz): real
mainnet state at a pinned checkpoint, real Mysten Move execution,
persistent local writes, multi-transaction sequences, impersonation of
any address, and Clock control — for turning a suspected mainnet
vulnerability into a reproducible fork PoC with a stamped report draft
(human-verified before filing).

Not simulation. Not `devInspect`. Not a fresh-genesis localnet.

> **Exact state, exact execution — not exact network, time, randomness, or economics.**

That sentence is the fidelity contract. It is printed in the CLI banner
and in the footer of every exported report. SuiForge is an
execution-and-state fork, not a network fork. "Exact" only ever appears
with its object — every document below is written against that line.

> **Status:** SuiForge 0.1.5 is the current release line, published on npm as `suiforge`
> (`npm install -D suiforge`). The pulled engine binary is
> Linux (x86-64 or arm64, both digest-pinned) — on macOS, run the fork
> in a Linux VM/CI or set `SUIFORGE_ENGINE` to a native `sui-fork`
> build.

## Start here

1. **[Quickstart](quickstart.md)** — zero to a running fork, your first
   fork test, Move publish-on-fork, report, and the GREEN/YELLOW/RED
   stamp rules, in one sitting.
2. **[Cheatcodes](cheatcodes.md)** — the Foundry mapping and the honest
   difference behind every cheatcode.
3. **[Fidelity](fidelity.md)** — what "exact" guarantees, the
   non-guarantees, the coverage matrix, and how to word a report.

## Reference

| Document | Covers |
|---|---|
| [quickstart.md](quickstart.md) | Install, engine pull, init/start/test/publish/report, stamp rules, honest gaps |
| [cli-reference.md](cli-reference.md) | Every command, flag, exit code, file, and environment variable |
| [sdk-reference.md](sdk-reference.md) | `createFork`, actors, cheatcodes, assertions, and every subpath export (`suiforge/test`, `/move`, `/stamp`, `/proxy`, `/oracle`, `/engine`, `/report`) |
| [configuration.md](configuration.md) | `suiforge.toml` keys, seeding rules, validation, environment variables, state directory |
| [cheatcodes.md](cheatcodes.md) | Foundry mapping, phases, taint journal, stamp rules exactly as computed |

## Concepts and safety

| Document | Covers |
|---|---|
| [fidelity.md](fidelity.md) | Guarantees, non-guarantees, stamp, coverage matrix (SUPPORTED / PARTIAL / MISSING / IMPOSSIBLE-UPSTREAM) |
| [security.md](security.md) | Loopback rail, replay hazard, key hygiene, `Published.toml` protection, engine binary integrity |
| [architecture.md](architecture.md) | Component map, data flow, on-disk layout, boundaries and non-goals |
| [exploit-reproduction.md](exploit-reproduction.md) | Wave 11 (0.1.5): liquidation boundaries, oracle manipulation, cross-object transitions, reproducible scenarios, invariants, PTB fuzzing, ownership, contention |
| [security-evidence.md](security-evidence.md) | Wave 11 (0.1.5): evidence bundles, offline `suiforge verify`, signing trust model |

## Help

| Document | Covers |
|---|---|
| [limitations.md](limitations.md) | The 23 hard limits (consensus, epoch, randomness, seeding, dynamic fields, oracles, platform, multi-network) and what each means for a PoC |
| [performance.md](performance.md) | Measured scaling (stamp/report/seeds/PTB overhead), benchmark harnesses, and known performance bounds |
| [troubleshooting.md](troubleshooting.md) | Measured failure modes (empty reads, stale oracle 1502, epoch, engine format) plus FAQ: npm status, macOS, epoch advance, randomness, stamp meaning |

## The stamp, in one paragraph

Every `suiforge test` / `run` computes a mainnet-equivalence stamp from
the cheatcode taint journal: 🟢 **GREEN** — exploit phase
permissionless, no cheatcodes, no detected randomness/system/epoch
dependence, fresh pin (evidence at the pinned checkpoint, not a mainnet
guarantee); 🟡 **YELLOW** — cheatcodes in setup only, a stale/unknown pin, or
a validator/system-state (0x5) read inside the exploit (canonical
protocols pass 0x5 permissionlessly; fictional validator set may skew
rates/rewards/amounts); 🔴 **RED** — impersonation, deal, warp,
advance, epoch, or randomness inside the exploit, or anything
unclassifiable (fail-closed). Full
rules: [cheatcodes.md](cheatcodes.md) and [fidelity.md](fidelity.md).

## Examples and templates

- [`../examples/basic.fork.js`](../examples/basic.fork.js) — read-only
  smoke test.
- [`../examples/impersonate-warp.fork.js`](../examples/impersonate-warp.fork.js)
  — impersonation, deal, warp.
- [`../examples/move-counter/`](../examples/move-counter/) — Move
  publish-on-fork worked example (counter = 42, abort, Clock warp,
  real-SUI deposit).
- [`../templates/`](../templates/) — starter Move packages:
  `attacker-package`, `flash-loan`, `fake-coin`.

## Project documents

- [`../README.md`](../README.md) — overview, comparison, quickstart,
  cheatcode and stamp tables, limitations.
- [`../CHANGELOG.md`](../CHANGELOG.md) — release history.
- [`../CONTRIBUTING.md`](../CONTRIBUTING.md),
  [`../SECURITY.md`](../SECURITY.md),
  [`../CODE_OF_CONDUCT.md`](../CODE_OF_CONDUCT.md),
  [`../NOTICE.md`](../NOTICE.md) — contribution, security reporting,
  conduct, and Mysten attribution.
