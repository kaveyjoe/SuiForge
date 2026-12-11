# ForkSUI documentation

**ForkSUI by SuiZero** — a mainnet fork test system for Sui, the way
Anvil is a mainnet fork for Ethereum: real mainnet state at a pinned
checkpoint, real Mysten Move execution, persistent local writes,
multi-transaction sequences, impersonation of any address, and Clock
control — built for security researchers turning a suspected mainnet
vulnerability into a reproducible, multi-transaction fork PoC with a
report draft (human-verified before filing).

Not simulation. Not `devInspect`. Not a fresh-genesis localnet.

> **Exact state, exact execution — not exact network, time, randomness, or economics.**

That sentence is the fidelity contract. It is printed in the CLI banner
and in the footer of every exported report. ForkSUI is an
execution-and-state fork, not a network fork. "Exact" only ever appears
with its object — every document below is written against that line.

> **Status:** ForkSUI 0.1.0 is **not yet published to npm**. Until it
> is, install from source (`git clone`, `npm install`, `npm run build`);
> `npm install forksui` does not work yet. The pulled engine binary is
> Linux x86-64 — on macOS, run the fork in a Linux VM/CI or set
> `FORKSUI_ENGINE` to a native `sui-fork` build (see the
> [walkthrough prerequisites](walkthrough.md#prerequisites)).

## Start here

New to ForkSUI? Read in this order:

1. **[Quickstart](quickstart.md)** — zero to a running fork, your first
   fork test, Move publish, report, and the GREEN/YELLOW/RED stamp
   rules, in one sitting.
2. **[Walkthrough](walkthrough.md)** — the full step-by-step version:
   install from source → engine pull → init at a pinned checkpoint →
   start → status → write a Move package → publish on the fork → write
   and run a fork test → warp → report → stop, with real expected
   output at every step (checkpoint `354795672`, counter value `42`).
3. **[Examples guide](examples-guide.md)** — the shipped examples
   (`basic`, `impersonate-warp`, `move-counter`) line by line: what
   each proves, what it does not prove, and which stamp to expect.
4. **[Fidelity](fidelity.md)** — what "exact" guarantees and the
   twelve non-guarantees. Read before you file anything a fork
   produces.

## Guides

| Document | What it covers |
|---|---|
| [quickstart.md](quickstart.md) | Condensed zero-to-report path: requirements and safety rails, seeding warning, first fork test, Move publish, report export, stamp rules, honest gaps, troubleshooting quick hits. |
| [walkthrough.md](walkthrough.md) | Long-form guided run with verbatim expected output: source install, pinned engine pull, seeded init, Move package authoring and fork publish, fork test, Clock warp, stamped report, clean stop and fresh-reset. |
| [examples-guide.md](examples-guide.md) | Shipped examples in run order, expected stamps, skip-vs-pass honesty, and the Navi L-1 / Haedal S2 acceptance scaffolds (guarded, not yet executed). |
| [cheatcodes.md](cheatcodes.md) | Impersonate, deal, warp, advance, snapshot/revert and assertions: semantics, taint-journal phase tagging, and the honest differences from Foundry/Anvil cheatcodes. |

## Reference

| Document | What it covers |
|---|---|
| [cli-reference.md](cli-reference.md) | Every `forksui` command — `init`, `start`, `stop`, `status`, `warp`, `advance`, `test`, `publish`, `run`, `report`, `doctor`, `engine pull\|status` — flags, `--json` output, and exit codes (`0` ok, `1` test failure, `2` usage, `3` infrastructure, `4` seed/abort). |
| [sdk-reference.md](sdk-reference.md) | The JavaScript/TypeScript SDK: `createFork`, actors, cheatcodes, assertions, and the package exports (`forksui`, `forksui/test`, `forksui/move`, `forksui/stamp`, `forksui/proxy`, `forksui/oracle`, `forksui/engine`). |
| [configuration.md](configuration.md) | `forksui.toml` — `network`, `checkpoint`, `port`, `seed_addresses`, `seed_objects`, `whale` — plus environment variables (`FORKSUI_ENGINE`, `FORKSUI_SUI`), the `.forksui/` state layout, and the seeding rules that decide whether a read can be trusted. |

## Concepts and safety

| Document | What it covers |
|---|---|
| [fidelity.md](fidelity.md) | The fidelity contract: what exact state / exact execution guarantee, and the twelve non-guarantees (no consensus, fictional validator set, no epoch advance, no forkable randomness, seed-bounded enumeration, …). |
| [security.md](security.md) | The security model: loopback-only RPC and mainnet refusal, replay risk from mainnet chain identity, no real keys, manufactured consent under impersonation, and why `sui client publish` must never touch a fork. |
| [architecture.md](architecture.md) | How ForkSUI is built: the digest-pinned Mysten `sui-fork` engine it wraps (it does not reimplement it), and the CLI / SDK / runner / taint journal / stamp / report layers ForkSUI owns. |

## Help

| Document | What it covers |
|---|---|
| [troubleshooting.md](troubleshooting.md) | Measured failure modes and fixes: engine not found, silently-empty unseeded reads, broken stock balance APIs, gas coin-object shortages, port conflicts, unexpected stamps. |
| [faq.md](faq.md) | Short answers with the honest caveat attached: npm status, macOS, Docker, epoch advance, randomness, GREEN/YELLOW/RED, and what a fork pass actually proves. |

## The stamp, in one paragraph

Every `forksui test` / `run` prints a mainnet-equivalence stamp computed
from the phase-tagged taint journal, stored in the run record and at the
top of the report: 🟢 **GREEN** — exploit steps permissionless, no
cheatcodes in the exploit phase (fork pass = mainnet pass at the pinned
checkpoint, subject to the fidelity non-guarantees); 🟡 **YELLOW** —
cheatcodes in setup only or a stale pin (real path; amounts/timing may
differ — re-pin and rerun); 🔴 **RED** — privileged steps inside the
exploit itself (payout path only, not proven permissionless). Phase
tagging is the author's claim, unknown exploit steps fail closed to
RED, and absence of a stamp is never a licence to claim GREEN. Full
rules: [quickstart.md §6](quickstart.md#6-the-mainnet-equivalence-stamp-green--yellow--red).

## Project documents

- [`../README.md`](../README.md) — overview, fidelity contract,
  cheatcode table, engine pin, known gaps.
- [`../CHANGELOG.md`](../CHANGELOG.md) — release history.
- [`../CONTRIBUTING.md`](../CONTRIBUTING.md) — how to contribute.
- [`../SECURITY.md`](../SECURITY.md) — reporting security issues in
  ForkSUI itself.
- `../examples/move-counter/ACCEPTANCE.md` — the worked-example
  verification checklist with verbatim-evidence format.
- [Test matrix](test-matrix.md) — every Sui test type, verified status.
