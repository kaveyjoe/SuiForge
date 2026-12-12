# Architecture

SuiForge wraps Mysten's `sui-fork` engine; it does not reimplement it.
The engine does the hard part — checkpoint-pinned state via lazy fetch,
real Move execution (Simulacrum), empty-signature impersonation,
per-transaction checkpoint sealing, persistent local writes. SuiForge
owns the layer security researchers actually touch: CLI, SDK cheatcodes,
test runner, taint journal, stamp, balance proxy, oracle helper, Move
publish, and report export. The adapter seam around the engine is
deliberate insurance: if upstream changes shape, the fix is contained in
`src/engine/`, not smeared across the product.

Exact state, exact execution — not exact network, time, randomness, or
economics. See [fidelity.md](fidelity.md) for the contract this
architecture serves and [security.md](security.md) for the rails.

## Component map

```mermaid
flowchart TB
    subgraph user["User surface"]
        CLI["CLI<br/>src/cli/ · bin/suiforge"]
        TESTS["Fork tests<br/>*.fork.js / *.fork.mjs"]
        SDKU["SDK consumer code"]
    end

    subgraph suiforge["SuiForge (Node ≥ 20, TypeScript)"]
        RUNNER["Test runner<br/>src/runner/"]
        SDK["SDK: Fork / Actor, cheatcodes,<br/>taint journal, impact assertions<br/>src/sdk/"]
        MOVE["Move publish / upgrade<br/>src/move/ (compiler-only sui CLI)"]
        REPORT["Report export<br/>src/report/"]
        STAMP["Equivalence stamp<br/>src/stamp/ (fail-closed)"]
        PROXY["Balance proxy<br/>src/proxy/ (library wrapper)"]
        ORACLE["Oracle staleness helper<br/>src/oracle/ (planner, never fakes prices)"]
        ENGINE["Engine adapter<br/>src/engine/ (process mgmt, loopback<br/>guard, pull/pin, health/doctor,<br/>autoseed, seed-guard)"]
    end

    subgraph local["Local machine"]
        FORK["sui-fork engine (pinned 1.85.3)<br/>Simulacrum Move VM · fork state<br/>127.0.0.1 only"]
        STATE[".suiforge/<br/>data/ · state.json · runs/ · bin/<br/>Pub.fork.toml · engine.log"]
        COMPILER["sui CLI<br/>(compiler only: sui move build)"]
    end

    subgraph remote["Remote (first run / lazy fetch)"]
        REGISTRY["Docker Hub registry<br/>mysten/sui-tools:mainnet-v1.85.3<br/>(digest-pinned layer)"]
        MAINNET["Sui mainnet state<br/>at pinned checkpoint<br/>(lazy fetch, read-only)"]
    end

    CLI --> ENGINE
    CLI --> RUNNER
    CLI --> REPORT
    CLI --> MOVE
    TESTS --> RUNNER
    RUNNER --> SDK
    SDKU --> SDK
    SDK -->|"gRPC, empty signatures,<br/>loopback asserted first"| FORK
    ENGINE -->|"spawn / status / warp / advance<br/>(sui-fork CLI, loopback rpc-addr)"| FORK
    MOVE --> COMPILER
    MOVE -->|"Publish/Upgrade PTB via Actor.execute"| SDK
    SDK --> STAMP
    RUNNER -->|"run record JSON"| STATE
    REPORT -->|"reads run record"| STATE
    REPORT --> STAMP
    ENGINE --> STATE
    ENGINE -->|"engine pull: verify sha256,<br/>extract binary (no Docker)"| REGISTRY
    FORK -->|"checkpoint-pinned lazy fetch<br/>(never latest)"| MAINNET
    PROXY -.->|"wraps a client; synthesizes<br/>balance reads, loud unseeded errors"| FORK
    ORACLE -.->|"detects staleness, plans refresh<br/>(setup-phase, stamp-aware)"| SDK
```

Solid arrows are the default data path. Dashed components (proxy,
oracle helper) are importable library surfaces (`suiforge/proxy`,
`suiforge/oracle`) that user code wires in explicitly; they are not
transparent intermediaries in the CLI path.

## Components

### Engine adapter — `src/engine/`

Process manager and safety boundary for the pinned `sui-fork` binary
(`mysten/sui-tools:mainnet-v1.85.3`, manifest + layer sha256 pinned;
`@mysten/sui 1.45.2`).

- **Loopback guard.** `assertLoopbackRpc` / `assertLoopbackRpcAddr`
  allow exactly `127.0.0.1` / `localhost` / `::1` and canonicalise to a
  numeric host before use (no DNS); everything else —
  mainnet fullnodes, LAN, `0.0.0.0`, other `127.0.0.0/8`, unparseable
  input — throws `MainnetRefusalError` before spawn/client creation.
  This is a hard rail, not a convenience (replay hazard, fidelity N12).
- **Lifecycle.** `start` spawns the engine detached with
  `--network/--data-dir/--rpc-addr/--checkpoint` plus the seed manifest
  (`--address`/`--object` per entry; the manifest is immutable for the
  life of that data dir), waits for `status`, and writes
  `.suiforge/state.json`. Idempotent when the same fork is already
  running; refuses to silently adopt a fork pinned at a different
  checkpoint. `stop` signals via `state.json` with a pid-identity check
  so a stale state file cannot kill an unrelated process that reused
  the pid. `warp`/`advanceCheckpoint`/`status` go through the engine's
  own CLI surface on the loopback rpc-addr.
- **Pull.** `engine pull` fetches an anonymous registry token, the image
  manifest, and the single layer containing `usr/local/bin/sui-fork`,
  verifies manifest, layer, and extracted-binary sha256 against the
  per-arch pin (amd64 and arm64), and extracts just the binary —
  no Docker required. A moved upstream tag is refused, not installed.
- **Discovery.** Explicit path → `$SUIFORGE_ENGINE` →
  `.suiforge/bin/sui-fork` → `~/.suiforge/bin/sui-fork` → `PATH`. A
  named-but-broken binary is reported broken, never silently replaced.
- **Health/doctor** (`health.ts`). Sniffs binary format/arch (ELF
  machine vs. host — this is what flags the Linux-ELF-on-macOS case),
  version, config, and port state (free / held by a fork / held by a
  non-fork process, distinguished by asking the local binary for status
  on loopback).
- **Seeding helpers** (`autoseed.ts`, `seed-guard.ts`). Make the seed
  set explicit before boot, validate the manifest, estimate seed cost
  with warn/error thresholds, and classify missing-seed errors with
  paste-ready config fixes. Seeding is a correctness surface (N8), so
  these helpers fail loudly rather than guessing.

### SDK — `src/sdk/`

The cheatcode surface. `createFork()` either attaches to a running fork
(`rpcUrl` given; loopback asserted **first**, before any client exists)
or owns the engine (constructs `Engine`, starts it unless
`start: false`; data dir defaults to `.suiforge/data`).

- **Actors.** `fork.as(addr)` impersonates an existing address;
  `fork.ephemeral()` creates a fresh random address funded via `deal`
  from the configured whale. Explicit actor objects, no ambient prank
  state (async-unsafe). `actor.execute(tx)` sets the sender, selects
  gas (minimal coin selection; address balance tops up gas payment but
  cannot be split), builds, and executes over raw gRPC with
  `signatures: []` and an explicit valid read mask — avoiding the stock
  client's `invalid read_mask path` failure against the fork. Move
  aborts throw `TransactionAbortError` with the result attached;
  `expectAbort` distinguishes Move aborts from execution errors.
- **Cheatcodes.** `deal` (SUI whale-transfer from coin objects only;
  `deal-strategies.ts` is the pure planning layer describing the
  whale-transfer → TreasuryCap-mint → explicit-failure chain; `deal()`
  wires the SUI whale path, `dealCoin()` the full chain), `warp` (Clock only;
  epoch does not move), `advanceCheckpoint` (seals a local checkpoint),
  `snapshot`/`revert` (owned-engine only: stop → copy data dir →
  restart; attach mode throws). Impact assertions (`impact.ts`:
  `expectDrain`, `expectFrozen`, `expectBricked`, balance deltas) and
  balance helpers (`expectBalance`, `fetchBalance`, `selectGasCoins`)
  read through the surfaces that work on the fork.
- **Taint journal + journal.** Every privileged cheatcode
  (impersonate/deal/warp/advance/snapshot/revert, and `execute` from an
  impersonated actor) is recorded in `fork.taint` with the current phase
  (`setup` | `exploit`, set via `fork.phase(...)`); every action,
  tainted or not, lands in `fork.journal`. An ephemeral actor's own
  execute is not tainted — it is the permissionless sequence a report
  must show. This journal is the single input to the stamp and the
  report's setup/exploit split.

### CLI — `src/cli/`, `bin/suiforge`

Commands: `init`, `start`, `stop`, `status`, `warp`, `advance`, `test`,
`run`, `publish`, `report`, `doctor`, `engine pull|status`. Every
command accepts `--json`. Exit codes: `0` ok, `1` test failure,
`2` usage, `3` infrastructure, `4` seed/abort. Config is
`suiforge.toml` (`network`, `checkpoint`, `port`, `seed_addresses`,
`seed_objects`, `whale`); unknown keys are an error, because a typo must
not silently unseed a fork. `errors.ts` classifies any thrown value
(CLI/engine/SDK/runner/errno/Move abort) into
`{category, exitCode, message, fix}` with paste-ready fixes.
`publish-cmd.ts` wires `suiforge publish` to the Move subsystem in attach
mode (loopback asserted by `createFork` before any client exists).
`trace.ts` renders transaction traces for inspection.

### Test runner — `src/runner/`

Discovers `*.fork.js` / `*.fork.mjs` / `*.fork.ts` and runs them
sequentially against one fork, forge-test style. Each module
default-exports `async (fork, t) => {}` or exports a named `tests`
array. Per-test isolation (snapshot before / revert after) is on by
default when the fork supports it; a snapshot failure warns loudly and
runs un-isolated, a revert failure fails the test (the fork may be
polluted for everything after). Helpers (`t.assert`, `t.expectAbort`,
`t.expectEvent`, `t.expectBalance`, …) delegate to the SDK where
available. Results carry duration and summed gas from journal entries.
`.fork.ts` relies on Node's native type stripping (erasable syntax
only); import failures are reported as failed tests, never swallowed.

### Report — `src/report/`

Turns a run record (`.suiforge/runs/<id>.json`: config/pin, seed
manifest, journal, taint, test results, balances, rerun command, stamp)
into a Markdown report **draft**: title, summary, pinned checkpoint,
rerun command (exact only with the `suiforge.toml` + seed manifest +
engine digest it quotes), journal table, cheatcode-taint split
(setup vs. exploit, watermarked when the exploit phase itself used
privileged cheatcodes — fail-closed on unknown kinds), balance-change
table, auto-drafted proves/does-not-prove, angles-tried scaffold, and
the mandatory fidelity footer (N1–N12) last. It is a submission-shaped
draft for human verification, not a submission: the proves section and
angles scaffold must be completed by the author before filing. The
report layer has no runtime dependency on the SDK, so it can render
records produced by any SuiForge version.

### Stamp — `src/stamp/`

Pure function from taint journal (+ pin age) to GREEN/YELLOW/RED with
deduped reasons. Fail-closed throughout: non-`setup` phase counts as
exploit, unrecognised exploit kind is RED, malformed entry is RED,
unparseable pin time is YELLOW, stale pin (> 24 h default) is YELLOW,
no exploit steps recorded is YELLOW. Exploit-phase `validator-read`
(0x5) is YELLOW, not RED (canonical permissionless argument;
fictional validator set). `snapshot`/`revert` are neutral.
Detail markers (`randomness:`, `validator-read:`) taint their phase.
Exploit-step counting is journal-aware (`opts.journal`); the legacy
taint-only call names its blind spot in the no-steps reason.
Surfaces: CLI test/run output, run-record JSON, report header. Grading
semantics: [fidelity.md](fidelity.md#the-mainnet-equivalence-stamp).

### Balance proxy — `src/proxy/`

Library wrapper (`suiforge/proxy`), deliberately dependency-free and not
wired transparently into the CLI. Stock `getBalance`/`getCoins` throw
against the fork while `listBalances`/`getAllBalances` work, and
unseeded enumeration silently returns empty. `BalanceProxy` synthesizes
`getBalance` / `listBalances` / `getCoinInfo` (plus stock-shape
aliases) on top of the working surface, paginates fully (with a loud
page cap instead of silent truncation), and throws
`UnseededAddressError` for addresses outside the caller-declared seed
set — a false zero is worse than an error. Limits, stated in code:
seed set is caller-declared (pass what you booted with;
`addSeedAddress()` for fork-created addresses); non-SUI `getCoinInfo`
metadata is synthesized without fabricated decimals
(`synthesized: true`); the `getOwnedObjects` fallback cannot see SIP-58
address balances and can under-report.

### Oracle helper — `src/oracle/`

Pure planner (`suiforge/oracle`), born from a measured failure: on a
pinned fork, oracle prices go stale (Navi borrow aborted `1502`
`invalid_price`, price ~6,137 s old vs. 15 s validity) because keepers
are not forked. `checkStaleness` verdicts readings against a validity
window; `isStaleOracleAbort` recognises the abort shape;
`planOracleRefresh` chooses re-pin-fresh / keeper-PTB-replication /
feeder-impersonation with steps and stamp impact. It never fakes a
price and never refreshes inside the exploit phase.
`ORACLE_SEED_CLOSURE_CHECKLIST` names what to seed for
oracle-dependent targets.

### Move publish/upgrade — `src/move/`

Publish/upgrade is owned by SuiForge, never delegated to
`sui client publish` (which believes the fork is mainnet and can
overwrite the real `Published.toml` `[mainnet]` entry). The Sui CLI is
a compiler only: `sui move build --dump-bytecode-as-base64
--no-tree-shaking --build-env mainnet` (`--no-tree-shaking` because
tree-shaking makes RPC calls; `--build-env` retried without only when an
older CLI rejects the flag). `buildPackage()` hash-guards
`Published.toml` before/after and throws if compilation touched it.
`publishPackage()` builds the Publish PTB, presets gas payment/budget
backed by coin objects + address balance (publish computation measured
~1.03 SUI at gas price 100 for a one-module package), executes via
`Actor.execute`, parses package/UpgradeCap from effects, and records to
`.suiforge/Pub.fork.toml` only. `upgrade.ts` implements the canonical
authorize → upgrade → commit PTB with `PackageHandle`
{originalId, latestId, upgradeCapId} discipline — calls target
`latestId`, type identity stays at `originalId`, superseded-ID calls are
guarded. Status: publish is e2e-proven on a real fork; upgrade is
unit-tested, no live e2e yet, no CLI command, no custom policies.
`ptb-helpers.ts` builds typed PTB arguments without silent mis-encoding.

## Data flow

**Boot.** `suiforge init` writes `suiforge.toml` + `.suiforge/` layout.
`suiforge engine pull` installs the pinned binary into `.suiforge/bin/`
(sha256-verified). `suiforge start` (or owned-mode `createFork`) spawns
`sui-fork` on `127.0.0.1:<port>` with network, data dir, pinned
checkpoint, and seed manifest; the engine lazy-fetches mainnet state at
that checkpoint as objects are referenced, and enumeration/balance
scope is fixed by the manifest. Status is written to
`.suiforge/state.json`; engine output appends to `.suiforge/engine.log`.

**Execute.** Test/SDK code builds a `Transaction`; `Actor.execute` sets
sender/gas, builds bytes, and submits over loopback gRPC with empty
signatures and an explicit read mask. The engine executes in the real
Move VM against fork state, seals the transaction in a local checkpoint,
and returns digest/effects/events/balance changes. The SDK journals
every action and taint-logs privileged ones with the current phase.
Warp/advance go through the engine CLI surface; snapshot/revert
stop/copy/restart the owned engine around its data dir.

**Publish.** `suiforge publish` attaches to the running fork (loopback
asserted), compiles via `sui move build` (hash-guarding
`Published.toml`), submits the Publish PTB through the impersonated
actor, and appends the record to `.suiforge/Pub.fork.toml`. The new
package then interacts with real mainnet packages/objects through the
normal execute path.

**Report.** `suiforge test`/`run` write a run record JSON under
`.suiforge/runs/` (pin, seeds, journal, taint, results, balances, rerun
command, stamp computed from the taint journal). `suiforge report`
renders the latest record to Markdown with the stamp at the top, the
setup/exploit taint split, and the fidelity footer last. Deterministic
replay (G7) is: same checkpoint + same seed manifest + same engine
digest + same test file.

## On-disk layout

```
suiforge.toml            # config: network, checkpoint, port,
                        # seed_addresses, seed_objects, whale.
                        # Commit this — pin + seeds are part of the proof.
.suiforge/               # gitignore this; all SuiForge-created state
  bin/sui-fork          # pinned engine binary (suiforge engine pull)
  data/                 # fork chain data; persists across stop/start.
                        # Changing pin/seeds requires removing this.
  data.snapshots/       # snapshot copies (owned-mode snapshot/revert)
  state.json            # running-fork state: pid, rpcUrl, port, network,
                        # checkpoint/forkedAtCheckpoint, epoch, dataDir,
                        # binaryPath, seed manifest, startedAt
  engine.log            # engine stdout/stderr (append)
  runs/<id>.json        # run records feeding suiforge report
  Pub.fork.toml         # fork publish/upgrade records ONLY
                        # (never Published.toml — that is your real
                        # mainnet deployment record)
```

Package layout: `src/{engine,sdk,move,cli,report,runner,stamp,proxy,oracle}`,
`bin/suiforge`, `examples/` (basic, impersonate-warp, move-counter),
`templates/` (attacker-package, fake-coin, flash-loan),
`tests/acceptance/` (guarded acceptance proofs — they never
fake-pass), `docs/`, `scripts/bench.mjs` (live-engine bench) and
`scripts/bench-offline.mjs` (mock/pure-surface bench; see
[performance.md](performance.md)). npm exports: `.` (SDK),
`./test` (runner), `./move`, `./stamp`, `./proxy`, `./oracle`,
`./engine`, `./report`. SuiForge is published to npm as `suiforge`
(0.1.3 current); see
[troubleshooting.md](troubleshooting.md#is-suiforge-on-npm-how-do-i-install-it).

## Boundaries and non-goals

- **No own engine.** Execution/state fidelity comes from Mysten's
  `sui-fork`/Simulacrum. SuiForge's contribution is the security layer
  around it. If upstream ships the missing pieces (epoch advance,
  runtime seeding, balance APIs), SuiForge deletes its workarounds.
- **No network fork.** No consensus, no validator set, no epoch advance,
  no DKG randomness, no external systems (bridges, Walrus committee,
  oracle keepers, Seal). See N1–N12 in [fidelity.md](fidelity.md).
- **No generic dApp stack.** No watch mode, hosted forks, GraphQL clone,
  JSON-RPC shim, or wallet connectivity. devstack owns that lane;
  SuiForge complements it on the same engine.
- **No real keys, no non-loopback, no `sui client publish`.** These are
  architectural invariants, not options. See [security.md](security.md).
- **Platform honesty.** The engine binary is a Linux ELF (amd64 pinned;
  arm64 Linux; both arches digest-pinned). macOS native execution is not
  supported; run on Linux/VM/CI or supply a native build via
  `SUIFORGE_ENGINE`.
