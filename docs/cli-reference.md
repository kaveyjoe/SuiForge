# SuiForge CLI reference

`suiforge` 0.1.4 — mainnet-fork testing for Sui.

> Exact state, exact execution — not exact network, time, randomness, or
> economics.

This reference is grounded in `src/cli/main.ts` and `src/cli/publish-cmd.ts`
(and verified against `node bin/suiforge --help`). Configuration keys are in
[configuration.md](configuration.md); the programmatic API is in
[sdk-reference.md](sdk-reference.md); cheatcode semantics and the stamp are in
[cheatcodes.md](cheatcodes.md).

## Synopsis

```text
suiforge [--json] <command> [options]

Commands:
  init [--checkpoint N] [--port P] [--network mainnet|testnet|devnet] [--force]
                        write suiforge.toml + .suiforge/ layout
  start                 start the fork (prints the fidelity banner)
  stop                  stop the fork (idempotent)
  status                fork status (exit 3 when not running)
  warp <seconds>        advance fork clock
  advance               advance one checkpoint
  test [dir] [--no-isolation]
                        run *.fork.js tests (default: tests/ or .)
  publish <dir> --as <addr>
                        publish a Move package onto the fork (never mainnet)
  run <file>            run a module: export default async (fork) => {}
  report [--out <file>] regenerate Markdown report from latest run
                        (--out - prints to stdout)
  doctor                check node, engine binary, config, port
  engine pull           download the pinned sui-fork engine
  engine status         engine binary + pin status

Global: --json (machine-readable stdout), --help, --version
```

There is no `impersonate`, `deal`, or `trace` CLI command — those are SDK
operations (`fork.as`, `fork.deal`; see [cheatcodes.md](cheatcodes.md)).

## Global behaviour

### Working directory and config

Every command operates on the **current working directory**: it reads
`<cwd>/suiforge.toml` if present (otherwise built-in defaults:
`network = "mainnet"`, `port = 9000`, no checkpoint pin, no seeds, no whale)
and keeps state under `<cwd>/.suiforge/`. There is no `--config`, `--cwd`, or
`--port` override on commands other than `init`; change `suiforge.toml` (see
[configuration.md](configuration.md)).

A malformed `suiforge.toml` is a usage error (exit 2) on every command that
loads it, with a `suiforge.toml:<line>:` message.

### `--json`

`--json` may appear **anywhere** in argv (`suiforge --json status`,
`suiforge status --json` are equivalent); all occurrences are stripped before
command parsing. In JSON mode:

- stdout carries exactly one JSON object. Success objects have `"ok": true`
  plus the command-specific fields documented below.
- Errors are `{"ok": false, "error": {"exitCode": N, "message": "..."}}` on
  stdout (the message includes any `fix:` guidance the classifier attached),
  and the process exit code is still `N`. Two commands have bespoke failure
  shapes instead: `status` when not running prints
  `{"ok": false, "running": false}` (exit 3), `doctor` prints
  `{"ok": false, "checks": [...]}` (exit 3), `engine status` with no binary
  prints `{"ok": false, "installed": false, ...}` (exit 3), and a failing
  `run` prints `{"ok": false, "error": {...}, "recordPath": ..., "reportPath": ...}`.
- The fidelity banner (on `start`, and on `test`/`run` when they boot a fork
  themselves) moves to **stderr** so stdout stays parseable; it is also a
  `fidelity` field in the `start` JSON object.

### `--help` / `-h` / `help`, `--version` / `-v` / `version`

- `suiforge --help`, `suiforge -h`, and `suiforge help` print the synopsis above
  to stdout, exit 0. With `--json` they print
  `{"ok": true, "version": "0.1.4", "usage": "<synopsis>"}`.
- **There is no per-command help.** `--help`/`-h` anywhere after a command
  (`suiforge init --help`, `suiforge publish --help`) prints the same global
  synopsis and exits 0 without running the command. This document is the
  per-command reference.
- `suiforge --version`, `-v`, and `version` print `suiforge 0.1.4`
  (`{"ok": true, "version": "0.1.4"}` with `--json`), exit 0.
- No command at all prints the synopsis to stderr, exit 2. An unknown command
  prints `suiforge: unknown command "<cmd>"` plus the synopsis to stderr,
  exit 2.

### Option parsing rules

Commands that take options accept both `--flag value` and `--flag=value`.
Boolean flags reject a value (`--force=x` is a usage error). Unknown long
options and any unknown short option (`-x`) are usage errors (exit 2) that
print the synopsis. `--` ends option parsing; everything after it is a
positional argument. `publish` has its own parser with the same rules for
`--as` / `--as=<addr>` (see below).

### Exit codes

| Code | Meaning | Typical causes |
| --- | --- | --- |
| 0 | ok | Command succeeded. Includes `stop` when nothing was running, `start` when the fork was already running, `doctor` with warnings but no failures. |
| 1 | test/script failure | `test` with ≥1 failing test; `run` whose module threw (unless the throw classifies as seed/abort, which is 4). |
| 2 | usage | Unknown command/option, missing/invalid argument, malformed `suiforge.toml`, missing test directory / run file / Move package directory. |
| 3 | infra | Engine binary not found, fork not running (`status`, `warp`, `advance`), port held by another process (`doctor`), no run records yet (`report`), `init` when `suiforge.toml` already exists without `--force`, non-loopback refusal, engine failed to start/answer. |
| 4 | seed/abort | Seed-scope failures (unseeded address/object, seed-manifest mismatch, whale cannot fund `deal()`), and Move aborts escaping `run`/`publish`/fork start. |

Errors thrown inside commands are classified (`src/cli/errors.ts`) by name,
errno, and message patterns; recognised failures append a paste-ready
`fix:` block (exact command or `suiforge.toml` snippet) to the message. In
human mode the error goes to stderr; stdout is left for results.

## Commands

### `suiforge init [--checkpoint N] [--port P] [--network mainnet|testnet|devnet] [--force]`

Writes `suiforge.toml` in the current directory, creates the `.suiforge/`
layout (`data/`, `runs/`, `bin/`, plus a `.suiforge/.gitignore` containing
`*`), and — only if no `tests/` directory exists yet — writes a runnable
smoke test at `tests/smoke.fork.js`.

| Flag | Value | Default | Notes |
| --- | --- | --- | --- |
| `--checkpoint N` | safe integer, `> 0` | *(omitted)* | Pin for reproducible reports. `0` is rejected (exit 2, nothing written). Omitted = a commented-out example line is written and the engine forks the latest checkpoint at boot. |
| `--port P` | integer 1–65535 | `9000` | Loopback RPC port written to the config. |
| `--network X` | `mainnet`\|`testnet`\|`devnet` | `"mainnet"` | Validated against the enum before anything is written — a typo (or a custom GraphQL URL, which upstream accepts but SuiForge fences out) exits 2 with no config/layout created. Non-mainnet prints its caveat: stamp capped at YELLOW, protocol-ceiling/devnet-reset bounds (see [configuration.md](configuration.md#network), [limitations §23](limitations.md#23-multi-network-bounds-testnetdevnet)). |
| `--force` | boolean | off | Overwrite an existing `suiforge.toml`. Without it, an existing file is an **infra error (exit 3)**: `suiforge.toml already exists (use --force to overwrite)`. |

Seeds and whale are always written empty/commented — edit the file to add
`seed_addresses`, `seed_objects`, and `whale` before starting (seeding is a
correctness surface; see [configuration.md](configuration.md#seeding--the-correctness-surface)).
`--force` rewrites the whole file from the flags, discarding existing seeds.

Human output lists what was created and the next steps. `--json`:
`{"ok": true, "configPath", "stateDir", "example" (path or null), "config":
{"network", "port", "seedAddresses", "seedObjects", ...}}` — `checkpoint` and
`whale` keys appear only when set.

Exit: 0; 2 on bad flags/values or a positional argument; 3 if the config
already exists without `--force`.

### `suiforge start`

Starts the fork from `suiforge.toml` (or defaults, with a stderr note when no
config file exists) and prints the fidelity banner first — always, in both
output modes (stderr in JSON mode).

- Requires the engine binary; if none is found it fails with exit 3 and the
  `suiforge engine pull` / `SUIFORGE_ENGINE` guidance.
- **Idempotent**: if a fork is already answering on the configured port, it
  prints `Fork already running.` plus status and exits 0 — but only when
  that fork's boot identity (seed manifest, checkpoint pin, network)
  still matches `suiforge.toml`. A config edited after fork start is
  refused (seed mismatch exit 4, checkpoint/network exit 3), never
  silently adopted.
- The engine is spawned detached and outlives the CLI; `stop` finds it via
  `.suiforge/state.json`. Engine output goes to `.suiforge/engine.log`.
- Seed failures during boot classify to exit 4; other boot failures to 3,
  with the engine log tail in the message.

Human output: `Fork started.` (or `Fork already running.`) then
`rpc` / `epoch` / `checkpoint (forked at …)` / `time` / `pid` lines.
`--json`: `{"ok": true, "running": true, "alreadyRunning": bool, "fidelity":
"...", "status": {epoch, checkpoint, timestampMs, forkedAtCheckpoint, rpcUrl,
pid?}}`.

### `suiforge stop`

Stops the fork recorded in `.suiforge/state.json` (SIGTERM, then SIGKILL after
a grace period; state file removed on success). **Idempotent**: when nothing
is running it prints `Fork is not running.` and exits 0. It refuses to kill a
pid that no longer looks like `sui-fork` (pid-reuse guard) and refuses to
guess a pid when a fork answers but none is recorded (exit 3).

`--json`: `{"ok": true, "running": false, "stopped": bool}` — `stopped` is
false when nothing was running.

### `suiforge status`

Prints the running fork's `rpc` / `epoch` / `checkpoint (forked at …)` /
`time` / `pid`. When no fork is running it prints
`Fork is not running. Start it with \`suiforge start\`.` and exits **3**
(JSON: `{"ok": false, "running": false}`). This makes `suiforge status` safe
to use as a shell probe. `--json` on success:
`{"ok": true, "running": true, "seedManifestVerified": bool,
"configMismatch": string|null, "status": {...}}`. Status remains a
probe (exit 0 = a fork answers), but a config that no longer matches
the running fork is surfaced as a stderr warning plus `configMismatch`,
never hidden.

Note: `checkpoint` is the fork's current local checkpoint (it advances as
transactions seal); `forkedAtCheckpoint` is the mainnet pin. `epoch` is the
epoch at the pin — warp does not advance it (see [cheatcodes.md](cheatcodes.md)).

### `suiforge warp <seconds>`

Advances the fork Clock (`0x6`) by `<seconds>` — a positive number, fractions
allowed (rounded to whole milliseconds, minimum 1 ms). Clock only: epoch,
validators, rewards, and reference gas price do **not** move, and oracle
prices get *more* stale, not less.

Requires a running fork (exit 3 otherwise, with start guidance) and the
engine binary. Warp/advance mutate the fork, so they apply the same
boot-identity refusal as `test`/`run`/`publish`: if seeds, pin, or
network in `suiforge.toml` no longer match the running fork, they
refuse before mutating (seed mismatch exit 4, checkpoint/network 3). Exactly one positional argument; a missing/extra argument or a
non-positive/non-numeric value is exit 2. (A negative value like `-5` is
parsed as an unknown option and also exits 2.)

Human output: `Warped <seconds>s (digest …).` plus status lines.
`--json`: `{"ok": true, "warpedSeconds", "digest" (or null), "status"}`.

CLI warp is outside any test's phase tagging — it moves the clock for
whatever runs next on that fork. Inside a test, prefer `fork.warp()` so the
step is taint-logged under the right phase.

### `suiforge advance`

Seals one new local checkpoint without advancing the Clock. Requires a
running fork (exit 3 otherwise). No arguments. Human output:
`Advanced one checkpoint.` plus status lines. `--json`:
`{"ok": true, "status"}`. Post-fork checkpoint numbers are fork-local
artifacts, not mainnet checkpoints.

### `suiforge test [dir] [--no-isolation]`

Discovers and runs fork tests sequentially against one fork.

- `[dir]` defaults to `tests/` if it exists, else `.`. A nonexistent
  directory is exit 2. Discovery is recursive (skipping `node_modules`,
  `.suiforge`, `.git`, `dist`) and matches `*.fork.js`, `*.fork.mjs`, and
  `*.fork.ts` (the last via Node ≥24 type stripping — erasable syntax only).
  Files run in sorted path order. **No test files found is a failure**, never
  a green run: the runner throws and the command exits non-zero (classified;
  typically 3) after booting/acquiring the fork.
- Each module either default-exports `async (fork, t) => {}`, default-exports
  an array of entries, or exports a named `tests` array. Entries are
  functions, `[name, fn]` pairs, or `{name, run}` / `{name, fn}` /
  `{name, test}` objects. A module exporting none of these, or an import
  failure, is a failed test with the reason — not a crash of the run.
  `t` is the helper set from `suiforge/test` (`t.assert`, `t.assertEqual`,
  `t.expectAbort`, `t.expectEvent`, `t.expectBalance`, `t.expectObject`;
  see [sdk-reference.md](sdk-reference.md#suiforgetest--test-runner)).
- **Fork acquisition**: if a fork is already running on the configured port,
  the command attaches to it and leaves it running afterwards. Otherwise it
  boots its own fork from `suiforge.toml` (banner printed; engine binary
  required, exit 3 without one) and closes it when done.
- **Isolation**: per-test snapshot/revert is requested by default in both
  modes. When the command booted the fork itself it is achieved per test.
  When attached to a `suiforge start` fork, snapshot/revert are unavailable
  (they need an owned engine/dataDir; SuiForge does not stop or copy a fork
  it did not boot), so tests share state — but this is **never silent**:
  every result carries a loud `WITHOUT isolation` warning, and the run
  record/report disclose `attached`, `isolationEnabled` (requested) and
  per-test isolation actually achieved. `--no-isolation` is the explicit
  opt-out (shared state, disclosed, no warning) — use it when entries
  deliberately build on each other. A snapshot failure likewise runs the
  test un-isolated with a warning; a revert failure fails the test.
- **Stamps are per-test plus aggregate**: the record carries per-test
  provenance (`testProvenance`: journal/taint index + seq ranges, snapshot
  id, reverted, isolation requested/achieved) and a per-test stamp for
  each test. The headline stamp is the **aggregate** over all tests,
  labelled as such; exploit steps from separately-reverted tests never
  aggregate into one GREEN continuous sequence (aggregate caps at YELLOW,
  per-test stamps are authoritative). Attached runs cap at YELLOW:
  pre-attach state/cheatcodes are not in the run's journal.
- The runner never touches `fork.phase(...)`: tagging setup vs exploit is the
  test author's explicit claim (see [cheatcodes.md](cheatcodes.md)).

Output: `[PASS] name (gas: N, Xms)` / `[FAIL] name: detail` lines (gas and
duration omitted when not measured — never fabricated; warnings always
shown), a `N passed, M failed` summary, the mainnet-equivalence stamp, and
the paths of the run record (`.suiforge/runs/run-*.json`) and generated report
(`.suiforge/runs/run-*.md`). Both files are written even when tests fail.
`--json`: `{"ok": true, "passed", "failed", "tests": [{name, ok, detail?,
warning?, gasUsed?, durationMs?, provenance?, stamp?}], "attached": bool,
"isolationEnabled": bool, "stamp": {color, reasons, summary,
scope: "aggregate", perTest: [...]}, "recordPath", "reportPath"}`. Note `"ok": true` means the
command ran; test outcome is in `passed`/`failed` and the exit code.

Exit: 0 when every test passes; 1 when any test fails; 2 for usage errors;
3/4 for infra/seed failures while acquiring the fork.

### `suiforge run <file>`

Runs one module against a fork: the file must **default-export a function**
`(fork) => {}` (async or not). Unlike `test`, there is no `t` helpers
argument and no named-`tests` form. Fork acquisition (attach vs boot, banner,
close behaviour) is identical to `test`; there is no isolation flag.

A missing file or a module without a function default export is exit 2,
checked before any fork is acquired. The run always writes a run record and
report (`.suiforge/runs/run-*.json` / `.md`), pass or fail, and prints the
stamp on success.

Exit: 0 on success; 1 when the module throws; **4 when the throw classifies
as a seed/abort failure** (e.g. an uncaught Move abort). `--json` success:
`{"ok": true, "stamp", "file", "attached", "recordPath", "reportPath"}`;
failure: `{"ok": false, "error": {"exitCode", "message"}, "recordPath",
"reportPath"}`.

### `suiforge publish <dir> --as <addr>`

Publishes a Move package onto the **already-running** fork, impersonating
`<addr>` (empty signatures). It never starts or stops a fork, and it can
never target mainnet: it attaches to `http://127.0.0.1:<port from
suiforge.toml>` and the SDK refuses non-loopback endpoints before any client
exists. Start the fork first (`suiforge start`); if nothing answers, the
command fails with exit 3 and start guidance.

- `<dir>` is the package directory containing `Move.toml` (relative to cwd
  or absolute). Missing directory / missing `Move.toml` is exit 2.
- `--as <addr>` is required, exactly once, and must be `0x` + 1–64 hex chars
  (lowercased before use). The address must be seeded and funded on the fork
  (e.g. via `seed_addresses`) — it pays publish gas from its coin objects
  plus address balance. Missing/invalid/duplicate `--as` is exit 2.
- Compilation uses the Sui CLI as **compiler only**
  (`sui move build --dump-bytecode-as-base64 --no-tree-shaking --build-env
  mainnet`, retrying without `--build-env` on old CLIs). SuiForge never runs
  `sui client publish`. Binary discovery: `$SUIFORGE_SUI`, then `sui` on
  `PATH` (see [configuration.md](configuration.md#environment-variables)).
  If compilation creates or modifies `<dir>/Published.toml`, the command
  refuses — that file is your real mainnet deployment record. The
  compiler version is probed (`sui --version`, pinned compiler 1.85.3)
  and recorded in the journal and publish record
  (`compiler_version`/`compiler_build_env`); output carries
  `compilerVersion` (`--json`) / a `compiler:` line. A set-but-broken
  `SUIFORGE_SUI` is reported broken, never replaced via `PATH`. If
  `Move.toml` declares git dependencies (directly or transitively
  through local path dependencies), the compile may fetch code from
  the network: a prominent warning goes to stderr and the fork
  journal before building, `--json` carries `gitDependencies`, and
  `SUIFORGE_OFFLINE=1` refuses pre-build with exit 2 (nothing
  fetched, compiled or executed).
- The publish record is appended to `.suiforge/Pub.fork.toml`. The package ID
  is a fork-local artifact, not a mainnet deployment; linkage is against the
  real mainnet framework and dependencies at the pin.

Human output: `Published <dir> on the fork (fork-local only — not mainnet).`
plus `packageId`, `upgradeCapId` (when found), `digest`, `publisher`, `rpc`,
and `record` lines. `--json`: `{"ok": true, "packageId", "upgradeCapId"
(or null), "digest" (or null), "publisher", "dir", "rpcUrl", "recordPath"
(or null), "note": "fork-local publish; not a mainnet deployment"}`.

Exit: 0; 2 usage (bad/missing args, no such package,
`SUIFORGE_OFFLINE=1` git-dependency refusal); 3 infra (fork
unreachable, compiler/module missing, non-loopback refusal); 4 when the
publish transaction aborts.

Note: `publish` does not write a run record or stamp — the impersonation is
setup for whatever test you run next, and that test's journal is what gets
stamped. Publishing from inside a test (`publishPackage` from `suiforge/move`)
keeps it inside the journal instead.

### `suiforge report [--out <file>]`

Regenerates the Markdown report from the **latest** run record in
`.suiforge/runs/` (newest `*.json` by modification time). It does not need a
running fork and does not re-run anything.

- Default output path: the record path with `.json` replaced by `.md`
  (overwritten).
- `--out <file>` writes there instead (relative to cwd or absolute;
  `--out=<file>` also works).
- `--out -` prints the Markdown to stdout. With `--json` it prints
  `{"ok": true, "recordPath", "markdown"}` instead.
- No run records yet is exit 3: `no run records yet — run \`suiforge test\`
  or \`suiforge run <file>\` first`. An unreadable/corrupt latest record is
  also exit 3. Regeneration uses the validated record reader (schema
  version and field types checked; a record claiming a verified seed
  manifest while recording it as unknown is refused), never a bare
  JSON parse. Schema-v2 records also have their integrity hash-chain
  verified on read: a record edited after writing (journal/taint
  entry edited, deleted, or reordered; pin/seed-manifest/tests
  changed; chain removed) is refused as unreadable (exit 3) rather
  than regenerated clean. Pre-v2 records without a chain regenerate
  with the stamp graded as before, marked **unverified-legacy**. A signed record's Ed25519 signature
  is verified on read (tampered signed record = exit 3); unsigned
  records regenerate labelled **unsigned** unless the signing
  policy variables above require/pin a signer (see
  [security.md](security.md) Rail 6).

`--json` (file mode): `{"ok": true, "recordPath", "reportPath"}`.

### `suiforge doctor`

Runs a health board and prints one line per check (`✓` ok, `!` warn, `✗`
fail), then `Doctor: ready.` or `Doctor: N problem(s) to fix.`

| Check | ok | warn | fail |
| --- | --- | --- | --- |
| `node` | Node ≥24 | Node 20–23 (`SuiForge targets Node 24`) | Node <20 |
| `config` | `suiforge.toml` present and parses (detail shows network/port/checkpoint/seed counts) | no `suiforge.toml` — defaults in use | config file fails to parse |
| `config semantics` | semantic validation passed | warnings only (unpinned checkpoint, no seeds, non-mainnet, …) | semantic errors (bogus network, whale not seeded, …) |
| `network` | mainnet (detail: GraphQL endpoint, explorer checkpoint link, caveat) | testnet/devnet (same detail; non-mainnet caveat) | network not in the enum |
| `engine binary` | binary found + authorised (detail shows path, source, sha256, pin-or-user-named) | — | not found, refused by the digest/provenance gate, or engine module failed to load |
| `engine binary-exists` / `engine binary-executable` / `engine binary-digest` | present, executable, digest-verified (ambient) or user-named with digest recorded | — | missing / not executable / ambient binary fails the pin (reported, never executed) |
| `engine version-runs` / `engine version-matches-pin` | `--version` runs and matches the pinned engine version | — | does not run (wrong-arch/non-Linux ELF is the usual cause), unparseable, or version mismatch |
| `engine port` | free, or in use by a responding fork | — | in use by a non-fork process |
| `engine platform` | host and binary format match (or a pull would fetch a matching pinned ELF) | — | Linux ELF on macOS/Windows or wrong CPU architecture — cannot run natively here |
| `sui compiler` | found, version matches the pinned compiler (1.85.3) | not found, version mismatch, or unprobeable — **warn-only**, never fails doctor (compiler is only needed for Move publish/upgrade) | — |
| `rpc loopback` | configured port forms a loopback URL | — | loopback assertion failed |
| `port` | free, or in use by the running fork | — | in use by another process |
| `state dir` | `.suiforge/` exists and is writable | does not exist yet (init/start creates it) | exists but not writable |

Warnings do not fail doctor. Exit: 0 when no check fails; 3 otherwise.
`--json`: `{"ok": bool, "checks": [{"name", "status": "ok"|"warn"|"fail",
"detail"}]}`.

Doctor runs the semantic config validator, the full engine health
board (including executing `--version` — but only on a binary that
passed the digest/provenance gate; an unverified ambient binary is
reported, never probe-executed), and the warn-only compiler check. A
green doctor means the config means what you think, the engine binary
is the pinned build (or a user-named one, named as such) that can run
on this platform, and the port is usable. Semantic enforcement itself
happens on `init`/`start`/`test`/`run`/`publish` (exit 2);
`stop`/`status`/`warp`/`advance`/`report`/`engine` are not
semantically gated, and `stop` works even with an unparseable config
(via the recorded state pid).

### `suiforge engine pull`

Downloads the pinned `sui-fork` engine into `.suiforge/bin/` **without
Docker**: anonymous Docker Hub registry token → `mysten/sui-tools` image
manifest → the layer containing `usr/local/bin/sui-fork` → sha256
verification against the pin → extract just that file. Both linux/amd64
(tag `mainnet-v1.85.3`) and linux/arm64 (tag `mainnet-v1.85.3-arm64`) are
pinned in code — manifest, layer, and extracted-binary sha256 — and pull
refuses any mismatch. Needs network access to
Docker Hub. Progress (`Pulling pinned engine …`) goes to stderr in human
mode.

Human output: `Engine installed: <path>`, `version:`, `digest:`.
`--json`: `{"ok": true, "path", "version", "digest", "pin": {"tag",
"manifestDigest", "layerDigest"}}`.

Exit: 0; 2 on extra arguments; 3 on download/verification failure
(classified). `engine pull` creates the `.suiforge/` layout if needed and
works without a `suiforge.toml`.

### `suiforge engine status`

Reports the discovered engine binary, its `--version` output (first line;
`unknown` if the binary does not answer `--version` within 5 s), the pinned
tag, and whether a fork is currently running on the configured port.

Human output when installed: `engine:` / `version:` / `pinned:` / `fork:`
lines; when not: `engine:  not installed — run \`suiforge engine pull\`` plus
`pinned:`. `--json`: `{"ok": bool, "installed": bool, "path" (or null),
"version" (or null), "pin": {...}, "forkRunning": bool}`.

Exit: 0 when a binary is installed; **3 when none is found**. `suiforge
engine` with no or an unknown subcommand is exit 2
(`usage: suiforge engine pull|status`).

Binary discovery order (shared by all commands): explicit path (SDK only) →
`$SUIFORGE_ENGINE` → `./.suiforge/bin/sui-fork` → `~/.suiforge/bin/sui-fork` →
`sui-fork` on `PATH`. A set-but-not-executable `$SUIFORGE_ENGINE` returns
"not found" rather than silently falling through to a different binary — fix
or unset it. See [configuration.md](configuration.md#environment-variables).

## Files the CLI reads and writes

| Path | Written by | Notes |
| --- | --- | --- |
| `suiforge.toml` | `init` | Commit it — pin + seeds are part of the proof. |
| `.suiforge/data/` | engine (`start`, owned `test`/`run`) | Fork chain data; persists across stop/start. Contains the immutable seed manifest: changing checkpoint/network/seeds against existing data does not re-fork in place — stop and move `data/` aside. |
| `.suiforge/state.json` | `start` (and warp/advance refresh) | pid, rpcUrl, port, network, checkpoints, seeds. Removed by `stop`. |
| `.suiforge/engine.log` | engine spawn | Appended across starts; first place to look on boot failure. |
| `.suiforge/runs/run-*.json` / `.md` | `test`, `run`, `report` | Run record + generated report. |
| `.suiforge/bin/sui-fork` | `engine pull` | Pinned engine binary. |
| `.suiforge/Pub.fork.toml` | `publish` | Fork-local publish records. Never `Published.toml`. |
| `.suiforge/.gitignore` | `init`/`start`/`test`/`run`/`engine pull` layout step | Contains `*` so state is never committed by accident. |
| `tests/smoke.fork.js` | `init` (only when `tests/` did not exist) | Starter smoke test. |

Snapshot data for SDK-owned forks lives beside the data dir as
`<dataDir>.snapshots/<id>` (`.suiforge/data.snapshots/` by default).

## Environment variables

The CLI reads `SUIFORGE_ENGINE` (engine binary path),
`SUIFORGE_SUI` (Sui compiler path, for `publish`),
`SUIFORGE_OFFLINE=1` (refuse Move builds that declare git
dependencies), and the optional record-signing variables
`SUIFORGE_SIGNING_KEY_PATH` / `SUIFORGE_SIGNING_KEY_ENV` (sign run
records on `test`/`run`; unset = unsigned) plus the `report`
verification policy `SUIFORGE_REQUIRE_SIGNED_RECORD=1` /
`SUIFORGE_EXPECTED_SIGNER_FINGERPRINT=<hex>`. Full semantics, discovery
order, and the example-only variables are in
[configuration.md](configuration.md#environment-variables).
