# ForkSUI configuration — `forksui.toml` reference

ForkSUI is configured by one flat file, `forksui.toml`, in the project root
(the directory you run `forksui` from). `forksui init` writes it; every CLI
command reads it. There are no sections, no nested tables, and no other
config files — state the fork creates lives under `.forksui/` (see
[State directory](#state-directory)). Two environment variables override
binary discovery (see [Environment variables](#environment-variables)).

> **Exact state, exact execution — not exact network, time, randomness, or
> economics.** Configuration decides *which* state you fork and *what* of it
> is loaded. Get the seeding wrong and the fork still boots — it just
> answers questions about an emptier world than mainnet. Read
> [Seeding](#seeding--the-correctness-surface) before trusting any empty
> result.

This document supersedes the older `docs/config.md`, which now points here.
It is grounded in `src/cli/config.ts` (parser + defaults),
`src/cli/config-schema.ts` (schema descriptor + semantic validator), and
`src/engine/index.ts` (what the engine accepts). Where the parser and the
validator disagree, this document says so — see
[Validation: what is actually enforced](#validation-what-is-actually-enforced).

## Example

```toml
# ForkSUI — exact state, exact execution.
network = "mainnet"
checkpoint = 354795672
port = 9000
seed_addresses = ["0x0000000000000000000000000000000000000000000000000000000000000abc"]
seed_objects = ["0x0000000000000000000000000000000000000000000000000000000000000123", "0x6"]
whale = "0x0000000000000000000000000000000000000000000000000000000000000abc"
```

Every key is optional; an absent file means all defaults (and `start` notes
that on stderr). A minimal exploration config is an empty file. A config you
intend to file a report from should pin `checkpoint` and seed everything the
PoC reads. Commit `forksui.toml` — the pinned checkpoint and seed manifest
are part of the proof's reproducibility.

## Keys at a glance

| Key | Type | Default | Required | Summary |
| --- | --- | --- | --- | --- |
| `network` | string | `"mainnet"` | no | Network whose state is forked (enum, see below). |
| `checkpoint` | integer | *(latest at boot)* | no | Pinned fork checkpoint. Pin for reports. |
| `port` | integer | `9000` | no | Loopback RPC port, 1–65535. |
| `seed_addresses` | string[] | `[]` | no | Addresses whose owned objects load at boot. |
| `seed_objects` | string[] | `[]` | no | Individual object IDs loaded at boot. |
| `whale` | string | *(unset)* | no | Funded address `deal()`/`ephemeral()` draw from. |

Unknown keys are an **error**, not ignored: a typo like `seed_adresses` must
never silently unseed a fork. Duplicate keys and `[section]` headers are
likewise errors — the file is flat by design. Addresses are normalized to
lowercase on parse.

The same settings exist programmatically: `createFork({network, checkpoint,
port, seedAddresses, seedObjects, whale, dataDir, binaryPath, rpcUrl})` and
`Engine`'s `ForkConfig` (plus `rpcAddr` and `startTimeoutMs`, which have no
TOML keys). See [sdk-reference.md](sdk-reference.md). The CLI always reads
the file; there are no CLI flags to override individual keys after `init`.

## `network`

```toml
network = "mainnet"   # "mainnet" | "testnet" | "devnet"
```

Which network's state the engine forks. The schema enum is exact and
lowercase — `"Mainnet"`, `"main-net"`, and RPC URLs are not valid values.

ForkSUI's proof surface is mainnet: only a `mainnet` fork can carry a GREEN
mainnet-equivalence stamp in spirit (the stamp itself judges only the taint
journal — it cannot see the network, so a GREEN stamp on a testnet fork
proves nothing about mainnet). `testnet`/`devnet` forks boot and behave the
same mechanically. Checkpoint numbers are network-specific — a checkpoint
pinned against the wrong network is a different (or nonexistent) point in
history.

Enforcement note: the parser only requires a non-empty string, and
`forksui init --network X` writes `X` verbatim. The enum is enforced by
`validateConfig`, which no CLI command currently calls (see
[Validation](#validation-what-is-actually-enforced)) — a typo'd network
reaches the engine, which will fail or fork the wrong thing. Check the
value yourself; `forksui doctor` prints it.

## `checkpoint`

```toml
checkpoint = 354795672        # underscores allowed: 354_795_672
```

The checkpoint whose state the fork starts from.

- **Pinned** (recommended): every run, on every machine, starts from
  byte-identical state. This is what makes a PoC report reproducible — the
  run record carries the pin and the exact rerun command.
- **Omitted**: the engine forks the latest checkpoint at boot. Fine for
  exploring; the state moves under you between runs. Pin before you write
  anything up. (The stamp's stale-pin downgrade only applies when a caller
  passes pin age to `computeStamp`; the CLI does not, so an unpinned CLI run
  is not automatically YELLOW — the reproducibility problem is yours to
  notice.)

There is no `epoch` key: epoch derives from the pinned checkpoint, and
`forksui warp` advances the Clock without advancing the epoch (a known
fidelity gap — see [cheatcodes.md](cheatcodes.md)).

Enforcement note: the parser, `init --checkpoint`, and the engine all accept
`0` (non-negative integer); floats, quoted numbers, negatives, and unsafe
integers are parse errors. The schema descriptor declares `min: 1` and
`validateConfig` errors on `checkpoint <= 0`. Treat `0` as invalid — it is
not a meaningful pin — even though the CLI will write and pass it through.

Changing `checkpoint` (or `network`, or the seeds) against an existing
`.forksui/data/` does **not** re-fork in place: the data dir's seed manifest
is immutable and the engine refuses re-seeding, even with identical seeds.
Stop the fork and move `.forksui/data/` aside (or use a fresh project
directory) so the new pin/seeds take effect. Likewise, `forksui start`
refuses to silently adopt a fork already running on the port at a different
pin.

## `port`

```toml
port = 9000
```

TCP port for the fork RPC, bound on **loopback only** (`127.0.0.1:<port>`).
There is deliberately no `host` key: a fork holds mainnet state with
signature checks relaxed for impersonation, so it must never be reachable
from the network, and the SDK refuses non-loopback RPC URLs outright
(`MainnetRefusalError`; only `127.0.0.1`, `localhost`, `::1` are allowed,
and the CLI always uses `127.0.0.1`).

- Range 1–65535; anything else is a parse error.
- Ports below 1024 are privileged on most systems and may fail to bind
  without elevation.
- If the port is already taken (another fork, another service),
  `forksui doctor` reports it and `start` fails or adopts the running fork
  (same pin) — pick another port per concurrent fork. Each project directory
  has its own `.forksui/` state, so parallel forks differ only by port.
  `publish`, `warp`, `advance`, and attached `test`/`run` all find the fork
  via this port, so it must match the running fork's port.

## Seeding — the correctness surface

```toml
seed_addresses = ["0x…"]   # load everything these addresses own
seed_objects   = ["0x…"]   # load these specific objects
```

Seeding is not a performance knob. The fork lazy-fetches individual objects
by ID exactly, but **enumeration is bounded by the boot-time seed manifest**:

- An **unseeded address enumerates silently empty**. `getOwnedObjects` for an
  address holding many SUI coins on mainnet returns an empty list on the
  fork — no error. Empty means "not seeded", **not** "holds nothing". Never
  report a balance, a drain, or a "victim had nothing" based on an unseeded
  read. (The `BalanceProxy` in `forksui/proxy` exists to turn this silent
  empty into a loud `UnseededAddressError` for balance reads.)
- **Referencing an object by ID works without seeding** — ID, version,
  digest, owner, and contents are fetched exactly on first touch. Seeding an
  object additionally makes it part of the boot manifest (present for
  enumeration of its owner, pinned in the run record).
- Prefer `seed_objects` when you need specific coins/objects: seeding a busy
  address can mean loading thousands of objects at boot. Seed an address
  when the PoC enumerates it (owned-objects scans, balance reads, gas-coin
  selection for impersonation). The engine seed helpers
  (`suggestSeeds`, `preflightSeedCheck`, `validateSeedManifest`,
  `estimateSeedCost` in `forksui/engine`) model this before boot; total
  seeds over 1,000 warn and over 10,000 are refused by
  `validateSeedManifest` (a programmatic check — the CLI does not call it,
  so an oversized manifest reaches the engine as boot arguments).

Both lists take `0x` + 1–64 hex characters per entry (canonical form is `0x`
+ 64 lowercase hex; short system IDs like `0x6`, the Clock, are legitimate
in `seed_objects`). Malformed entries are parse errors. Duplicates are
harmless (the engine dedupes case-insensitively).

Seed everything the PoC enumerates or reads balances for, at `init` time.
If a read comes back empty, suspect seeding first, protocol second. And
remember the manifest is immutable per data dir: adding a seed means a
fresh `.forksui/data/`, not just a restart.

## `whale`

```toml
whale = "0x…"   # must also appear in seed_addresses
```

The funded address `fork.deal()` and `fork.ephemeral()` draw SUI from.
`deal` is **not magic minting**: it impersonates the whale and really
transfers SUI out of its coin objects on the fork, so the whale must hold
SUI in coin objects large enough for what you deal (a whale can read rich in
aggregate — address balance included — and still be unable to deal from
fragmented coins; the `deal()` error names the coin-object total).

Because dealing enumerates the whale's coin objects, **the whale must also
be listed in `seed_addresses`**. `validateConfig` treats a whale missing
from `seed_addresses` as an error; the parser does not check it, so a
missing seed surfaces later as a `deal()` failure against an apparently
empty whale.

Omit `whale` if the PoC only impersonates existing holders and never needs a
freshly funded attacker; `ephemeral()` then throws a clear error instead of
inventing a balance. Note for the stamp: dealing from a whale is a
setup-phase cheatcode (YELLOW); dealing *inside* the exploit phase is RED.

## File syntax (supported TOML subset)

The parser (`src/cli/config.ts`) is hand-written with no dependencies and
supports exactly what the schema needs:

- `key = value` lines, flat — no `[section]` headers.
- Strings in double or single quotes: `network = "mainnet"`. In
  double-quoted strings, `\n` and `\t` escapes are recognised; any other
  `\x` collapses to `x`.
- Integers, with optional `_` separators: `checkpoint = 354_795_672`.
  Must fit a safe integer.
- Arrays of strings, possibly spanning multiple lines, trailing comma
  allowed:

  ```toml
  seed_addresses = [
    "0xabc…",
    "0xdef…",
  ]
  ```

- `#` comments anywhere outside a string.
- Addresses are normalized to lowercase on parse.

Anything else — unknown keys, duplicate keys, sections, unquoted strings,
non-integer numbers, unterminated arrays, malformed addresses — is a
`ConfigError` naming the line (`forksui.toml:<line>: …`), surfaced by the
CLI as exit 2.

What `forksui init` writes: `network`, `checkpoint` (or a commented example
when unpinned), `port`, both seed arrays (empty), and `whale` as a commented
example. It never writes seeds or a whale for you — edit the file, then
start. `init --force` rewrites the whole file from the flags, discarding
existing seeds.

## Validation: what is actually enforced

There are two layers, and in 0.1.0 only the first is wired into the CLI:

1. **Parser** (`parseConfig` in `src/cli/config.ts`) — enforced on every
   command that loads the config. Syntax, known keys, no duplicates, no
   sections, integer ranges for `port` (1–65535) and `checkpoint`
   (non-negative), address shape for seeds/whale, non-empty `network`.
   Defaults applied: `network = "mainnet"`, `port = 9000`, empty seed lists.
2. **Semantic validator** (`validateConfig` + `CONFIG_SCHEMA` in
   `src/cli/config-schema.ts`) — a pure function that collects every
   semantic error and warning in one pass. **No CLI command calls it in
   0.1.0** (including `doctor`, whose config check is parse-only), and it is
   not a package export. The rules below are therefore the contract you
   should hold your config to, not checks the CLI will perform for you.

`CONFIG_SCHEMA` is the machine-readable descriptor: file name, flat /
no-additional-properties flags, and one descriptor per key (`tomlKey`,
`configKey`, `type`, `required`, `default`, `enum`/`min`/`max`/`pattern`,
`description`, `example`). It is JSON-serializable for editor tooling. If
this document and `CONFIG_SCHEMA` ever disagree, the descriptor plus
`validateConfig` are the source of truth — fix the doc.

**Semantic errors** (do not boot from this config):

- config is not an object; unknown keys; a seed key given in both spellings
  (`seed_addresses` *and* `seedAddresses`, programmatic callers only)
- `network` not one of `"mainnet" | "testnet" | "devnet"`
- `checkpoint` present but not a positive integer (note the parser/engine
  accept `0`; the validator does not)
- `port` present but not an integer in 1–65535
- a `seed_addresses`/`seed_objects` entry, or `whale`, that is not
  `0x` + 1–64 hex characters
- `whale` set but absent from `seed_addresses`

**Semantic warnings** (boots, but check the result means what you think):

- `network`/`port` absent (defaults `"mainnet"` / `9000` apply)
- `checkpoint` unpinned (latest at boot; not reproducible)
- `network` is not `"mainnet"`, or a checkpoint pinned against a non-mainnet
  network
- `port` below 1024 (privileged)
- no seeds at all (enumeration/balance reads silently empty)
- duplicate seeds, an ID in both seed lists, non-lowercase or short
  (possibly truncated) addresses, seed lists over 100 entries

Programmatic callers inside the repo can import the validator from
`dist/cli/config-schema.js`; external callers should treat the lists above
as the checklist. The engine additionally validates its own config at
construction (data dir present, port/checkpoint ranges, seed shape,
loopback bind) regardless of source.

## Environment variables

Two variables are product configuration. Both name binaries; neither
changes fork semantics, seeds, or the pin.

### `FORKSUI_ENGINE`

Path to a `sui-fork` engine binary. Discovery order (`findBinary` in
`forksui/engine`, used by every command and by attach-mode
warp/advance/status):

1. explicit `binaryPath` option (SDK/engine API only)
2. `$FORKSUI_ENGINE`
3. `./.forksui/bin/sui-fork` (project-local, from `forksui engine pull`)
4. `~/.forksui/bin/sui-fork`
5. `sui-fork` on `PATH`

A set-but-not-executable `FORKSUI_ENGINE` (or explicit path) returns "not
found" rather than silently falling through to a different binary — the
binary you named is reported broken, not replaced. Relative paths are
resolved against the current directory. The pinned engine is a Linux ELF
(`mysten/sui-tools:mainnet-v1.85.3`); on macOS or the wrong architecture,
point this at a native build or run in a Linux VM/container/CI.
`checkEngineHealth` (programmatic) can diagnose format/version mismatches;
`forksui doctor` only checks presence.

### `FORKSUI_SUI`

Path to the Sui CLI used as **compiler only** for Move publish/upgrade
(`forksui publish`, `publishPackage`, `upgradePackage`, `buildPackage`).
Discovery order (`findSuiBinary` in `forksui/move`):

1. explicit `suiBin` option (SDK only)
2. `$FORKSUI_SUI`
3. `sui` on `PATH`
4. a documented dev-VM fallback path (only if it exists; never on end-user
   machines)

Unlike `FORKSUI_ENGINE`, a set-but-not-executable `FORKSUI_SUI` falls
through to `PATH`. ForkSUI only ever invokes it as `sui move build` — never
`sui client publish`/`upgrade`, which would believe the fork is mainnet and
overwrite your real `Published.toml`.

### Not configuration

- `FORKSUI_NO_AUTORUN=1` — internal: suppresses CLI self-execution when
  `dist/cli/main.js` is imported (tests). Not a user knob.
- `PATH` and the home directory are consulted for binary discovery as
  described above. The engine child process inherits the parent environment.
- Example/acceptance scripts read their own variables
  (`FORKSUI_EXAMPLE_WHALE`, `FORKSUI_ACTOR`, `FORKSUI_E2E`, …). Those belong
  to the examples and tests, not to ForkSUI configuration, and no product
  code reads them.

There are no environment overrides for network, checkpoint, port, seeds, or
whale. If it is not in `forksui.toml` (or passed to `createFork`), it is a
default.

## State directory

Everything ForkSUI creates lives under `.forksui/` beside `forksui.toml`
(the layout step also writes `.forksui/.gitignore` containing `*`):

```text
.forksui/
  data/             fork chain data + immutable seed manifest (persists across stop/start)
  data.snapshots/   SDK snapshot copies (owned-engine mode), one dir per snapshot id
  state.json        running-fork state (pid, rpcUrl, port, network, pin, seeds); removed by stop
  engine.log        engine stdout/stderr, appended across starts
  runs/             run records (run-*.json) + reports (run-*.md) from test/run/report
  bin/              engine binary (forksui engine pull)
  Pub.fork.toml     fork-local publish/upgrade records (never Published.toml)
  .gitignore        "*" — state is never committed by accident
```

Add `.forksui/` to your project's `.gitignore` as well; commit
`forksui.toml`. Nothing under `.forksui/` is a mainnet deployment record,
and package IDs in `Pub.fork.toml` exist only on the fork.

## Recipes

**Reproducible bounty PoC** — pin, seed the victim/protocol addresses the
PoC enumerates, seed specific pool/vault objects, whale for the attacker:

```toml
network = "mainnet"
checkpoint = 354795672
port = 9000
seed_addresses = ["0xWHALE…", "0xVICTIM…"]
seed_objects = ["0xPOOL…", "0xVAULT…", "0x6"]
whale = "0xWHALE…"
```

**Quick exploration** — defaults plus a whale; pin later, before believing
anything:

```toml
seed_addresses = ["0xWHALE…"]
whale = "0xWHALE…"
```

**Two forks side by side** — same project copied, different ports
(`9000` / `9001`); state directories are per-project, so nothing else
collides. Or one project, two directories, two configs — the CLI keys
everything off the working directory.
