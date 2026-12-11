# ForkSUI configuration — `forksui.toml` reference

ForkSUI is configured by one flat file, `forksui.toml`, in the project root
(the directory you run `forksui` from). `forksui init` writes it; every
command reads it. There are no sections, no nested tables, and no other
config files — state the fork creates lives under `.forksui/` (see
[State directory](#state-directory)).

> **Exact state, exact execution — not exact network, time, randomness, or
> economics.** Configuration decides *which* state you fork and *what* of it
> is loaded. Get the seeding wrong and the fork still boots — it just
> answers questions about an emptier world than mainnet. Read
> [Seeding](#seeding--the-correctness-surface) before trusting any empty
> result.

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

Every key is optional; an absent file means all defaults. A minimal
exploration config is an empty file. A config you intend to file a report
from should pin `checkpoint` and seed everything the PoC reads.

## Keys at a glance

| Key              | Type       | Default     | Required | Summary                                            |
| ---------------- | ---------- | ----------- | -------- | -------------------------------------------------- |
| `network`        | string     | `"mainnet"` | no       | Network whose state is forked (enum, see below).   |
| `checkpoint`     | integer    | *(latest)*  | no       | Pinned fork checkpoint; positive. Pin for reports. |
| `port`           | integer    | `9000`      | no       | Loopback RPC port, 1–65535.                        |
| `seed_addresses` | string[]   | `[]`        | no       | Addresses whose owned objects load at boot.        |
| `seed_objects`   | string[]   | `[]`        | no       | Individual object IDs loaded at boot.              |
| `whale`          | string     | *(unset)*   | no       | Funded address `deal()`/`ephemeral()` draw from.   |

Unknown keys are an **error**, not ignored: a typo like `seed_adresses`
must never silently unseed a fork. Duplicate keys and `[section]` headers
are likewise errors — the file is flat by design.

## `network`

```toml
network = "mainnet"   # "mainnet" | "testnet" | "devnet"
```

Which network's state the engine forks. The value is an exact, lowercase
enum — `"Mainnet"`, `"main-net"`, and RPC URLs are all rejected.

ForkSUI's proof surface is mainnet: only a `mainnet` fork can carry a
GREEN mainnet-equivalence stamp. `testnet`/`devnet` forks boot and behave
the same mechanically, but they prove nothing about mainnet state, so
validation warns. Checkpoint numbers are network-specific — a checkpoint
pinned against the wrong network is a different (or nonexistent) point in
history, and validation warns about that combination too.

## `checkpoint`

```toml
checkpoint = 354795672        # underscores allowed: 354_795_672
```

The checkpoint whose state the fork starts from. Must be a **positive**
integer (`> 0`); `0`, negatives, floats, and quoted numbers are errors.

- **Pinned** (recommended): every run, on every machine, starts from byte-
  identical state. This is what makes a PoC report reproducible — the
  report records the pin and the exact rerun command.
- **Omitted**: the engine forks the latest checkpoint at boot. Fine for
  exploring; the state moves under you between runs, so validation warns
  and the stamp treats a stale/unpinned fork as YELLOW at best. Pin before
  you write anything up.

There is no "epoch" key: epoch derives from the pinned checkpoint, and
`forksui warp` advances the Clock without advancing the epoch (a known
fidelity gap — see the README).

## `port`

```toml
port = 9000
```

TCP port for the fork RPC, bound on **loopback only**
(`127.0.0.1:<port>`). There is deliberately no `host` key: a fork holds
mainnet state with signature checks relaxed for impersonation, so it must
never be reachable from the network, and the SDK refuses non-loopback RPC
URLs outright.

- Range 1–65535; anything else is an error.
- Ports below 1024 are privileged on most systems and may fail to bind
  without elevation — validation warns.
- If the port is already taken (another fork, another service),
  `forksui start` / `forksui doctor` report it; pick another port per
  concurrent fork. Each project directory has its own `.forksui/` state,
  so parallel forks differ only by port.

## Seeding — the correctness surface

```toml
seed_addresses = ["0x…"]   # load everything these addresses own
seed_objects   = ["0x…"]   # load these specific objects
```

Seeding is not a performance knob. The fork lazy-fetches individual
objects by ID exactly, but **enumeration is bounded by the boot-time seed
manifest**:

- An **unseeded address enumerates silently empty**. `getOwnedObjects` for
  an address holding many SUI coins on mainnet returns an empty list on
  the fork — no error. Empty means "not seeded", **not** "holds nothing".
  Never report a balance, a drain, or a "victim had nothing" based on an
  unseeded read.
- **Referencing an object by ID works without seeding** — ID, version,
  digest, owner, and contents are fetched exactly on first touch. Seeding
  an object additionally makes it part of the boot manifest (present for
  enumeration of its owner, pinned in the run record).
- Prefer `seed_objects` when you need specific coins/objects: seeding a
  busy address can mean loading thousands of objects at boot. Seed an
  address when the PoC enumerates it (owned-objects scans, balance reads,
  gas-coin selection for impersonation).

Both lists take `0x` + 1–64 hex characters per entry (canonical form is
`0x` + 64 lowercase hex; short system IDs like `0x6`, the Clock, are
legitimate in `seed_objects`). Validation errors on malformed entries and
warns on duplicates, entries listed in both arrays, non-lowercase or
suspiciously short addresses (usually a truncated paste), very large lists
(boot loads every entry), and — loudest of all — **no seeds at all**, where
every enumeration and balance read silently returns empty.

Seed everything the PoC enumerates or reads balances for, at `init` time.
If a read comes back empty, suspect seeding first, protocol second.

## `whale`

```toml
whale = "0x…"   # must also appear in seed_addresses
```

The funded address `fork.deal()` and `fork.ephemeral()` draw SUI from.
`deal` is **not magic minting**: it impersonates the whale and really
transfers SUI out of its coin objects on the fork, so the whale must hold
SUI in coin objects large enough for what you deal (a whale can read rich
in aggregate and still be unable to deal from fragmented coins).

Because dealing enumerates the whale's coin objects, **the whale must also
be listed in `seed_addresses`** — validation treats a whale missing from
`seed_addresses` as an error, not a warning, since `deal()`/`ephemeral()`
would otherwise fail (or worse, read the whale as empty) at runtime.

Omit `whale` if the PoC only impersonates existing holders and never needs
a freshly funded attacker; `ephemeral()` then throws a clear error instead
of inventing a balance. Note for the stamp: dealing from a whale is a
setup-phase cheatcode (YELLOW); dealing *inside* the exploit phase is RED.

## File syntax (supported TOML subset)

The parser is hand-written with no dependencies and supports exactly what
the schema needs:

- `key = value` lines, flat — no `[section]` headers.
- Strings in double or single quotes: `network = "mainnet"`.
- Integers, with optional `_` separators: `checkpoint = 354_795_672`.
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
non-integer numbers, unterminated arrays — is a `ConfigError` naming the
line. Syntax is checked by the parser (`src/cli/config.ts`); the semantic
rules below are checked by `validateConfig`
(`src/cli/config-schema.ts`).

## Validation: errors vs warnings

`validateConfig(cfg)` is a pure function over the parsed config (it also
accepts the in-memory camelCase spelling, `seedAddresses`/`seedObjects`,
for programmatic callers). It never throws and reports everything in one
pass:

```ts
import { validateConfig, CONFIG_SCHEMA } from './dist/cli/config-schema.js';

const { ok, errors, warnings } = validateConfig(config);
// ok === (errors.length === 0); warnings never flip ok.
```

**Errors** — do not boot from this config:

- config is not an object; unknown keys; a seed key given in both
  spellings (`seed_addresses` *and* `seedAddresses`)
- `network` not one of `"mainnet" | "testnet" | "devnet"`
- `checkpoint` present but not a positive integer
- `port` present but not an integer in 1–65535
- a `seed_addresses`/`seed_objects` entry, or `whale`, that is not
  `0x` + 1–64 hex characters
- `whale` set but absent from `seed_addresses`

**Warnings** — boots, but check the result means what you think:

- `network`/`port` absent (defaults `"mainnet"` / `9000` apply)
- `checkpoint` unpinned (latest at boot; not reproducible)
- `network` is not `"mainnet"`, or a checkpoint pinned against a
  non-mainnet network
- `port` below 1024 (privileged)
- no seeds at all (enumeration/balance reads silently empty)
- duplicate seeds, an ID in both seed lists, non-lowercase or short
  (possibly truncated) addresses, seed lists over 100 entries

`CONFIG_SCHEMA` is the machine-readable form of this document — file name,
flat/no-additional-properties flags, and one descriptor per key (`tomlKey`,
`configKey`, `type`, `required`, `default`, `enum`/`min`/`max`/`pattern`,
`description`, `example`). It is JSON-serializable for `doctor --json` and
editor tooling. If this document and `CONFIG_SCHEMA` ever disagree, the
descriptor plus `validateConfig` are the source of truth — fix the doc.

## State directory

Everything ForkSUI creates lives under `.forksui/` beside `forksui.toml`:

```
.forksui/
  data/        fork chain data (persists across stop/start)
  state.json   running-fork state (pid, port, pinned checkpoint)
  runs/        run records feeding `forksui report`
  bin/         engine binary (`forksui engine pull`)
```

Add `.forksui/` to `.gitignore` (the shipped one already does); commit
`forksui.toml` — the pinned checkpoint and seed manifest are part of the
proof's reproducibility. Changing `checkpoint`, `network`, or the seed
lists against an existing `.forksui/data/` does not re-fork in place:
stop the fork and remove `.forksui/data/` (or start from a fresh project
directory) so the new pin/seeds actually take effect.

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
collides.
