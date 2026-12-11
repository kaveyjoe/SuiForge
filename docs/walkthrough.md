# ForkSUI walkthrough — install to a published Move package and a stamped report

This is the long-form, do-it-in-order companion to the
[quickstart](quickstart.md). You will install ForkSUI from source, pull the
pinned engine, fork Sui mainnet at a pinned checkpoint, write a Move
package, publish it onto the fork, drive it from a fork test, warp the
Clock, export a report with its mainnet-equivalence stamp, and stop the
fork. Every command below was executed end to end against checkpoint
`354795672` on 2026-12-11; the outputs shown are the real outputs of that
run, with machine-specific values marked (see the next section).

> **Exact state, exact execution — not exact network, time, randomness, or economics.**

That is the fidelity contract. ForkSUI is an execution-and-state fork, not
a network fork: real mainnet state at a pinned checkpoint and real Mysten
Move execution, but no consensus, no epoch advance, a fictional validator
set, and no forkable randomness. The full non-guarantee list is in
[fidelity.md](fidelity.md); read it before you file anything a fork
produces.

## Values that will differ on your machine

Outputs below are verbatim from the verification run, but these fields are
machine- or run-specific and **will differ** for you. Do not treat a
different value as a failure:

- absolute paths (`/tmp/forksui-walk-verify/…` in the capture; yours is
  wherever you cloned), `pid`, run-record IDs and timestamps;
- transaction digests, the warp digest, gas figures and durations;
- the published `packageId` / `upgradeCapId` and the created Counter
  object ID. These are fork-local artifacts, not mainnet identifiers. (At
  the exact same pin, publisher and bytecode they reproduced identically
  in verification — `packageId 0x5842c9f8…12e82` — but change any input
  and they change; never hard-code an expectation on them.)

Values that **must** match at this pin: epoch `1338`, forked checkpoint
`354795672`, counter value `42`, vault `1000000` MIST, and a 🟡 YELLOW
stamp for the walkthrough test (impersonated actor in setup, no exploit
phase — YELLOW is the honest colour here, not a failure).

## Prerequisites

| Requirement | Notes |
|---|---|
| Node.js ≥ 20 | `node --version`. The verification run used Node v24.22.1. Fork tests in `.fork.ts` additionally need Node 24 type stripping; this walkthrough uses `.fork.js`. |
| Git | To clone the source (step 1). |
| Network access on first run | Engine pull, `npm install`, and lazy mainnet state fetch at the pinned checkpoint. |
| A `sui` CLI | Only for the publish step (step 7), and then as a **compiler only**. Put `sui` on `PATH` or set `FORKSUI_SUI=/path/to/sui`. ForkSUI never runs `sui client publish`. |
| Linux x86-64 for the pulled engine | See the macOS caveat below. |
| No Docker | `forksui engine pull` extracts the native `sui-fork` binary from the digest-pinned image layer over the registry API and verifies its sha256. |
| No real keys | Impersonation needs no keystore and ForkSUI never loads one. The fork keeps mainnet chain identity, so fork transactions are replay-shaped for mainnet — keep real keys away from fork tooling entirely. |

Measured footprint on the verification VM (not a guarantee for yours):
cold boot to status ~3.4 s at ~56 MB RSS for the engine.

> **macOS caveat.** The pulled engine binary is a Linux ELF
> (`mysten/sui-tools:mainnet-v1.85.3`); it does not run natively on macOS.
> On a Mac, run the fork in a Linux VM or CI, or build `sui-fork`
> natively and point ForkSUI at it with `FORKSUI_ENGINE=/path/to/sui-fork`.
> `forksui doctor` flags a non-runnable engine honestly rather than
> pretending. Everything else in this walkthrough (build, CLI, tests,
> report) is plain Node and runs on macOS.

## Step 1 — Install from source

ForkSUI 0.1.0 is **not yet published to npm** — `npm install forksui`
does not work yet. Install from source:

```bash
git clone https://github.com/kaveyjoe/ForkSUI.git
cd ForkSUI
npm install
npm run build
node bin/forksui --version
```

Expected output (build step; `npm install` output varies by cache state):

```text
> forksui@0.1.0 build
> tsc

forksui 0.1.0
```

All commands below use `node bin/forksui` from the repository root. Once
the package is published to npm, the same flow becomes
`npm install -D forksui` and `npx forksui …` in your own project.

## Step 2 — Pull the pinned engine

```bash
node bin/forksui engine pull
```

This downloads the digest-pinned `sui-fork 1.85.3` engine
(`mysten/sui-tools:mainnet-v1.85.3`), verifies the layer sha256 against
the pin, and installs the binary under `.forksui/bin/` — no Docker
required. Expected output (from the clean-install verification in
`BUILD-REPORT.md`):

```text
Engine installed: .forksui/bin/sui-fork
version: 1.85.3-f396059cfb6f
digest:  sha256:7733b197e9174a4d0d83624e4addd543bd38423f1a6ccf8da37dc0878a5b4e16
```

If you already have a `sui-fork` binary (for example a native macOS
build), skip the pull and set `FORKSUI_ENGINE=/path/to/sui-fork` in your
shell instead. Engine discovery order: `$FORKSUI_ENGINE`,
`.forksui/bin/sui-fork`, `~/.forksui/bin/sui-fork`, `sui-fork` on `PATH`.
Confirm what ForkSUI found:

```bash
node bin/forksui engine status
```

```text
engine:  /home/hatch/workspace/forksui/gate0/sui-fork   # ← your path will differ
version: sui-fork 1.85.3-f396059cfb6f
pinned:  mainnet-v1.85.3
fork:    not running
```

## Step 3 — Initialise at a pinned checkpoint and seed the actor

```bash
node bin/forksui init --checkpoint 354795672 --port 19197
```

`354795672` is the Gate 0 pin the shipped examples were verified at
(epoch 1338). Port `19197` is used in this walkthrough to avoid colliding
with a local Sui node on the default `9000`; use any free port, and
substitute it in the outputs below.

```text
Initialized ForkSUI project:
  forksui.toml
  .forksui/ (data/, runs/, bin/)

Next: forksui engine pull && forksui start && forksui test
Exact state, exact execution — not exact network, time, randomness, or economics.
```

Now edit `forksui.toml` to seed the actor you will publish and transact
as. Seeding is a correctness surface: enumeration and balance reads on
the fork are bounded by the boot-time seed manifest, and an unseeded
address enumerates **silently empty** — empty means "not seeded", not
"holds nothing". Seed before you start the fork; changing seeds means
restarting from fresh fork data.

```toml
# ForkSUI — exact state, exact execution.
# Not exact network, time, randomness, or economics.
network = "mainnet"
checkpoint = 354795672
port = 19197
seed_addresses = ["0xc69be1643c03894535d653664282da5ef18ecce0c996c634d2cf012f0c66eb6f"]
seed_objects = []
whale = "0xc69be1643c03894535d653664282da5ef18ecce0c996c634d2cf012f0c66eb6f"
```

The seeded address is the Gate 0 actor: at this pin it holds SUI coin
objects plus ~109 SUI total balance, which the publish step needs
(publish computation alone measured ~1.03 SUI at gas price 100 for this
package; ForkSUI presets a 2 SUI budget backed by coin objects plus
address balance, unused budget unspent). `whale` names the seeded,
funded address `deal()` / `ephemeral()` draw from — `deal` is a transfer
from that whale by impersonation, never magic minting. For your own
hunt, pin a recent checkpoint and seed the specific objects/addresses
your PoC enumerates; a PoC that only works at an old pin may already be
fixed on mainnet today.

Check the environment before blaming the fork:

```bash
node bin/forksui doctor
```

```text
✓ node: node v24.22.1
✓ config: /tmp/forksui-walk-verify/product/forksui.toml (network=mainnet, port=19197, checkpoint=354795672, seeds=1 addresses/0 objects)
✓ engine binary: /home/hatch/workspace/forksui/gate0/sui-fork (pinned mainnet-v1.85.3)
✓ rpc loopback: 127.0.0.1:19197
✓ port: 19197 is free
✓ state dir: /tmp/forksui-walk-verify/product/.forksui writable

Doctor: ready.
```

## Step 4 — Start the fork

```bash
node bin/forksui start
```

```text
ForkSUI: Exact state, exact execution — not exact network, time, randomness, or economics.
Fork started.
rpc:        http://127.0.0.1:19197
epoch:      1338
checkpoint: 354795672 (forked at 354795672)
time:       2026-12-11T13:16:41.973Z
pid:        22918
```

The fork binds loopback only; the CLI and SDK refuse any non-loopback
RPC endpoint (`MainnetRefusalError`), so ForkSUI cannot be pointed at
mainnet by accident. State lives under `.forksui/` (`data/`, `runs/`,
`bin/`) and persists across stop/start — nothing in `.forksui/` is a
mainnet deployment record.

## Step 5 — Inspect status, run the smoke example

```bash
node bin/forksui status
node bin/forksui status --json
```

```text
Fork running.
rpc:        http://127.0.0.1:19197
epoch:      1338
checkpoint: 354795672 (forked at 354795672)
time:       2026-12-11T13:16:41.973Z
pid:        22918
```

```json
{
  "ok": true,
  "running": true,
  "status": {
    "epoch": 1338,
    "checkpoint": 354795672,
    "timestampMs": 1796995001973,
    "forkedAtCheckpoint": 354795672,
    "rpcUrl": "http://127.0.0.1:19197",
    "pid": 22918
  }
}
```

Every command accepts `--json`; exit codes are `0` ok, `1` test failure,
`2` usage, `3` infrastructure, `4` seed/abort.

Run the smallest shipped example as a smoke test. Note that test
discovery is **recursive**: `forksui test examples` runs `basic`,
`impersonate-warp`, *and* `examples/move-counter/counter.fork.js`. Run a
single file when you want a single test:

```bash
node bin/forksui test examples/basic.fork.js
```

```text
[PASS] basic (1084ms)
1 passed, 0 failed
🟡 YELLOW — real path, but setup cheatcodes/stale pin — amounts/timing may differ; re-pin + rerun
  - setup-phase advance — the checkpoint was advanced in setup — state/timing may differ from the pin (advanceCheckpoint)
  - no exploit-phase steps recorded — nothing is proven yet
run record: /tmp/forksui-walk-verify/product/.forksui/runs/run-20261211T141413-e1oo.json
report:     /tmp/forksui-walk-verify/product/.forksui/runs/run-20261211T141413-e1oo.md
```

`basic` asserts the fork is pinned and loopback-only, then seals one
local checkpoint. Its YELLOW stamp is correct: it never leaves the
setup phase and claims nothing permissionless. Every `test`/`run` writes
a run record (`.forksui/runs/<id>.json`) and a report (`<id>.md`), and
prints the stamp computed from the phase-tagged taint journal.

## Step 6 — Write a Move package

Create `counter-pkg/` with the worked-example package from
`examples/move-counter/` — a shared `Counter` with a SUI vault. It is
deliberately small, but it exercises the three things a mainnet-fork
Move test must prove beyond a fresh localnet: publish of a brand-new
package onto forked mainnet state, reading the real mainnet Clock
(`0x6`), and depositing a real forked SUI coin into new-package state.

`counter-pkg/Move.toml`:

```toml
[package]
name = "counter"
edition = "2024"

[dependencies]

[addresses]
counter = "0x0"
```

No `[dependencies]` entry for the Sui framework: with edition 2024 the
framework (MoveStdlib `0x1` / Sui `0x2`) is an implicit,
compiler-bundled dependency, so `sui move build` needs no git fetch,
works offline, and links against mainnet framework addresses. Do not
add a git Sui-framework dependency — it can pin a different framework
revision than the fork's protocol version.

`counter-pkg/sources/counter.move` (verbatim from
`examples/move-counter/sources/counter.move`):

```move
/// ForkSUI worked example: a shared Counter with a SUI vault.
///
/// Deliberately exercises the three things a mainnet-fork Move test must
/// prove beyond a fresh localnet:
///   1. publish of a brand-new package onto forked mainnet state,
///   2. reading the real mainnet Clock object (0x6) — warp moves it,
///   3. depositing a real forked SUI coin (split from the impersonated
///      actor's actual mainnet coin objects) into new-package state.
/// See counter.fork.js in this directory for the fork test.
module counter::counter;

use sui::balance::{Self, Balance};
use sui::clock::{Self, Clock};
use sui::coin::{Self, Coin};
use sui::event;
use sui::sui::SUI;

/// increment_by / deposit called with a zero amount.
const EZeroAmount: u64 = 0;
/// Vault balance did not grow by exactly the deposited amount.
const EVaultMismatch: u64 = 1;

public struct Counter has key {
    id: UID,
    value: u64,
    vault: Balance<SUI>,
    deposits: u64,
    last_timestamp_ms: u64,
}

public struct CounterCreated has copy, drop {
    id: ID,
    creator: address,
}

public struct Incremented has copy, drop {
    id: ID,
    value: u64,
    by: u64,
}

public struct Deposited has copy, drop {
    id: ID,
    amount: u64,
    vault_balance: u64,
}

public struct TimestampRecorded has copy, drop {
    id: ID,
    timestamp_ms: u64,
}

/// Create and share a fresh Counter (value 0, empty vault).
public fun create(ctx: &mut TxContext) {
    let counter = Counter {
        id: object::new(ctx),
        value: 0,
        vault: balance::zero(),
        deposits: 0,
        last_timestamp_ms: 0,
    };
    event::emit(CounterCreated {
        id: object::id(&counter),
        creator: ctx.sender(),
    });
    transfer::share_object(counter);
}

/// Increment by 1.
public fun increment(counter: &mut Counter) {
    increment_by(counter, 1);
}

/// Increment by `amount`. Aborts EZeroAmount (0) on amount == 0 — the
/// fork test asserts this abort with expectAbort.
public fun increment_by(counter: &mut Counter, amount: u64) {
    assert!(amount > 0, EZeroAmount);
    counter.value = counter.value + amount;
    event::emit(Incremented {
        id: object::id(counter),
        value: counter.value,
        by: amount,
    });
}

/// Record the current timestamp from the real mainnet Clock (0x6).
/// On the fork, warp() advances this clock and nothing else (epoch,
/// validators and rewards do not move), so a timestamp delta after warp
/// proves Clock control — and only Clock control.
public fun record_timestamp(counter: &mut Counter, clock: &Clock) {
    let timestamp_ms = clock::timestamp_ms(clock);
    counter.last_timestamp_ms = timestamp_ms;
    event::emit(TimestampRecorded {
        id: object::id(counter),
        timestamp_ms,
    });
}

/// Deposit a SUI coin into the counter's vault. In the fork test this
/// coin is split from the impersonated actor's real mainnet SUI coin
/// objects, so the vault ends up holding forked-mainnet funds inside a
/// package that only exists on the fork. Aborts EZeroAmount on a
/// zero-value coin; asserts the vault grew by exactly the coin value.
public fun deposit(counter: &mut Counter, coin: Coin<SUI>) {
    let amount = coin::value(&coin);
    assert!(amount > 0, EZeroAmount);
    let before = balance::value(&counter.vault);
    balance::join(&mut counter.vault, coin::into_balance(coin));
    let after = balance::value(&counter.vault);
    assert!(after == before + amount, EVaultMismatch);
    counter.deposits = counter.deposits + 1;
    event::emit(Deposited {
        id: object::id(counter),
        amount,
        vault_balance: after,
    });
}

public fun value(counter: &Counter): u64 {
    counter.value
}

public fun vault_balance(counter: &Counter): u64 {
    balance::value(&counter.vault)
}

public fun deposits(counter: &Counter): u64 {
    counter.deposits
}

public fun last_timestamp_ms(counter: &Counter): u64 {
    counter.last_timestamp_ms
}
```

(If you would rather not retype it:
`cp -r examples/move-counter/Move.toml examples/move-counter/sources counter-pkg/`
after `mkdir -p counter-pkg`.)

## Step 7 — Publish the package onto the fork

```bash
node bin/forksui publish ./counter-pkg --as 0xc69be1643c03894535d653664282da5ef18ecce0c996c634d2cf012f0c66eb6f
```

```text
Published ./counter-pkg on the fork (fork-local only — not mainnet).
packageId:    0x5842c9f88ae499ef154b1dd61575641feb32adc2107d4bb6f56b0c5751c12e82
upgradeCapId: 0x1a1535613b6ffb7d2e8a5cfabbfc4ff6606513822cac47ce8d3e0040cd382a49
digest:       3eXh6r4eXs9kursdbWvGnqDijuyMxfYT3h4Ck4gXVfMq
publisher:    0xc69be1643c03894535d653664282da5ef18ecce0c996c634d2cf012f0c66eb6f
rpc:          http://127.0.0.1:19197
record:       /tmp/forksui-walk-verify/product/.forksui/Pub.fork.toml
```

How publish works, and why it is safe:

1. **Compiler only.** ForkSUI runs
   `sui move build --dump-bytecode-as-base64 --no-tree-shaking --build-env mainnet`.
   `--no-tree-shaking` matters: default tree-shaking makes RPC calls,
   and a compiler invocation from ForkSUI must never talk to a network
   endpoint. ForkSUI never runs `sui client publish`.
2. **`Published.toml` is hash-guarded.** If compilation creates or
   modifies `<dir>/Published.toml`, the build throws. That file is your
   real mainnet deployment record; fork publishes are recorded in
   `.forksui/Pub.fork.toml` only. **Never `sui client publish` /
   `sui client upgrade` against a fork** — the Sui CLI believes the fork
   *is* mainnet and can overwrite your real `Published.toml` `[mainnet]`
   entry.
3. **ForkSUI submits the Publish PTB itself** —
   `tx.publish({ modules, dependencies })` plus transfer of the
   `UpgradeCap` to the actor — executed with empty signatures as the
   impersonated `--as` actor over the loopback endpoint. The package
   exists only on the fork; its ID is a fork-local artifact, while
   linkage is against the real mainnet framework (`0x1`/`0x2`).

The publisher must be seeded and funded at fork start (step 3). If
publish fails with a gas/coin error, suspect seeding first: an actor
whose SUI sits only in address balance can read rich and still be
unable to pay gas — split/transfer works on coin objects.

Note the `packageId` from your run; the fork test in the next step
needs it.

## Step 8 — Write a fork test against the published package

Fork tests are `*.fork.js` / `*.fork.mjs` modules whose default export
is `async (fork, t) => {}`. `fork` is the SDK object; `t` carries
assertions. The shape of an honest PoC is **setup vs. exploit**:
privileged arrangement tagged `setup`, then the permissionless sequence
tagged `exploit`. This walkthrough test impersonates the seeded actor
throughout, so it stays in `setup` and claims nothing permissionless —
that is exactly what its YELLOW stamp will say.

Create `walkthrough/counter-walkthrough.fork.js`:

```js
// counter-walkthrough.fork.js — drive the package you just published.
import { expectAbort, expectEvent } from 'forksui';
import { clockArg, moveCall } from 'forksui/move';

// Paste the packageId printed by `forksui publish` (fork-local; yours
// will differ if the pin, publisher, or bytecode differ), or export it:
//   FORKSUI_COUNTER_PACKAGE=0x… forksui test walkthrough
const PACKAGE_ID =
  process.env.FORKSUI_COUNTER_PACKAGE ??
  '0x5842c9f88ae499ef154b1dd61575641feb32adc2107d4bb6f56b0c5751c12e82';
// The seeded actor from forksui.toml (impersonated; setup phase).
const ACTOR = '0xc69be1643c03894535d653664282da5ef18ecce0c996c634d2cf012f0c66eb6f';

async function getObject(fork, id) {
  const res = await fork.client.core.getObjects({ objectIds: [id] });
  const obj = res?.objects?.[0];
  if (!obj || obj instanceof Error) throw new Error(`getObjects(${id}) failed`);
  return obj;
}

// Counter fields follow its UID in BCS: value, vault, deposits,
// last_timestamp_ms (all u64, declaration order in counter.move).
async function readCounter(fork, id) {
  const obj = await getObject(fork, id);
  const raw = await obj.content;
  const bytes = Buffer.from(raw?.value ?? raw);
  const uidAt = bytes.indexOf(Buffer.from(id.replace(/^0x/, ''), 'hex'));
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const f = uidAt + 32;
  return {
    value: view.getBigUint64(f, true),
    vault: view.getBigUint64(f + 8, true),
    deposits: view.getBigUint64(f + 16, true),
    lastTimestampMs: view.getBigUint64(f + 24, true),
    owner: obj.owner,
  };
}

export default async (fork, t) => {
  fork.phase('setup'); // impersonated actor: taint-logged as setup
  const actor = fork.as(ACTOR);
  const call = (fn, args) =>
    moveCall(actor, { packageId: PACKAGE_ID, module: 'counter', function: fn, args });

  // Create the shared Counter and find it in the effects.
  const created = await call('create', () => []);
  expectEvent(created, '::counter::CounterCreated');
  const changed = created?.effects?.changedObjects ?? [];
  let counterId;
  for (const c of changed) {
    const id = c.objectId ?? c.id;
    if (!id) continue;
    const obj = await getObject(fork, id).catch(() => null);
    if ((obj?.type ?? '').includes('::counter::Counter')) counterId = id;
  }
  t.assert(Boolean(counterId), 'shared Counter created on the fork');

  // PTBs are built offline: shared-object args must be resolved refs,
  // not bare tx.object(id). Cache one from the created object's owner.
  const { owner } = await readCounter(fork, counterId);
  const initialSharedVersion =
    owner?.Shared?.initialSharedVersion ?? owner?.shared?.initialSharedVersion;
  const counterArg = (tx) =>
    tx.sharedObjectRef({
      objectId: counterId,
      initialSharedVersion: String(initialSharedVersion),
      mutable: true,
    });

  // +1, then +41 → 42, asserted from object state.
  expectEvent(await call('increment', (tx) => [counterArg(tx)]), '::counter::Incremented');
  expectEvent(
    await call('increment_by', (tx) => [counterArg(tx), tx.pure.u64(41)]),
    '::counter::Incremented',
  );
  let state = await readCounter(fork, counterId);
  t.assertEqual(state.value, 42n, 'counter value after +1 +41');

  // Zero increment aborts EZeroAmount (code 0) and changes nothing.
  await expectAbort(call('increment_by', (tx) => [counterArg(tx), tx.pure.u64(0)]), 0);
  state = await readCounter(fork, counterId);
  t.assertEqual(state.value, 42n, 'aborted increment did not change value');

  // Deposit 0.001 SUI split from the actor's real forked-mainnet coins.
  const deposit = await call('deposit', (tx) => {
    const [coin] = tx.splitCoins(tx.gas, [1_000_000]);
    return [counterArg(tx), coin];
  });
  expectEvent(deposit, '::counter::Deposited');
  state = await readCounter(fork, counterId);
  t.assertEqual(state.vault, 1_000_000n, 'vault holds deposited SUI (MIST)');
  t.assertEqual(state.deposits, 1n, 'one deposit recorded');

  // Read the real mainnet Clock (0x6) into the counter.
  expectEvent(
    await call('record_timestamp', (tx) => [counterArg(tx), clockArg(tx)]),
    '::counter::TimestampRecorded',
  );
  state = await readCounter(fork, counterId);
  t.assert(state.lastTimestampMs > 0n, `Clock 0x6 timestamp recorded (${state.lastTimestampMs} ms)`);

  console.log(
    `[walkthrough] OK package=${PACKAGE_ID} counter=${counterId} ` +
      `value=${state.value} vault=${state.vault} MIST`,
  );
};
```

Two details worth internalising:

- **Imports.** `forksui` and `forksui/move` are package exports
  (`forksui/test`, `forksui/stamp`, `forksui/proxy`, `forksui/oracle`,
  `forksui/engine` also exist). Inside this repository they resolve by
  Node package self-reference; in your own project they resolve from
  your installed dependency. The shipped `examples/move-counter`
  example imports by relative path (`../../dist/move/index.js`) so it
  also runs from a bare checkout — either form works here.
- **Resolved object refs.** PTBs are built offline (no client
  resolution), so shared-object arguments must be fully-resolved refs
  (`tx.sharedObjectRef({ objectId, initialSharedVersion, mutable })`,
  or `resolveObjectArg(fork, tx, id)` / `clockArg(tx)` from
  `forksui/move`), not bare `tx.object(id)` — that fails at build time
  with "No sui client passed to Transaction#build".

## Step 9 — Run the fork test

```bash
node bin/forksui test walkthrough
# or, with your own packageId:
# FORKSUI_COUNTER_PACKAGE=0x… node bin/forksui test walkthrough
```

```text
[walkthrough] OK package=0x5842c9f88ae499ef154b1dd61575641feb32adc2107d4bb6f56b0c5751c12e82 counter=0xb7d8b655b4cb6e2ce917ba83ec6cd4b1fa0c317ffb0b1bc59f58c4340090a475 value=42 vault=1000000 MIST
[PASS] counter-walkthrough (gas: 2144164, 7109ms)
1 passed, 0 failed
🟡 YELLOW — real path, but setup cheatcodes/stale pin — amounts/timing may differ; re-pin + rerun
  - setup-phase impersonate — another account was impersonated in setup — starting positions may not be obtainable permissionlessly (impersonate 0xc69be1643c03894535d653664282da5ef18ecce0c996c634d2cf012f0c66eb6f)
  - no exploit-phase steps recorded — nothing is proven yet
run record: /tmp/forksui-walk-verify/product/.forksui/runs/run-20261211T141440-nqm2.json
report:     /tmp/forksui-walk-verify/product/.forksui/runs/run-20261211T141440-nqm2.md
```

What just happened, across multiple persistent transactions: a package
that exists only on the fork created shared state, incremented it to
42 (asserted from the object's BCS, not from return values), aborted
with `EZeroAmount` on a zero increment without changing state, took a
deposit of real forked-mainnet SUI split from the actor's actual coin
objects, and read the real mainnet Clock. That combination — new code
× real state × real coins × real Clock — is the thing a fresh localnet
cannot show you.

The stamp is 🟡 **YELLOW**, and that is correct: the actor was
impersonated in setup and no exploit phase was recorded. GREEN would
falsely claim a permissionless proof; RED would mean a cheatcode sat
inside an exploit phase. Stamp rules are in
[quickstart.md §6](quickstart.md#6-the-mainnet-equivalence-stamp-green--yellow--red)
and [cheatcodes.md](cheatcodes.md).

> **Re-running on the same fork.** Fork state persists, and the actor's
> coin objects are spent down by publish + test gas. In verification,
> running `forksui test examples` immediately afterwards failed the
> move-counter preflight with `found 1 coin(s), 988000 MIST` — the
> actor no longer held enough coin-object SUI for a second publish.
> That is a setup fence, not a product failure: stop the fork, remove
> `.forksui/data/` for a fresh fork at the same pin (step 12), or use
> a different seeded actor.

## Step 10 — Warp the Clock

```bash
node bin/forksui warp 3600
node bin/forksui status
```

```text
Warped 3600s (digest 88xgoLmM5kadkS7NQeE7Ys8ozBJsB3c2HHKkxCY9ogcp).
rpc:        http://127.0.0.1:19197
epoch:      1338
checkpoint: 354795681 (forked at 354795672)
time:       2026-12-11T14:16:41.973Z
pid:        22918
Fork running.
rpc:        http://127.0.0.1:19197
epoch:      1338
checkpoint: 354795681 (forked at 354795672)
time:       2026-12-11T14:16:41.973Z
pid:        22918
```

Read that output carefully: `time` advanced exactly one hour
(`13:16:41` → `14:16:41`), the local checkpoint advanced past the pin
(each transaction and the warp seal local checkpoints — fork-local
artifacts, not mainnet facts), and **`epoch` did not move**. Warp moves
the Clock (`0x6`) only. It does not advance the epoch, rotate
validators or JWKs, activate the deny-list, change the reference gas
price, or distribute rewards (measured in Gate 0: +25 h warp, epoch
unchanged). A PoC that needs an epoch boundary cannot be proven by
warp — say so in the report, never fake it.
`node bin/forksui advance` seals one new local checkpoint without
moving the Clock.

## Step 11 — Export the report

`forksui test` already wrote a report next to the run record;
regenerate or export the latest one at any time:

```bash
node bin/forksui report --out report.md
# node bin/forksui report --out -    # to stdout
```

```text
Report written: /tmp/forksui-walk-verify/product/report.md
from run record: /tmp/forksui-walk-verify/product/.forksui/runs/run-20261211T141440-nqm2.json
```

The head of `report.md` from the verification run:

```markdown
# ForkSUI PoC Report — run-20261211T141440-nqm2

## Mainnet-equivalence stamp

🟡 YELLOW — real path, but setup cheatcodes/stale pin — amounts/timing may differ; re-pin + rerun
  - setup-phase impersonate — another account was impersonated in setup — starting positions may not be obtainable permissionlessly (impersonate 0xc69be1643c03894535d653664282da5ef18ecce0c996c634d2cf012f0c66eb6f)
  - no exploit-phase steps recorded — nothing is proven yet

## Summary

Fork PoC executed against mainnet state pinned at checkpoint 354795672. 1/1 test(s) passed, 8 journal entries (6 with transaction digests), 7 setup cheatcode(s), 0 exploit-phase entries, none privileged.

## Pinned environment

| Field | Value |
|---|---|
| Network | mainnet |
| Pinned checkpoint | 354795672 |
| Engine | mainnet-v1.85.3 |
| Run id | `run-20261211T141440-nqm2` |
| Seed addresses | `0xc69be1643c03894535d653664282da5ef18ecce0c996c634d2cf012f0c66eb6f` |
| Seed objects | _none_ |

## Reproduce

Exact rerun command (from the project root, engine pulled):

    forksui test walkthrough
```

The full report also carries the transaction journal (digests are
fork-local artifacts), the setup-vs-exploit taint split, balance
changes, a proves / does-not-prove section, an angles-tried scaffold,
and the fidelity footer with all twelve non-guarantees. Before filing
anything from a report, do the human parts the tool cannot do: track
before/after balances so impact is demonstrated, not asserted; fill in
proves / does-not-prove and angles tried honestly (a lead that fails
from one angle is "not yet", not "invalid" — name every angle tried
and the fence on each); and quote the stamp. If it is not GREEN, say
why, in the report, before a triager finds it.

## Step 12 — Stop the fork

```bash
node bin/forksui stop
node bin/forksui status   # exit code 3: not running
node bin/forksui doctor
```

```text
Fork stopped.
Fork is not running. Start it with `forksui start`.
✓ node: node v24.22.1
✓ config: /tmp/forksui-walk-verify/product/forksui.toml (network=mainnet, port=19197, checkpoint=354795672, seeds=1 addresses/0 objects)
✓ engine binary: /home/hatch/workspace/forksui/gate0/sui-fork (pinned mainnet-v1.85.3)
✓ rpc loopback: 127.0.0.1:19197
✓ port: 19197 is free
✓ state dir: /tmp/forksui-walk-verify/product/.forksui writable

Doctor: ready.
```

`stop` is idempotent. Fork data persists under `.forksui/data/`, so a
later `forksui start` warm-resumes the same fork state. For a **fresh**
fork at the same pin — new seeds, a spent-down actor, or a clean
re-run — stop the fork and remove `.forksui/data/` (keep `forksui.toml`
and `.forksui/bin/`), then `forksui start` again. Changing the pin or
seed manifest against existing data does not re-fork in place.

## What you proved, and what you did not

**Proved:** compiler-only Move build linked against mainnet framework
addresses; Publish PTB on checkpoint-pinned mainnet state with
`Published.toml` untouched; shared-object create/increment across
persistent transactions; Move abort assertion with code; reading the
real Clock `0x6` and warping it by exactly one hour; depositing real
forked SUI into state belonging to a package that only exists on the
fork; a run record and report whose YELLOW stamp honestly reflects an
impersonated setup.

**Not proved:** anything permissionless (impersonated actor, warped
clock, all setup); epoch, randomness, validator, consensus or
external-system behaviour; event payload correctness (`expectEvent`
matches type substrings; payloads are not decoded); that the same
package would publish or behave identically on mainnet today — pin
age, framework revision and state all move. Re-pin fresh and re-verify
seeds for a real hunt.

## Where to go next

- [quickstart.md](quickstart.md) — the condensed version, stamp rules,
  honest gaps, troubleshooting quick hits.
- [examples-guide.md](examples-guide.md) — `basic`, `impersonate-warp`,
  `move-counter`, and the Navi/Haedal acceptance scaffolds.
- [cheatcodes.md](cheatcodes.md) — impersonate / deal / warp / snapshot
  semantics and their Foundry equivalents.
- [cli-reference.md](cli-reference.md) and
  [sdk-reference.md](sdk-reference.md) — every command and API.
- [fidelity.md](fidelity.md) and [security.md](security.md) — what
  "exact" guarantees, and the loopback/replay/keys model.
- [index.md](index.md) — the full documentation map.
