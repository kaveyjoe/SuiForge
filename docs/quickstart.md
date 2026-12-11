# SuiForge quickstart — zero to a fork PoC report

SuiForge by SuiZero lets you **execute transactions against a locally
forked Sui mainnet state**: real mainnet state at a **pinned checkpoint**,
real Mysten Move execution, persistent multi-transaction writes,
impersonation of any address, and Clock control — built for turning a
suspected mainnet vulnerability into a reproducible fork PoC with a
report draft you verify before submitting. (Workflow inspiration from
Foundry/Anvil is positioning, not a proven equivalence claim.)

Not simulation. Not `devInspect`. Not a fresh-genesis localnet.

> **Exact state, exact execution — not exact network, time, randomness, or economics.**

That is the fidelity contract. It is printed in the CLI banner and in the
footer of every exported report. SuiForge is an execution-and-state fork,
not a network fork. "Exact" only ever appears with its object. Everything
in this guide should be read against that line — especially the stamp
section (§6), which exists to stop a fork pass being oversold as a
mainnet pass.

This guide takes you from nothing to: a running fork (§2), your first
fork test (§3), publishing your own Move package onto the fork (§4), and
a report with a mainnet-equivalence stamp (§5–§6). For the full
documentation map, see [index.md](index.md).

## 1. Requirements and safety rails

- **Node.js ≥ 20.**
- **Network access on first run** — to pull the pinned engine binary and
  to lazy-fetch mainnet state at your pinned checkpoint.
- **No Docker required.** `suiforge engine pull` extracts the native
  `sui-fork` binary from the digest-pinned `mysten/sui-tools` image layer
  over the Docker Hub registry API and verifies its sha256.
- **A `sui` CLI only if you publish Move packages** (§4), and then as a
  compiler only. Put `sui` on `PATH` or set `SUIFORGE_SUI=/path/to/sui`.
- **Linux (x86-64 or arm64) for the pulled engine binary.** Both arches
  are digest-pinned; the pinned engine is a Linux ELF and does not run
  natively on macOS. On a Mac, run the fork
  in a Linux VM/CI or set `SUIFORGE_ENGINE=/path/to/sui-fork` to a native
  build. `suiforge doctor` flags a non-runnable engine honestly.
- **No real keys, ever.** Impersonation needs no keystore and SuiForge
  never loads one. The fork keeps mainnet chain identity, so a
  transaction built for the fork is replay-shaped for mainnet. Keep real
  keys away from fork tooling entirely.
- **Loopback only.** The CLI and SDK refuse any non-loopback RPC endpoint
  (`MainnetRefusalError`). Pointing SuiForge at
  `https://fullnode.mainnet.sui.io:443` is an error and zero transactions
  are sent.
- **Never `sui client publish` / `sui client upgrade` against a fork.**
  The Sui CLI believes the fork *is* mainnet and can overwrite your real
  `Published.toml` `[mainnet]` entry. SuiForge publishes via its own
  Publish PTB and records it in `.suiforge/Pub.fork.toml` (§4).

## 2. Zero to a running fork

Install from npm in your own project:

```bash
npm install -D suiforge

# 1. Pull the pinned engine binary (sha256-verified, no Docker)
npx suiforge engine pull

# 2. Initialise config (suiforge.toml) — pin a checkpoint, declare seeds
npx suiforge init --checkpoint 354795672

# 3. Check your environment before blaming the fork
npx suiforge doctor

# 4. Start the fork (loopback only; prints the fidelity banner)
npx suiforge start

# 5. Inspect it
npx suiforge status
npx suiforge status --json
```

From a source checkout instead: `git clone
https://github.com/kaveyjoe/SuiForge.git && cd SuiForge && npm install &&
npm run build`, then substitute `node bin/suiforge` for `npx suiforge`.

Notes that matter:

- **The checkpoint pin is part of the PoC.** State is byte-identical to
  mainnet at `forkedAtCheckpoint`, never "latest". `354795672` above is
  the Gate 0 pin the shipped examples were verified at; for your own
  hunt, pin a recent checkpoint and record it — a PoC that only works at
  an old pin may already be fixed, patched, or drained on mainnet today
  (see the stale-pin stamp rule in §6). Reproducibility also depends on
  upstream checkpoint retention: an aged pin may stop being fetchable
  without an archive provider.
- Every command accepts `--json`. Exit codes: `0` ok, `1` test failure,
  `2` usage, `3` infrastructure, `4` seed/abort.
- State lives under `.suiforge/` (`data/`, `state.json`, `runs/`, `bin/`).
  Add it to your `.gitignore` (the shipped one already does). Nothing in
  `.suiforge/` is a mainnet deployment record — do not commit it as one.
- Measured in Gate 0 (2026-12-11, x86-64 VM, 4 cores): unseeded cold
  boot to status 3.4 s at ~56 MB RSS, seeded cold boot 10.1 s, warm
  resume 6.6 s with state preserved. Those are measured numbers on that
  machine, not a performance guarantee for yours.

### Configuration — `suiforge.toml`

```toml
network = "mainnet"
checkpoint = 354795672
port = 9000
seed_addresses = ["0x…"]   # addresses whose owned objects you will enumerate
seed_objects = ["0x…"]     # individual object IDs (preferred — see below)
whale = "0x…"              # funded address deal()/ephemeral() draw from
```

### Seeding — read this before trusting an empty result

Seeding is a correctness surface, not a performance knob. Enumeration and
balance reads on the fork are bounded by the boot-time seed manifest:

- **An unseeded address enumerates silently empty.** Measured in Gate 0:
  `getOwnedObjects` for an address holding many SUI coins on mainnet
  returned `{"objects":[],"cursor":null,"hasNextPage":false}` — no error.
  An empty enumeration on the fork means "not seeded", **not** "holds
  nothing". Never report a balance or a drain based on an unseeded read.
- **Referencing an object by ID works without seeding** — unseeded
  objects are lazy-fetched exactly (ID, version, digest, owner,
  contents). Prefer seeding object IDs over addresses: seeding a whale
  address can mean thousands of objects; seed the specific coin/object
  you need.
- **The stock balance APIs are broken against the fork.** `getBalance` /
  `getCoins` from `@mysten/sui` throw against `sui-fork` (measured in
  Gate 0, seeded and unseeded). Use the SDK's `expectBalance` /
  `selectGasCoins` helpers, which read balances through the surface that
  works on the fork. A compat balance proxy is exported as
  `suiforge/proxy` (synthesized `getBalance`/`listBalances`/`getCoinInfo`
  over the working surface, refusing loudly for unseeded addresses),
  but it is a library you wrap explicitly, not something the CLI
  interposes automatically — the SDK helpers are the default path.
- **Gas needs SUI coin objects, not just a balance.** An actor whose SUI
  sits in address balance (which `getAllBalances` includes) can read
  rich and still be unable to pay gas or `deal()` — split/transfer works
  on coin objects. Seed a whale holding large SUI coin objects.
- Seed everything your PoC enumerates or reads balances for, at `init`
  time, in `suiforge.toml`, **before** `suiforge start`. If a read comes
  back empty, suspect seeding first, protocol second. Changing seeds
  means restarting the fork.

### Clock and checkpoints

```bash
node bin/suiforge warp 3600    # Clock (0x6) +1 hour
node bin/suiforge advance      # seal one new local checkpoint
node bin/suiforge stop         # stop the fork (idempotent)
```

Warp moves the Clock **only**. It does not advance the epoch, rotate
validators or JWKs, activate the deny-list, change the reference gas
price, or distribute rewards (measured in Gate 0: +25 h warp, epoch
unchanged). Post-fork checkpoint numbers, object versions and digests
are fork-local artifacts, not mainnet facts.

## 3. Your first fork test

Fork tests are `*.fork.js` / `*.fork.mjs` modules (`.fork.ts` also works
on Node 24, erasable syntax only) whose default export is
`async (fork, t) => {}`. `fork` is the SDK object; `t` carries
assertions (`t.assert`, `t.assertEqual`, `t.expectAbort`,
`t.expectEvent`, `t.expectBalance`, `t.expectObject`).

First, run the shipped smoke example against your running fork:

```bash
node bin/suiforge test examples/basic.fork.js
```

Test discovery is **recursive**, so `node bin/suiforge test examples`
runs all three shipped examples — `basic`, `impersonate-warp`, and
`examples/move-counter/counter.fork.js` (which additionally needs the
seeded, funded actor and a `sui` compiler; see §4). Run a single file
when you want a single test. `examples/basic.fork.js` is read-only
apart from sealing one local checkpoint and passes against any freshly
started fork with no seeding. `examples/impersonate-warp.fork.js` skips
its impersonation leg unless you seed a whale and export
`SUIFORGE_EXAMPLE_WHALE`.

Then write your own. The shape of an honest PoC is **setup vs. exploit**:
privileged arrangement first, tagged `setup`; then the permissionless
sequence, tagged `exploit`. The taint journal records every cheatcode
with its phase, and the report (§5) and stamp (§6) are computed from it.

```js
// my-poc.fork.js — run with: suiforge test .
import { Transaction } from '@mysten/sui/transactions';
import { expectAbort, expectBalance } from 'suiforge';

export default async (fork, t) => {
  const status = await fork.status();
  t.assert(status.checkpoint >= status.forkedAtCheckpoint, 'fork is live');

  // --- Setup (taint-logged as setup) -------------------------------------
  // ephemeral() is a fresh address funded via deal() from the configured
  // whale. deal() is NOT magic minting: it impersonates the seeded whale
  // and transfers real fork SUI. No whale seeded => clear error, never a
  // silent fake balance.
  fork.phase('setup');
  const attacker = await fork.ephemeral();

  // --- Exploit (must need nobody's permission) ---------------------------
  fork.phase('exploit');
  const tx = new Transaction();
  tx.moveCall({
    target: '0xPACKAGE::module::function',
    arguments: [tx.object('0xSHARED_OBJECT')],
  });
  const result = await attacker.execute(tx); // digest, effects, events…
  t.assert(Boolean(result?.digest), 'exploit tx executed');

  // Multi-transaction sequences persist: each tx is sealed in a local
  // checkpoint, so step 2 sees step 1's writes, like on chain.
  await expectAbort(attacker.execute(tx)); // e.g. second call now aborts
  await expectBalance(fork, attacker.address, '0x2::sui::SUI', 1_000_000_000n);
};
```

Cheatcodes, with their honest differences from Foundry/Anvil:

| Foundry / Anvil | SuiForge | Honest difference |
|---|---|---|
| `vm.prank(addr)` / `--sender` | `fork.as(addr)` | Explicit actor object, no ambient prank state. Skips signatures only; Move input checks, ownership and capability semantics are preserved. Can impersonate multisig/zkLogin/UpgradeCap holders — consent is manufactured, and the taint journal says so. |
| `vm.deal(addr, amount)` | `fork.deal(addr, amountMist)` | **Not magic minting.** SUI is transferred from a seeded whale (or `{ from }`) by impersonation. No whale seeded ⇒ clear error. Arbitrary-coin `deal` has no uniform equivalent. |
| `vm.warp(timestamp)` | `fork.warp(seconds)` | Moves Clock `0x6` only. Epoch, validators, JWKs, deny-list, reference gas price and rewards do **not** move. |
| `vm.roll(blockNumber)` | `fork.advanceCheckpoint()` | Seals a new local checkpoint. Post-fork checkpoint numbers are fork-local artifacts. |
| `vm.snapshot()` / `vm.revert()` | `fork.snapshot()` / `fork.revert(id)` | **SDK-owned engine only** (stop → copy data dir → restart). In attach mode — including `suiforge test` against a fork you started with `suiforge start` — it throws rather than guessing, and the runner reports the test as running without isolation. |
| `vm.expectRevert()` | `expectAbort(promise, code?)` | Distinguishes Move aborts from execution errors; optional abort-code match. |
| `vm.expectEmit()` | `expectEvent(result, typeIncludes)` | Matches event type substring in the execution result. Event payloads are not decoded for you. |
| `assertEq(balance)` | `expectBalance(fork, addr, coinType, expected)` | Reads through the balance surface that works on the fork; still seed-bounded. |
| `vm.etch` / `vm.mockCall` | — | **No faithful Sui equivalent.** SuiForge will not fake one. |
| `anvil --fork-url --fork-block-number` | `suiforge init --checkpoint N && suiforge start` | Checkpoint-pinned, never "latest"; the seed manifest is part of the pin. |
| `forge test` | `suiforge test [dir]` | Discovers `*.fork.js` / `*.fork.mjs` / `*.fork.ts`; each default-exports `async (fork, t) => {}` (or a named `tests` array). |

Two runner behaviours to know:

- **Per-test isolation is snapshot/revert when available**, opt-out via
  the runner API (`runForkTests({ isolation: false })`) for PoCs whose
  entries deliberately build on each other's state. A single
  default-exported function is one test, so its internal multi-tx steps
  are never split. When isolation is unavailable (attach mode) or the
  snapshot fails, the result carries a loud warning — state may leak
  into later tests. A revert failure fails the test.
- `suiforge run <file>` runs a single module default-exporting
  `async (fork) => {}` — handy for a script-style PoC. Both `test` and
  `run` write a run record and a report (§5).

You can also drive the SDK directly from your own script:

```js
import { createFork } from 'suiforge';

// Attach to a running fork (loopback only — mainnet URLs are refused),
// or omit rpcUrl to have the SDK start and own the engine (required for
// snapshot/revert).
const fork = await createFork({
  rpcUrl: 'http://127.0.0.1:9000',
  whale: '0x…', // seeded, funded address deal()/ephemeral() draw from
});
console.log(await fork.status()); // { epoch, checkpoint, timestampMs, … }
await fork.close();
```

## 4. Publish your own Move package onto the fork

Move testing on a mainnet fork is a core SuiForge surface: publish a new
attacker/test package onto forked mainnet state, then call it against
real mainnet objects (Clock `0x6`, real coins, real protocol packages)
across multiple transactions. The worked example is
`examples/move-counter/` — publish, create, increment, abort, Clock read
+ warp, deposit of real forked SUI. See
[`examples/move-counter/README.md`](../examples/move-counter/README.md).

How publish works, and why it is safe:

1. **Compiler only.** `buildPackage(dir)` runs
   `sui move build --dump-bytecode-as-base64 --no-tree-shaking
   --build-env mainnet` (retrying without `--build-env` only if your CLI
   rejects the flag). `--no-tree-shaking` matters: default tree-shaking
   makes RPC calls, and a compile must not talk to an RPC endpoint.
   That does **not** make builds network-free: a `Move.toml` git
   dependency makes the compiler clone/fetch code before compiling.
   SuiForge scans `Move.toml` (transitively through local path
   dependencies) pre-build, warns prominently on stderr and journals
   it, and refuses outright under `SUIFORGE_OFFLINE=1`. SuiForge
   never runs `sui client publish`.
2. **`Published.toml` is hash-guarded.** If compilation creates or
   modifies `<dir>/Published.toml`, `buildPackage` throws. That file is
   your real mainnet deployment record; fork publishes are recorded in
   `.suiforge/Pub.fork.toml` only.
3. **SuiForge submits the Publish PTB itself** —
   `tx.publish({ modules, dependencies })` plus transfer of the
   `UpgradeCap` to the actor — executed with empty signatures as the
   (impersonated) actor over the loopback endpoint.
   `publishPackage(fork, actor, dir)` returns
   `{ packageId, upgradeCapId, digest, effects, result, built, recordPath }`.
   The package ID is a fork-local artifact; linkage is against the real
   mainnet framework (`0x1`/`0x2`) and any mainnet dependencies the
   package was built against.
4. **Call it** with `moveCall(actor, { packageId, module, function, args })`
   where `args` is a callback receiving the `Transaction`, so
   `tx.pure.u64(n)` and `tx.splitCoins(tx.gas, […])` work directly.
   PTBs are built offline (no client resolution), so object arguments
   must be fully-resolved refs — `tx.sharedObjectRef({ objectId,
   initialSharedVersion, mutable })` for shared objects, or
   `resolveObjectArg(fork, tx, id)` / `clockArg(tx)` from
   `suiforge/move` — not bare `tx.object(id)`, which fails at build time
   with "No sui client passed to Transaction#build". Move aborts throw
   — assert them with `expectAbort`.

From the CLI, against a running fork:

```bash
node bin/suiforge publish ./my-attacker --as 0x…   # seeded + funded publisher
# Published ./my-attacker on the fork (fork-local only — not mainnet).
# packageId:    0x…        ← fork-local artifact; note it for your test
# upgradeCapId: 0x…
# digest:       …
# record:       …/.suiforge/Pub.fork.toml
```

Or from inside a fork test, publishing and calling in one sequence:

```js
import { publishPackage, moveCall, clockArg } from 'suiforge/move';

fork.phase('setup'); // impersonated publisher: taint-logged as setup
const actor = fork.as('0x…'); // seeded + funded at fork start
const { packageId, upgradeCapId } = await publishPackage(fork, actor, './my-attacker');
await moveCall(actor, {
  packageId, module: 'attacker', function: 'run',
  args: (tx) => [clockArg(tx)],
});
```

`suiforge/move` is a package export (as are `suiforge/test`,
`suiforge/stamp`, `suiforge/proxy`, `suiforge/oracle`, `suiforge/engine`);
inside this repository it resolves by Node package self-reference. The
shipped move-counter example imports by relative path
(`../../dist/move/index.js`) so it also runs from a bare checkout —
either form works.

Run the worked example end to end:

```bash
# sui CLI on PATH (or SUIFORGE_SUI=/path/to/sui) — compiler only
node bin/suiforge init --checkpoint 354795672
# suiforge.toml: seed_addresses = ["0xc69be1643c03894535d653664282da5ef18ecce0c996c634d2cf012f0c66eb6f"]
node bin/suiforge start
node bin/suiforge test examples/move-counter
node bin/suiforge stop
```

Honest gaps in the Move surface today:

- **Publish is real, templates are shapes.** `suiforge publish` and
  `publishPackage` are wired and fork-verified (move-counter, counter
  value 42). The packages under `templates/` (attacker-package,
  flash-loan, fake-coin) are copy-me starting points with placeholder
  modules you replace with real entry points — the safety warning in
  them is fully current: never `sui client publish` against a fork.
- **Package upgrade on the fork is young.** You get the `UpgradeCap`
  back from publish and upgrade helpers exist in `suiforge/move`, but
  they are unit-tested only, with no live fork e2e yet, and custom
  upgrade policies are not supported. Treat upgrade as experimental,
  and never reach for `sui client upgrade`.
- The publisher actor must be **seeded and funded** at fork start
  (enumeration is seed-bounded; publish is storage-heavy — computation
  alone measured ~1.03 SUI at gas price 100 for the counter package,
  so `publishPackage` presets a 2 SUI budget backed by coin objects
  plus address balance, unused budget unspent). The actor also needs
  SUI **coin objects**, not only address balance, for gas and splits —
  and coin objects are spent down by publish/test gas, so re-running a
  publish-heavy example on the same fork can fail its preflight until
  you reset to fresh fork data (stop, remove `.suiforge/data/`, start)
  or switch actor.
- With edition 2024 the Sui framework is an implicit dependency, so a
  package with no declared git dependencies needs no git fetch for
  framework linkage (a cold Move package cache can still make the
  compiler resolve the implicit framework — builds are not guaranteed
  network-free). Do not add a git Sui-framework dependency to an
  example package — it can pin a different framework revision than
  the fork's protocol version, and it will trigger the git-dependency
  warning (or refusal under `SUIFORGE_OFFLINE=1`).

## 5. From run to report

`suiforge test` and `suiforge run` each write, under `.suiforge/runs/`:

- a **run record** `<id>.json` — pinned checkpoint, seed manifest, engine
  version, transaction journal, phase-tagged taint journal, test
  results, and the exact rerun command;
- a **report** `<id>.md` generated from that record.

Regenerate or export the latest report at any time:

```bash
node bin/suiforge report --out report.md
node bin/suiforge report --out -        # to stdout
```

The report contains: title (with a watermark up top if the exploit phase
used privileged cheatcodes — a reviewer sees the caveat before the
claim), summary, pinned environment, exact rerun command, test results,
transaction journal (digests are fork-local artifacts), the
**setup-vs-exploit taint split**, balance changes, a
proves / does-not-prove section, an angles-tried scaffold, and the
fidelity footer with all twelve non-guarantees.

Before you file anything from a report, do the human parts the tool
cannot do for you:

- **Track balances before/after** for attacker and victim so impact is
  demonstrated, not asserted. If the report says "no balances tracked",
  that is a hole in your PoC, not a detail.
- **Fill in proves / does-not-prove and angles tried** honestly. A lead
  that fails from one angle is "not yet", not "invalid" — name every
  angle tried and the fence on each.
- **Check the stamp** (§6) and quote it in your submission. If it is not
  GREEN, say why, in the report, before a triager finds it.

## 6. The mainnet-equivalence stamp: GREEN / YELLOW / RED

The stamp answers one question from the taint journal alone: **does a
passing fork PoC prove the same thing on mainnet?** It is deliberately
fail-closed — a stamp must never claim more than the journal proves.
That is the lie SuiForge never tells: *"If your PoC works here, it works
on mainnet, for the same amounts, across epochs, with the same randomness
and ordering."*

| Stamp | Meaning | Typical triggers |
|---|---|---|
| 🟢 **GREEN** | Permissionless exploit at the pinned checkpoint (evidence, not a mainnet guarantee). Exploit phase is plain `execute` only — permissionless, own funded account, no cheatcodes. | Exploit-phase transactions only; pin fresh (≤ 24 h by default); snapshot/revert housekeeping does not downgrade. Reasons list is empty. |
| 🟡 **YELLOW** | Real path, but setup cheatcodes, a stale pin, and/or a validator/system-state (0x5) read in the exploit — amounts/timing may differ from mainnet today. Re-pin and rerun. | Any cheatcode confined to `setup` (`impersonate`, `deal`, `warp`, `advance`, `epoch`, `randomness`, `validator-read`); `validator-read` (0x5, canonical permissionless argument; fictional validator set may skew rates/rewards/amounts) **in the exploit phase**; pin older than 24 h (default budget); **no exploit-phase steps recorded** — nothing is proven yet. |
| 🔴 **RED** | Payout path only — privileged steps inside the exploit itself. Not proven permissionless. | `impersonate` / `deal` / `warp` / `advance` / `epoch` / `randomness` **in the exploit phase**; an unrecognised exploit-phase kind; a malformed journal entry. |

Rules worth internalising:

- **Phase tagging is the whole game.** The same `warp` is YELLOW in
  setup and RED in exploit. Call `fork.phase('exploit')` at the exact
  point where the sequence must need nobody's permission — not earlier
  (you would RED-stamp legitimate setup) and not later (you would be
  laundering privilege into the exploit). An entry whose phase is not
  explicitly `setup` is treated as exploit-phase.
- **GREEN is narrow on purpose.** It means: at this pin, with this seed
  manifest and engine digest, the exploit transactions executed against
  byte-identical starting state with real Move execution and no
  manufactured consent, funds, or time. It does **not** mean the same
  amounts are available on mainnet now (state moves — hence the stale
  rule), that ordering/races behave the same (no consensus on the fork),
  or that epoch/randomness-dependent legs were proven (they cannot be
  — see §7; a 0x5 validator/system read stamps YELLOW, not GREEN).
  A GREEN stamp on a stale pin is impossible by
  construction; a GREEN stamp is still not a guarantee of a payout.
- **YELLOW is the normal colour of a good PoC in progress.** Funding an
  attacker via `deal` in setup, or impersonating a victim to arrange a
  starting position, is legitimate — it just means the starting state,
  amounts, or timing may not be obtainable permissionlessly, and the
  report must say so. The shipped move-counter example is YELLOW by
  design (impersonated actor + warp, all in setup, no exploit phase).
- **RED is not "invalid" — it is "not yet proven permissionless".** A RED
  PoC can still prove the payout path, the abort, the accounting bug.
  What it cannot do is claim anyone could run it. Either restructure so
  the privileged step moves to setup (and argue the setup state is
  reachable), or file it as what it is with the watermark visible.
- **Fail-closed details:** unknown kinds, malformed entries, and
  `randomness:` / `validator-read:` markers riding on an `execute`
  entry all downgrade. Merely *mentioning* randomness in a detail string
  does not. Repeated triggers dedupe into one reason with a `×N` count.
- **The stamp only sees the journal.** It cannot detect privilege you
  exercised outside SuiForge's cheatcodes, a wrong seed manifest, or a
  protocol whose bug lives in consensus/epoch/randomness semantics the
  fork does not reproduce. GREEN + a bug in one of those surfaces is
  still not a mainnet proof — that is what the fidelity footer is for.

Where the stamp appears: it is computed from the run record's `taint`
journal (`computeStamp` / `formatStamp`, exported as `suiforge/stamp`)
and surfaced in all three places — printed by `suiforge test` / `run`,
stored in the run-record JSON (`record.stamp`), and shown at the top of
the report, before the claim. Quote it verbatim in your submission.

To recompute it yourself from a run record (for example to evaluate the
stale-pin rule with an explicit pin age):

```bash
node -e "
import('suiforge/stamp').then(async (m) => {
  const fs = await import('node:fs');
  const rec = JSON.parse(fs.readFileSync(process.argv[1], 'utf8'));
  console.log(m.formatStamp(m.computeStamp(rec.taint)));
});" .suiforge/runs/<run-id>.json
```

Pass pin age (`checkpointAgeMs` / `pinnedAt`) if you want the stale-pin
rule evaluated; without it, no stale reason is emitted — record which
inputs you used. Absence of a stamp is never a licence to claim GREEN.

## 7. Honest gaps — what SuiForge does not prove

None of these are hidden behind the word "exact":

1. **No consensus.** No Mysticeti, no shared-object races, no congestion
   cancellation, no equivocation. Ordering is serial and author-chosen.
   Absence of a race on the fork proves nothing.
2. **Validator set is fictional from block zero** (one local test
   validator). Validator reads, staking rewards, exchange rates and
   total stake are fork artifacts. This hits liquid-staking protocols
   immediately.
3. **No epoch advance.** Warping past epoch end does not move
   `ctx.epoch()`, rotate validators/JWKs, activate the deny-list, change
   the reference gas price, or distribute rewards. Protocols whose bug
   needs an epoch boundary cannot be proven end-to-end on the fork
   today. Say so in the report; never fake it.
4. **Randomness (`0x8`) has no DKG** on the fork: frozen / predictable /
   operator-set. A fork "win" proves the payout path, not exploitability.
5. **SUI-denominated costs are indicative only** (reference gas price and
   storage fund are committee economics), though gas metering in units
   is faithful.
6. **Owned-object locking / fast-path timing is not reproduced.**
7. **Impersonation manufactures consent** (multisig, zkLogin, sponsor,
   timelock bypassed by construction). The taint journal and stamp exist
   precisely to keep this visible.
8. **Enumeration and balances are seed-bounded**, and the stock balance
   APIs are broken against the fork (§2). The `suiforge/proxy` compat
   helpers synthesize the missing reads and refuse loudly for unseeded
   addresses, but they are opt-in library code with synthesized
   metadata limits (non-SUI decimals are never fabricated), not a
   transparent fix.
9. **`deal` is whale-funded transfer, not minting** (SUI, from a seeded
   whale/`from` holding SUI coin objects); `dealCoin` funds arbitrary
   coins by whale-transfer or verified TreasuryCap mint. `ephemeral()`
   likewise needs a configured whale (default funding 0.01 SUI).
10. **Snapshot/revert requires an SDK-owned engine**; attach mode throws,
    so CLI runs against a `suiforge start` fork run without per-test
    isolation (loudly warned, never silently).
11. **Move publish is real but young**: `suiforge publish` /
    `publishPackage` are wired and fork-verified (§4), but package
    upgrade is unit-tested only with no live fork e2e yet and no custom
    upgrade policies; `templates/` packages are placeholder shapes to
    fill in.
12. **External systems are not forked:** bridges, Walrus epoch/committee,
    oracle keepers, Seal key servers, anything off-chain. A Walrus-epoch
    rewards leg, for example, is not proven by a Sui fork.
13. **No GraphQL clone, no JSON-RPC shim, no hosted forks, no watch
    mode.** SuiForge is a security-research tool, not a generic dApp dev
    stack — Mysten's devstack owns that lane; SuiForge is built on
    `sui-fork` and complements it.
14. **Reproducibility horizon:** pinned checkpoints depend on upstream
    retention and engine/protocol-version match; an aged pin may need an
    archive provider.

## 8. Troubleshooting quick hits

| Symptom | Likely cause | Fix |
|---|---|---|
| Engine binary not found | Engine never pulled | `suiforge engine pull`, or set `SUIFORGE_ENGINE=/path/to/sui-fork` |
| Empty owned-objects / balance for a rich address | Address not seeded at fork start | Add to `seed_addresses`/`seed_objects` in `suiforge.toml`, restart fork |
| `getBalance`/`getCoins` throws | Stock balance APIs broken on fork | Use `expectBalance` / `selectGasCoins` |
| Actor has no SUI coin objects for gas | Unseeded, or SUI only in address balance | Seed the actor / its coins; fund via `deal` from a coin-holding whale |
| `ephemeral()` / `deal()` throws "needs a whale" | No `whale` in config / `createFork` opts | Set `whale = "0x…"` (seeded, funded) or pass `{ from }` |
| Snapshot/revert throws | Attach mode | Start the engine via SDK `createFork` without `rpcUrl` |
| `no sui CLI found` on publish | Compiler not discoverable | Install Sui CLI or set `SUIFORGE_SUI` |
| Stamp is YELLOW "no exploit-phase steps" | Phase never switched, or exploit ran outside the journal | Tag `fork.phase('exploit')` before the permissionless sequence and rerun |
| Stamp is RED unexpectedly | Cheatcode after `phase('exploit')`, or phase tagging broke | Inspect the taint split in the report; move arrangement to setup or file as RED honestly |
| Port conflict / fork won't start | Stale fork or port in use | `suiforge status`, `suiforge stop`, `suiforge doctor`; change `port` in `suiforge.toml` |
| Move-counter preflight: actor coin total too low on re-run | Actor coin objects spent down by earlier publish/test gas on the persisted fork | Fresh fork data (stop, remove `.suiforge/data/`, start) or a different seeded actor |
| `test examples` ran more tests than expected | Discovery is recursive — it includes `examples/move-counter/` | Run a single file, e.g. `suiforge test examples/basic.fork.js` |

## Where to go next

- [index.md](index.md) — the full documentation map: CLI/SDK reference,
  configuration, cheatcodes, fidelity, security, architecture,
  troubleshooting + FAQ.
- [`../examples/`](../examples/) — `basic.fork.js` (smoke),
  `impersonate-warp.fork.js` (impersonation, deal, warp),
  `move-counter/` (Move publish-on-fork worked example).
- [`../README.md`](../README.md) — fidelity contract, cheatcode table,
  engine pin.
