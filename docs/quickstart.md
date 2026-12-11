# ForkSUI quickstart — zero to a fork PoC report

ForkSUI by SuiZero is a mainnet fork for Sui, the way Anvil is a mainnet
fork for Ethereum: real mainnet state at a **pinned checkpoint**, real
Mysten Move execution, persistent multi-transaction writes, impersonation
of any address, and Clock control — built for turning a suspected mainnet
vulnerability into a reproducible fork PoC with a submission-ready report.

Not simulation. Not `devInspect`. Not a fresh-genesis localnet.

> **Exact state, exact execution — not exact network, time, randomness, or economics.**

That is the fidelity contract. It is printed in the CLI banner and in the
footer of every exported report. ForkSUI is an execution-and-state fork,
not a network fork. "Exact" only ever appears with its object. Everything
in this guide should be read against that line — especially the stamp
section (§6), which exists to stop a fork pass being oversold as a
mainnet pass.

This guide takes you from nothing to: a running fork (§2), your first
fork test (§3), publishing your own Move package onto the fork (§4), and
a report with a mainnet-equivalence stamp (§5–§6). For a walkthrough of
the shipped examples, see [examples-guide.md](examples-guide.md).

## 1. Requirements and safety rails

- **Node.js ≥ 20.**
- **Network access on first run** — to pull the pinned engine binary and
  to lazy-fetch mainnet state at your pinned checkpoint.
- **No Docker required.** `forksui engine pull` extracts the native
  `sui-fork` binary from the digest-pinned `mysten/sui-tools` image layer
  over the Docker Hub registry API and verifies its sha256.
- **A `sui` CLI only if you publish Move packages** (§4), and then as a
  compiler only. Put `sui` on `PATH` or set `FORKSUI_SUI=/path/to/sui`.
- **No real keys, ever.** Impersonation needs no keystore and ForkSUI
  never loads one. The fork keeps mainnet chain identity, so a
  transaction built for the fork is replay-shaped for mainnet. Keep real
  keys away from fork tooling entirely.
- **Loopback only.** The CLI and SDK refuse any non-loopback RPC endpoint
  (`MainnetRefusalError`). Pointing ForkSUI at
  `https://fullnode.mainnet.sui.io:443` is an error and zero transactions
  are sent.
- **Never `sui client publish` / `sui client upgrade` against a fork.**
  The Sui CLI believes the fork *is* mainnet and can overwrite your real
  `Published.toml` `[mainnet]` entry. ForkSUI publishes via its own
  Publish PTB and records it in `.forksui/Pub.fork.toml` (§4).

## 2. Zero to a running fork

From a checkout of this repository (0.1.0 is the first release; the
commands below use `node bin/forksui` from the repo root — once the
package is installed, e.g. `npm install -D forksui`, the same commands
are `npx forksui …`):

```bash
npm install
npm run build

# 1. Pull the pinned engine binary (sha256-verified, no Docker)
node bin/forksui engine pull

# 2. Initialise config (forksui.toml) — pin a checkpoint, declare seeds
node bin/forksui init --checkpoint 354795672

# 3. Check your environment before blaming the fork
node bin/forksui doctor

# 4. Start the fork (loopback only; prints the fidelity banner)
node bin/forksui start

# 5. Inspect it
node bin/forksui status
node bin/forksui status --json
```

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
- State lives under `.forksui/` (`data/`, `state.json`, `runs/`, `bin/`).
  Add it to your `.gitignore` (the shipped one already does). Nothing in
  `.forksui/` is a mainnet deployment record — do not commit it as one.
- Measured in Gate 0 (2026-12-11, x86-64 VM, 4 cores): unseeded cold
  boot to status 3.4 s at ~56 MB RSS, seeded cold boot 10.1 s, warm
  resume 6.6 s with state preserved. Those are measured numbers on that
  machine, not a performance guarantee for yours.

### Configuration — `forksui.toml`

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
  works on the fork. There is no compat proxy in 0.1.0; the SDK helpers
  are the workaround.
- **Gas needs SUI coin objects, not just a balance.** An actor whose SUI
  sits in address balance (which `getAllBalances` includes) can read
  rich and still be unable to pay gas or `deal()` — split/transfer works
  on coin objects. Seed a whale holding large SUI coin objects.
- Seed everything your PoC enumerates or reads balances for, at `init`
  time, in `forksui.toml`, **before** `forksui start`. If a read comes
  back empty, suspect seeding first, protocol second. Changing seeds
  means restarting the fork.

### Clock and checkpoints

```bash
node bin/forksui warp 3600    # Clock (0x6) +1 hour
node bin/forksui advance      # seal one new local checkpoint
node bin/forksui stop         # stop the fork (idempotent)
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

First, run the shipped examples against your running fork:

```bash
node bin/forksui test examples
```

`examples/basic.fork.js` is read-only apart from sealing one local
checkpoint and passes against any freshly started fork with no seeding.
`examples/impersonate-warp.fork.js` skips its impersonation leg unless
you seed a whale and export `FORKSUI_EXAMPLE_WHALE` — see
[examples-guide.md](examples-guide.md) for both, line by line.

Then write your own. The shape of an honest PoC is **setup vs. exploit**:
privileged arrangement first, tagged `setup`; then the permissionless
sequence, tagged `exploit`. The taint journal records every cheatcode
with its phase, and the report (§5) and stamp (§6) are computed from it.

```js
// my-poc.fork.js — run with: forksui test .
import { Transaction } from '@mysten/sui/transactions';
import { expectAbort, expectBalance } from 'forksui';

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

| Foundry / Anvil | ForkSUI | Honest difference |
|---|---|---|
| `vm.prank(addr)` / `--sender` | `fork.as(addr)` | Explicit actor object, no ambient prank state. Skips signatures only; Move input checks, ownership and capability semantics are preserved. Can impersonate multisig/zkLogin/UpgradeCap holders — consent is manufactured, and the taint journal says so. |
| `vm.deal(addr, amount)` | `fork.deal(addr, amountMist)` | **Not magic minting.** SUI is transferred from a seeded whale (or `{ from }`) by impersonation. No whale seeded ⇒ clear error. Arbitrary-coin `deal` has no uniform equivalent. |
| `vm.warp(timestamp)` | `fork.warp(seconds)` | Moves Clock `0x6` only. Epoch, validators, JWKs, deny-list, reference gas price and rewards do **not** move. |
| `vm.roll(blockNumber)` | `fork.advanceCheckpoint()` | Seals a new local checkpoint. Post-fork checkpoint numbers are fork-local artifacts. |
| `vm.snapshot()` / `vm.revert()` | `fork.snapshot()` / `fork.revert(id)` | **SDK-owned engine only** (stop → copy data dir → restart). In attach mode — including `forksui test` against a fork you started with `forksui start` — it throws rather than guessing, and the runner reports the test as running without isolation. |
| `vm.expectRevert()` | `expectAbort(promise, code?)` | Distinguishes Move aborts from execution errors; optional abort-code match. |
| `vm.expectEmit()` | `expectEvent(result, typeIncludes)` | Matches event type substring in the execution result. Event payloads are not decoded for you. |
| `assertEq(balance)` | `expectBalance(fork, addr, coinType, expected)` | Reads through the balance surface that works on the fork; still seed-bounded. |
| `vm.etch` / `vm.mockCall` | — | **No faithful Sui equivalent.** ForkSUI will not fake one. |
| `anvil --fork-url --fork-block-number` | `forksui init --checkpoint N && forksui start` | Checkpoint-pinned, never "latest"; the seed manifest is part of the pin. |
| `forge test` | `forksui test [dir]` | Discovers `*.fork.js` / `*.fork.mjs` / `*.fork.ts`; each default-exports `async (fork, t) => {}` (or a named `tests` array). |

Two runner behaviours to know:

- **Per-test isolation is snapshot/revert when available**, opt-out via
  the runner API (`runForkTests({ isolation: false })`) for PoCs whose
  entries deliberately build on each other's state. A single
  default-exported function is one test, so its internal multi-tx steps
  are never split. When isolation is unavailable (attach mode) or the
  snapshot fails, the result carries a loud warning — state may leak
  into later tests. A revert failure fails the test.
- `forksui run <file>` runs a single module default-exporting
  `async (fork) => {}` — handy for a script-style PoC. Both `test` and
  `run` write a run record and a report (§5).

You can also drive the SDK directly from your own script:

```js
import { createFork } from 'forksui';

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

Move testing on a mainnet fork is a core ForkSUI surface: publish a new
attacker/test package onto forked mainnet state, then call it against
real mainnet objects (Clock `0x6`, real coins, real protocol packages)
across multiple transactions. The worked example is
`examples/move-counter/` — publish, create, increment, abort, Clock read
+ warp, deposit of real forked SUI. Walkthrough and acceptance checklist:
[examples-guide.md](examples-guide.md) and
`examples/move-counter/ACCEPTANCE.md`.

How publish works, and why it is safe:

1. **Compiler only.** `buildPackage(dir)` runs
   `sui move build --dump-bytecode-as-base64 --no-tree-shaking
   --build-env mainnet` (retrying without `--build-env` only if your CLI
   rejects the flag). `--no-tree-shaking` matters: default tree-shaking
   makes RPC calls, and a compiler invocation from ForkSUI must never
   talk to a network endpoint. ForkSUI never runs `sui client publish`.
2. **`Published.toml` is hash-guarded.** If compilation creates or
   modifies `<dir>/Published.toml`, `buildPackage` throws. That file is
   your real mainnet deployment record; fork publishes are recorded in
   `.forksui/Pub.fork.toml` only.
3. **ForkSUI submits the Publish PTB itself** —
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
   `tx.object(id)`, `tx.pure.u64(n)` and `tx.splitCoins(tx.gas, […])`
   all work. Move aborts throw — assert them with `expectAbort`.

```js
// Inside a *.fork.js test, from the product root. NOTE the import path:
// in 0.1.0 the Move subsystem is not yet a package export, so the shipped
// example imports it by relative path. Check `forksui --help` /
// package.json "exports" in your build before copying this elsewhere.
import { publishPackage, moveCall, CLOCK_OBJECT_ID } from '../../dist/move/index.js';

fork.phase('setup'); // impersonated publisher: taint-logged as setup
const actor = fork.as('0x…'); // seeded + funded at fork start
const { packageId, upgradeCapId } = await publishPackage(fork, actor, './my-attacker');
await moveCall(actor, {
  packageId, module: 'attacker', function: 'run',
  args: (tx) => [tx.object('0xSHARED_OBJECT'), tx.object(CLOCK_OBJECT_ID)],
});
```

Run the worked example end to end:

```bash
# sui CLI on PATH (or FORKSUI_SUI=/path/to/sui) — compiler only
node bin/forksui init --checkpoint 354795672
# forksui.toml: seed_addresses = ["0xc69be1643c03894535d653664282da5ef18ecce0c996c634d2cf012f0c66eb6f"]
node bin/forksui start
node bin/forksui test examples/move-counter
node bin/forksui stop
```

Honest gaps in the Move surface today:

- **No `forksui publish` CLI command is wired in the build this guide was
  written against** (the command module exists; coordinator wiring was
  pending). If `forksui --help` in your build lists `publish <dir> --as
  <addr>`, use it; otherwise publish from a fork test via
  `publishPackage` as above. The README's "attacker-package publish is a
  placeholder template" line predates the Move subsystem — the template
  in `templates/attacker-package/` is still a placeholder to copy and
  fill in, but publish itself is real (see the move-counter example).
- **Package upgrade on the fork is not a finished, documented flow yet.**
  You get the `UpgradeCap` back from publish; treat any upgrade helper
  in your build as experimental until its own docs say otherwise, and
  never reach for `sui client upgrade`.
- The publisher actor must be **seeded and funded with SUI coin objects**
  at fork start (enumeration is seed-bounded; publish is storage-heavy —
  the default publish gas budget request is 0.5 SUI, capped at the gas
  coins' total, unused budget unspent).
- With edition 2024 the Sui framework is an implicit compiler-bundled
  dependency, so `sui move build` works offline and links against
  mainnet framework addresses. Do not add a git Sui-framework dependency
  to an example package — it can pin a different framework revision than
  the fork's protocol version.

## 5. From run to report

`forksui test` and `forksui run` each write, under `.forksui/runs/`:

- a **run record** `<id>.json` — pinned checkpoint, seed manifest, engine
  version, transaction journal, phase-tagged taint journal, test
  results, and the exact rerun command;
- a **report** `<id>.md` generated from that record.

Regenerate or export the latest report at any time:

```bash
node bin/forksui report --out report.md
node bin/forksui report --out -        # to stdout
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
That is the lie ForkSUI never tells: *"If your PoC works here, it works
on mainnet, for the same amounts, across epochs, with the same randomness
and ordering."*

| Stamp | Meaning | Typical triggers |
|---|---|---|
| 🟢 **GREEN** | Fork pass = mainnet pass at the pinned checkpoint. Exploit phase is plain `execute` only — permissionless, own funded account, no cheatcodes. | Exploit-phase transactions only; pin fresh (≤ 24 h by default); snapshot/revert housekeeping does not downgrade. Reasons list is empty. |
| 🟡 **YELLOW** | Real path, but setup cheatcodes and/or a stale pin — amounts/timing may differ from mainnet today. Re-pin and rerun. | Any cheatcode confined to `setup` (`impersonate`, `deal`, `warp`, `advance`, `epoch`, `randomness`, `validator-read`); pin older than 24 h (default budget); **no exploit-phase steps recorded** — nothing is proven yet. |
| 🔴 **RED** | Payout path only — privileged steps inside the exploit itself. Not proven permissionless. | `impersonate` / `deal` / `warp` / `advance` / `epoch` / `randomness` / `validator-read` **in the exploit phase**; an unrecognised exploit-phase kind; a malformed journal entry. |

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
  or that epoch/randomness/validator-dependent legs were proven (they
  cannot be — see §7). A GREEN stamp on a stale pin is impossible by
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
  exercised outside ForkSUI's cheatcodes, a wrong seed manifest, or a
  protocol whose bug lives in consensus/epoch/randomness semantics the
  fork does not reproduce. GREEN + a bug in one of those surfaces is
  still not a mainnet proof — that is what the fidelity footer is for.

Where the stamp appears: it is computed from the run record's `taint`
journal (`computeStamp` / `formatStamp` in `src/stamp/`). Integration
into CLI test output, the run-record JSON, and the report header was
coordinator-pending in the build this guide was written against — if
your build's report does not show a stamp yet, compute it from the run
record and paste the output verbatim into your submission:

```bash
node -e "
import('./dist/stamp/index.js').then(async (m) => {
  const fs = await import('node:fs');
  const rec = JSON.parse(fs.readFileSync(process.argv[1], 'utf8'));
  console.log(m.formatStamp(m.computeStamp(rec.taint)));
});" .forksui/runs/<run-id>.json
```

Pass pin age (`checkpointAgeMs` / `pinnedAt`) if you want the stale-pin
rule evaluated; without it, no stale reason is emitted — record which
inputs you used. Absence of a stamp in CLI output is an integration gap
to note, never a licence to claim GREEN.

## 7. Honest gaps — what ForkSUI 0.1.0 does not prove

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
   APIs are broken against the fork (§2). No compat proxy in 0.1.0.
9. **`deal` is whale-funded transfer, not minting**, SUI-only, from a
   seeded whale/`from` holding SUI coin objects. `ephemeral()` likewise
   needs a configured whale (default funding 0.01 SUI).
10. **Snapshot/revert requires an SDK-owned engine**; attach mode throws,
    so CLI runs against a `forksui start` fork run without per-test
    isolation (loudly warned, never silently).
11. **Move publish is real but young**: no wired `forksui publish` CLI
    and no package export for the Move/stamp modules in the build this
    guide was written against (§4, §6); package upgrade is not a
    finished documented flow; `templates/attacker-package/` is a
    placeholder to fill in.
12. **External systems are not forked:** bridges, Walrus epoch/committee,
    oracle keepers, Seal key servers, anything off-chain. A Walrus-epoch
    rewards leg, for example, is not proven by a Sui fork.
13. **No GraphQL clone, no JSON-RPC shim, no hosted forks, no watch
    mode.** ForkSUI is a security-research tool, not a generic dApp dev
    stack — Mysten's devstack owns that lane; ForkSUI is built on
    `sui-fork` and complements it.
14. **Reproducibility horizon:** pinned checkpoints depend on upstream
    retention and engine/protocol-version match; an aged pin may need an
    archive provider.

## 8. Troubleshooting quick hits

| Symptom | Likely cause | Fix |
|---|---|---|
| Engine binary not found | Engine never pulled | `forksui engine pull`, or set `FORKSUI_ENGINE=/path/to/sui-fork` |
| Empty owned-objects / balance for a rich address | Address not seeded at fork start | Add to `seed_addresses`/`seed_objects` in `forksui.toml`, restart fork |
| `getBalance`/`getCoins` throws | Stock balance APIs broken on fork | Use `expectBalance` / `selectGasCoins` |
| Actor has no SUI coin objects for gas | Unseeded, or SUI only in address balance | Seed the actor / its coins; fund via `deal` from a coin-holding whale |
| `ephemeral()` / `deal()` throws "needs a whale" | No `whale` in config / `createFork` opts | Set `whale = "0x…"` (seeded, funded) or pass `{ from }` |
| Snapshot/revert throws | Attach mode | Start the engine via SDK `createFork` without `rpcUrl` |
| `no sui CLI found` on publish | Compiler not discoverable | Install Sui CLI or set `FORKSUI_SUI` |
| Stamp is YELLOW "no exploit-phase steps" | Phase never switched, or exploit ran outside the journal | Tag `fork.phase('exploit')` before the permissionless sequence and rerun |
| Stamp is RED unexpectedly | Cheatcode after `phase('exploit')`, or phase tagging broke | Inspect the taint split in the report; move arrangement to setup or file as RED honestly |
| Port conflict / fork won't start | Stale fork or port in use | `forksui status`, `forksui stop`, `forksui doctor`; change `port` in `forksui.toml` |

## Where to go next

- [examples-guide.md](examples-guide.md) — basic, impersonate-warp,
  move-counter, and what "acceptance" means (and does not yet include).
- `examples/move-counter/ACCEPTANCE.md` — the worked-example
  verification checklist with verbatim-evidence format.
- `README.md` — fidelity contract, cheatcode table, engine pin.
- `CONTRACTS.md` — internal module contracts (builders).
