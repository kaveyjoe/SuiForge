# ForkSUI

**ForkSUI by SuiZero** — a mainnet fork test system for Sui, the way Anvil is a
mainnet fork for Ethereum: exact state, exact execution. Real mainnet state at a pinned checkpoint,
real Mysten Move execution, persistent local writes, multi-transaction
sequences, impersonation of any address, and clock control — built for
security researchers turning a suspected mainnet vulnerability into a
reproducible, multi-transaction fork PoC with a report draft (human-verified before filing).

Not simulation. Not `devInspect`. Not a fresh-genesis localnet.

> **Exact state, exact execution — not exact network, time, randomness, or economics.**

That sentence is the fidelity contract, and it is printed in the CLI banner
and in the footer of every exported report. ForkSUI is an
execution-and-state fork, not a network fork. "Exact" only ever appears with
its object.

## What "exact" guarantees

- **Real execution.** Transactions run in Mysten's Move VM (Simulacrum) at
  the pinned checkpoint's protocol version — not a reimplementation, not
  `devInspect`.
- **Byte-identical starting objects.** Object ID, version, digest, owner,
  and contents come from checkpoint-pinned lazy fetch of mainnet state —
  never "latest".
- **Persistent multi-transaction writes.** Local transactions persist and
  each is sealed in a local checkpoint, so exploit sequences that span many
  transactions behave like they would on chain.
- **Mainnet ownership/capability semantics** given an asserted sender.
  Impersonation skips signature verification only; input checks are
  preserved. You can impersonate any address, including multisig, zkLogin,
  and UpgradeCap holders.
- **Faithful gas metering in units**, and Clock (`0x6`) timestamp control
  via warp.
- **Deterministic replay** given checkpoint + seed manifest + engine digest.

## Non-guarantees (read before you file)

The lie ForkSUI never tells: *"If your PoC works here, it works on mainnet,
for the same amounts, across epochs, with the same randomness and
ordering."* Specifically:

1. **No consensus.** No Mysticeti, no shared-object races, no congestion
   cancellation, no equivocation. Ordering is serial and author-chosen.
   Absence of a race on the fork proves nothing.
2. **Validator set is fictional from block zero** (one local test
   validator). Validator reads, staking rewards, exchange rates, and total
   stake are fork artifacts. This hits liquid-staking protocols
   immediately.
3. **No epoch advance.** Warping past epoch end does **not** move
   `ctx.epoch()`, rotate validators or JWKs, activate the deny-list, change
   the reference gas price, or distribute rewards. Measured in Gate 0:
   +25 h warp, epoch unchanged.
4. **Randomness (`0x8`) has no DKG** on the fork: frozen / predictable /
   operator-set. A fork "win" proves the payout path, not exploitability.
5. **SUI-denominated costs are indicative only** (reference gas price and
   storage fund are committee economics).
6. **Owned-object locking / fast-path timing is not reproduced.**
7. **Impersonation manufactures consent.** Multisig thresholds, zkLogin
   proofs, sponsors, and timelocks are bypassed by construction. Reports
   must list impersonated addresses — ForkSUI's taint journal does this
   for you, split by setup vs. exploit phase.
8. **Enumeration and balances are seed-bounded** (see the seeding warning
   below). Unseeded addresses enumerate silently empty.
9. **Post-fork versions, digests, and checkpoints are fork-local
   artifacts**, not mainnet facts.
10. **Reproducibility depends on upstream checkpoint retention** and
    engine/protocol-version match. Aged pins may need an archive provider.
11. **External systems are not forked:** bridges, Walrus epoch/committee,
    oracle keepers, Seal key servers, anything off-chain.
12. **The fork keeps mainnet chain identity** — a replay footgun. ForkSUI's
    safety rails (below) exist because of this; never point real keys at a
    fork.

## How it works

ForkSUI wraps Mysten's `sui-fork` engine — it does not reimplement it. The
engine is digest-pinned (`mysten/sui-tools:mainnet-v1.85.3`,
`sui-fork 1.85.3`); `forksui engine pull` extracts the native binary from
the pinned image layer over the Docker Hub registry API and verifies its
sha256, so **Docker is not required**. ForkSUI owns the layer hunters
actually touch: CLI, SDK cheatcodes, test runner, taint journal, and
report export.

Measured in Gate 0 (2026-12-11, x86-64 VM, 4 cores): unseeded cold boot to
status **3.4 s** at **~56 MB RSS**, seeded cold boot 10.1 s, warm resume
6.6 s with state preserved. Those are measured numbers on that machine,
not a performance guarantee for yours.

## Requirements

- Node.js ≥ 20
- Network access on first run (engine pull; lazy mainnet state fetch)
- No Docker required for the engine

## Quickstart

From a checkout of this repository (0.1.0 is the first release):

```bash
npm install
npm run build

# 1. Pull the pinned engine binary (sha256-verified, no Docker)
node bin/forksui engine pull

# 2. Initialise config (forksui.toml) — pin a checkpoint, declare seeds
node bin/forksui init --checkpoint 354795672

# 3. Start the fork (loopback only; prints the fidelity banner)
node bin/forksui start

# 4. Inspect it
node bin/forksui status
node bin/forksui status --json

# 5. Warp the Clock forward one hour (epoch does NOT advance — see above)
node bin/forksui warp 3600

# 6. Run fork tests (*.fork.js modules, see examples/)
node bin/forksui test examples

# 7. Export a report draft from the last run record
node bin/forksui report --out report.md

# 8. Stop the fork
node bin/forksui stop
```

Once installed as a package (`npm install -D forksui`), the same commands
are `npx forksui …`.

Other commands: `forksui advance` (seal a new local checkpoint),
`forksui run <file>` (run a single fork test file), `forksui doctor`
(environment/engine diagnostics), `forksui engine status`. Every command
accepts `--json`. Exit codes: `0` ok, `1` test failure, `2` usage,
`3` infrastructure, `4` seed/abort.

### Configuration — `forksui.toml`

```toml
network = "mainnet"
checkpoint = 354795672
port = 9000
seed_addresses = ["0x…"]   # addresses whose owned objects you will enumerate
seed_objects = ["0x…"]     # individual object IDs (preferred — see below)
whale = "0x…"              # funded address deal()/ephemeral() draw from
```

State lives under `.forksui/` (`data/`, `state.json`, `runs/`, `bin/`).
Add it to your `.gitignore` (the shipped one already does).

## Seeding warning — read this before trusting an empty result

Seeding is a correctness surface, not a performance knob. Enumeration and
balance reads on the fork are bounded by the boot-time seed manifest:

- **An unseeded address enumerates silently empty.** Measured in Gate 0:
  `getOwnedObjects` for an address holding many SUI coins on mainnet
  returned `{"objects":[],"cursor":null,"hasNextPage":false}` — no error.
  An empty enumeration on the fork means "not seeded", **not** "holds
  nothing". Never report a balance or a drain based on an unseeded read.
- **Referencing an object by ID works without seeding** — unseeded objects
  are lazy-fetched exactly (ID, version, digest, owner, contents). Prefer
  seeding object IDs over addresses: seeding a whale address can mean
  thousands of objects; seed the specific coin/object you need.
- **The stock balance APIs are broken against the fork.** `getBalance` /
  `getCoins` from `@mysten/sui` throw against `sui-fork` (measured in
  Gate 0, seeded and unseeded). Use the SDK's `expectBalance` /
  `selectGasCoins` helpers, which read balances through the surface that
  works on the fork.
- Seed everything your PoC enumerates or reads balances for, at `init`
  time, in `forksui.toml`. If a read comes back empty, suspect seeding
  first, protocol second.

## SDK

```js
import { createFork, expectAbort, expectBalance } from 'forksui';
import { Transaction } from '@mysten/sui/transactions';

// Attach to a running fork (loopback only — mainnet URLs are refused),
// or omit rpcUrl to have the SDK start and own the engine.
const fork = await createFork({
  rpcUrl: 'http://127.0.0.1:9000',
  whale: '0x…', // seeded, funded address deal()/ephemeral() draw from
});

console.log(await fork.status()); // { epoch, checkpoint, timestampMs, … }

// Impersonate any address. Signature verification is skipped; Move input
// checks, ownership, and capability semantics are not.
const attacker = await fork.ephemeral();      // fresh address, funded via deal
const whale = fork.as('0x…');                  // impersonated sender

// Privileged setup is taint-logged as setup; mark the exploit phase so the
// report can split "what I arranged" from "what anyone could do".
fork.phase('exploit');

const tx = new Transaction();
tx.moveCall({
  target: '0xPACKAGE::module::function',
  arguments: [tx.object('0xSHARED_OBJECT')],
});
const result = await attacker.execute(tx);     // digest, effects, balanceChanges

await fork.warp(3600);                          // Clock +1h (epoch unchanged)
await fork.advanceCheckpoint();

await expectAbort(attacker.execute(tx));        // assert it aborts now
await expectBalance(fork, attacker.address, '0x2::sui::SUI', 1_000_000_000n);

await fork.close();
```

Snapshot/revert (`fork.snapshot()` / `fork.revert(id)`) is available when
the SDK owns the engine (started via `createFork` without `rpcUrl`); it
restarts from a copy of the fork data directory. In attach mode it throws
rather than guessing.

### Cheatcodes vs. Foundry

| Foundry / Anvil | ForkSUI | Honest difference |
|---|---|---|
| `vm.prank(addr)` / `--sender` | `fork.as(addr)` | Explicit actor object, no ambient prank state (async-unsafe). Skips signatures only; can impersonate multisig/zkLogin/UpgradeCap holders — consent is manufactured, and the taint journal says so. |
| `vm.deal(addr, amount)` | `fork.deal(addr, amountMist)` | **Not magic minting.** SUI is transferred from a seeded whale (or `opts.from`) by impersonation. No whale seeded ⇒ clear error, never a silent fake balance. Arbitrary-coin `deal` has no uniform equivalent. |
| `vm.warp(timestamp)` | `fork.warp(seconds)` | Moves Clock `0x6` only. Epoch, validators, JWKs, deny-list, RGP, and rewards do **not** move. |
| `vm.roll(blockNumber)` | `fork.advanceCheckpoint()` | Seals a new local checkpoint. Post-fork checkpoint numbers are fork-local artifacts. |
| `vm.snapshot()` / `vm.revert()` | `fork.snapshot()` / `fork.revert(id)` | Owned-engine mode only (stop → copy data dir → restart). |
| `vm.expectRevert()` | `expectAbort(promise, code?)` | Distinguishes Move aborts from execution errors; optional abort-code match. |
| `vm.expectEmit()` | `expectEvent(result, typeIncludes)` | Matches event type substring in execution result. |
| `assertEq(balance)` | `expectBalance(fork, addr, coinType, expected)` | Reads through the balance surface that works on the fork; still seed-bounded. |
| `vm.etch` / `vm.mockCall` | — | **No faithful Sui equivalent.** ForkSUI will not fake one. |
| `anvil --fork-url --fork-block-number` | `forksui init --checkpoint N && forksui start` | Checkpoint-pinned, never "latest"; seed manifest is part of the pin. |
| `forge test` | `forksui test [dir]` | Discovers `*.fork.js` / `*.fork.mjs`; each default-exports `async (fork, t) => {}`. |

Every cheatcode — impersonate, warp, deal, advance, snapshot, revert,
execute — is written to the **taint journal** with a setup-vs-exploit phase
tag. `forksui report` splits privileged setup from permissionless exploit
and watermarks privileged exploit steps. A finding counts when the exploit
phase needs nobody's permission.

## Writing fork tests

```js
// my-poc.fork.js — run with: forksui test .
export default async (fork, t) => {
  const status = await fork.status();
  t.assert(status.checkpoint >= status.forkedAtCheckpoint, 'fork is live');

  const attacker = await fork.ephemeral();
  fork.phase('exploit');
  // … multi-transaction exploit sequence against real mainnet objects …
};
```

See [`examples/basic.fork.js`](examples/basic.fork.js) and
[`examples/impersonate-warp.fork.js`](examples/impersonate-warp.fork.js).
Run records land in `.forksui/runs/*.json`; `forksui report` turns one
into Markdown with the pinned checkpoint, exact rerun command, transaction
journal, taint split, balance table, a proves / does-not-prove section, an
angles-tried scaffold, and the fidelity footer.

## Safety rails

- **Loopback only.** The SDK and CLI refuse any non-loopback RPC endpoint
  (`MainnetRefusalError`). Pointing ForkSUI at
  `https://fullnode.mainnet.sui.io:443` is an error, and zero transactions
  are sent. This is covered by a permanent test.
- **No real keys.** Impersonation needs no keystore, and ForkSUI never
  loads one. Because the fork keeps mainnet chain identity, a transaction
  built for the fork is replay-shaped for mainnet — keep real keys away
  from fork tooling entirely.
- **Never `sui client publish` against a fork.** The Sui CLI believes the
  fork *is* mainnet and can overwrite your real `Published.toml`
  `[mainnet]` entry. In 0.1.0, attacker-package publish/upgrade is a
  template placeholder ([`templates/attacker-package/`](templates/attacker-package/)),
  not yet a first-class subsystem — see Known gaps.
- **Fork labelling.** The start banner and every report carry the fidelity
  line and non-guarantees, so fork artifacts can't quietly pass as mainnet
  facts.

## Known gaps in 0.1.0

Honest list; none of these are hidden behind the word "exact":

- **No epoch advance** in the stock engine (non-guarantee 3). Protocols
  whose bug needs an epoch boundary — reward distribution, validator
  rotation, Walrus epoch/committee changes — cannot be proven end-to-end
  on the fork today. Say so in the report; never fake it.
- **Fictional validator set** (non-guarantee 2): staking exchange rates
  and rewards on the fork are artifacts.
- **Randomness is not forkable** (non-guarantee 4).
- **Seed-bounded enumeration + broken stock balance APIs** (seeding
  warning above). There is no compat proxy in 0.1.0; the SDK helpers are
  the workaround.
- **`deal` is whale-funded transfer, not minting**, and only for SUI via a
  seeded whale/`from` address. `ephemeral()` likewise needs a configured
  whale.
- **Snapshot/revert requires an SDK-owned engine** (attach mode throws).
- **Attacker-package publish/upgrade is a placeholder template**, not a
  built subsystem yet.
- **No GraphQL clone, no JSON-RPC shim, no hosted forks, no watch mode.**
  ForkSUI is a security-research tool, not a generic dApp dev stack —
  Mysten's devstack owns that lane; ForkSUI is built on `sui-fork` and
  complements it.
- **Reproducibility horizon:** pinned checkpoints depend on upstream
  retention; an aged pin may stop being fetchable without an archive
  provider.

## Engine pin

| | |
|---|---|
| Engine | Mysten `sui-fork 1.85.3` |
| Image tag | `mysten/sui-tools:mainnet-v1.85.3` (arm64: `mainnet-v1.85.3-arm64`) |
| Manifest digest | `sha256:14b9567daae9a0551a5a3e80023fb530dc6c67fd78a43fc55d02ac5491c3fa14` |
| Layer digest (amd64) | `sha256:7733b197e9174a4d0d83624e4addd543bd38423f1a6ccf8da37dc0878a5b4e16` |
| SDK | `@mysten/sui 1.45.2` |

`forksui engine pull` verifies the layer sha256 against the pin before
extracting the binary. Engine discovery order: `$FORKSUI_ENGINE`,
`.forksui/bin/sui-fork`, `~/.forksui/bin/sui-fork`, `sui-fork` on `PATH`.

## Mainnet-equivalence stamp

Every `forksui test`/`run` prints a stamp computed from the cheatcode taint
journal, stored in the run record JSON and at the top of the report:

- 🟢 **GREEN** — exploit steps permissionless, own funded account, no
  cheatcodes in exploit phase: fork pass = mainnet pass at the pinned
  checkpoint (subject to the fidelity non-guarantees below).
- 🟡 **YELLOW** — cheatcodes in setup only (deal/warp/impersonate-setup) or
  stale pin: real path, amounts/timing may differ; re-pin and rerun.
- 🔴 **RED** — impersonation/epoch/randomness/validator reads inside the
  exploit: payout path only, not proven permissionless.

Phase tagging is the author's claim: `fork.phase('setup')` then
`fork.phase('exploit')`. Unknown exploit steps fail closed to RED.

## Move testing on the fork

`forksui publish <move-dir> --as <seeded-addr>` builds with the Move compiler
only (never `sui client publish`, never touches `Published.toml`) and
publishes onto the fork. See `examples/move-counter/` for a complete worked
example and `docs/quickstart.md`.

## License

MIT — see [LICENSE](LICENSE). ForkSUI by the SuiZero team. Built on
Mysten's `sui-fork` engine; not affiliated with Mysten Labs.
