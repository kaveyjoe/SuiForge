# SuiForge SDK reference

Every public export of the `suiforge` package (0.1.5), grounded in `src/` and
the `exports` map in `package.json`. Node ≥20 (Node 24 targeted; `.fork.ts`
tests need its type stripping). The only runtime dependency is
`@mysten/sui` 1.45.2.

> Exact state, exact execution — not exact network, time, randomness, or
> economics.

Cheatcode semantics, the taint journal, and the stamp rules are explained in
[cheatcodes.md](cheatcodes.md); this document is the signature-level
reference. CLI: [cli-reference.md](cli-reference.md). Config file:
[configuration.md](configuration.md).

## Package exports

| Import path | Module | Contents |
| --- | --- | --- |
| `suiforge` | `src/sdk/index.ts` | `createFork`, `Fork`, `Actor`, assertions, impact assertions, deal planning, `TaintJournal` |
| `suiforge/test` | `src/runner/index.ts` | Test discovery/runner and the `t` helpers |
| `suiforge/move` | `src/move/index.ts` (+ `upgrade.ts`, `ptb-helpers.ts`) | Move build/publish/upgrade, Move-call and PTB argument helpers |
| `suiforge/stamp` | `src/stamp/index.ts` | `computeStamp`, `formatStamp` |
| `suiforge/proxy` | `src/proxy/index.ts` | Seed-guarded balance compat proxy |
| `suiforge/oracle` | `src/oracle/index.ts` | Oracle staleness detection and refresh planning |
| `suiforge/engine` | `src/engine/index.ts` (+ `autoseed.ts`, `seed-guard.ts`, `health.ts`) | Engine process manager, binary discovery/pull, seed helpers |
| `suiforge/report` | `src/report/index.ts` | Run-record validation/write/read and Markdown report generation |
| `suiforge/exploit` | `src/exploit/index.ts` | Wave 11 (0.1.5): liquidation boundary finder, oracle-manipulation records, cross-object diff/invariants, reproducible scenarios, invariant framework, PTB fuzzer, ownership checks, shared-object contention modelling |
| `suiforge/evidence` | `src/evidence/index.ts` | Wave 11 (0.1.5): content-addressed Ed25519-signed evidence bundles + offline verification (`suiforge verify`) |

There are no other public entry points. The CLI internals (`src/cli/` — including `validateConfig`
and `CONFIG_SCHEMA`), and the trace formatter (`src/cli/trace.ts`) are **not**
package exports; importing them requires a path into the installed
package's `dist/` and is not a supported API.

Conventions used below: amounts are MIST (smallest unit) unless stated;
`bigint | number` amounts must be positive safe integers when given as
`number` (unsafe/fractional numbers throw rather than lose precision);
addresses are `0x` + 1–64 hex chars and are normalized to `0x` + 64
lowercase hex.

---

## `suiforge` — core SDK

```js
import { createFork, expectAbort, expectBalance } from 'suiforge';
```

### `createFork(opts?)`

```ts
function createFork(opts?: CreateForkOptions): Promise<Fork>

interface CreateForkOptions {
  network?: 'mainnet' | 'testnet' | 'devnet';  // default 'mainnet'; validated, anything else throws
  checkpoint?: number;       // pin; omitted = engine forks latest at boot
  port?: number;             // default 9000 (owned mode)
  dataDir?: string;          // default '.suiforge/data' (owned mode)
  seedAddresses?: string[];  // owned mode boot seeds
  seedObjects?: string[];    // owned mode boot seeds
  expectedSeedObjects?: Record<string, { version?: string|number|bigint; digest?: string }>;
                             // owned mode: pin refs verified at boot
  binaryPath?: string;       // explicit sui-fork binary
  rpcUrl?: string;           // attach mode; must be loopback
  whale?: string;            // seeded, funded address deal()/ephemeral() draw from
  treasuryCapId?: string;    // seeded TreasuryCap for dealCoin mint fallback
  binarySource?: string;     // provenance label for binaryPath (trust gate)
  binarySha256?: string;     // expected engine digest; mismatch refuses
  start?: boolean;           // owned mode only; false = construct, don't start
  client?: any;              // CUSTOM RPC client: disclosed, stamp capped YELLOW (below)
}
```

Two modes:

- **Attach mode** (`rpcUrl` given): `assertLoopbackRpc` runs first — a
  mainnet or any non-loopback endpoint throws `MainnetRefusalError` before a
  client exists. The fork is assumed already running (e.g. via
  `suiforge start`). Seeds are a boot-time property of the running fork and
  **cannot be applied on attach**: passing non-empty
  `seedAddresses`/`seedObjects` with `rpcUrl` throws (restart the fork with
  those seeds, or omit them to attach with the running fork's actual
  manifest — the CLI verifies that manifest against `suiforge.toml` and
  refuses a mismatch). `checkpoint`/`port`/`dataDir` do not reconfigure the
  running fork (passing `expectedSeedObjects` with `rpcUrl` also
  throws); `whale`,
  `network`, and `binaryPath` are kept. `close()` is a no-op and
  `snapshot()`/`revert()` throw. `warp`/`advanceCheckpoint`/`status` shell
  out to the `sui-fork` binary, so attach mode still needs the binary
  discoverable (`binaryPath`, `$SUIFORGE_ENGINE`, `.suiforge/bin/`, `PATH`)
  for those three methods.
- **Owned mode** (no `rpcUrl`): constructs an `Engine` (loopback
  `http://127.0.0.1:<port>`) and starts it unless `start: false`. The engine
  process is detached and persists its data in `dataDir`; `close()` stops it.
  Starting requires the engine binary (see `suiforge/engine` discovery);
  missing binary, invalid port/checkpoint/seeds, a different fork already
  pinned on the port, or a seed-manifest mismatch in an existing `dataDir`
  all throw `Error` with the cause in the message. After boot, every
  seeded object is verified against actual fork state (presence +
  well-formed version/digest, plus `expectedSeedObjects` refs when
  given); a missing/malformed/wrong-ref seed stops the engine and
  throws `SeedIntegrityError` listing all problems — partial protocol
  state never reads as a successful boot. `fork.verifySeedObjects(ids,
  expected?)` runs the same check on demand (pure read).

`whale` is normalized (invalid address throws) but not checked against the
seed lists here — if it is not seeded at boot, `deal()` fails later with the
coin-object balance it could enumerate (see `Fork.deal`). There is no
default whale on any network; on testnet/devnet fund one from the faucet
(`faucet.testnet.sui.io` / `faucet.devnet.sui.io`), seed it, and pass it as
`whale` (devnet whales evaporate at reset).

`network` selects which chain's state is forked. Only `mainnet` carries
the mainnet-equivalence stamp: testnet/devnet runs stamp at most YELLOW
with the network named, reports link that network's explorer, and
`verifyObjectAtCheckpoint` queries that network's GraphQL. In attach mode
`network` declares the running fork's network (the CLI verifies it against
`.suiforge/state.json`; bare SDK attach records the declared network in the
journal). Bootability is bounded by the pinned engine's protocol ceiling —
see [limitations §18/§23](limitations.md#23-multi-network-bounds-testnetdevnet).
Network helpers are exported: `NETWORKS`, `assertNetwork`,
`graphqlUrlForNetwork`, `explorerUrlForNetwork`, `explorerCheckpointUrl`,
`explorerObjectUrl`, `networkCaveat`, `defaultGasPriceForNetwork`.

### `class Fork`

```ts
class Fork {
  constructor(opts: ForkOptions)
  readonly rpcUrl: string
  set client(next: any)       // WRITE-ONLY custom-client install; read is undefined
  rawClient(reason?: string): any  // disclosed raw access: journalled, YELLOW cap
  readonly rawClientUsed: boolean       // latched: rawClient() used this run
  readonly customClientUsed: boolean    // latched: any custom/raw client this run
  readonly customClientActive: boolean  // currently installed client is custom
  engine: Engine | null       // null in attach mode
  readonly taint: readonly TaintEntry[]     // frozen snapshot copy per read
  readonly journal: readonly JournalEntry[] // frozen snapshot copy per read
  readonly whale?: string
  readonly network: string    // default 'mainnet'
  readonly currentPhase: Phase // getter-only, starts 'setup'; set via phase()
  readonly network: 'mainnet' | 'testnet' | 'devnet'  // default 'mainnet'
  currentPhase: Phase         // starts 'setup'
}

interface ForkOptions {
  rpcUrl: string              // required; loopback asserted in constructor
  client?: any                // CUSTOM client (tests/advanced): disclosed, YELLOW cap
  engine?: Engine | null
  whale?: string
  network?: 'mainnet' | 'testnet' | 'devnet'
  binaryPath?: string
}
```

Constructing `Fork` directly is supported (that is how `createFork` builds
one); the constructor asserts loopback before creating any client.
`taint` and `journal` are **frozen snapshot copies**: storage is private,
each read returns a fresh frozen array of frozen entries (nested journal
fields deep-frozen), and a retained view does not grow. Mutating a view,
assigning `fork.currentPhase`, or replacing/deleting these properties
throws in strict mode — history grows only via `logTaint`/`logJournal`
and the phase moves only via `fork.phase(p)`. Reads (`length`, iteration,
`find`/`filter`/`map`, `JSON.stringify`, passing to `computeStamp`) work
as before (see [cheatcodes.md](cheatcodes.md)).
`taint` and `journal` are the run record/stamp inputs — treat them as
read-only (see [cheatcodes.md](cheatcodes.md)).

**Custom RPC clients are disclosed, never silent.** Passing `client` to
`createFork`/`new Fork`, or assigning `fork.client = …` mid-run (even a
`SuiGrpcClient` you built yourself — its endpoint was not verified),
installs a custom client: it is journal-logged as kind `custom-client`,
latched on `fork.customClientUsed`, written to the run record as
`customClientUsed`, printed prominently in the report, and **caps the
stamp at YELLOW** because its digests/balances are client-asserted, not
engine-verified. Executes through it carry `customClient: true` in the
journal. Omit `client` (stock loopback client) for a GREEN-eligible
run.

**The RPC client is private (SFR-01).** There is no `fork.client`
read — it is `undefined`; assignment is the write-only custom-client
install above. Handing out the live stock client let PoCs
execute/read outside `Actor.execute`, invisible to journal/taint/
stamp beside a clean GREEN. Use the instrumented reads —
`fork.balance` / `fork.balances` / `fork.getObject` /
`fork.getObjects` / `fork.ownedObjects` / `fork.coins` /
`fork.gasCoins` / `fork.listDynamicFields` / `fork.getDynamicField` /
`fork.balanceProxy` / `fork.status` — and `Actor.execute` for
execution. Helpers `selectCoinObjects` / `selectGasCoins` /
`fetchObjects` / `fetchBalance` / `fetchAllBalances` /
`listDynamicFields` take the `Fork` itself. The one raw escape hatch,
`fork.rawClient(reason?)`, returns the live client for reads SuiForge
does not instrument, but every call is journal-logged as kind
`raw-client` (`customClient: true`), latched on `fork.rawClientUsed`
(and `customClientUsed`), and **caps the stamp at YELLOW**.
See [security.md](security.md#trust-boundary-custom-rpc-clients-and-in-process-pocs).

#### `fork.phase(p)`

```ts
phase(p: 'setup' | 'exploit'): void
```

Sets the phase subsequent entries are recorded under. Every actual
transition is journalled immutably (`kind: 'phase'`, `phaseFrom`/
`phaseTo`); a redundant call journals nothing. Throws `Error` for any
other value. Starts at `'setup'`; there is no automatic switching —
tagging is the author's claim. Synchronous and unlocked: it relabels
only future submissions (see operation lock below). Entries are
stamped with `phaseSeq`; `logTaint`/`logJournal` throw on a phase
that does not match the current phase, and only `fork.phase()` may
journal a transition.

#### Operation lock (concurrency semantics)

`Actor.execute()`, `fork.deal()`, `fork.dealCoin()`, `fork.ephemeral()`,
`fork.warp()`, `fork.advanceCheckpoint()`, `fork.snapshot()`,
`fork.revert()`, and `publishPackage()` / `upgradePackage()`
(`suiforge/move`, when passed this fork) serialize on a per-Fork FIFO
mutex: concurrent submissions execute one at a time in submission
order, each observing the previous operation's completed state, and
journal/taint `seq` order matches submission order. Phase binds at
**submission**, before enqueueing — a phase flip while an operation
is queued neither downgrades a queued exploit operation nor upgrades
a queued setup one. Internal compositions (ephemeral/dealCoin →
deal/execute, publish/upgrade → execute) reenter inline under the
outer hold and inherit its bound phase; that reentrancy requires an
SDK-internal token user code cannot forge, so submitting an operation
from inside a running operation's callback (e.g. a tx build plugin)
rejects with a nested-operation error rather than deadlocking or
interleaving. The lock releases on throw/abort/RPC error. There is no
cancellation: queued operations run even if unawaited, and validation
occurs at the front of the queue. Reads, `as()`, `phase()`, and
`close()` are not serialized. The mutex is per `Fork` instance in one
process — a second attached `Fork`, direct RPC, or CLI cheatcodes
bypass it. `publishPackage(null, actor, ...)` /
`upgradePackage(null, actor, ...)` have no fork lock to take; an SDK
actor's inner `execute()` still serializes on its own Fork.

#### `fork.as(address)`

```ts
as(address: string): Actor   // impersonated === true
```

Impersonate an existing address: transactions execute with empty signatures,
so signature verification is skipped while Move input checks, ownership, and
capability semantics are not. Taint-logged as `impersonate` under the current
phase, deduplicated per (phase, address) — calling `as()` again for the same
address in the same phase does not add another entry; calling it again after
switching phase does. Invalid address throws `Error`. The address does not
need to exist or be seeded to create the actor; executing as an address with
no enumerable SUI coin objects fails at gas selection (seed it, or fund it
with `deal()`).

#### `fork.ephemeral(amountMist?)`

```ts
ephemeral(amountMist?: bigint | number): Promise<Actor>  // impersonated === false
```

Fresh random address funded via `deal()` from the configured whale. Default
funding is `EPHEMERAL_DEFAULT_MIST` (10,000,000 MIST = 0.01 SUI —
deliberately small, because `deal()` spends the whale's coin objects, not
its address balance). Throws `Error` when no whale is configured: there is
no magic minting. The funding `deal` is taint-logged under the current phase;
the ephemeral actor's own `execute()` is **not** taint-logged as `execute`
(it spends only funds dealt to a fresh address — the permissionless sequence
a report must show).

#### `fork.signedEphemeral(amountMist?)` / `fork.signedActor(keypair)`

```ts
signedEphemeral(amountMist?: bigint | number): Promise<Actor> // signed === true
signedActor(keypair: Ed25519Keypair): Actor                    // signed === true
```

Real Ed25519 keypair actors. `execute()` signs the exact tx bytes
(verified locally before submission) and submits the signature to the
fork RPC — **real-signed-tx** tier, the highest sender-consent
evidence; empty-signature impersonation is never used, and
other-sender/sponsored bytes are refused rather than downgraded.
`signedEphemeral` generates a fresh keypair and funds it via `deal()`
from the whale (setup taint, like `ephemeral()`; the generated secret
is held only inside the actor and never journalled).
`signedActor(keypair)` registers a keypair the author holds (fresh or
already-funded; no funding, no taint). Replay fence: Sui txs carry no
chain-id, so a signed fork tx is replayable on the forked network —
never sign fork bytes with a key holding real funds unless the tx is
exactly one you would submit there.

Execution tiers (journalled on every execute, enforced in the stamp,
tabulated in reports): `asserted-sender-impersonation` (`fork.as()`,
empty signatures, consent manufactured — never permissionless, never
GREEN-eligible), `fresh-attacker-controlled` (ephemeral, owned-object
inputs), `permissionless-entry` (ephemeral, shared/system inputs
only), `real-signed-tx` (signed actors). GREEN is eligible only for
the last three.

#### `fork.deal(address, amountMist, opts?)`

```ts
deal(address: string, amountMist: bigint | number,
     opts?: { from?: string }): Promise<string>  // tx digest
```

Transfer SUI to `address` by impersonating `opts.from` (default: the
configured whale) and split+transferring from its gas coin. Taint-logged as
`deal` under the current phase. Returns the transaction digest.

Limits, all enforced with thrown `Error`s: no source (`from`/whale) throws;
source === recipient throws; non-positive or unsafe amount throws; and only
the source's SUI **coin objects** can be spent — SUI held as address balance
(which balance reads include) cannot be split, so the pre-check requires
coin-object total **strictly greater** than the amount (gas headroom) and
names both numbers when it fails. `deal` is SUI-only; for arbitrary coins
use `fork.dealCoin` below.

#### `fork.dealCoin(address, coinType, amount, opts?)`

```ts
dealCoin(address: string, coinType: string, amount: bigint | number,
         opts?: { from?: string; whale?: string; treasuryCapId?: string;
                  treasuryCapOwner?: string;
                  strategy?: 'auto' | 'whale-transfer' | 'treasurycap-mint';
                  gasBudget?: bigint | number })
  : Promise<{ digest: string; strategy: 'whale-transfer' | 'treasurycap-mint';
              coinType: string; amount: bigint; recipient: string }>
```

Fund an arbitrary coin: whale-transfer of real `Coin<T>` objects first
(single-coin split preferred, merge only when needed, exact normalized
type match), TreasuryCap mint as fallback (cap type + address-owner
verified, supply-overflow pre-checked, new supply diverges from mainnet),
explicit `DealError` when neither works — never a faked balance. SUI
delegates to `deal()`; SUI can never mint. `treasuryCapId` may also be
configured on `createFork`/`Fork`. Exactly one `deal` taint entry under
the **current** phase (setup ⇒ YELLOW, exploit ⇒ RED); failed attempts
add no taint and throw `DealError` code `execution-failed` with the plan
attached. Address-balance funds are not spendable coin objects.

#### `fork.listDynamicFields(parentId, opts?)` / `fork.getDynamicField(parentId, name)` / `fork.dynamicFieldClosure(rootIds, opts?)`

```ts
listDynamicFields(parentId: string, opts?: { limit?: number; cursor?: string | null })
  : Promise<{ fields: DynamicFieldEntry[]; cursor: string | null;
              hasNextPage: boolean; warnings: string[] }>
getDynamicField(parentId: string, name: { type: string; bcs: Uint8Array })
  : Promise<GetDynamicFieldResult>  // + childId for dynamic-object fields
dynamicFieldClosure(rootIds: string[], opts?: { maxDepth?: number; maxObjects?: number })
  : Promise<{ seedObjects: string[]; fields: DynamicFieldEntry[];
              truncated: boolean; warnings: string[] }>
```

Dynamic-field reads. Listing prefers raw `stateService.listDynamicFields`
with readMask (kind/childId/valueType preserved); the core-client fallback
drops its garbage synthesized plain-field `type`. Closure BFS-collects
field + child ids into a `seedObjects` set for a re-boot; caps set
`truncated: true` explicitly. **Local-writes-only enumeration (proven live):**
mainnet children of a seeded parent enumerate empty even when seeded
themselves — empty does not mean none. Results carry that warning;
`getDynamicField` by name is the reliable mainnet path, and its value
BCS is exact (ledger contents, not core's garbage-offset slice). Pure reads:
no taint, no stamp effect. Standalone `listDynamicFields` /
`getDynamicField` / `dynamicFieldClosure` are also exported.

#### `fork.warp(seconds)`

```ts
warp(seconds: number): Promise<void>
```

Advance the fork Clock by `seconds` (positive, fractions allowed, rounded to
whole ms, min 1 ms; otherwise throws). Clock only — epoch, validators,
rewards, reference gas price do not move. Taint-logged as `warp`; journal
entry carries digest and resulting timestamp/checkpoint when the engine
reports them. In attach mode it shells out to the `sui-fork` binary and
throws if none is discoverable.

#### `fork.advanceCheckpoint()`

```ts
advanceCheckpoint(): Promise<void>
```

Seal a new local checkpoint without advancing the Clock. Taint-logged as
`advance`. Attach mode needs the binary, as with `warp`.

#### `fork.status()`

```ts
status(): Promise<ForkStatus>

interface ForkStatus {
  epoch: number
  checkpoint: number            // current local checkpoint
  timestampMs: number           // fork Clock time
  forkedAtCheckpoint: number    // mainnet pin
  rpcUrl: string
  pid?: number                  // when known from state/child
}
```

Throws if the engine/binary cannot answer or the status shape is unexpected.

#### `fork.balance(address, coinType?)`

```ts
balance(address: string, coinType?: string): Promise<bigint>
```

Balance of one coin type (default SUI) via `fetchBalance` (below).
Seed-bounded: an unseeded address reads empty, not zero-rich. For a
seed-guarded read that throws instead of returning a false zero, use
`fork.balanceProxy(seedAddresses)` (or `suiforge/proxy` over your own
client).

#### Instrumented reads: `fork.balances` / `getObject(s)` / `ownedObjects` / `coins` / `gasCoins` / `balanceProxy`

```ts
balances(address: string): Promise<{ coinType: string; balance: bigint }[]>
getObjects(objectIds: string[]): Promise<FetchObjectsResult>  // {objects: Map, missing}
getObject(objectId: string): Promise<FetchedObject>  // throws when missing; .raw = client shape
ownedObjects(address: string, opts?: { type?: string; limit?: number; cursor?: string | null }): Promise<any>
coins(address: string, coinType: string, opts?: { limit?: number }): Promise<GasCoin[]>
gasCoins(address: string, opts?: { limit?: number }): Promise<GasCoin[]>
balanceProxy(opts?: BalanceProxyOptions | Iterable<string>): BalanceProxy
```

Pure reads (no journal/taint/stamp effect), seed-bounded like every
fork read. These replace the removed `fork.client.core.*` reads;
`fetchAllBalances(fork, address)` is the standalone form of
`fork.balances`.

#### `fork.snapshot()` / `fork.revert(id)`

```ts
snapshot(): Promise<string>   // snapshot id
revert(id: string): Promise<void>
```

**Owned-engine mode only** — in attach mode both throw `Error` (SuiForge does
not own the process or its data). `snapshot()` stops the engine, copies
`dataDir` to `<dataDir>.snapshots/<id>`, restarts, and returns the id
(`snap-<ms>-<hex>`). `revert(id)` stops the engine, replaces `dataDir` with
the snapshot copy, and restarts; the snapshot is kept, so reverting to the
same id again works. Invalid id (path separators/`..`) or unknown id throws.
If the copy fails during `snapshot()`, an engine restart is attempted and the
error says so; if the replace fails during `revert()`, the snapshot is
preserved and the engine is left stopped — the error names the snapshot
path. Both are taint-logged (`snapshot`/`revert`, stamp-neutral housekeeping)
and journal-logged; the journal/taint themselves are never reverted.
Both throw on a closed fork (they restart the engine, which would
resurrect a fork `close()` shut down), and a snapshot whose engine
restart fails names the snapshot id that landed in its error. Note the restart resumes without seed arguments (the
data dir's seed manifest carries the scope), which rewrites `state.json`'s
seed lists empty.

#### `fork.close()`

```ts
close(): Promise<void>
```

Owned mode stops the engine; attach mode is a no-op (SuiForge never kills a
fork it did not start). Idempotent.

#### `fork.logJournal(kind, detail, digest?, gasUsed?)` / `fork.logTaint(kind, detail)`

```ts
logJournal(kind: string, detail: string, digest?: string, gasUsed?: string): void
logTaint(kind: TaintEntry['kind'], detail: string): void
```

Append to `journal` / `taint` (taint stamped with `currentPhase`). These are
the **only** append paths into the private provenance storage, and the same
hooks the SDK itself uses; `suiforge/move` journals through them when
present. Recording a privileged step you performed outside the SDK (e.g. a
manual oracle refresh) via `logTaint` is the honest way to keep the stamp
truthful — see [cheatcodes.md](cheatcodes.md#recording-steps-suiforge-cannot-see).
`logTaint` validates `kind`/`phase`/`strategy` at runtime and throws on
unrecognised values; the stamp also fails closed on unrecognised kinds.

### `class Actor`

```ts
class Actor {
  constructor(fork: Fork, address: string, impersonated: boolean)
  readonly address: string       // normalized
  readonly impersonated: boolean // false only for fork.ephemeral() actors;
                                 // the constructor flag is not trusted —
                                 // direct construction is always impersonated
}
```

#### `actor.execute(tx, opts?)`

```ts
execute(tx: Transaction | Uint8Array, opts?: ExecuteOptions): Promise<any>

interface ExecuteOptions {
  gasBudget?: bigint | number
  gasPrice?: bigint | number
  minGasCoinTotal?: bigint | number  // min total of selected gas coin objects
  _gasCoins?: GasCoin[]              // internal: pre-selected gas coins
  _taintExecute?: boolean            // internal: suppress execute taint
                                     // (honored only for SDK-internal
                                     // deal paths; user code cannot use
                                     // it to silence impersonation taint)
}
```

Execute a `@mysten/sui` `Transaction` as this actor with empty signatures.
Sets the sender; auto gas: price = the fork network's reference gas price
(mainnet `DEFAULT_GAS_PRICE` 100; testnet/devnet 1000 — `gasPrice`
overrides), budget
`DEFAULT_GAS_BUDGET` (50,000,000 MIST) capped at the actor's total SUI (coin
objects + address balance) when smaller, and the fewest/largest SUI coin
objects needed as gas payment (address balance tops up gas payment but
cannot be split, so `minGasCoinTotal` exists for transactions that
`splitCoins(tx.gas, …)`; `transferSui()`/`deal()` set it). Gas price/budget/
payment explicitly preset on the transaction are respected. Pre-built
`Uint8Array` transaction bytes are executed as-is (no sender/gas fixing).
Anything else throws `Error`.

Resolves with the executed transaction result (`digest`, `effects`,
`events`, `balanceChanges`, `checkpoint`, … as returned by the fork).
Throws `TransactionAbortError` (full result attached) when Move aborts;
RPC/validation errors propagate unchanged. An actor with no enumerable SUI
coin objects throws a seed/funding error before sending. Every execution is
journal-logged (sender, impersonated flag, status, digest, net gas when
reported); execution by an **impersonated** actor is additionally
taint-logged as `execute` under the current phase (unless the internal
`_taintExecute: false` is passed, which `deal()` uses because it logs its
own `deal` entry). Ephemeral actors' executions are journal-only.

Object arguments: bare `tx.object(id)` inputs auto-resolve against fork
state at build time (shared/consensus → shared ref, mutability derived
from MoveCall parameter types — `&T` immutable, `&mut`/by-value mutable;
object-owned → Receiving ref; owned/immutable → owned ref). Preset
mutability/version/digest/initialSharedVersion are honored and validated
against fork state. Already-resolved PTBs trigger no RPC. Opt out per
execute with `{ resolveObjects: false }`, or set shared mutability with
`{ mutableObjects: false }`. Building bytes yourself: register
`resolveUnresolvedObjects(fork, tx)` first. Raw `tx.pure(value)` without a
type (UnresolvedPure) still fails at build. `resolveObjectArg` /
`clockArg` from `suiforge/move` remain for explicit refs.

#### `actor.transferSui(to, amountMist)`

```ts
transferSui(to: string, amountMist: bigint | number): Promise<any>
```

Split `amountMist` from the gas coin and transfer it to `to`; resolves with
the execute result. Same coin-object limit as `deal` (split cannot spend
address balance); invalid recipient/amount throws.

### Assertions and helpers

#### `expectAbort(p, code?)`

```ts
function expectAbort(p: Promise<any>, code?: number | string): Promise<any>
```

Assert that a promise (typically `actor.execute(tx)`) aborts on the fork.
Works whether `execute()` throws `TransactionAbortError` or resolves with a
failure status. `code` is a Move abort code (number, or numeric string) or a
substring of the abort description/kind. Returns the caught error or aborted
result for inspection. Throws `Error` if the transaction succeeds, or aborts
with a different code than asserted. Note it takes the promise, not a thunk
(the `t.expectAbort` runner helper accepts both).

#### `expectEvent(result, typeIncludes)`

```ts
function expectEvent(result: any, typeIncludes: string): any  // matched event
```

Assert an executed-tx result contains an event whose type includes
`typeIncludes`; returns the matched event. If the result carries no events at
all it throws saying so (with the effects `eventsDigest` when present —
events fired but were not returned) rather than claiming no event fired; if
events are present but none match, the error lists the types seen.

#### `expectBalance(fork, address, coinType, expected)`

```ts
function expectBalance(fork: Fork, address: string, coinType: string,
                       expected: bigint): Promise<void>
```

Assert an exact balance (smallest unit) for a coin type, via `fetchBalance`.
`expected` must be a non-negative bigint (the type says `bigint`; a
non-negative safe-integer number is also accepted at runtime). Mismatch
throws `Error` naming expected vs actual and the seed-bounded caveat.

#### `fetchBalance(fork, address, coinType?)`

```ts
function fetchBalance(fork: Fork, address: string,
                      coinType?: string): Promise<bigint>
```

Balance of one coin type (default `SUI_COIN_TYPE`) via the client's
`listBalances`/`getAllBalances` surface (stock `getBalance` is broken
against the fork), paging up to 20 pages of 50. A missing entry means
0 — but reads are seed-bounded, so an unseeded address reads empty.
Incomplete pagination **throws** (missing/invalid/repeated cursor,
malformed page/entry, page-limit exhaustion) — it
never returns a partial result. Throws if the client exposes neither `listBalances`
nor `getAllBalances`.

**Duplicate entries throw, everywhere.** A balance enumeration carries
at most one entry per coin type — each entry is already that type's
total (coin objects + address balance), not a part to be summed. A
second entry for the same normalized coin type anywhere in the
enumeration (same page or a later page; short/padded/spacing variants
count as the same type; the queried type or any other) is malformed
upstream data and throws `duplicate balance entry … refusing to
double-count`. The identical rule and core message apply in SDK
`fetchBalance`/`expectBalance`, runner `t.expectBalance` (both the
SDK-delegated and fallback paths), and `BalanceProxy`
`getBalance`/`listBalances`/`getAllBalances`. Summing is reserved for
distinct `Coin<T>` *objects* (e.g. `selectCoinObjects` totals, the
proxy's `getOwnedObjects` fallback), where each object is a part of a
total — never for balance-enumeration entries.

#### `selectGasCoins(forkOrClient, address, opts?)`

```ts
function selectGasCoins(forkOrClient: any, address: string,  // pass the Fork (or a bare client)
                        opts?: { limit?: number }): Promise<GasCoin[]>

interface GasCoin { objectId: string; version: string; digest: string; balance: bigint }
```

Enumerate an address's SUI coin objects via `getOwnedObjects` (stock
`getCoins` is broken against the fork), decoding each balance from the coin's
BCS content, sorted largest-first (ties by object id). Pages up to 20×50
objects. Seed-bounded: an unseeded address enumerates silently empty.
Incomplete/malformed pagination, foreign-owned or conflicting-duplicate
coins, and undecodable balances **throw** — never a partial list. Throws
if the `getOwnedObjects` read is unavailable. `fork.gasCoins(address)` /
`fork.coins(address, coinType)` are the method forms.

#### `selectCoinObjects(forkOrClient, address, coinType, opts?)`

Same enumeration as `selectGasCoins` for an arbitrary `Coin<T>` type,
with the same fail-closed pagination/ownership semantics.

#### `verifyObjectAtCheckpoint(fork, objectId, checkpoint, opts?)`

Compare an object's version/digest on the fork against the **fork
network's** Sui GraphQL (`graphql.<network>.sui.io`)
`object(atCheckpoint: checkpoint)` — a testnet fork is verified against
testnet, never mainnet, and an explicit `{ network }` that disagrees with
`fork.network` throws. `{ graphqlUrl }` overrides the endpoint (e.g. an
archive provider for the same network). The checkpoint must equal the
fork's actual starting checkpoint (`fork.status().forkedAtCheckpoint`) — a
mismatch, or an unestablishable pin, throws, so a comparison against the
wrong checkpoint cannot be mistaken for initial-state verification.
Pass `{ allowArbitraryCheckpoint: true }` for an explicit
arbitrary-checkpoint comparison. Returns `{ objectId, checkpoint,
forkedAtCheckpoint, network, graphqlUrl, forkVersion, forkDigest,
upstreamVersion, upstreamDigest, matches }` (`mainnetVersion`/
`mainnetDigest` remain as deprecated aliases of the upstream values — on
a testnet/devnet fork they hold that network's values, not mainnet's).

#### `extractAbort(result)`

```ts
function extractAbort(result: any): AbortInfo | null
interface AbortInfo { abortCode?: bigint; description?: string; kind?: string }
```

Extract abort/failure info from an executed-tx result, or `null` on success
(or when no status is present). Abort code is taken from structured fields
first, then parsed from the description text.

#### `class TransactionAbortError extends Error`

```ts
class TransactionAbortError extends Error {
  readonly result: any        // full executed-tx result
  readonly digest?: string
  readonly abortCode?: bigint
  readonly description?: string
}
```

Thrown by `Actor.execute()` when Move aborts. `name` is
`'TransactionAbortError'`.

#### `normalizeAddress(address)` / `normalizeCoinType(coinType)`

```ts
function normalizeAddress(address: string): string
function normalizeCoinType(coinType: string): string
```

`normalizeAddress` returns `0x` + 64 lowercase hex; throws `Error` on
anything that is not `0x` + 1–64 hex. `normalizeCoinType` zero-pads and
lowercases every package address in a type tag (including nested type
arguments) for comparison; module/type names keep their case (case-sensitive
in Move). Never compare coin types with raw `===`: `0x2::sui::SUI` and the
padded form are the same type.

### Constants and types

```ts
const SUI_COIN_TYPE: string        // '0x000…002::sui::SUI' (padded)
const DEFAULT_GAS_PRICE: number    // 100
const DEFAULT_GAS_BUDGET: bigint   // 50_000_000n MIST
const EPHEMERAL_DEFAULT_MIST: bigint // 10_000_000n MIST (0.01 SUI)

type Phase = 'setup' | 'exploit'
interface TaintEntry {
  kind: 'impersonate' | 'warp' | 'deal' | 'advance'
      | 'snapshot' | 'revert' | 'execute'
  phase: Phase
  detail: string
  at: string                       // ISO-8601
}
interface JournalEntry {
  kind: string
  digest?: string
  detail: string
  at: string
  gasUsed?: string                 // net gas, decimal string, when reported
}
```

`MainnetRefusalError`, `EngineTrustError`, `ForkStatus`, `BinarySource`,
and `ResolvedBinary` are re-exported from `suiforge/engine` (see below).
`FAUCET_URLS` maps testnet/devnet to their faucet URLs (mainnet has
none — there is no default whale on any network).

### Impact assertions

Drain / freeze / brick claims, measured exactly in bigint. All failures
throw `ImpactAssertionError` (or `TypeError` for malformed inputs). All
helpers below are re-exported from `suiforge`, including the
balance-delta/gain/loss assertions (`expectBalanceDelta`,
`expectBalanceDeltaBy`, `expectBalanceGain`, `expectBalanceGainBy`,
`expectBalanceLoss`, `expectBalanceLossBy`), `expectWorks`,
`toSignedDelta`, and `drainedPct`.

```ts
type BalanceLike = bigint | number | string
type ImpactKind = 'drain' | 'frozen' | 'bricked' | 'delta' | 'works'
interface ImpactOptions { label?: string }  // included in messages

class ImpactAssertionError extends Error {
  readonly kind: ImpactKind
  readonly details: Record<string, unknown>
}
```

- `toBalance(value, what = 'balance'): bigint` — coerce a `BalanceLike` to a
  non-negative bigint. Strings must be non-negative decimal integers;
  numbers must be non-negative safe integers; negatives, floats, hex, and
  junk throw `TypeError`.
- `balanceDelta(before, after): bigint` — exact signed `after - before`.
  Both inputs must be valid balances (≥0); the delta may be negative.
- `expectDrain(before, after, minPct, opts?): DrainResult` — assert at least
  `minPct` percent (0–100, fractional allowed, boundary inclusive and exact
  at any magnitude) of `before` is gone in `after`. A zero `before` can
  never prove a drain for `minPct > 0` and fails rather than passing
  vacuously (it passes only for `minPct === 0` with `after === 0`). Returns
  `{before, after, drained, drainedPct, minPct}` (`drainedPct` to 6 decimal
  places). Invalid `minPct` throws `TypeError`.
- `expectBricked(fn, opts?): Promise<any>` — assert `fn` fails: it
  throws/rejects, or resolves with an aborted transaction result. Returns the
  error/aborted result. `opts.match` pins the expected failure (Move abort
  code number, or substring/RegExp matched against the message/abort
  description); strongly recommended — without it any throw, including an
  infra error, counts as "bricked". This is the weak form (proves it fails
  now, not that it ever worked); prefer `expectFrozen` for a freezing claim.
  Non-function `fn` throws `TypeError`.
- `expectFrozen(controlFn, exploitFn, opts?): Promise<FrozenResult>` — prove
  a freeze with a control/exploit pair. The control runs first and **must**
  succeed; if it fails the claim is unproven and the exploit is not run.
  Pair form (no probe): `exploitFn` must itself fail (its closure performs
  the exploit, then retries the legitimate operation). Probe form
  (`opts.probeFn`, alias `opts.probe`): `exploitFn` must succeed, then
  `probeFn` (the legitimate operation) must fail. `opts.match` pins the
  expected failure as in `expectBricked`. Returns
  `{control, exploit, probe?}`. Steps run sequentially against shared state —
  use snapshot/revert or distinct accounts if the control mutates state the
  exploit depends on. `FrozenOptions extends BrickedOptions` with
  `probeFn?`/`probe?`; `BrickedOptions extends ImpactOptions` with `match?`.
- `measureDelta(readBalance, fn): Promise<MeasureDeltaResult<T>>` — read a
  balance, run `fn`, read again, return `{before, after, delta, result}`.
  If `fn` throws, the error propagates and no delta is reported.
- `expectDrainBy(readBalance, fn, minPct, opts?): Promise<DrainResult & {result}>`
  — async `expectDrain`: read victim balance, run the exploit, read again,
  assert the drain, return the measurement plus `fn`'s return value.

### Deal planning (pure planner behind `fork.dealCoin`)

The planning layer behind funding an address with an arbitrary coin. Foundry's
`vm.deal` conjures a balance; Sui has no equivalent — funding means moving
real coins or minting through a real `TreasuryCap<T>`. These functions are
pure (no client, no RPC, no I/O, input not mutated). `fork.dealCoin()`
executes this plan; the functions are also exported for callers building
their own funding executor.
Planning availability means "worth attempting", not "guaranteed" — each
strategy's `requires` list names the executor-side checks.

```ts
type DealStrategyKind = 'whale-transfer' | 'treasurycap-mint' | 'explicit-failure'
const DEAL_STRATEGY_ORDER: readonly DealStrategyKind[]
  // ['whale-transfer', 'treasurycap-mint', 'explicit-failure']

interface DealPlanInput {
  coinType: string
  amount: bigint | number        // smallest unit, positive, ≤ u64 max
  whale?: string | null
  treasuryCapId?: string | null
  recipient?: string | null
  whaleBalance?: bigint | number | null  // spendable coin-object balance, if known
  treasuryCapOwner?: string | null
}
interface DealStrategy {
  kind: DealStrategyKind
  available: boolean
  reason: string
  coinType: string               // normalized
  amount: bigint
  recipient?: string
  whale?: string
  treasuryCapId?: string
  treasuryCapOwner?: string
  requires: string[]             // executor-side preconditions
  errorCode?: DealErrorCode      // explicit-failure only
  message?: string               // explicit-failure only
  remediation?: string           // explicit-failure only
}
type DealErrorCode = 'invalid-coin-type' | 'invalid-amount' | 'invalid-address'
                   | 'invalid-strategy' | 'invalid-taint' | 'no-viable-strategy'
                   | 'execution-failed'  // viable strategies all failed executing
class DealError extends Error {
  readonly code: DealErrorCode
  readonly strategies?: DealStrategy[]  // full plan, for no-viable-strategy
}
```

- `planDeal(input): DealStrategy[]` — always returns all three strategies in
  canonical order, each with `available` and `reason`. Whale-transfer needs a
  whale (and, if `whaleBalance` is given, enough spendable balance);
  treasurycap-mint needs a cap id and is impossible for SUI (no TreasuryCap);
  explicit-failure is `available` exactly when no earlier strategy is.
  Malformed input (coin type, amount, addresses) throws `DealError` with the
  matching `code`.
- `firstViableStrategy(strategies): DealStrategy | null` — first available
  non-failure strategy, or `null`.
- `noViableStrategyError(strategies): DealError` — build the
  `no-viable-strategy` error carrying the full plan. Throws `DealError`
  itself if the plan does have a viable strategy (executor bug).
- `isSuiDealCoinType(coinType): boolean` — true iff the (normalized) type is
  SUI; throws `DealError` (`invalid-coin-type`) on a malformed type.
- `recordStrategy(taint, strategy, opts?): DealTaintEntry` — append a
  `{kind: 'deal', phase, detail, at}` entry to a taint array **after** the
  strategy actually executed, and return it. `opts`: `{phase? = 'setup',
  recipient?, digest?, at?}`. Recording an unavailable or explicit-failure
  strategy throws `DealError` — taint must never claim a deal that did not
  run.

All planner types (`DealPlanInput`, `DealStrategy`, `DealStrategyKind`,
`DealErrorCode`, `RecordStrategyOptions`, `DealPhase`, `DealTaintEntry`,
`DealTaintLog`) are re-exported from `suiforge`. Note `recordStrategy`
defaults `phase` to `'setup'` — executors must pass the fork's current
phase explicitly or exploit-phase deals launder to YELLOW; `dealCoin`
does. It appends to a caller-owned mutable array; `fork.taint` is a
frozen snapshot, so `recordStrategy(fork.taint, …)` throws — on a live
fork record via `fork.logTaint('deal', …)` instead.

### `class TaintJournal`

An append-only, validated taint journal — the standalone form of the model
`Fork.taint` implements inline. `Fork` does not use this class internally;
it is exported for callers who record privileged steps themselves and want
the integrity guarantees (copies out, fail-closed validation).

```ts
interface TaintJournalOptions {
  phase?: Phase                                // default 'setup'
  now?: () => Date | number | string           // clock override
}
class TaintJournal {
  constructor(opts?: TaintJournalOptions)
  get phase(): Phase
  setPhase(p: Phase): void
  record(kind: TaintKind, detail?: string): TaintEntry  // returns a copy
  entries(): TaintEntry[]                               // copies, record order
  privilegedExploit(): boolean
  setupCheatcodes(): TaintEntry[]                       // copies
  toJSON(): SerializedTaintJournal
  serialize(): string
  static deserialize(data, opts?): TaintJournal
}
```

`TaintKind` here is wider than the SDK's: `'impersonate' | 'warp' | 'deal' |
'advance' | 'snapshot' | 'revert' | 'execute' | 'epoch' | 'randomness' |
'validator-read' | 'denylist-read' | 'bridge-read'`. Kinds are
canonicalised (`' Validator_Read '` → `'validator-read'`); unknown
kinds/phases and non-string details throw `TypeError` at record
time. `privilegedExploit()` is true iff any RED cheatcode (including
detail markers) was recorded in the exploit phase — the stamp-RED
condition. A `validator-read` (0x5) or `denylist-read` (0x403) in
exploit is YELLOW, not privileged: canonical protocols pass
SuiSystemState/DenyList permissionlessly, but the fictional
validator set may skew staking rates/rewards/amounts and deny-list
updates are frozen at the pin. A `bridge-read` (0x9) in exploit is
RED: the fork bridge committee/limiter is fictional. `serialize()` round-trips
through `deserialize()`, which also accepts the parsed object, a bare
`TaintEntry[]` (a run record's `taint` field), or `{entries, phase?,
version?}`; when no phase is stored it is inferred from the last entry
(default `'setup'`) so continuing to record cannot launder new cheatcodes
into an earlier phase. Malformed input throws `TypeError` — a journal that
cannot be parsed never degrades into an empty, clean-looking one.

`TAINT_KINDS`, `CHEATCODE_KINDS`, `SerializedTaintJournal`, and
`TaintJournalOptions` are source-level exports of the taint module; only
`TaintJournal` itself is re-exported from `suiforge`. The cheatcode kinds are
`impersonate, deal, warp, advance, epoch, randomness, validator-read,
denylist-read, bridge-read`;
`execute` is the permissionless path and `snapshot`/`revert` are housekeeping.

### Object and seed helpers

- `fetchObjects(forkOrClient, objectIds): Promise<FetchObjectsResult>` —
  fetch by id through `client.core.getObjects`, chunked at 50 with
  bounded concurrency (8 chunks in flight, merged in chunk order).
  Missing/error/mismatched-identity entries land in `missing`, never
  silently dropped; a malformed chunk page throws.
- `verifySeededObjects(forkOrClient, seedObjects, expected?)` — verify
  seeded objects against actual fork state (presence, well-formed
  version/digest, expected pin refs when supplied); throws
  `SeedIntegrityError` listing every problem. This is what `createFork`
  runs at boot and `fork.verifySeedObjects` runs on demand.
- `normalizeObjectId(id)`, `parseObjectOwner(owner)`,
  `objectContentBytes(obj)`, `contentUidOffset(content, objectId)` —
  id/owner/content decoding helpers. Types: `FetchedObject`,
  `FetchObjectsResult`, `ObjectOwnerInfo`, `ExpectedSeedObjectRef`,
  `VerifiedSeedObject`, `SeedIntegrityProblem`.
- `listDynamicFields(fork, parentId, opts?)` /
  `getDynamicField(fork, parentId, name)` /
  `dynamicFieldClosure(fork, rootIds, opts?)` — standalone forms of the
  `Fork` dynamic-field methods; `DYNAMIC_FIELD_SEED_WARNING` is the
  standing enumeration caveat they return in `warnings`.
- `detectFidelitySignals(data)` / `provenanceFromTxData(data)` /
  `provenanceFromResult(result)` — extract fidelity signals
  (randomness/system/epoch/deny-list/bridge touches) and execution
  provenance from raw tx data/results; this is what `Actor.execute`
  auto-journals.

---

## `suiforge/test` — test runner

```js
import { runForkTests, discoverForkTests, createTestHelpers, formatResults }
  from 'suiforge/test';
```

This is what `suiforge test` uses. Test modules default-export
`async (fork, t) => {}`, default-export an entry array, or export a named
`tests` array; entries are functions, `[name, fn]` pairs, or
`{name, run|fn|test}` objects (`ForkTestFn = (fork, t) => Promise<void> |
void`, `ForkTestEntry` is that union).

### `runForkTests(opts)`

```ts
function runForkTests(opts: RunForkTestsOptions): Promise<ForkTestResult[]>
interface RunForkTestsOptions {
  dir: string
  fork: any
  isolation?: boolean
  attached?: boolean
}
interface ForkTestResult {
  name: string
  ok: boolean
  detail?: string
  warning?: string
  gasUsed?: number | bigint
  durationMs?: number
  provenance?: TestProvenance
}
interface TestProvenance {
  testId: string
  testName: string
  snapshotId: string | null
  journalIndexRange: [number, number] // [start, end) into fork.journal
  taintIndexRange: [number, number]
  journalSeqRange: [number, number] | null // inclusive seq min/max in slice
  taintSeqRange: [number, number] | null
  reverted: boolean
  attached: boolean
  isolation: { requested: boolean; available: boolean;
               achieved: boolean; reason?: string }
  complete?: boolean // false if journal/taint identity changed mid-test
}
```

Discover (below) and run tests **sequentially** against `fork`. Throws when
no test files are discovered — an empty run must never look green. Import
failures, modules with no usable export, and malformed `tests` entries become
failed results, not thrown errors. Each file is imported with a cache-busting
query so rerunning in one process re-executes it.

Isolation: when the fork exposes `snapshot()`/`revert()` and `isolation` is
not `false`, each test runs between a snapshot and a revert of it (including
when the test throws). `isolation: false` opts out even when available;
`isolation: true` on a fork without snapshot/revert runs un-isolated with a
loud warning on every result. A snapshot failure also falls back to
un-isolated with a warning; a **revert failure fails the test**. The runner
never touches `fork.phase(...)` — phase tagging is the author's claim.

Attached forks (`attached: true`, e.g. `suiforge test` against a
`suiforge start` fork): snapshot/revert need an owned engine, so isolation
cannot be achieved — but it is still **requested by default** and every
result warns loudly and discloses `provenance.isolation`
requested/available/achieved. It is never silently disabled; only an
explicit `isolation: false` opts out (still disclosed).

Every instrumented result carries `provenance` (above): the test's slice
of the global journal/taint, its snapshot id, and whether it was
reverted. Pass the slices to `computeStamp(taint, { journal, attached,
provenance })` for per-test stamps plus a labelled aggregate stamp:
exploit steps from separately-reverted tests cap the aggregate at YELLOW
(they were not one continuous sequence), and attached runs cap at YELLOW
(pre-attach state is not in the journal). Without `provenance`,
`computeStamp` keeps the legacy whole-journal grading.

Results carry `durationMs` (test body only) and `gasUsed` (sum of journal
`gasUsed` added by the test; absent when no entry carried gas data — never
fabricated) when the fork is instrumented (has a journal / snapshot support /
explicit isolation option).

### `discoverForkTests(dir)`

```ts
function discoverForkTests(dir: string): Promise<string[]>
```

Recursive, sorted discovery of `*.fork.js` / `*.fork.mjs` / `*.fork.ts`
files under `dir`, skipping `node_modules`, `.suiforge`, `.git`, and `dist`.
If `dir` is itself a `*.fork.*` file, returns just it; a non-matching file
throws. A nonexistent path throws the underlying `ENOENT`. `.fork.ts` runs
via Node 24 type stripping — erasable syntax only (no enums, namespaces, or
parameter properties); load failures are reported as failed tests with that
explanation.

### `createTestHelpers(fork?, sdk?)` and the `t` helpers

```ts
function createTestHelpers(fork?: any, sdk?: SdkHelpers | null): TestHelpers
```

The `sdk` parameter is internal (the runner preloads it so synchronous
`expectEvent` can delegate); callers pass just `fork` to bind the short
forms. `TestHelpers`:

| Helper | Signature | Behaviour |
| --- | --- | --- |
| `t.assert` | `(condition, message?) => void` | Throw unless truthy. |
| `t.assertEqual` | `<T>(actual, expected, message?) => void` | Deep-strict equality (bigint-safe); throws showing both values. |
| `t.expectAbort` | `(p \| (() => p), code?) => Promise<unknown>` | Like SDK `expectAbort`, but also accepts a thunk. Resolves with the caught error / abort result. |
| `t.expectEvent` | `(result, typeIncludes) => any` | Synchronous; same semantics as SDK `expectEvent`. |
| `t.expectBalance` | `(fork, address, coinType, expected) => Promise<void>` or bound `(address, coinType, expected)` | Exact balance; `expected` is `bigint \| number \| string`. Delegates to SDK `expectBalance` when importable, else reads via `fork.balance()` (plain-object forks: their client's `listBalances`/`getAllBalances`). Duplicate coin-type entries in the enumeration throw (never summed) on both paths, exactly as in SDK `fetchBalance`. Seed-bounded like every balance read. |
| `t.expectObject` | `(fork, id, predicate) => Promise<any>` or bound `(id, predicate)` | Fetch an object by id via `fork.getObject()` and assert `predicate` holds: a function `(obj) => boolean \| Promise<boolean>`, or an expected-subset object matched deeply (`ObjectPredicate`). Returns the fetched object. |

### `formatResults(results)`

```ts
function formatResults(results: ForkTestResult[]): string
```

Forge-style lines: `[PASS] name (gas: N, Xms)`, `[FAIL] name: detail`,
warnings always shown, ending `N passed, M failed`. Gas/duration segments
are omitted when the result carries no such data.

---

## `suiforge/move` — Move publish, upgrade, and PTB helpers

```js
import { publishPackage, moveCall, moveCallTx, u64, clock, objectId }
  from 'suiforge/move';
```

Safety model: the Sui CLI is used as **compiler only**
(`sui move build --dump-bytecode-as-base64 --no-tree-shaking`); SuiForge never
runs `sui client publish`/`upgrade`. Publish/upgrade PTBs are built by
SuiForge and executed through `actor.execute` (empty signatures) on the fork.
Records go to `.suiforge/Pub.fork.toml`, never `Published.toml` (hash-guarded).
A package published here exists only on the fork; its ID is a fork-local
artifact linked against real mainnet framework/dependencies at the pin.

Structural types: `MoveActor` (`{address, execute(tx, opts?)}` — the SDK
`Actor` satisfies it) and `MoveFork` (all fields optional: `client?`,
`rpcUrl?`, `journal?`, `taint?`, `currentPhase?`, `logJournal?`, `logTaint?`,
`status?` — the SDK `Fork` satisfies it; a bare `{client}` also works for
publish, without journaling).

### Build and publish

```ts
interface BuildPackageOptions {
  suiBin?: string             // explicit sui CLI path
  buildEnv?: string | null    // --build-env value; default 'mainnet'; null = never pass
  timeoutMs?: number          // compiler timeout; default 300_000
  expectedSuiVersion?: string // opt-in strict compiler-version match
  offline?: boolean           // refuse git-dependency builds; default SUIFORGE_OFFLINE=1
  env?: Record<string, string | undefined> // env for SUIFORGE_OFFLINE
  onWarn?: (message: string) => void       // git-dependency warning sink (default stderr)
  fork?: MoveFork | null      // journal sink for the git-dependency warning
}
interface BuiltPackage {
  modules: string[]           // base64 bytecode, as emitted
  dependencies: string[]      // dependency package IDs (padded)
  digest: number[]            // package digest bytes
  digestHex: string
  dir: string                 // absolute package directory
  suiBin: string
  usedBuildEnv: boolean       // false on the no---build-env fallback retry
  stderr: string              // compiler stderr
  gitDependencies: GitDependency[] // declared git deps found pre-build (may have fetched)
}
interface PublishOptions extends BuildPackageOptions {
  built?: BuiltPackage        // pre-built; skip compilation
  recordPath?: string | null  // default <cwd>/.suiforge/Pub.fork.toml; null = skip
  gasBudget?: bigint | number // default DEFAULT_PUBLISH_GAS_BUDGET
}
interface PublishResult {
  packageId: string
  upgradeCapId?: string
  digest?: string
  effects: any
  result: any                 // full execute() result
  built: BuiltPackage
  recordPath?: string
}
const DEFAULT_PUBLISH_GAS_BUDGET: bigint  // 2_000_000_000n (2 SUI request)
const CLOCK_OBJECT_ID: string             // padded 0x…06
```

- `findSuiBinary(explicit?): string | null` — discover the compiler:
  explicit argument → `$SUIFORGE_SUI` → `sui` on `PATH` → a documented dev
  fallback under `~/workspace/…` that only exists on the SuiForge dev VM.
  Returns `null` when nothing is found. An explicit/env path is returned
  unverified: a set-but-broken `$SUIFORGE_SUI` is reported as that binary
  broken and does **not** fall through to `PATH` (same rule as
  `$SUIFORGE_ENGINE`). `probeSuiCompiler(explicit?, opts?)` never throws:
  `null` when no compiler is discoverable, else `{path, source, version,
  raw, error?}`. The pinned compiler is `SUI_COMPILER_PIN = '1.85.3'`;
  builds record `built.suiVersion`, and `expectedSuiVersion` opts into
  strict matching (throws before compiling).
- Git dependencies: builds are **not network-free** when `Move.toml`
  declares git dependencies — the compiler clones/fetches them before
  compiling. `buildPackage`/`publishPackage`/`upgradePackage` scan
  `Move.toml` pre-build (transitively through local path dependencies;
  `dependencies`, `dev-dependencies`, `dep-replacements`), warn
  prominently on stderr (`opts.onWarn`) and journal on the fork, and
  throw `GitDependencyError` (`code: 'SUIFORGE_GIT_DEPENDENCIES'`,
  carrying `.scan`) before compiling when `SUIFORGE_OFFLINE=1` or
  `opts.offline`. Unscannable manifests fail closed offline.
  `scanMoveDependencies(dir)`, `guardGitDependencies(dir, opts?)` and
  `isOfflineEnv(env?)` are exported for preflight checks. Skipped when
  `opts.built` is supplied (no compilation, nothing can fetch).
- `buildPackage(dir, opts?): Promise<BuiltPackage>` — compile with
  `sui move build --dump-bytecode-as-base64 --no-tree-shaking --build-env
  mainnet --path <dir>`, retrying without `--build-env` only when the CLI
  rejects the flag. Throws `Error` when: no `Move.toml` in `dir`; no sui CLI
  found (message names `SUIFORGE_SUI`); compilation fails (compiler output
  included, truncated); output has no modules / malformed dependencies; or
  compilation created/modified `<dir>/Published.toml` (refusal — restore it
  from version control).
- `publishPackage(fork, actor, dir, opts?): Promise<PublishResult>` — build
  (or use `opts.built`), then one PTB: `tx.publish({modules, dependencies})`
  + transfer the UpgradeCap to the actor, executed via `actor.execute`.
  Gas payment/budget are preset from the actor's coin objects + address
  balance when a fork client is available (publish computation alone
  measured ~1.03 SUI at gas price 100 for a 1-module package; unused budget
  is not spent). Journals `move-publish` entries when the fork supports it;
  impersonation taint is logged by `Actor` itself. Throws when the actor
  lacks `address`/`execute`, when execution aborts (`TransactionAbortError`
  propagates), or when no package object is found in effects (message
  includes the digest and effects head). Appends the record to
  `recordPath` unless `null`.
- `parsePublishEffects(result, opts?): Promise<{packageId?, upgradeCapId?}>`
  — extract IDs from an executed publish result (package = PACKAGE_WRITE /
  Immutable-owner / `package`-type changed object; UpgradeCap = created
  `::package::UpgradeCap`, preferring one owned by `opts.actorAddress`,
  with a `getObjects` lookup via `opts.fork` client when effects lack
  types). Exported for custom publish PTBs; fields are absent, not thrown,
  when not found.
- `hashFileIfExists(path): Promise<string | null>` — sha256 hex of a file,
  or `null` when it does not exist; other I/O errors throw.

### Move calls (callback-args form)

```ts
interface MoveCallSpec {
  packageId: string
  module: string
  function?: string           // entry/public function name
  fn?: string                 // alias for function
  typeArguments?: string[]
  args?: ((tx: Transaction) => any[]) | any[]
  arguments?: ((tx: Transaction) => any[]) | any[]  // alias for args
}
```

- `buildMoveCallTx(spec, tx?): Transaction` — build (not execute) a PTB with
  one Move call, appended to `tx` when given. The `args` callback receives
  the `Transaction` so `tx.splitCoins(tx.gas, …)`, `tx.pure.u64(n)`, and
  resolved object refs compose. Throws `Error` when
  `packageId`/`module`/`function` is missing. This form does not validate or
  canonicalize the target (contrast `moveCallTx` below).
- `moveCall(actor, spec, opts?): Promise<any>` — build and execute as
  `actor`; `opts.gasBudget` is forwarded to `actor.execute`. Resolves with
  the executed result; Move aborts throw. `callEntry` is an alias.
- `resolveObjectArg(fork, tx, objectId, opts?): Promise<any>` — fetch the
  object from the fork and return the right fully-resolved argument for
  offline PTB building: `tx.sharedObjectRef` (with `initialSharedVersion`,
  `mutable` defaulting **true**) for shared objects, `tx.objectRef`
  (version+digest) otherwise. Throws when the fork's `getObjects` read is
  unavailable or the object is not found (seed it at fork start if it is a
  mainnet object).
- `clockArg(tx): any` — argument for the real Clock (`0x6`): shared ref,
  `initialSharedVersion: '1'`, read-only. No fork lookup needed.

### Upgrade

```ts
interface PackageHandle {
  originalId: string   // never changes; type identity
  latestId: string     // moves on every upgrade; call target
  upgradeCapId: string
  version?: number     // cap version: 1 at publish, +1 per upgrade
  history?: string[]   // superseded IDs, oldest first
}
interface BuiltLike {
  modules: string[]
  dependencies: string[]
  digest: number[] | Uint8Array | string
  digestHex?: string
  dir?: string
}
type UpgradePolicyName = 'compatible' | 'additive' | 'dep-only'
const UPGRADE_POLICY: { readonly COMPATIBLE: 0; readonly ADDITIVE: 128; readonly DEP_ONLY: 192 }
const DEFAULT_UPGRADE_GAS_BUDGET: bigint  // 500_000_000n
interface UpgradeOptions extends BuildPackageOptions {
  built?: BuiltLike
  buildPackage?: (dir, opts?) => Promise<BuiltLike>  // override compiler
  policy?: UpgradePolicyName | number               // default 'compatible'
  recordPath?: string | null  // default <cwd>/.suiforge/Pub.fork.toml; null = skip
  gasBudget?: bigint | number // forwarded to actor.execute
  preflight?: boolean | 'strict' // UpgradeCap preflight; default true
  onWarn?: (message: string) => void
}
interface UpgradeResult {
  handle: PackageHandle       // same object, updated in place
  originalId: string
  previousLatestId: string
  packageId: string           // new package ID
  upgradeCapId: string
  digest?: string
  effects: any
  result: any
  built: BuiltLike
  recordPath?: string
  cap?: UpgradeCapInfo        // cap state read by preflight, when readable
  warnings: string[]          // non-fatal warnings
}
interface UpgradeCapInfo {
  capId: string
  type?: string
  owner?: string
  packageId?: string          // cap.package — current latest per the cap
  version?: number
  policy?: number             // 0 / 128 / 192
}
type PackageIdStatus = 'latest' | 'original' | 'superseded' | 'unknown'
type UpgradeErrorCode = 'too-permissive' | 'incompatible' | 'digest-mismatch'
  | 'cap-not-owned' | 'cap-not-found' | 'cap-mismatch' | 'not-upgrade-cap'
  | 'linkage' | 'gas' | 'effects-unparseable' | 'execution'
class UpgradeError extends Error {
  readonly code: UpgradeErrorCode
  readonly hint: string       // human fix; original error preserved as cause
}
interface UpgradeErrorContext {
  handle?: PackageHandle
  policy?: number
  capPolicy?: number
  actorAddress?: string
}
```

- `createPackageHandle(originalId, upgradeCapId, latestId?, version?)` —
  handle from explicit IDs (latest defaults to original). IDs are validated
  and padded; invalid IDs throw.
- `handleFromPublish(publishResult)` — handle from a `publishPackage`
  result; throws when `packageId` or `upgradeCapId` is missing.
- `typeId(handle, module, name): string` — canonical
  `0xORIGINAL::module::Name`; always the original ID (type identity does not
  move on upgrade). Throws on missing module/name.
- `assertLatest(handle, id, opts?: AssertLatestOptions): boolean` — guard against silently
  calling superseded code. `opts.context: 'call'` (default) requires `id` to
  be `latestId`; `'type'` requires the package part of `id` (a full
  `0x…::m::T` is accepted) to be `originalId`. Returns `true` when correct;
  throws `SupersededPackageError` when wrong, or warns (`opts.onWarn` /
  `console.warn`) and returns `false` with `opts.warnOnly: true`.
  `SupersededPackageError` carries `id`, `latestId`, `originalId`, and
  `superseded` (true = known older version, false = unknown ID).
- `callTarget(handle, module, fn): string` — canonical
  `0xLATEST::module::fn` call target (mirror image of `typeId`).
- `checkPackageId(handle, id): {status, id, latestId, originalId, message}`
  — non-throwing classification (`PackageIdStatus`) for warning surfaces.
- `warnIfSuperseded(handle, id, onWarn?): boolean` — warn (never throw) if
  `id` is not a safe call target; returns whether it is ok.
- `isLatest(handle, id): boolean` — non-throwing call-context predicate.
- `classifyUpgradeError(err, ctx?): UpgradeError` — classify a raw upgrade
  failure by framework/VM message patterns; unknown errors pass through as
  code `'execution'` with the message intact.
- `parseUpgradeCapObject(obj, capId): Promise<UpgradeCapInfo>` — parse a cap
  object in gRPC, JSON-RPC, or plain-fields shape (BCS layout decoded).
- `inspectUpgradeCap(fork, capId): Promise<UpgradeCapInfo | null>` — read
  the cap via the fork client; `null` when there is no client or the read
  fails (seed-bounded reads: unreadable is not proof of absence).
- `syncHandleFromCap(handle, cap): boolean` — sync a stale handle from cap
  truth (`cap.package` is latest; displaced latest goes to history). Returns
  whether the handle moved.
- `policyName(policy): string` — human name for a policy byte.
- `buildUpgradeTx(handle, built, opts?, tx?): Transaction` — build the
  3-command upgrade PTB (authorize → upgrade → commit) without executing.
  Policy byte must be an integer 0–255 (names map via `UPGRADE_POLICY`);
  requesting a policy looser than the cap's locked policy aborts on-chain.
  Throws on empty modules / malformed dependencies/digest.
- `upgradeEffectsFailure(result): string | undefined` — failure embedded in
  a returned (non-throwing) execute result, if any. A failed upgrade must
  never be parsed for a "new package".
- `parseUpgradeEffects(result, handle?): {packageId?, candidates?}` —
  extract the new package ID from an executed upgrade result (strong
  signals: PACKAGE_WRITE, `package` type, JSON-RPC published entry;
  previous latest/original/cap excluded). Multiple distinct strong
  candidates are reported as `candidates` with no `packageId` — guessing
  would corrupt the handle.
- `upgradePackage(fork, actor, dir, handle, opts?): Promise<UpgradeResult>`
  — build `dir` (or use `opts.built`), execute the upgrade as `actor` (who
  must own `handle.upgradeCapId` — on a fork that can be an impersonated
  mainnet cap owner; that taint is logged by `Actor.execute`), append the
  `[[upgrade]]` record, and update the handle **in place** on success
  (`latestId`, `history`, `version`). On failure the handle is untouched.
  If execution succeeded but the new package ID cannot be found in effects,
  it throws naming the digest: the cap already points at the new package, so
  re-derive the handle from the UpgradeCap object before retrying — do not
  re-run the upgrade blindly.
- `normalizePackageId(id): string` — lowercase, padded ID; throws on
  non-string/non-hex input.

### PTB argument descriptors

A typed layer over `@mysten/sui`'s `Transaction` builder. Descriptor
constructors return plain, eagerly-validated `PtbArg` values (not
transaction inputs), so one descriptor list can be reused across
transactions; `encodeArg`/`moveCallTx` encode them against a concrete
`Transaction`. Raw transaction arguments pass through untouched; **bare JS
primitives in `args` are rejected** (`41` is ambiguous — u8? u64? address?).

```ts
const CLOCK_ID = '0x6'
const SYSTEM_STATE_ID = '0x5'
const SYSTEM_ID = '0x5'            // alias
const RANDOM_ID = '0x8'
const CLOCK_OBJECT_ID_PADDED: string
const SYSTEM_STATE_OBJECT_ID_PADDED: string
const RANDOM_OBJECT_ID_PADDED: string

class InvalidMoveTargetError extends Error   // malformed target/package/module/function
class InvalidPtbArgumentError extends Error  // malformed/out-of-range argument

type IntegerValue = bigint | number | string
interface ObjectRefOptions {
  version?: string | number | bigint
  digest?: string
  initialSharedVersion?: string | number | bigint
  mutable?: boolean
}
type PtbArg =
  | { kind: 'u8'|'u16'|'u32'|'u64'|'u128'|'u256'; value: bigint }
  | { kind: 'bool'; value: boolean }
  | { kind: 'string'; value: string }
  | { kind: 'address'; value: string }
  | { kind: 'id'; value: string }
  | { kind: 'object'; objectId: string; ref?: ObjectRefOptions }
  | { kind: 'vector'; type: string; values: unknown[] }
  | { kind: 'option'; type: string; value: unknown }
```

Validation and target helpers (all throw `InvalidMoveTargetError` /
`InvalidPtbArgumentError` on malformed input):

- `normalizeAddress(value, what = 'address'): string` — canonical padded
  form; short forms (`0x2`, `0x6`) accepted. `normalizeObjectId` is an alias.
  (Same name as the SDK helper; this one throws `InvalidPtbArgumentError`.)
- `isValidAddress(value): value is string` — syntactic check, never throws.
- `validatePackageId(packageId): string` — padded canonical form.
- `formatMoveTarget({packageId, module, function}): MoveTarget` —
  `{packageId, module, function, target}` with the package padded.
- `parseMoveTarget(target): MoveTarget` — parse `pkg::module::function`
  (exactly three parts; type arguments do not belong in the target).
- `validateMoveTarget(target): string` — canonical target string.
- `validateTypeArgument(typeArg): string` — validate one Move type argument
  (primitives, `vector<…>`, `pkg::module::Name` with nested parameters) and
  canonicalize package IDs inside it. Syntactic only — existence is the
  fork's business at execution time.

Descriptor constructors:

| Constructor | Argument |
| --- | --- |
| `u8(v)` `u16(v)` `u32(v)` `u64(v)` `u128(v)` `u256(v)` | Pure integer; `v: IntegerValue` (bigint, safe number, decimal/`0x` string), range-checked per width. |
| `bool(v)` | Pure `bool`. |
| `stringArg(v)` (alias `string`) | Pure `0x1::string::String`. |
| `address(v)` | Pure `address` value (zero address is legal). |
| `id(v)` | Pure `ID` value (`0x2::object::ID`) — a value, not an object input. |
| `objectId(id, ref?)` | Object input (`&T`/`&mut T`/`T`). Without `ref` it is an unresolved input resolved against fork state at build time; pass `{version, digest}` (owned/immutable) or `{initialSharedVersion, mutable}` (shared) for a fully-resolved ref that also builds offline. |
| `clock(opts?)` | Clock `0x6` shared object (`&Clock`); `clock(true)` for `&mut`, or `ObjectRefOptions`. |
| `systemState(opts?)` (alias `system`) | SuiSystemState `0x5` (`&mut` by default). |
| `random(opts?)` | Random `0x8` (`&Random`). Fork randomness has no DKG — see [cheatcodes.md](cheatcodes.md). |
| `vector(type, values)` | Pure `vector<T>`; `type` is a pure type name (`'u64'`, `'address'`, …), `values` are raw JS values for that element type. |
| `option(type, value)` | Pure `Option<T>`; `null`/`undefined` for None. |
| `ptbArgs` | All constructors above in one namespace object (for callback args). |

Encoding and call building:

```ts
interface MoveCallTxSpec {
  packageId: string
  module: string
  function: string
  typeArguments?: string[]
  args?: readonly (PtbArg | TransactionArgument)[]
       | ((tx: Transaction, helpers: typeof ptbArgs)
            => readonly (PtbArg | TransactionArgument)[])
  tx?: Transaction     // append to this tx instead of creating one
  sender?: string      // validated; normally Actor sets sender+gas
}
```

- `encodeArg(tx, arg): TransactionArgument` — encode one descriptor (or pass
  a raw transaction argument through). Bare primitives throw
  `InvalidPtbArgumentError`.
- `encodeArgs(tx, args): TransactionArgument[]` — encode a list, in order.
- `addMoveCall(tx, spec): TransactionResult` — append one Move call and
  return its result handle for PTB composition. Target and type arguments
  are validated/canonicalized before anything is added, so a malformed spec
  never leaves a half-built command.
- `moveCallTx(spec): Transaction` — build a transaction containing one Move
  call (fresh unless `spec.tx` is given), ready for `actor.execute(tx)`.
  The callback `args` form receives `(tx, ptbArgs)` so `splitCoins` results
  compose with descriptors.

---

## `suiforge/stamp` — mainnet-equivalence stamp

```js
import { computeStamp, formatStamp } from 'suiforge/stamp';
```

```ts
type StampColor = 'GREEN' | 'YELLOW' | 'RED'
interface Stamp {
  color: StampColor
  reasons: string[]   // one per trigger, deduped with (×N); empty for GREEN
  summary: string
  network?: 'mainnet' | 'testnet' | 'devnet'  // when supplied and valid
  counts?: { setupCheatcodes: number; exploitSteps: number;
             exploitDigests: string[] }
  scope?: 'aggregate' | 'per-test'  // absent on legacy whole-journal stamps
  perTest?: PerTestStamp[]         // aggregate stamps with provenance only
}
interface TaintEntry {           // stamp's wider view
  kind: 'impersonate' | 'warp' | 'deal' | 'advance' | 'snapshot' | 'revert'
      | 'execute' | 'epoch' | 'randomness' | 'validator-read'
      | 'denylist-read' | 'bridge-read' | (string & {})
  phase: 'setup' | 'exploit' | (string & {})
  detail: string
  at: string
}
interface StampOptions {
  pinnedAt?: string | number | null // ISO/epoch-ms; null = unknown (YELLOW)
  now?: number                 // epoch-ms; default Date.now()
  staleAfterMs?: number        // default DEFAULT_STALE_AFTER_MS (24h)
  checkpointAgeMs?: number     // checkpoint's own age; staler source wins
  journal?: readonly StampJournalEntry[] | null // structured executions
  forkedAtCheckpoint?: number | null // actual pin; absent/0 = unverified
  pinnedCheckpoint?: number | null   // claimed pin; mismatch = YELLOW
  requestedCheckpoint?: number | null // config pin; fork elsewhere = YELLOW
  seedManifestVerified?: boolean | null // explicit false/null = YELLOW
  engineBinaryPinned?: boolean | null   // explicit false = YELLOW
  network?: string | null      // non-mainnet caps at YELLOW; invalid =
                               // unknown-network YELLOW; omit = legacy call
  attached?: boolean | null    // true = attached fork, YELLOW cap
  provenance?: readonly TestProvenance[] | null // per-test slices ->
                               // aggregate stamp with perTest stamps
  customClientUsed?: boolean | null // true = client-asserted evidence,
                               // YELLOW cap (journal evidence also caps)
}
const DEFAULT_STALE_AFTER_MS: number  // 86_400_000
const STAMP_SUMMARIES: Record<StampColor, string>
```

- `computeStamp(taint, opts?): Stamp` — answer whether a passing fork
  PoC proves the same thing on mainnet. Rules are fail-closed and
  detailed in
  [cheatcodes.md](cheatcodes.md#stamp-rules-exactly-as-computed): GREEN
  only for exploit-phase plain `execute` with at least one exploit
  step and a recorded fresh pin; setup cheatcodes / stale pin / no
  exploit steps / exploit-phase `validator-read` (0x5, canonical
  permissionless argument, fictional validator set) /
  `denylist-read` (0x403, real seeded state, updates frozen at the
  pin) are YELLOW; privileged (impersonate/deal/warp/advance/epoch/
  randomness/`bridge-read` 0x9, fictional bridge committee/limiter) or
  unrecognised exploit-phase steps, setup-labelled RED cheatcodes
  interleaved between exploit steps, impersonated-execute detail
  markers in the exploit phase, and malformed journals/entries are
  RED. Pass `opts.journal`: exploit-phase executions with digests
  count as proven steps (`counts.exploitSteps`/`exploitDigests`).
  Omitting it is the legacy taint-only call — ephemeral executes are
  journal-only, so its no-steps reason explicitly says "from taint
  alone (pass opts.journal…)" rather than claiming nothing was
  proven. `taint` may be `null`/`undefined` (empty → YELLOW); a
  non-array journal returns RED rather than throwing, so a caller
  that catches and defaults can never end up GREEN. The CLI and
  report regeneration pass journal + pin options; do the same.
- `formatStamp(stamp): string` — `🟢 GREEN — <summary>` plus indented
  reason lines. Fail-closed: an unknown colour renders RED, never green,
  and a GREEN stamp carrying downgrade reasons renders YELLOW.
- `computePerTestStamps(taint, journal, provenance, opts?)` — stamp each
  test from its own journal/taint slice; malformed/overlapping
  provenance fails closed to at most YELLOW for that test. Returns
  `{ perTest, problems }`. `computeStamp` with `opts.provenance` wraps
  this into the aggregate stamp.
- `stampOptionsForPin(pinTimestampMs, judgedAtMs): StampOptions` — the
  shared stale-pin judging options (unknown pin time fails closed to
  `pinnedAt: null`), so CLI record writing and report regeneration
  cannot disagree.
- `privilegedMarkerKinds(detail): string[]` — taint kinds carried by a
  detail string, in the stamp's marker vocabulary (the report
  watermark uses exactly this set).

---

## `suiforge/report` — run records and report generation

```js
import {
  writeRunRecord, readRunRecord, generateReport, validateRunRecord,
  computeRecordIntegrity, verifyRecordIntegrity, canonicalRecordJson,
  privilegedExploitSteps, hasPrivilegedExploitSteps,
  RUN_RECORD_SCHEMA_VERSION, FIDELITY_FOOTER, PRIVILEGED_TAINT_KINDS,
} from 'suiforge/report';
```

- `writeRunRecord(dir, rec, opts?): string` — validate and persist
  `<dir>/<id>.json` (create-only, symlink-safe). Stamps schema v2
  and computes the `integrity` block (below), overwriting any
  caller-supplied schema version or chain. The caller's object is
  not mutated; read the record back for the persisted form.
  Optional Ed25519 signing via `opts` — exactly one of
  `signingKey` (PKCS#8 PEM/base64 DER/KeyObject), `signingKeyPath`
  (key file), or `signingKeyEnv` (NAME of an env var holding the
  key; `opts.env` overrides `process.env`) — adds a `signature`
  block (public key SPKI-base64, signature, signer fingerprint =
  sha256(SPKI) hex, `signedAt`) over the whole record including
  its integrity chain. No key = unsigned (valid, labelled
  unsigned); a broken key throws before writing, never a silent
  unsigned fallback; key material is never logged/persisted.
- `readRunRecord(path, opts?): RunRecord` — shape-validate, then
  verify the integrity chain and, when present, the Ed25519
  signature. A tampered v2 record (edited/deleted/reordered
  journal or taint entry; edited pin, seed manifest, tests, or any
  other covered field; chain deleted; signed record edited even
  with a recomputed chain) throws. Pre-v2 records without a chain
  are returned as unverified-legacy; unsigned records are valid
  unless `opts.requireSigned` / `opts.expectedFingerprint` /
  `opts.expectedPublicKey` pin a signer (CI attestation policy).
- `signRunRecord(rec, opts)` / `verifyRecordSignature(rec, opts?)`
  / `signerFingerprint(key)` / `recordSigningOptionsFromEnv(env?)`
  — sign in memory (refuses a record whose chain fails), verify
  (`{ status: 'signed-verified' | 'unsigned' | 'failed', ok,
  verified, signed, reasons, fingerprint?, publicKey?, signedAt? }`,
  never throws; unsigned is `ok` but not `verified` unless a
  policy requires/pins a signer), fingerprint a key, and resolve
  CLI env wiring (`SUIFORGE_SIGNING_KEY_PATH` /
  `SUIFORGE_SIGNING_KEY_ENV`). See [security.md](security.md)
  Rail 6 for CI attestation guidance and honest boundaries.
- `generateReport(rec): string` — Markdown report; recomputes the
  stamp (never trusts the stored one) and verifies integrity
  independently: failure forces RED plus an integrity-failure
  watermark, legacy is marked **unverified-legacy** with the stamp
  graded as before, verified prints the record digest.
- `computeRecordIntegrity(rec)` / `verifyRecordIntegrity(rec)` —
  the sha256 journal/taint hash-chains (genesis bound to run id +
  startedAt + schema) and whole-record digest. Verification returns
  `{ status: 'verified' | 'legacy' | 'failed', ok, legacy, reasons,
  recordDigest?, journalHead?, taintHead? }` and never throws.
  `canonicalRecordJson(value)` is the stable serialization both use
  (sorted keys, JSON normalization; identical across a JSON
  round-trip). Honest boundary: unsigned, a wholly forged
  self-consistent record verifies — the chain detects post-write
  edits only against a digest trusted out-of-band; sign the record
  and pin the signer fingerprint for authenticity. See
  [security.md](security.md) Rails 5–6.
  edits only against a digest trusted out-of-band. See
  [security.md](security.md) Rail 5.
- `validateRunRecord(parsed, where): RunRecord` — shape validation
  shared by read/write (does not verify the integrity chain).
  `RUN_RECORD_SCHEMA_VERSION` is `2`. `privilegedExploitSteps(rec)` /
  `hasPrivilegedExploitSteps(rec)` list privileged exploit-phase steps
  in the stamp's vocabulary (the report watermark source);
  `PRIVILEGED_TAINT_KINDS` is that kind set and `FIDELITY_FOOTER` the
  exact footer text every report carries.

---

## `suiforge/proxy` — seed-guarded balance proxy

```js
import { BalanceProxy, createBalanceProxy, UnseededAddressError }
  from 'suiforge/proxy';
```

Stock `getBalance`/`getCoins` throw against `sui-fork`, and enumeration of
an unseeded address silently returns empty. This proxy synthesizes the
balance reads on top of the surface that works (`listBalances`/
`getAllBalances`, falling back to `Coin<T>` enumeration via
`getOwnedObjects` only when no balance method exists — that fallback cannot
see address balances and can under-report) and **refuses to answer for any
address outside the caller-declared seed set**. The seed set is
caller-declared: pass the same `seedAddresses` the fork was booted with, and
`addSeedAddress()` fresh/ephemeral addresses created on the fork. Use `fork.balanceProxy(seedAddresses)`
to wrap a fork's (private) client, or construct `BalanceProxy`
directly over a client of your own.

```ts
interface CoinBalance { coinType: string; balance: string }  // decimal string
interface GetBalanceResult extends CoinBalance { totalBalance: string }
interface ListBalancesResult {
  balances: CoinBalance[]; hasNextPage: boolean; cursor: string | null
}
interface CoinMetadata {
  id?: string; decimals?: number; name?: string; symbol?: string
  description?: string; iconUrl?: string
}
interface GetCoinInfoResult {
  coinType: string
  metadata: CoinMetadata | null
  treasury: null
  regulatedMetadata: null
  synthesized: boolean
  source: 'known' | 'caller-supplied' | 'synthesized-from-type'
}
interface GetCoinsResult { objects: any[]; hasNextPage: boolean; cursor: string | null }
interface BalanceClientLike {
  core?: BalanceCoreLike
  listBalances?: (options: any) => Promise<any>
  getAllBalances?: (options: any) => Promise<any>
  getOwnedObjects?: (options: any) => Promise<any>
}
interface BalanceCoreLike { /* same three optional methods */ }
interface BalanceProxyOptions {
  seedAddresses?: Iterable<string>
  seededAddresses?: Iterable<string>   // alias
  seeds?: Iterable<string>             // alias
  coinMetadata?: Record<string, CoinMetadata>  // by coin type, any address form
  pageSize?: number                    // upstream page size; default 50
  maxPages?: number                    // upstream page cap; default 100
}
const SUI_COIN_TYPE: string  // padded, same value as the SDK's
```

Errors: `UnseededAddressError` (`code: 'UNSEEDED_ADDRESS'`, with normalized
`address` and the `seedAddresses` set at throw time) and
`BalanceProxyUnavailableError` (`code: 'BALANCE_PROXY_UNAVAILABLE'`) when the
client exposes no usable balance surface, pagination exceeds `maxPages` or
loops, or upstream returns a non-integer/negative balance. Invalid
addresses/coin types/options throw `Error`. `normalizeAddress` /
`normalizeCoinType` mirror the SDK helpers.

```ts
class BalanceProxy {
  constructor(client: BalanceClientLike,
              opts?: BalanceProxyOptions | Iterable<string>)
  get seedAddresses(): string[]        // normalized, insertion order
  get seededAddresses(): string[]      // alias
  isSeeded(address: string): boolean
  addSeedAddress(address: string): this
  addSeedAddresses(addresses: Iterable<string>): this
  markSeeded(address: string): this    // alias of addSeedAddress
  removeSeedAddress(address: string): boolean
  listBalances(ownerOrOptions, maybeOptions?): Promise<ListBalancesResult>
  getAllBalances(ownerOrOptions, maybeOptions?): Promise<ListBalancesResult>
  getBalance(ownerOrOptions, coinTypeArg?): Promise<GetBalanceResult>
  getCoins(ownerOrOptions, coinTypeArg?): Promise<GetCoinsResult>
  getCoinInfo(coinTypeOrOptions): Promise<GetCoinInfoResult>
  getCoinMetadata(coinTypeOrOptions): Promise<CoinMetadata | null>
}
function createBalanceProxy(client, opts?): BalanceProxy
export default BalanceProxy
```

- Constructor: `opts` may be a bare iterable of seed addresses. Seed
  addresses are validated/normalized eagerly. `removeSeedAddress(address)`
  forgets a declaration (later reads throw `UnseededAddressError` again —
  e.g. after a revert removed a fresh on-fork address) and returns whether
  it was seeded.
- `listBalances(owner)` / `getAllBalances(owner)` — all balances for a seeded
  owner, collected across upstream pages, coin types normalized, balances
  as decimal strings. A duplicate coin type in the upstream enumeration
  (any page, any address/spacing form) is malformed and throws
  `BalanceProxyUnavailableError` (`duplicate balance entry … refusing to
  double-count`) — duplicates are never summed, matching SDK
  `fetchBalance`. Only the `getOwnedObjects` fallback sums, over distinct
  coin objects. Owner may be a string or `{address}` / `{owner}`;
  `{limit, cursor}` pages over the collected list (cursor is an opaque
  offset string from a previous call). Unseeded owner throws
  `UnseededAddressError` — never a silent empty list.
- `getBalance(owner, coinType?)` — one coin type (default SUI), synthesized
  from `listBalances`; a missing entry is a true 0, but only because the
  owner is seeded. Returns `{coinType, balance, totalBalance}`.
- `getCoins(owner, coinType?)` — coin objects of one type (default SUI) via
  `getOwnedObjects`, all pages aggregated. Requires `getOwnedObjects` on the
  client and a seeded owner.
- `getCoinInfo(coinType)` / `getCoinMetadata(coinType)` — synthesized coin
  info; no seed check (coin info is not address state). SUI metadata is
  exact (`source: 'known'`); caller-supplied `opts.coinMetadata` wins for any
  coin (`'caller-supplied'`); otherwise name/symbol are derived from the
  struct name and **decimals are omitted, never fabricated**
  (`'synthesized-from-type'`, `synthesized: true`). `treasury` and
  `regulatedMetadata` are always `null`.

---

## `suiforge/oracle` — oracle staleness and refresh helpers

```js
import { checkStaleness, assertPricesFresh, planOracleRefresh,
         buildOracleRefreshTx } from 'suiforge/oracle';
```

On a pinned fork, oracle prices go stale: keepers are not forked, prices
freeze at the pin and age against the fork Clock, and warping only makes
staleness worse (Gate 0: a Navi borrow aborted `1502 invalid_price` with the
price ~6,137 s old against a 15 s validity window, while deposits executed).
This module is the fence around that failure: it validates readings, recognises
the abort precisely, plans the honest fix, and builds a setup-phase refresh
PTB from caller-supplied calls. Nothing here talks to a network, signs, or
fakes a price, target, or timestamp.

```ts
const NAVI_STALE_ORACLE_ABORT_CODE: 1502
const DEFAULT_ORACLE_VALIDITY_MS: 15000     // Navi's 15 s window
const MAX_ORACLE_REFRESH_CALLS: 1024        // Sui PTB command cap
class OracleInputError extends Error        // malformed inputs
class StaleOracleError extends Error {      // assert helpers: not usable
  readonly verdicts: StalenessVerdict[]
  readonly plan: OracleRefreshPlan
}
type TimestampInput = number | bigint | string
type TimestampUnit = 'ms' | 's'
```

### Staleness checking

```ts
interface PriceReading {
  asset: string                 // as the protocol names it, e.g. Navi id "33"
  price: string                 // as recorded; never invented here
  updatedAtMs: number
  validityMs?: number           // per-asset window; overrides call default
  timestampUnit?: TimestampUnit // unit of updatedAtMs when not ms
  source?: string               // object id / keeper API, for reports
  epoch?: number | bigint | string // epoch recorded in, when the feed carries one
}
type PriceReadingInput = Omit<PriceReading, 'updatedAtMs' | 'price'> & {
  updatedAtMs: TimestampInput
  price: string | number | bigint
}
type StalenessStatus = 'fresh' | 'stale' | 'future-dated' | 'invalid-price' | 'epoch-mismatch'
interface StalenessVerdict {
  asset: string
  price: string
  updatedAtMs: number           // normalized, ms
  forkTimestampMs: number
  ageMs: number                 // negative when future-dated
  ageSeconds: number
  validityMs: number
  expiresAtMs: number
  remainingMs: number
  overdueMs: number             // 0 when fresh
  status: StalenessStatus
  stale: boolean                // back-compat: true unless usable
  usable: boolean
  reason: string
  timestampUnitInferred?: TimestampUnit
  source?: string
  epoch?: number                // reading epoch, when supplied
  forkEpoch?: number            // fork epoch judged against, when supplied
}
interface CheckStalenessOptions {
  validityMs?: number
  validityMsByAsset?: Record<string, number>
  futureSkewMs?: number         // default 0: any future date is flagged
  inferTimestampUnit?: boolean  // default: infer epoch-seconds
  requirePositivePrice?: boolean // default true
  forkEpoch?: number | bigint | string // fork epoch at the pin (status().epoch)
}
```

- `normalizeTimestampMs(value, opts?): number` — normalize a chain timestamp
  to ms. Pass `opts.unit` when you know it; when omitted and
  `opts.referenceMs` (the fork timestamp) is given, a value that is plainly
  epoch-seconds against an epoch-ms reference is converted.
  `inferUnit: false` takes the value literally as ms. Malformed values throw
  `OracleInputError`.
- `checkStaleness(readings, forkTimestampMs, validityOrOptions?):
  StalenessVerdict[]` — judge each reading against the fork timestamp
  (`fork.status().timestampMs`). The third argument is a validity window in
  ms or `CheckStalenessOptions`. Boundary: a price exactly `validityMs` old
  is still usable; it expires 1 ms later. Zero/negative/non-numeric prices
  are `invalid-price` (Navi aborts 1502 for those too) unless
  `requirePositivePrice: false`. Duplicate asset ids throw
  `OracleInputError` — two readings for one asset is a seeding bug.
  When `forkEpoch` is passed, a reading carrying an `epoch` from a
  different epoch is `epoch-mismatch` even if fresh by timestamp (the
  fork epoch is frozen at the pin; warp does not advance it), and
  `planOracleRefresh` routes epoch/future-dated-only verdicts to
  `investigate-clock`. Hand-built/deserialized verdicts are
  consistency-checked (`usable` must match `status`) in
  summarize/plan/assert — a forged `stale`+`usable:true` verdict throws.
- `summarizeStaleness(verdicts): StalenessSummary` — counts
  (`total/fresh/stale/futureDated/invalidPrice/epochMismatch`), `allUsable`,
  `unusableAssets` in reading order, `worstAsset`, `maxAgeMs`,
  `minRemainingMs` (nulls when empty).
- `formatDuration(ms): string` — human duration (`6,137s`, `15s`, `250ms`,
  `2.5h`).
- `formatStalenessReport(verdicts): string` — one line per asset plus a
  header, paste-ready for logs and reports.
- `assertVerdictsFresh(verdicts, planOpts?): StalenessVerdict[]` — return the
  verdicts, or throw `StaleOracleError` (carrying verdicts + refresh plan)
  unless every verdict is usable.
- `assertPricesFresh(readings, forkTimestampMs, options?):
  StalenessVerdict[]` — `checkStaleness` + `assertVerdictsFresh`;
  `options` merges `CheckStalenessOptions` and `PlanOracleRefreshOptions`.
  The pre-flight to run before a price-dependent exploit leg.

### Recognising the abort

- `extractMoveAbortCode(err): number | null` — extract a Move abort code
  from `MoveAbort(…, 1502)`, `abort code 1502`, structured
  `abortCode`/`abort_code` fields, and `cause` chains. A bare `1502` buried
  in a gas amount, digest, or address does **not** match.
- `isStaleOracleAbort(err, opts?): boolean` — true for a stale/invalid-price
  abort. Defaults to Navi's 1502; `opts.codes` overrides for other
  protocols. `invalid_price` and explicit stale-price wording also match.
- `explainStaleOracleAbort(err, verdicts?, planOpts?):
  StaleOracleAbortExplanation | null` — `{code, message, remediation, plan}`
  in fence terms, or `null` when the error is something else (so a real
  finding is never mislabelled). Pass verdicts to get the concrete plan.

### Planning and building a refresh

```ts
type OracleRefreshStrategy = 'none-needed' | 'repin-fresh'
  | 'keeper-ptb-replication' | 'feeder-impersonation' | 'investigate-clock'
interface OracleRefreshPlan {
  staleAssets: string[]         // not usable, deduped, reading order
  strategy: OracleRefreshStrategy
  steps: string[]
  stampImpact: string
  warnings: string[]
}
interface PlanOracleRefreshOptions {
  feederCapAvailable?: boolean
  keeperPtbKnown?: boolean
  keeperPermissionless?: boolean  // keeper update callable by anyone
  warpPlannedMs?: number          // a warp is planned before the price leg
}
```

- `planOracleRefresh(verdicts, opts?): OracleRefreshPlan` — rank the honest
  fixes: nothing needed → keeper-PTB replication → feeder impersonation in
  setup → re-pin fresh. Future-dated-only verdicts get `investigate-clock`
  (no refresh fixes a timestamp from the future; check units/Clock first).
  `stampImpact` states the consequence plainly: feeder/keeper impersonation
  in setup is YELLOW; GREEN only if the refresh is permissionless; never
  refresh inside the exploit phase. A planned warp is warned about — it
  makes staleness worse.
- `oracleRefreshCall(spec): OracleRefreshCallSpec` — validate/normalize one
  refresh call. `OracleRefreshCallSpec` extends the PTB `MoveCallTxSpec`
  (minus `tx`/`sender`) with optional `asset`, `label`, and `priceSource`.
  The target must be a real function on the live package version — a guessed
  `update_single_price_for_testing`-style target is a fence, not a refresh.
- `addOracleRefreshCalls(tx, calls): TransactionResult[]` — append refresh
  calls to a `Transaction`; returns each call's result handle.
- `buildOracleRefreshTx(options): OracleRefreshTxResult` — build the
  setup-phase refresh PTB from caller-supplied calls (keeper inputs / feeder
  values at the pin; nothing invented). `options`:
  `{calls, tx?, sender?, phase?: 'setup', strategy?}` — any phase other than
  `'setup'` is refused (`OracleInputError`): a refresh inside the exploit
  phase cannot be called permissionless in the report. More than
  `MAX_ORACLE_REFRESH_CALLS` calls must be split. Returns
  `{tx, callCount, assets, targets, stampImpact, warnings, checklist}`.
  Executing it (as the feeder/keeper actor, in setup) and taint-logging any
  impersonation remain the caller's job — `fork.as()` does the logging.
- `verifyOracleRefresh(before, afterReadings, forkTimestampMs, options?):
  OracleRefreshVerification` — verify a refresh actually landed: every
  previously-unusable asset must now be fresh **and** carry a newer
  timestamp. Returns `{ok, verdicts, stillUnusable, notAdvanced, message}`;
  catches the silent no-op where the tx succeeds but writes the same stale
  timestamp (wrong feed/asset id).
- `assertOracleRefreshed(before, afterReadings, forkTimestampMs, options?):
  OracleRefreshVerification` — `verifyOracleRefresh`, throwing
  `StaleOracleError` when not ok.

### Seed closure

- `ORACLE_SEED_CLOSURE_CHECKLIST: readonly string[]` — the six items in
  short form (live oracle package, PriceOracle + OracleConfig objects,
  feeder cap + holder, keeper PTB shape, validity window per asset,
  asset→coin-type mapping).
- `ORACLE_SEED_CLOSURE_ITEMS: readonly OracleSeedClosureItem[]` and
  `oracleSeedClosureChecklist(): OracleSeedClosureItem[]` — structured form
  (`{id, label, required, why, verify}` per item; the function returns fresh
  copies, safe to annotate).
- `validateOracleSeedClosure(provided): OracleSeedClosureValidation` —
  check a declared closure (record keyed by item id, truthy = seeded, or a
  list of ids/labels) against the checklist: `{complete, present, missing,
  missingOptional}`.
- `formatOracleRefreshChecklist(plan?): string` — render the checklist (and
  plan, when given) as a pre-flight list for logs/reports.

---

## `suiforge/engine` — engine process manager and seed helpers

```js
import { Engine, findBinary, pullEngine, assertLoopbackRpc } from 'suiforge/engine';
```

Most users never import this directly (`createFork` and the CLI wrap it); it
is public for tooling that manages forks itself.

### Constants

```ts
interface EnginePin {
  readonly tag: string            // 'mainnet-v1.85.3' (arm64: '…-arm64')
  readonly manifestDigest: string // 'sha256:…'
  readonly layerDigest: string    // 'sha256:…'
  readonly binarySha256: string   // extracted sui-fork binary itself
}
const ENGINE_PINS: Record<'linux-x64' | 'linux-arm64', EnginePin>
const ENGINE_PIN: EnginePin       // linux-x64 alias of ENGINE_PINS
function enginePinFor(platform?, arch?, pins?): EnginePin | null
const ENGINE_IMAGE: 'mysten/sui-tools'
const DEFAULT_PORT: 9000
const ENGINE_BINARY_IN_IMAGE: 'usr/local/bin/sui-fork'
```

### Loopback guards

```ts
class MainnetRefusalError extends Error
function assertLoopbackRpc(url: string): void
function normalizeLoopbackRpcUrl(url: string): string
function assertLoopbackRpcAddr(rpcAddr: string): { host: string; port: number }
```

Only `127.0.0.1`, `localhost`, and `::1` are allowed (http/https for the URL
form; `host:port` / `[::1]:port` for the addr form, port 1–65535).
`normalizeLoopbackRpcUrl` returns the canonical endpoint actually used:
numeric host (`localhost` → `127.0.0.1`, so no DNS lookup decides the
destination), explicit port, no credentials/query/fragment (those are
refused, as is port 0). `Fork.rpcUrl` is always this canonical form, and
`assertLoopbackRpcAddr('localhost:9000')` returns host `127.0.0.1`.
Anything else — mainnet fullnodes, LAN addresses, `0.0.0.0`, `[::]`, other
`127.0.0.0/8` addresses, unparseable input — throws `MainnetRefusalError`. A fork keeps
mainnet chain identity and Sui transactions carry no chain-id, so this is a
hard safety rail, not a convenience.

### `findBinary(explicit?)` / `readState(stateDir)`

```ts
function findBinary(explicit?: string, opts?: ResolveBinaryOptions): string | null
function resolveBinary(explicit?: string, opts?: ResolveBinaryOptions): ResolvedBinary | null
function readState(stateDir: string): any | null
```

`findBinary` discovery order: explicit argument → `$SUIFORGE_ENGINE` →
`./.suiforge/bin/sui-fork` → `~/.suiforge/bin/sui-fork` → `sui-fork` on
`PATH` (`.exe` on Windows). An explicit path or set `$SUIFORGE_ENGINE` that is
not executable returns `null` rather than falling through to a different
binary. `findBinary` is discovery only, not authorisation:
`resolveBinary` is the gate every execution site must pass — ambient
binaries (project/home/PATH) are sha256-checked against `ENGINE_PINS`
before execution and refused with `EngineTrustError` on mismatch,
while explicit/env binaries are user-named (digest recorded, optional
`$SUIFORGE_ENGINE_SHA256` / `expectedSha256` pin can only narrow
trust). `ResolvedBinary` is `{ path, source, sha256, pinned }` with
`source: 'explicit' | 'env' | 'project' | 'home' | 'path'`
(`isAmbientSource(source)` classifies the last three).
`hashBinaryFile(path)` returns the chunked sha256;
`execVerifiedBinary` / `spawnVerifiedBinary` re-verify the digest
from the executed fd immediately before running a resolved binary;
`engineEnv()` is the scrubbed environment for engine processes.
`readState` reads `<stateDir>/state.json` (passing the file path
itself also works); returns `null` when missing or corrupt.
`isValidEnginePid(pid)` is the state.json pid sanity gate, and
`explainProtocolVersionPanic(logTail, network, checkpoint?)` turns the
upstream protocol-ceiling panic into a named, actionable error (or
`null`). Network helpers `NETWORKS`, `assertNetwork`,
`graphqlUrlForNetwork`, `explorerUrlForNetwork`, and `networkCaveat`
are also re-exported here.

### `class Engine`

```ts
interface ForkConfig {
  network?: 'mainnet' | 'testnet' | 'devnet'  // default 'mainnet'
  checkpoint?: number         // non-negative integer; omitted = latest
  port?: number               // default 9000
  dataDir: string             // required
  seedAddresses?: string[]
  seedObjects?: string[]
  binaryPath?: string
  binarySource?: BinarySource // provenance of binaryPath (ambient = digest-gated)
  binarySha256?: string       // optional expected sha256 (CI pin)
  rpcAddr?: string            // explicit loopback host:port; wins over port
  startTimeoutMs?: number     // default 180_000
}
class Engine {
  constructor(cfg: ForkConfig)
  readonly config: ForkConfig   // normalized config
  readonly rpcUrl: string
  status(): Promise<ForkStatus>
  isRunning(): Promise<boolean>
  start(): Promise<ForkStatus>
  stop(): Promise<void>
  warp(seconds: number): Promise<{ digest?: string; status: ForkStatus }>
  advanceCheckpoint(): Promise<ForkStatus>
}
```

The constructor validates eagerly: `dataDir` required; port integer
1–65535; checkpoint a non-negative integer when given; network one of
`mainnet | testnet | devnet` (custom GraphQL URLs are fenced out — see
[configuration](configuration.md#network));
seed entries `0x` + 1–64 hex (deduplicated case-insensitively); `rpcAddr`
loopback or `MainnetRefusalError`. State lives beside the data dir
(`<dataDir>/../state.json`, `<dataDir>/../engine.log`).

- `status()` — via `sui-fork --json status --rpc-addr host:port`; throws on
  missing binary, CLI failure, or unexpected status shape. `pid` is filled
  from the child/state when known and alive.
- `isRunning()` — `status()` success as a boolean; never throws.
- `start()` — spawn the engine detached (it outlives this process), wait up
  to `startTimeoutMs` for it to answer status, write `state.json`. Idempotent
  when the same fork is already running on the rpc-addr; refuses to adopt a
  fork pinned at a different checkpoint than configured. Throws with the
  engine log tail when the engine exits during start or never answers (and
  attempts cleanup). Seeds are passed as `--address`/`--object` boot
  arguments — an existing `dataDir` seed manifest makes the engine refuse
  re-seeding, even with identical seeds.
- `stop()` — kill the recorded/child pid (SIGTERM, SIGKILL after 10 s).
  Idempotent when nothing is running; removes `state.json` on success.
  Refuses to kill a pid that no longer looks like `sui-fork` (clears the
  stale state instead) and refuses to guess a pid when a fork answers but
  none is recorded.
- `warp(seconds)` / `advanceCheckpoint()` — as the SDK methods, returning
  the resulting status (and warp digest when reported); refresh
  `state.json` when the pid is known. Non-positive warp throws.

### `pullEngine(destDir)` / `extractTarGzEntry(tarGz, entryPath)`

```ts
interface PullEngineResult {
  path: string; version: string; digest: string
  tag: string; manifestDigest: string; layerDigest: string
}
function pullEngine(destDir: string): Promise<PullEngineResult>
function extractTarGzEntry(tarGz: Buffer, entryPath: string): Buffer | null
```

`pullEngine` downloads the pinned binary from Docker Hub without Docker
(anonymous token → manifest → layer containing `usr/local/bin/sui-fork` →
sha256 verification → extract that one file into `destDir`). Both
linux/x64 and linux/arm64 are fully digest-pinned (manifest, layer, and
extracted-binary sha256 in `ENGINE_PINS`); non-Linux platforms are
refused up front. Network/verification failures throw. `extractTarGzEntry`
extracts one exact-path entry from a `.tar.gz` buffer (ustar + pax `path=` +
GNU longname; nothing written to disk), or `null` when absent.

### Seed helpers (autoseed)

Pure/offline helpers that make the seed set explicit before boot and turn
missing-seed failures into a paste-ready `suiforge.toml` fix. Canonical form
here strips leading zeros (`0x000…006` → `0x6`) so equivalent spellings
dedupe. Types: `SeedKind`, `SeedListInput` (single id, iterable, or
null/undefined), `SeedInput`, `SeedManifestInput`, `RequiredSeedsInput`,
`InvalidSeedEntry`, `SeedSuggestion`, `MissingSeed`, `SeedPreflight`,
`MissingSeedClassification` — shapes are as named in the source; the
functions below are the contract.

- `isValidSeedId(value): value is string` — syntactic `0x` + 1–64 hex check.
- `InvalidSeedError` — thrown by the strict helpers below. (The autoseed
  module's `normalizeSeedId` is **not** re-exported from `suiforge/engine` —
  see the seed-guard one below, which has different semantics.)
- `SEED_OBJECTS_OVER_ADDRESSES_WARNING: string` — the standing guidance to
  prefer seeding object IDs over whole addresses.
- `suggestSeeds(input?): SeedSuggestion` — suggest a manifest from what a
  test touches (`{addresses?, objects?, ptbObjectIds?}`; PTB ids merge into
  `seedObjects`). Never throws on bad entries: they are collected in
  `invalid` with `ok: false`, valid entries are still suggested, duplicates
  counted in `duplicatesRemoved`, order first-seen.
- `formatSeedTomlSnippet({seedAddresses?, seedObjects?}): string` — render
  `suiforge.toml` lines for a seed set (only non-empty kinds), with header
  comments carrying the merge-don't-duplicate-key and fresh-data-dir
  gotchas.
- `preflightSeedCheck(manifest, required?): SeedPreflight` — check a boot
  manifest (any of the `seedAddresses`/`seed_addresses`/`addresses`
  spellings; null/undefined = empty) against required seeds. Returns
  `{ok, missing, missingAddresses, missingObjects, fixSnippet, warnings}`.
  Unlike `suggestSeeds` it **throws** `InvalidSeedError` on malformed ids in
  either argument.
- `extractPtbObjectRefs(txData): PtbRefExtraction` — object refs a PTB
  touches, with roles (gas-payment / shared / owned / …).
  `suggestSeedClosure(input)` builds the seed suggestion from PTB refs
  plus address/object inputs; `assertSeeded(manifest, required)` throws
  `UnseededError` when required seeds are missing;
  `explainMissingSeedError(err)` / `toLoudUnseededError(err)` turn
  engine missing-seed failures into loud, actionable errors.
  `SYSTEM_SEED_IDS` is the always-relevant system-object id set.
- `classifyMissingSeedError(err): MissingSeedClassification | null` —
  classify an error as missing-seed (`'high'` confidence when the message
  names seeding, `'medium'` for fork symptoms like object-not-found or no
  gas coins), with a hint and, when an id is identified, a paste-ready
  `fixSnippet`; `null` when it is not a seed failure. Also recognises
  seed-manifest mismatch.

### Seed guardrails (seed-guard)

Pure, offline checks for before engine spawn. `validateSeedManifest` never
throws on bad user input; the numeric helpers throw on programmer error.

- `SEED_WARN_THRESHOLD = 1_000`, `SEED_ERROR_THRESHOLD = 10_000` — total-seed
  warn/refuse thresholds.
- `SEED_COST_MODEL` — heuristic planning numbers (`baseSeconds: 2`,
  `secondsPerAddress: 0.25`, `secondsPerObject: 0.02`, byte estimates).
  Order-of-magnitude, **not measurements**: real cost depends on how many
  objects each seeded address owns.
- `validateSeedManifest(input): SeedManifestResult` — `{ok, warnings,
  errors, counts: {addresses, objects, total}}`. Invalid entries are
  errors; duplicates within a list (canonical comparison) warn; the same id
  in both lists is not flagged; total over the warn/error thresholds
  warns/errors; an empty manifest warns (unseeded reads return silently
  empty). Input accepts `addresses`/`objects` or `seedAddresses`/
  `seedObjects` arrays.
- `pickWhaleCoin(coins): T | null` — the largest **single** coin (the one a
  `deal()`/gas payment can actually spend; totals and address balance are
  not spendable via `splitCoins`). Returns the original object, or `null`
  for empty/nullish input or all-zero balances. Ties break by ascending
  object id, then input order; input is not mutated; malformed balances
  throw rather than being skipped. Coin shape: `WhaleCoinLike`
  (`objectId?`/`coinObjectId?`/`id?`, `balance?`/`amount?` as
  bigint/number/string).
- `estimateSeedCost(counts): SeedCostEstimate` — linear heuristic from
  counts or the seed arrays themselves: `{addresses, objects, total,
  estimatedSeconds, estimatedBytes, level: 'ok'|'warn'|'error', summary}`.
  The summary states it is a heuristic.

Also re-exported: `assertSeedManifest` (throwing `SeedGuardError`),
`isSeeded` / `assertSeededId`, `summarizeWhaleCoins` /
`assertWhaleCoin`, and `estimateSeedArgvBytes` with `SEED_ARGV_BYTES`
(engine argv cost of a seed manifest). The seed-guard module's
`normalizeSeedId` (padded canonical form, `null` on invalid) and its
`SeedManifestInput`/`SeedManifestResult`/`SeedCounts`/
`SeedCostEstimate`/`WhaleCoinLike` types are source-level; the functions and
constants above are what `suiforge/engine` re-exports.

### Engine health

- `pinnedEngineVersion(): string` — version the pin expects (`'1.85.3'`).
- `sniffBinaryFormat(path): string | null` — human label from the first
  bytes (`linux/x86-64 ELF`, `linux/aarch64 ELF`, `Mach-O`,
  `script (shebang)`, …) or `null` when unreadable/unrecognised. The pinned
  engine is a Linux ELF; on macOS it cannot run natively.
- `checkEngineHealth(opts?): Promise<EngineHealthCheck[]>` — health board
  (`{name, ok, detail}` per check): binary-exists, binary-executable,
  version-runs, version-matches-pin, port, platform. `opts`:
  `{binaryPath?, port? = 9000, timeoutMs? = 10_000}`. An explicitly named
  binary (option or `$SUIFORGE_ENGINE`) is checked as-is, even when broken.
  `suiforge doctor` runs this board (checks surfaced as
  `engine <name>`) alongside config semantics and the warn-only
  `sui compiler` check — see
  [cli-reference.md](cli-reference.md#suiforge-doctor). An unverified
  ambient binary is reported, never probe-executed.
