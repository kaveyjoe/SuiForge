# move-counter — Move testing on a mainnet fork (worked example)

The smallest end-to-end proof that SuiForge is a real test system for Move
against forked mainnet state, not a fresh localnet. `counter.fork.js`
drives `sources/counter.move` through:

1. **Publish** a brand-new Move package onto a checkpoint-pinned mainnet
   fork — compiler only (`sui move build`), Publish PTB submitted by
   SuiForge (`publishPackage` from `suiforge/move`), record in
   `.suiforge/Pub.fork.toml`. Never `sui client publish`: the CLI believes
   the fork is mainnet and can overwrite your real `Published.toml`
   `[mainnet]` entry.
2. **Create** a shared `Counter`, **increment** it (+1, +41 → 42), assert
   events and on-chain object state after each transaction.
3. **Abort**: `increment_by(0)` and a zero-value deposit abort
   `EZeroAmount` (code 0), asserted with `expectAbort`.
4. **Forked Clock**: `record_timestamp` reads the fork's copy of the
   mainnet Clock object `0x6`; `fork.warp(3600)` advances it by ~3600 s
   and the delta is asserted from object state. Warp moves the Clock
   only — epoch, validators, and rewards do not move.
5. **Forked SUI**: 0.001 SUI is split from the impersonated actor's
   forked mainnet coin objects and deposited into the new package's
   vault; the vault balance is asserted from the Counter object's BCS.

Executed green at 0.1.0 against checkpoint 354795672 (part of the 39/39
real-fork e2e run; package ID and digests from that run are fork-local
artifacts, not mainnet facts).

## Prerequisites

- SuiForge built/installed (`npm install && npm run build` in the repo, or
  `npx suiforge` once installed as a package).
- A `sui` CLI on PATH (or `SUIFORGE_SUI=/path/to/sui`) — **compiler only**.
- A seeded actor holding SUI (see below). No real keys: the actor is
  impersonated, and SuiForge never loads a keystore.

## Run

From the SuiForge product root:

```sh
suiforge engine pull
suiforge init --checkpoint 354795672
# suiforge.toml: seed_addresses = ["0xc69be1643c03894535d653664282da5ef18ecce0c996c634d2cf012f0c66eb6f"]
suiforge start
suiforge test examples/move-counter
suiforge report          # Markdown draft + stamp from the run record
suiforge stop
```

Expected shape of a pass: the runner prints the test result and the
mainnet-equivalence stamp (this example impersonates its actor in setup,
so expect 🟡 YELLOW — it proves mechanics, not a permissionless exploit),
and the run record lands in `.suiforge/runs/`.

## Actor, seeding, and gas — the parts that bite

- The actor must be **seeded at fork start** and hold SUI coin objects:
  enumeration/balances are seed-bounded on the fork, and an unseeded
  address enumerates silently empty ("not seeded", not "holds nothing").
  Override the default actor with `SUIFORGE_ACTOR=0x…` (it must likewise
  be seeded before `suiforge start`).
- The actor needs ~1.2 SUI **total** balance: publish computation alone
  measured 1,030,100,000 MIST at gas price 100 for this package on the
  fork @354795672, charged largely against address balance (the seeded
  Gate0 actor holds only ~0.033 SUI in coin objects but 109 SUI total).
  `publishPackage` presets gas payment + a 2 SUI budget backed by coin
  objects + address balance for exactly this reason.
- PTBs are built offline, so shared-object arguments must be resolved
  refs (`tx.sharedObjectRef({objectId, initialSharedVersion, mutable})`,
  or `resolveObjectArg(fork, tx, id)` / `clockArg(tx)` from
  `suiforge/move`), not bare `tx.object(id)` — that fails at build time
  with "No sui client passed to Transaction#build".

## Package notes

No declared git dependency: with edition 2024 the Sui framework
(0x1/0x2) is an implicit dependency, so this package needs no git
fetch for framework linkage and links against the mainnet framework
addresses. A cold Move package cache can still make the compiler
resolve the implicit framework — builds are not guaranteed
network-free; declared git dependencies warn pre-build and are
refused under `SUIFORGE_OFFLINE=1`. `Move.lock` is
checked in for reproducibility; `build/` is generated and disposable.
Do not add a git Sui-framework dependency — it would pin a possibly
different framework revision than the fork's protocol version.

## Troubleshooting

- **Empty coins / zero balance for the actor** → it was not seeded, or
  was seeded after `start`. Fix `suiforge.toml`, restart the fork.
- **Publish gas failure** → actor total balance too low at this
  checkpoint; pick a better-funded seeded actor via `SUIFORGE_ACTOR`.
- **`sui` not found** → install the Sui CLI or set `SUIFORGE_SUI`.
  SuiForge uses it as a compiler only; it never submits through it.
- **Clock delta assertion off** → another test warped the shared fork;
  rerun against a fresh fork for a clean pin.

## Fidelity

Exact state, exact execution — not exact network, time, randomness, or
economics. The published package ID, object versions, and digests are
fork-local artifacts. The actor is impersonated (empty-signature
execution, taint-logged as setup), so this example proves the
publish/call/Clock/coin mechanics — it is not a permissionless-exploit
demonstration. See the root README's non-guarantees for the full list.
