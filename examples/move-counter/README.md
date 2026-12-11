# move-counter — Move testing on a mainnet fork (worked example)

The smallest end-to-end proof that ForkSUI is a real test system for Move
against mainnet state, not a fresh localnet:

1. **Publish** a brand-new Move package (`sources/counter.move`) onto a
   checkpoint-pinned mainnet fork — compiler only (`sui move build`),
   Publish PTB submitted by ForkSUI, record in `.forksui/Pub.fork.toml`.
   Never `sui client publish`: the CLI believes the fork is mainnet and
   can overwrite your real `Published.toml` `[mainnet]` entry.
2. **Create** a shared `Counter`, **increment** it (+1, +41 → 42), assert
   events and on-chain object state after each transaction.
3. **Abort**: `increment_by(0)` and a zero-value deposit abort
   `EZeroAmount` (code 0), asserted with `expectAbort`.
4. **Real Clock**: `record_timestamp` reads the actual mainnet Clock
   object `0x6`; `fork.warp(3600)` advances it by ~3600s and the delta is
   asserted from object state. Warp moves the Clock only — epoch,
   validators and rewards do not move.
5. **Real SUI**: 0.001 SUI is split from the impersonated actor's actual
   mainnet coin objects and deposited into the new package's vault;
   vault balance is asserted from the Counter object's BCS.

## Run

From the forksui product root, with a `sui` CLI on PATH (or
`FORKSUI_SUI=/path/to/sui`; compiler only):

```sh
forksui engine pull
forksui init --checkpoint 354795672
# forksui.toml: seed_addresses = ["0xc69be1643c03894535d653664282da5ef18ecce0c996c634d2cf012f0c66eb6f"]
forksui start
forksui test examples/move-counter
```

The actor must be seeded at fork start and hold SUI coin objects
(enumeration/balances are seed-bounded on the fork). Override with
`FORKSUI_ACTOR=0x…`. It also needs ~1.2 SUI **total** balance: publish
computation alone measured 1,030,100,000 MIST at gas price 100 for this
package on the fork @354795672, charged largely against address balance
(the seeded Gate0 actor holds only ~0.033 SUI in coin objects but
109 SUI total). `publishPackage` presets gas payment + a 2 SUI budget
backed by coin objects + address balance for exactly this reason.

PTBs are built offline, so shared-object arguments must be resolved
refs (`tx.sharedObjectRef({objectId, initialSharedVersion, mutable})`,
or `resolveObjectArg(fork, tx, id)` / `clockArg(tx)` from
`src/move`), not bare `tx.object(id)` — that fails at build time with
"No sui client passed to Transaction#build".

No git dependency: with edition 2024 the Sui framework (0x1/0x2) is an
implicit compiler-bundled dependency, so `sui move build` works offline
and links against the mainnet framework addresses. `Move.lock` is
checked in for reproducibility; `build/` is generated and disposable.

## Fidelity

Exact state, exact execution — not exact network, time, randomness, or
economics. The published package ID, object versions and digests are
fork-local artifacts. The actor is impersonated (empty-signature
execution, taint-logged as setup), so this example proves the
publish/call/clock/coin mechanics — it is not a permissionless-exploit
demonstration.
