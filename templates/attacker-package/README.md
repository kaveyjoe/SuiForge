# Attacker package template

Starting point for a SuiForge proof-of-concept exploit package: copy this
directory, rename the package in `Move.toml`, and extend
`sources/attacker.move`. As shipped it is a real compilable shape, not a
placeholder: `AttackerState` (owner-checked counters + SUI vault),
`create`, `record_call` (evidence counter), `skim<T>` (generic coin
pass-through for PTB composition against a protocol object), and
`deposit_sui`/`withdraw_sui`, with `sui move test` unit tests. Add the
target-specific call either in the PTB between protocol legs or in this
module with the target package as a `Move.toml` dependency pinned to its
mainnet package ID. The package is meant to interact, across multiple
transactions, with forked mainnet protocol objects at a pinned checkpoint.
For ready-made shapes, see the sibling templates:
[`../flash-loan/`](../flash-loan/) and [`../fake-coin/`](../fake-coin/).

> Exact state, exact execution — not exact network, time, randomness, or economics.

## Publish onto the fork

Publish-on-fork is a first-class SuiForge flow, executed end-to-end in
`examples/move-counter`:

```sh
# fork running, publisher address seeded at fork start
suiforge publish templates/attacker-package --as <seeded-addr>
```

Or from a fork test, via the SDK (`publishPackage` from `suiforge/move`) —
that is how `examples/move-counter/counter.fork.js` does it, and it keeps
publish inside the taint journal so the stamp can see it. Either way the
build is compiler-only (`sui move build`; `sui` CLI on PATH or
`SUIFORGE_SUI=/path/to/sui`), the Publish PTB is submitted by SuiForge, and
the record lands in `.suiforge/Pub.fork.toml` only.

Compile-check without publishing (compiler only, writes `build/`):
`sui move build --path templates/attacker-package` and
`sui move test --path templates/attacker-package`. Publishing is the
`suiforge publish` / `publishPackage` flow above — never
`sui client publish`.

Honest limits: custom upgrade policies are not supported; if your PoC
needs an upgrade, say so in the report and state how it was proven.

**Never run `sui client publish` (or `sui client upgrade`) against a
fork.** The fork keeps mainnet chain identity, so the Sui CLI believes the
fork *is* mainnet and can overwrite your real `Published.toml` `[mainnet]`
entry — corrupting your mainnet deployment records while you think you
are only touching a local fork. The same replay hazard is why SuiForge
refuses non-loopback RPC endpoints and never loads real keystore keys.
Never point real keys at a fork.

## Layout

```
attacker-package/
├── Move.toml            # package manifest (edition 2024, attacker = 0x0)
├── README.md            # this file
└── sources/
    └── attacker.move    # AttackerState + skim/record_call/vault shape
```

No git dependency: with edition 2024 the Sui framework (0x1/0x2) is an
implicit compiler-bundled dependency, so builds work offline against the
mainnet framework addresses. Add a dependency only for a target protocol
package you must call by type, pinned to its mainnet package ID.

## Writing the PoC around this package

- Publish and create attacker state in the **setup** phase
  (`fork.phase('setup')`); switch to `fork.phase('exploit')` for the
  sequence anyone could run. The stamp reads the taint journal:
  cheatcodes in setup stamp 🟡 YELLOW, privileged steps inside the
  exploit stamp 🔴 RED, a clean permissionless exploit stamps 🟢 GREEN.
- Assert impact from object/balance state (`expectBalance`,
  `expectDrain`, `expectFrozen`, …), not from "the call didn't abort".
- Seed every object/address the package enumerates or reads balances
  for, at fork start; unseeded enumeration is silently empty.

## Fidelity reminders for attacker packages

- Impersonation manufactures consent: if your exploit only works as an
  impersonated UpgradeCap/multisig/timelock holder, that is privileged
  setup or a watermarked exploit step in the report — not a
  permissionless finding.
- Warp moves the Clock only; epoch-gated logic (rewards, validator
  rotation, Walrus epoch) cannot be proven by warp.
- Randomness (`0x8`) on the fork has no DKG: a fork "win" proves the
  payout path, not exploitability.
- Validator/staking economics on the fork are artifacts of a fictional
  one-validator set.
- The published package ID, versions, and digests are fork-local
  artifacts. This list is a reminder, not the full contract — see the
  root README's non-guarantees before filing anything.
