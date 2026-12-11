# Attacker package template

Placeholder Move package for ForkSUI proof-of-concept exploits: copy this
directory, rename the package, and put your exploit entry points in
`sources/attacker.move` (flash-loan receiver, fake-coin minter, callback
wrapper, …). The package is meant to interact, across multiple
transactions, with real mainnet protocol objects on a checkpoint-pinned
fork.

> Exact state, exact execution — not exact network, time, randomness, or economics.

## Status in ForkSUI 0.1.0 — read before publishing anything

Attacker-package publish/upgrade is **not yet a first-class ForkSUI
subsystem** in 0.1.0. This directory is a placeholder template, not a
working publish flow.

**Never run `sui client publish` (or `sui client upgrade`) against a
fork.** The fork keeps mainnet chain identity, so the Sui CLI believes the
fork *is* mainnet and can overwrite your real `Published.toml` `[mainnet]`
entry — corrupting your mainnet deployment records while you think you
are only touching a local fork. The same replay hazard is why ForkSUI
refuses non-loopback RPC endpoints and never loads real keystore keys.

Until the publish subsystem lands, structure PoCs as PTBs from the SDK
(`fork.as(...)` / `fork.ephemeral()` + `Transaction.moveCall`) against the
real mainnet packages already on the fork, and keep this template for the
exploit logic you will publish once publish/upgrade is supported.

## Layout

```
attacker-package/
├── Move.toml            # package manifest (edition 2024, attacker = 0x0)
├── README.md            # this file
└── sources/
    └── attacker.move    # placeholder module — replace with exploit code
```

## Fidelity reminders for attacker packages

- Impersonation manufactures consent: if your exploit only works as an
  impersonated UpgradeCap/multisig/timelock holder, that is privileged
  setup or a watermarked exploit step in the report — not a permissionless
  finding.
- Warp moves the Clock only; epoch-gated logic (rewards, validator
  rotation, Walrus epoch) cannot be proven by warp.
- Randomness (`0x8`) on the fork has no DKG: a fork "win" proves the
  payout path, not exploitability.
- Seed every object/address your package enumerates or reads balances
  for; unseeded enumeration is silently empty.
