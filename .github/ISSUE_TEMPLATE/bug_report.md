---
name: Bug report
about: Something in ForkSUI behaves wrongly (not a security vulnerability — see SECURITY.md for those)
title: "[bug] "
labels: bug
assignees: ''
---

<!--
Security-sensitive? A loopback-guard bypass, real-key exposure, publish
writing outside the fork, or a fail-open GREEN stamp must NOT be filed
publicly — report privately per SECURITY.md:
https://github.com/kaveyjoe/ForkSUI/security/advisories/new

Never paste a real private key, mnemonic, or keystore contents.
-->

## What happened

<!-- What you did, what you expected, what actually happened. -->

## Reproduction

<!-- Exact commands, and the smallest *.fork.js / config that reproduces it.
     Pin the checkpoint: a fork result without a checkpoint is not reproducible. -->

```bash
forksui init --checkpoint <N>
forksui start
# …
```

`forksui.toml` (redact anything private):

```toml
network = "mainnet"
checkpoint =
port =
seed_addresses = []
seed_objects = []
# whale =
```

## Actual output

<!-- Verbatim output, including the fidelity banner / stamp line if shown.
     --json output is welcome. -->

```
```

## Environment

- ForkSUI version: <!-- forksui --version -->
- Engine: <!-- forksui engine status (version + digest) -->
- Node version: <!-- node --version -->
- OS / arch: <!-- e.g. Ubuntu 24.04 x86-64, macOS arm64 (Linux VM?) -->
- `sui` CLI version (Move publish/build issues only): <!-- sui --version -->

## Fidelity check

<!-- ForkSUI non-guarantees (README): no epoch advance, fictional validator
     set, frozen randomness, seed-bounded enumeration, serial ordering,
     external systems not forked. -->

- [ ] This is not one of the documented non-guarantees above — or ForkSUI
      claims otherwise somewhere (link/quote it; wording bugs are real bugs).
- [ ] Everything my test enumerates or reads balances for was seeded at
      fork start (empty unseeded reads mean "not seeded", not "holds nothing").
- [ ] No real keys/funds were involved; the fork was loopback-only.
