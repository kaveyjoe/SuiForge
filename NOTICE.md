# NOTICE

ForkSUI is Copyright (c) 2026 Bibek Kandel / SuiZero and is licensed under
the MIT License — see [LICENSE](LICENSE).

## Third-party components

ForkSUI is a wrapper and developer-experience layer. It does **not**
reimplement the Sui execution engine. The components below remain the
property of their respective owners and are governed by their own licenses;
nothing in ForkSUI's MIT license relicenses them.

### Mysten Labs — `sui-fork` / Simulacrum (Apache License 2.0)

The fork engine ForkSUI runs is Mysten Labs' `sui-fork`, built on
Simulacrum, from the Sui codebase:

- Upstream: <https://github.com/MystenLabs/sui>
- License: Apache License 2.0
  (<https://www.apache.org/licenses/LICENSE-2.0>)
- Copyright: Mysten Labs, Inc. and contributors.

ForkSUI does not vendor or redistribute the `sui-fork` binary in this
repository or in the npm package. `forksui engine pull` downloads the
digest-pinned `mysten/sui-tools` image layer (pinned
`mainnet-v1.85.3`, `sui-fork 1.85.3`), verifies its sha256 against the pin
in the source, and extracts the binary locally on your machine. Your use of
that binary is under the Apache License 2.0. If you redistribute a ForkSUI
bundle that includes the engine binary, you must include the Apache 2.0
license text and preserve Mysten's copyright and attribution notices, as
that license requires.

### Mysten Labs — `@mysten/sui` SDK (Apache License 2.0)

ForkSUI depends on the `@mysten/sui` TypeScript SDK (pinned in
`package.json`), Copyright Mysten Labs, Inc., licensed under the Apache
License 2.0. It is installed from npm as a normal dependency and is not
vendored here.

## Trademarks and affiliation

"Sui" and the Sui logo are trademarks of Mysten Labs, Inc. ForkSUI is an
independent open-source project by SuiZero. **ForkSUI is not affiliated
with, endorsed by, or sponsored by Mysten Labs.** References to Sui,
`sui-fork`, Simulacrum, and `@mysten/sui` are nominative — they identify
the upstream software ForkSUI interoperates with.

## Fidelity reminder

Attribution is not endorsement, and a fork is not mainnet:

> Exact state, exact execution — not exact network, time, randomness, or
> economics.

See the README's non-guarantees before relying on any fork result.
