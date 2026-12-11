# Changelog

All notable changes to ForkSUI are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-11

First release. ForkSUI by SuiZero: an exact mainnet fork for Sui, wrapping
Mysten's `sui-fork` engine (pinned `mysten/sui-tools:mainnet-v1.85.3`,
`sui-fork 1.85.3`) behind a security-researcher CLI, SDK, test runner, and
report exporter.

> Exact state, exact execution — not exact network, time, randomness, or economics.

### Added

- **Engine adapter** — digest-pinned engine acquisition (`forksui engine
  pull`, extracted from the pinned `mysten/sui-tools` image layer, sha256
  verified, no Docker required), checkpoint-pinned fork start/stop/status,
  clock warp, and checkpoint advance. Loopback-only RPC guard:
  `MainnetRefusalError` for any non-loopback endpoint.
- **CLI** (`forksui`) — `init`, `start`, `stop`, `status`, `warp`,
  `advance`, `test`, `run`, `report`, `doctor`, `engine pull|status`;
  `--json` output; `forksui.toml` config (network, checkpoint, port,
  seed addresses/objects, whale); state under `.forksui/`.
- **SDK** (`forksui`) — `createFork`, impersonation via `fork.as(address)`
  (empty-signature execution, input checks preserved), `fork.ephemeral()`,
  `fork.deal()`, `fork.warp()`, `fork.advanceCheckpoint()`,
  `fork.snapshot()` / `fork.revert()`, and `expectAbort` / `expectEvent` /
  `expectBalance` assertions. Every privileged operation is recorded in a
  taint journal tagged by setup vs. exploit phase.
- **Test runner** (`forksui/test`) — discovers `*.fork.js` / `*.fork.mjs`
  modules exporting `async (fork, t) => {}` and runs them against the fork.
- **Report export** — run records under `.forksui/runs/` and
  `forksui report` Markdown with pinned checkpoint, exact rerun command,
  transaction journal, setup-vs-exploit taint split, balance table,
  proves / does-not-prove section, and the mandatory fidelity footer.
- **Examples** — `examples/basic.fork.js`,
  `examples/impersonate-warp.fork.js`.
- **Templates** — `templates/attacker-package/` placeholder Move package.

### Known gaps (honest list, see README)

- No epoch advance in the stock engine: warp moves the Clock (`0x6`) only —
  `ctx.epoch()`, validator rotation, JWKs, deny-list, reference gas price,
  and reward distribution do not move.
- Validator set is fictional on the fork (one local validator): staking
  rewards, exchange rates, and total stake are fork artifacts.
- Randomness (`0x8`) has no DKG on the fork: frozen/predictable.
- Enumeration and balances are seed-bounded: unseeded addresses enumerate
  silently empty, and the stock balance APIs (`getBalance`/`getCoins`) are
  broken against the fork — seed what you read, and use the SDK's
  balance helpers.
- External systems are not forked: bridges, Walrus epoch/committee, oracle
  keepers, Seal key servers, anything off-chain.
- Attacker-package publish/upgrade is a template placeholder in 0.1.0, not
  yet a first-class SDK subsystem. Never use `sui client publish` against a
  fork — it believes the fork is mainnet and can overwrite your real
  `Published.toml` `[mainnet]` entry.

[Unreleased]: https://keepachangelog.com/en/1.1.0/
[0.1.0]: https://keepachangelog.com/en/1.1.0/
