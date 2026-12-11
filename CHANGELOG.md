# Changelog

All notable changes to SuiForge are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed
- **Renamed ForkSUI → SuiForge** — The Sui Mainnet Testing Framework
  (Fork. Execute. Simulate. Verify.). Clean break, no legacy aliases:
  package/bin `suiforge`, config `suiforge.toml`, state `.suiforge/`,
  env `SUIFORGE_*`, error codes `SUIFORGE_*`. Migration: rename your
  config file and state directory, update imports and env vars.
- Docs consolidated to one clean set (walkthrough/examples-guide
  folded into quickstart, FAQ into troubleshooting, test matrix into
  fidelity); internal process docs removed from the shipped tree;
  tarball is bin/dist/README/LICENSE/NOTICE/CHANGELOG/docs/examples/
  templates only.

### Added
- Professional README, consolidated docs set, license/notice/security/
  contributing/code-of-conduct, issue/PR templates.
- Oracle/autoseed/trace/impact/upgrade hardening with tests.
- Repository and packaging polish: `NOTICE.md` (Mysten `sui-fork` /
  Simulacrum and `@mysten/sui` Apache-2.0 attribution; SuiForge is not
  affiliated with Mysten Labs), `SECURITY.md`, `CONTRIBUTING.md`,
  `CODE_OF_CONDUCT.md` (Contributor Covenant 2.1), GitHub issue/PR
  templates, and `package.json` homepage/repository/bugs metadata.
- Gap-audit completion waves: filesystem safe-write/symlink refusal,
  engine binary provenance + digest gate (both arches pinned), config
  validation enforcement, stale-pin YELLOW at both stamp sites, Move
  compiler pin/probe/record, doctor engine-health board,
  `tx.object(id)` auto-resolution, `dealCoin()` executor,
  dynamic-field helpers, CI workflow (Node 20/22/24 + pack smoke),
  `prepare` build for git installs.
- Stamp fidelity auto-taint: `Actor.execute` journals
  randomness (0x8) / validator-read (0x5) / epoch dependence it can
  detect in the PTB, in the current phase — no silent GREEN over
  frozen randomness or fictional validator state. Transitive reads
  inside a called package remain undetectable and are fenced in the
  GREEN wording.

### Fixed
- Stamp fail-closed, loopback redirect, expectAbort false positives,
  tx-bytes sender/gas-owner taint, report stamp recomputation,
  address-seeding retention fence (explicit seedObjects in e2e).
- Haedal acceptance scaffold no longer fake-passes without env (throws
  SKIP like Navi); `acceptance/` is excluded from default test
  discovery. Report watermark now uses the stamp's marker set, so a
  RED stamp always watermarks. Tarball no longer ships `tests/`,
  `scripts/`, or internal audit docs.

## [0.1.0] - 2026-12-11

First release. SuiForge by SuiZero: a mainnet-fork test system for Sui,
wrapping Mysten's `sui-fork` engine (pinned
`mysten/sui-tools:mainnet-v1.85.3`, `sui-fork 1.85.3`; SDK
`@mysten/sui 1.45.2`) behind a security-researcher CLI, SDK, test runner,
and report exporter. Verified at release: strict `tsc` clean, unit
suite passing (e2e-guarded skips; count in CI), 39/39 real-fork e2e tests at pinned
checkpoint 354795672, and a clean-directory `npm pack` install +
quickstart run.

> Exact state, exact execution — not exact network, time, randomness, or economics.

### Added

- **Engine adapter** (`suiforge/engine`) — digest-pinned engine acquisition
  (`suiforge engine pull`, extracted from the pinned `mysten/sui-tools`
  image layer over the registry API, sha256 verified, no Docker required),
  checkpoint-pinned fork start/stop/status, clock warp, and checkpoint
  advance. Loopback-only RPC guard: `MainnetRefusalError` for any
  non-loopback endpoint, covered by a permanent test. Seed-manifest
  helpers: auto-seed suggestions, seed validation/cost guard, and
  missing-seed error classification.
- **CLI** (`suiforge`) — `init`, `start`, `stop`, `status`, `warp`,
  `advance`, `test`, `run`, `publish`, `report`, `doctor`,
  `engine pull|status`; `--json` output on every command; exit codes
  `0` ok / `1` test failure / `2` usage / `3` infrastructure /
  `4` seed-or-abort; `suiforge.toml` config (network, checkpoint, port,
  seed addresses/objects, whale) with schema validation; state under
  `.suiforge/` (`data/`, `state.json`, `runs/`, `bin/`).
- **SDK** (`suiforge`) — `createFork` (attach to a running loopback fork or
  own the engine), impersonation via `fork.as(address)` (empty-signature
  execution, input/ownership/capability checks preserved),
  `fork.ephemeral()`, `fork.deal()` (whale-funded transfer, not minting),
  `fork.warp()`, `fork.advanceCheckpoint()`, `fork.snapshot()` /
  `fork.revert()` (owned-engine mode), `fork.phase('setup'|'exploit')`,
  and `expectAbort` / `expectEvent` / `expectBalance` assertions plus
  impact assertions (`expectDrain`, `expectFrozen`, `expectBricked`,
  balance-delta measurement). Every privileged operation is recorded in a
  taint journal tagged by setup vs. exploit phase.
- **Mainnet-equivalence stamp** (`suiforge/stamp`) — GREEN / YELLOW / RED
  computed from the taint journal on every `test`/`run`, stored in the run
  record and printed at the top of the report. Fail-closed: unknown
  exploit steps stamp RED.
- **Move publish-on-fork** (`suiforge/move`, `suiforge publish <dir> --as
  <seeded-addr>`) — compiler-only build (`sui move build`, never
  `sui client publish`), Publish PTB submitted by SuiForge, fork-local
  record in `.suiforge/Pub.fork.toml`, `Published.toml` hash-guarded,
  UpgradeCap handling, PTB helpers (`resolveObjectArg`, `clockArg`,
  `moveCall`). Executed end-to-end in `examples/move-counter`. Upgrade
  helpers are unit-tested; no live upgrade e2e yet, and custom upgrade
  policies are not supported.
- **Test runner** (`suiforge/test`) — discovers `*.fork.js` / `*.fork.mjs`
  modules exporting `async (fork, t) => {}` and runs them against the
  fork, with the stamp printed per run.
- **Report export** — run records under `.suiforge/runs/` and
  `suiforge report` Markdown with stamp header, pinned checkpoint, exact
  rerun command, transaction journal, setup-vs-exploit taint split,
  balance table, proves / does-not-prove section, and the mandatory
  fidelity footer. A draft for human verification before filing — not a
  submission by itself.
- **Balance proxy** (`suiforge/proxy`) — synthesized balance reads over the
  surface that works on the fork (stock `getBalance`/`getCoins` throw
  against `sui-fork`), with loud `UnseededAddressError` instead of silent
  empty results. `getCoinInfo` decimals are unknown for non-SUI coins.
- **Oracle helpers** (`suiforge/oracle`) — price-staleness checks against
  fork time, stale-oracle abort detection, refresh planning, and a
  seed-closure checklist for oracle-dependent protocols.
- **Examples** — `examples/basic.fork.js`,
  `examples/impersonate-warp.fork.js`, and `examples/move-counter/`
  (publish → create/increment → abort assertions → Clock warp → real-SUI
  vault deposit, asserted from object state).
- **Templates** — `templates/attacker-package/`,
  `templates/flash-loan/` (hot-potato receiver skeleton), and
  `templates/fake-coin/` (mintable hostile-token coin), all publishable
  onto a fork via `suiforge publish`.
- **Docs** — consolidated set under `docs/` (quickstart, CLI/SDK
  reference, configuration, cheatcodes, fidelity, security,
  architecture, troubleshooting); benchmark script
  `scripts/bench.mjs` (measured at release on the build VM: cold boot
  2.60 s, ~55 MiB RSS — measured numbers, not guarantees).

### Known gaps (honest list, see README)

- No epoch advance in the stock engine: warp moves the Clock (`0x6`) only —
  `ctx.epoch()`, validator rotation, JWKs, deny-list, reference gas price,
  and reward distribution do not move. Epoch-gated bugs (e.g. reward
  distribution, Walrus epoch) cannot be proven end-to-end today.
- Validator set is fictional on the fork (one local validator): staking
  rewards, exchange rates, and total stake are fork artifacts.
- Randomness (`0x8`) has no DKG on the fork: frozen/predictable. A fork
  "win" proves the payout path, not exploitability.
- Enumeration and balances are seed-bounded: unseeded addresses enumerate
  silently empty at the engine level, and the stock balance APIs
  (`getBalance`/`getCoins`) are broken against the fork — seed what you
  read, and use the SDK helpers / balance proxy.
- No consensus: ordering is serial and author-chosen; absence of a race
  on the fork proves nothing. SUI-denominated costs are indicative only.
- `deal` is limited to coin-object totals (address balance is
  unsplittable) and needs a seeded whale; snapshot/revert is
  stop-copy-restart, owned-engine mode only (attach mode throws).
- External systems are not forked: bridges, Walrus epoch/committee, oracle
  keepers, Seal key servers, anything off-chain.
- macOS native engine binary: the pinned upstream image is Linux (both arches digest-pinned) — on a Mac use a Linux VM/CI or `SUIFORGE_ENGINE` with a
  native build; `suiforge doctor` flags this.
- Reproducibility depends on upstream checkpoint retention; an aged pin
  may need an archive provider.
- Never use `sui client publish` against a fork — it believes the fork is
  mainnet and can overwrite your real `Published.toml` `[mainnet]` entry.
  Use `suiforge publish`. Never point real keys at a fork.

<!-- Release links added when the v0.1.0 tag/release actually exists. -->
