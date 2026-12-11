# Contributing to SuiForge

Thanks for helping build SuiForge — a mainnet-fork test system for Sui by
SuiZero. SuiForge wraps Mysten's `sui-fork` engine; we own the layer hunters
touch (CLI, SDK cheatcodes, test runner, taint journal, stamp, report
export). Contributions to that layer are very welcome.

> **Exact state, exact execution — not exact network, time, randomness, or
> economics.** That sentence is the fidelity contract. Most of the rules
> below exist to keep it true.

## Setup

Requirements: Node.js ≥ 20. No Docker required for the engine. A `sui` CLI
on PATH (or `SUIFORGE_SUI=/path/to/sui`) is needed only for Move
publish/build paths — compiler only, never `sui client publish`.

```bash
git clone https://github.com/kaveyjoe/SuiForge.git
cd SuiForge
npm install
npm run build        # tsc, strict — must exit 0
```

Pull the pinned engine (digest-pinned `mysten/sui-tools:mainnet-v1.85.3`,
sha256-verified, no Docker) when you need a live fork:

```bash
node bin/suiforge engine pull
node bin/suiforge doctor
```

Note: the pulled engine binary is a Linux ELF. On macOS, run the fork in a
Linux VM/CI or point `SUIFORGE_ENGINE` at a native `sui-fork` build;
`suiforge doctor` flags this honestly rather than failing mysteriously.

## Build, test, e2e

These are the exact commands from `package.json` and the 0.1.0 build
report. Run them before opening a PR:

```bash
npm run build        # tsc (strict typecheck + emit to dist/)
npm test             # npm run build && node --test test/*.test.mjs
```

`npm test` is the unit suite (e2e tests stay skipped without `SUIFORGE_E2E=1`; CI runs Node 20/22/24).
A green `tsc` is necessary but not sufficient — exercise the CLI surface
you changed (`node bin/suiforge --help`, plus the command itself) before
claiming it works.

End-to-end tests run against a real mainnet fork at a pinned checkpoint
and are opt-in (they need the engine binary and network access for lazy
state fetch):

```bash
SUIFORGE_E2E=1 SUIFORGE_ENGINE=$PWD/.suiforge/bin/sui-fork \
  node --test test/e2e-product.test.mjs test/move.test.mjs \
              test/sdk.test.mjs test/engine.test.mjs
```

Benchmarks: `node scripts/bench.mjs`.

Never point tests at mainnet RPC. The loopback guard
(`MainnetRefusalError`) is covered by a permanent test; do not weaken it,
and add a test if you touch any endpoint-handling code.

## Fidelity honesty rules (non-negotiable)

These are review blockers, not style preferences:

1. **"Exact" only ever appears with its object.** Never bare "exact fork",
   "identical to mainnet", or "if it works here it works on mainnet".
   The mandatory sentence above stays verbatim in the CLI banner, README,
   and every exported report footer.
2. **Name the fence.** If a feature cannot prove something (epoch advance,
   validator economics, randomness, ordering/races, seed-bounded
   enumeration, external systems), the docs and output must say so where
   the feature is described — not buried elsewhere.
3. **No fake passes.** Guarded/skipped acceptance tests stay visibly
   guarded. Never stub a result, swallow an abort, or mark an unexecuted
   path as proven. If you did not run it, say "not run".
4. **Stamp fails closed.** Unknown or unclassifiable exploit steps are
   RED, never GREEN. Privileged steps in the exploit phase must watermark
   the report. Setup-vs-exploit phase tagging is the author's claim and
   must be presented as such.
5. **Seed-bounded reads are loud.** Empty enumeration means "not seeded",
   not "holds nothing" — code and docs must not let a user report a
   balance or drain from an unseeded read.
6. **Safety rails only get stronger.** Loopback-only endpoints, no real
   keystore loading, compiler-only Move builds, `Published.toml`
   hash-guarding, sha256-verified engine pull. A PR that relaxes any of
   these needs an explicit, argued exception in the PR description.
7. **Measured numbers are labelled measured** (machine, checkpoint,
   date). No performance or fidelity claim without the run that produced
   it.

## Pull request process

1. Fork, branch from `main`, keep the PR focused on one change.
2. `npm run build && npm test` green; run the e2e suite if you touched
   engine/SDK/Move/runner paths, and paste the verbatim summary line.
3. Add or update tests for behaviour changes. New cheatcodes must write to
   the taint journal with a setup/exploit phase tag and be covered by
   stamp tests.
4. Update docs in the same PR: README for user-facing behaviour,
   `docs/` for reference material, `CHANGELOG.md` under `[Unreleased]`
   (Keep a Changelog format), templates/examples if their flow changed.
5. Fill in the PR template, including the fidelity checklist. Link the
   issue if there is one.
6. Expect review to probe the honesty rules above first and the code
   second. Small, well-evidenced PRs merge fastest.

## Issues

Use the issue templates (bug report / feature request). For anything
security-sensitive — especially a loopback-guard bypass, real-key
exposure, or a fail-open stamp — do **not** open a public issue; follow
[SECURITY.md](SECURITY.md) and report privately via GitHub.

## Code of conduct

Participation is governed by our [Code of Conduct](CODE_OF_CONDUCT.md)
(Contributor Covenant 2.1).

## License

By contributing, you agree your contributions are licensed under the MIT
License ([LICENSE](LICENSE)). Upstream Mysten components remain Apache-2.0
— see [NOTICE.md](NOTICE.md). SuiForge is not affiliated with Mysten Labs.
