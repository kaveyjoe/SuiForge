<!-- Thanks for contributing to SuiForge. See CONTRIBUTING.md. -->

## What this changes

<!-- One focused change. Link the issue: Fixes #… -->

## Why

<!-- The problem, and why this is the right layer (CLI / SDK / engine
     adapter / runner / stamp / report / docs) to fix it in. -->

## Evidence

<!-- Verbatim, not paraphrased. Delete lines that do not apply, but say
     "not run" rather than omitting silently. -->

```
$ npm run build
$ npm test
# tests … pass … fail … skipped …
```

E2E (required if engine/SDK/Move/runner paths changed; pinned checkpoint):

```
$ SUIFORGE_E2E=1 SUIFORGE_ENGINE=$PWD/.suiforge/bin/sui-fork \
    node --test test/e2e-product.test.mjs test/move.test.mjs \
                test/sdk.test.mjs test/engine.test.mjs
# tests … pass … fail …
```

## Fidelity checklist (review blockers — see CONTRIBUTING.md)

- [ ] "Exact" only appears with its object; the mandatory sentence
      (*exact state, exact execution — not exact network, time,
      randomness, or economics*) is unchanged in banner/README/report.
- [ ] New/changed behaviour names its fence where it is described
      (epoch, validators, randomness, ordering, seeding, external systems).
- [ ] No fake passes: guarded tests stay visibly guarded; unexecuted
      paths are labelled not run / not proven.
- [ ] Stamp still fails closed (unknown exploit steps = RED); new
      cheatcodes write to the taint journal with setup/exploit phase.
- [ ] Safety rails intact or stronger: loopback-only, no real keystore,
      compiler-only Move builds, `Published.toml` guard, sha256-verified
      engine pull. Any exception is argued explicitly above.
- [ ] Measured numbers are labelled with machine/checkpoint/date.

## Docs and changelog

- [ ] README / `docs/` / templates / examples updated where behaviour changed
- [ ] `CHANGELOG.md` entry added under `[Unreleased]`
- [ ] No version bump, dependency, script, or export change unless that is
      the stated purpose of this PR
