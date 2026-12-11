---
name: Feature request
about: Propose a CLI/SDK/runner/report capability for SuiForge
title: "[feature] "
labels: enhancement
assignees: ''
---

## Problem

<!-- What are you trying to prove or test on a fork that SuiForge makes
     hard or impossible today? A concrete protocol/PoC shape helps. -->

## Proposed solution

<!-- The command / API / output you want, with a usage sketch. -->

```js
// e.g. const x = await fork.something(…)
```

## Fidelity impact (required)

SuiForge's contract: *exact state, exact execution — not exact network,
time, randomness, or economics.*

- What would this feature let a user claim, and is that claim true on
  mainnet at the pinned checkpoint?
- Which non-guarantees does it touch (epoch, validators, randomness,
  ordering, seeding, external systems)?
- If it is a cheatcode: how should it appear in the taint journal, and
  what stamp (GREEN/YELLOW/RED) should its use in setup vs. exploit
  produce? Unknown/unclassifiable steps must fail closed to RED.
- Could it ever talk to a non-loopback endpoint, load real keys, or write
  outside `.suiforge/`? (If yes, it needs a very strong argument.)

## Alternatives considered

<!-- Workarounds today (PTBs from the SDK, templates, external tools),
     and why they are not enough. -->

## Willing to contribute?

- [ ] I can open a PR (see CONTRIBUTING.md, incl. the fidelity honesty rules)
- [ ] I can test a PR against a real fork at a pinned checkpoint
- [ ] Request only
