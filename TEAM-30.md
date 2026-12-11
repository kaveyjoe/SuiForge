# ForkSUI — 30 Super Engineers (6 squads × 5)

Bibek order 2026-12-11: "launch 30 super engineers to work on this, a perfect
forksui - sui mainnet fork test system". Coordinator integrates all, resolves
conflicts, final e2e verbatim in BUILD-REPORT.md. No external publish/register/contact.

## Squad 1 — Engine
| # | Engineer | Files | Deliverable | Status |
|---|---|---|---|---|
| 1 | A Engine adapter/process mgr | src/engine/index.ts, test/engine.test.mjs | binary pull pinned, start/stop/status/warp, loopback guard | DONE e2e 9/9 |
| 9 | Auto-seed | src/engine/autoseed.ts, test/autoseed.test.mjs | seed suggestion from addresses/objects, preflight checks | DONE |
| 10 | Compat balance proxy | src/proxy/index.ts, test/proxy.test.mjs | synthesize getBalance/listBalances/getCoinInfo, loud unseeded errors | DONE |
| 11 | Seed guardrails | src/engine/seed-guard.ts, test/seed-guard.test.mjs | >1k/>10k warnings, whale largest-coin rule, manifest validation | DONE |
| 12 | Engine health | src/engine/health.ts, test/health.test.mjs | binary runnability, port, version/pin checks for doctor | DONE |

## Squad 2 — SDK / Cheatcodes
| # | Engineer | Files | Deliverable | Status |
|---|---|---|---|---|
| 2 | B SDK+cheatcodes | src/sdk/**, test/sdk.test.mjs | createFork, as/impersonate, deal, warp, snapshot/revert, assertions | DONE |
| 8 | H Equivalence stamp | src/stamp/**, test/stamp.test.mjs | GREEN/YELLOW/RED from taint journal | DONE |
| 13 | Impact assertions | src/sdk/impact.ts, test/impact.test.mjs | expectDrain/expectFrozen/expectBricked | DONE |
| 14 | Deal strategies | src/sdk/deal-strategies.ts, test/deal.test.mjs | whale transfer → TreasuryCap mint → explicit failure chain | DONE |
| 15 | Taint journal | src/sdk/taint.ts, test/taint.test.mjs | phase-tagged taint log, serialization, stamp input | DONE |

## Squad 3 — Move test system
| # | Engineer | Files | Deliverable | Status |
|---|---|---|---|---|
| 6 | F Move publish+example | src/move/**, examples/move-counter/**, test/move.test.mjs | build/publish-on-fork, worked Move example e2e | DONE |
| 7 | G Runner isolation | src/runner/index.ts, test/runner.test.mjs | snapshot/revert isolation, forge-style PASS/FAIL+gas | DONE 22/22 |
| 16 | Upgrade-on-fork | src/move/upgrade.ts, test/upgrade.test.mjs | UpgradeCap flow, PackageHandle, superseded-ID warnings | DONE |
| 17 | PTB call helpers | src/move/ptb-helpers.ts, test/ptb-helpers.test.mjs | typed moveCall builder, arg encoders | DONE |
| 18 | Move acceptance doc | examples/move-counter/ACCEPTANCE.md | worked-example verification checklist + evidence format | DONE |

## Squad 4 — CLI / DX
| # | Engineer | Files | Deliverable | Status |
|---|---|---|---|---|
| 3 | C CLI | src/cli/**, bin/forksui, test/cli.test.mjs | init/start/stop/status/warp/test/run/report/doctor/engine | DONE 14/14 |
| 19 | Traces | src/cli/trace.ts, test/trace.test.mjs | PTB trace formatting: effects/events/balance/abort decode | DONE |
| 20 | Error messages | src/cli/errors.ts, test/errors.test.mjs | classified errors, paste-ready fixes, exit-code mapping | DONE |
| 21 | Publish command | src/cli/publish-cmd.ts, test/publish-cmd.test.mjs | `forksui publish <dir> --as` wiring to Move subsystem | DONE |
| 22 | Config schema | src/cli/config-schema.ts, docs/config.md, test/config-schema.test.mjs | forksui.toml schema validation + docs | DONE |

## Squad 5 — Report / Security
| # | Engineer | Files | Deliverable | Status |
|---|---|---|---|---|
| 4 | D Report+runner base | src/report/**, test/report.test.mjs | run records, Bibek-format report, fidelity footer, watermark | DONE 9/9 |
| 23 | Attacker templates | templates/flash-loan/**, templates/fake-coin/** | Move templates + README warnings | DONE |
| 24 | Navi L-1 acceptance | tests/acceptance/navi-l1.fork.js, tests/acceptance/README-navi.md | liquidation abort PoC scaffold, seed list | DONE |
| 25 | Haedal S2 acceptance | tests/acceptance/haedal-s2.fork.js, tests/acceptance/README-haedal.md | stake-leg PoC scaffold, epoch fence | DONE |
| 26 | Fidelity audit | docs/fidelity-audit.md | README/report/CLI wording vs DECISION §3, gaps | DONE |

## Squad 6 — Quality / Ship
| # | Engineer | Files | Deliverable | Status |
|---|---|---|---|---|
| 5 | E Docs/packaging | package.json, README.md, LICENSE, examples/basic*, templates/attacker-package/** | packaging, README fidelity, examples | DONE |
| 27 | CI config | .github/workflows/ci.yml | build+unit CI, e2e job guarded/manual | DONE |
| 28 | Benchmarks | scripts/bench.mjs | cold/warm boot, warp, tx latency measurements | DONE |
| 29 | Product e2e test | test/e2e-product.test.mjs | init→start→status→warp→test→report→stop guarded e2e | DONE |
| 30 | Examples guide | docs/examples-guide.md, docs/quickstart.md | quickstart + examples walkthrough | DONE |

Coordinator: integration, stamp wiring (CLI/run-record/report header), CLI
formatResults+--no-isolation, SDK journal gasUsed, publish command wiring,
package exports (./move, ./stamp), full tsc, unit+e2e, BUILD-REPORT.md.
