# ForkSUI 0.1.0 — Build Report (production-ready artifact, NOT published)

Date: 2026-12-11. Team: 30 engineers, 6 squads × 5 (TEAM-30.md, all DONE).
Bibek orders incorporated: final product; exact mainnet fork like Ethereum;
Move testing core; GREEN/YELLOW/RED mainnet-equivalence stamp; Gate0 Run2
findings; production-ready bar. Nothing published/registered/contacted.

## What works — verbatim evidence

### Typecheck + unit tests
```
$ npx tsc            # exit 0, strict
$ node --test test/*.test.mjs
ℹ tests 304  ℹ pass 300  ℹ fail 0  ℹ skipped 4 (e2e-guarded)
```
Safety: mainnet-refusal test (createFork rpcUrl=fullnode.mainnet.sui.io →
MainnetRefusalError, zero txs) in test/sdk.test.mjs + engine loopback tests.

### Real e2e (mainnet fork, pinned checkpoint 354795672, epoch 1338)
```
$ FORKSUI_E2E=1 FORKSUI_ENGINE=~/workspace/forksui/gate0/sui-fork \
  node --test test/e2e-product.test.mjs test/move.test.mjs test/sdk.test.mjs test/engine.test.mjs
ℹ tests 39  ℹ pass 39  ℹ fail 0   (22.2s)
[move-counter] published packageId=0x5842c9f88ae499ef154b1dd61575641feb32adc2107d4bb6f56b0c5751c12e82 digest=3eXh6r4eXs9kursdbWvGnqDijuyMxfYT3h4Ck4gXVfMq
[move-counter] OK value=42 vault=1000000 MIST clockDeltaMs=3600000
```
Move publish-on-fork executed: compiler-only build (sui 1.81.1,
--no-tree-shaking --build-env mainnet), Published.toml hash-guarded,
publish PTB + UpgradeCap, create/increment/abort/Clock-warp/real-SUI deposit.
Impersonation: empty signatures [] raw gRPC (Gate0 Run2 S1 PASS; stock SDK
core.executeTransaction read_mask failure avoided by ForkSUI-owned execute).
Haedal stake leg fork-executed in Gate0 (99.671446914 haWAL); Navi deposits
executed, borrow fenced by stale oracle abort 1502 → oracle-refresh helper
(src/oracle) + seed-closure checklist shipped.

### Clean-dir install + quickstart executed
```
$ npm pack   # forksui-0.1.0.tgz, 77 files
$ cd /tmp/forksui-clean2 && npm install ~/workspace/forksui/product/forksui-0.1.0.tgz
$ forksui init --checkpoint 354795672 --port 19141
$ forksui start   # Fork started. epoch 1338 checkpoint 354795672
$ forksui warp 60 # Warped 60s (digest CpUKmX968k1MpkKwhcvVSLEkKCtGWkQWVdn2zGsUMwzc)
$ forksui test    # [PASS] smoke / 1 passed, 0 failed / 🟡 YELLOW stamp
$ forksui report --out -   # stamp header + fidelity footer
$ forksui stop && forksui doctor   # Doctor: ready. exit 0
$ forksui engine pull
Engine installed: .forksui/bin/sui-fork
version: 1.85.3-f396059cfb6f
digest:  sha256:7733b197e9174a4d0d83624e4addd543bd38423f1a6ccf8da37dc0878a5b4e16
```
Engine pinned mainnet-v1.85.3, manifest+layer sha256 verified on pull,
no Docker needed (registry layer extraction).

### Benchmarks (scripts/bench.mjs, this VM)
```
cold boot 2.60s RSS 54.7MiB · status median 321ms · warp median 920ms
warm resume 1.91s · peak RSS 66.6MiB · checks all true
```

## Stamp (every test/run/report)
🟢 GREEN permissionless exploit, no cheatcodes in exploit ·
🟡 YELLOW setup cheatcodes or stale pin ·
🔴 RED privileged exploit steps. In CLI output, run-record JSON
(`record.stamp`), report header. Fail-closed: unknown exploit kind = RED.

## Exact commands for Bibek (Mac)
```bash
# from this workspace artifact (until you approve npm publish):
cd ~/workspace/forksui/product && npm install && npm run build
node bin/forksui engine pull        # pinned+checksum-verified, no Docker
# NOTE macOS: pulled binary is Linux ELF — on Mac use CI/Linux VM or set
# FORKSUI_ENGINE to a native sui-fork build. Doctor flags this honestly.
node bin/forksui init --checkpoint 354795672
node bin/forksui start && node bin/forksui status
node bin/forksui test               # stamp + report in .forksui/runs/
node bin/forksui publish examples/move-counter --as <seeded-address>
node bin/forksui stop
npm test                            # 300 unit tests
FORKSUI_E2E=1 FORKSUI_ENGINE=$PWD/.forksui/bin/sui-fork \
  node --test test/e2e-product.test.mjs test/move.test.mjs
```

## Known gaps (honest, not stubs-as-features)
- Epoch advance absent in stock sui-fork: warp ≠ epoch; Haedal/Walrus
  rewards leg UNMEASURED. Validator set fictional (N2). Randomness N4.
- Navi liquidation leg not executed (stale-oracle fence); acceptance
  scaffolds in tests/acceptance/ are guarded, never fake-pass.
- macOS native engine binary: upstream image is Linux; arm64 pull unpinned.
- deal/transfer limited to coin-object totals (address balance unsplittable).
- Snapshot = stop-copy-restart (owned mode only; attach mode no isolation).
- Balance proxy synthesized (getCoinInfo decimals unknown for non-SUI).
- Upgrade-on-fork unit-tested, no live e2e yet. Custom upgrade policies no.
- Human gates S9 concierge / S10 waitlist not run (no contact authorized).
- Fidelity audit docs/fidelity-audit.md: high items fixed in integration
  (headline, stamp surfaces, watermark fail-closed); remaining mediums listed.

## Layout
src/{engine,sdk,move,cli,report,runner,stamp,proxy,oracle} · bin/forksui ·
examples/{basic,impersonate-warp,move-counter} · templates/{attacker-package,
flash-loan,fake-coin} · tests/acceptance/{navi,haedal} · docs/ · scripts/bench.mjs
· .github/workflows/ci.yml · package.json forksui@0.1.0 MIT, exports
. ./test ./move ./stamp ./proxy ./oracle ./engine

## Push target (Bibek)
https://github.com/kaveyjoe/ForkSUI — repo does not exist yet (404) and
create_repository is 403 for the Muse GitHub integration. Bibek must create
the repo and add it to the Muse GitHub App; then push this tree as-is.
Push-ready: .gitignore excludes node_modules/, dist/, .forksui/, *.tgz,
examples/**/build/; source tree is UTF-8 text, well under 16MiB; no secrets
or binaries in the push tree (engine binary is pulled at runtime, pinned +
checksum-verified). CI (.github/workflows/ci.yml) builds dist from source.

## Push (2026-12-11)
Pushed to github.com/kaveyjoe/ForkSUI branch forksui-0.1.0 via contents API
(push_files tree endpoint 403): 82/83 files — README 990ebd9 + 80 logged DONE
+ src/engine/health.ts (landed during timeout). Only
.github/workflows/ci.yml missing (needs workflows permission, 403).
Merged to main via PR #6; main head e1ab11f98 (merge commit).
Log: ~/workspace/forksui/push-log.txt
