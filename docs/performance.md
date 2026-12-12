# Performance — measured scaling and bounds

SuiForge is evidence infrastructure: correctness and fail-closed
grading come first, but a 10,000-entry journal or seed manifest must
not turn report generation into a coffee break. This page records
what was measured, how, and where the remaining bounds are. Numbers
are machine-local; **scaling ratios are the signal**, absolute
milliseconds are not a guarantee for your hardware.

## Harnesses

Two benchmark scripts ship in the source tree (not in the npm
tarball):

```bash
# Live engine: cold boot / warm resume / status / warp / RSS.
# Needs a sui-fork binary (suiforge engine pull, or $SUIFORGE_ENGINE).
npm run build && node scripts/bench.mjs [--json]

# Offline: stamp / report / integrity / seed enumeration / PTB
# overhead against mocks. No engine, no network.
npm run build && node scripts/bench-offline.mjs [--json] [--reps N]
```

Method (offline): each case warms up once, then times `--reps`
(default 5) repetitions and reports median and min. The Wave 10
numbers below were taken on a shared x86-64 VM (4 vCPU, Node 24)
while other work was running on the host (load average 1–11), so
medians are inflated; mins and before/after ratios at the same
nominal size are the comparable figures. Re-run on a quiet machine
before quoting absolutes.

Fork boot was **not** re-measured in Wave 10 (no engine binary in
that environment; `findBinary()` returned null). The standing
Gate 0 measurements (2026-12-11, x86-64 VM, 4 cores, see
[quickstart.md](quickstart.md)): unseeded cold boot to status
**3.4 s** at ~56 MB RSS, seeded cold boot **10.1 s**, warm resume
**6.6 s**. Use `scripts/bench.mjs` to re-measure on your machine;
seeded boot cost is dominated by how many objects each seeded
address owns, not by SuiForge code (see the seed cost model in
[sdk-reference.md](sdk-reference.md#seed-guardrails-seed-guard) —
a heuristic, not a measurement).

## What was quadratic, and the fix (Wave 10)

Two confirmed quadratic behaviours were found by measuring first,
then fixed with exact-semantics-preserving changes. Regression
tests: `test/wave10-performance.test.mjs`.

### 1. Stamp interleaving check — O(setup × exploit)

`computeStamp` checks every setup-labelled entry for interleaving
between exploit steps (the phase-flip guard). The original code
rescanned every exploit marker for every setup entry. Measured
(taint journal, half exploit executes + half setup deals, min of
reps, shared host):

| entries | before | exec-only (linear reference) |
|---|---|---|
| 2,500 | ~21–31 ms | ~8 ms |
| 5,000 | ~41–110 ms | ~15–29 ms |
| 10,000 | ~147–489 ms | ~30–82 ms |
| 20,000 | ~519 ms | ~64 ms |

Doubling entries multiplied the setup-after case by ~3.5×, the
exec-only case by ~2× — quadratic vs linear. The check is now
indexed (global min/max marker seq/timestamp plus per-source
seq/timestamp/pair buckets; O(1) per query, O(n) build). The
equivalence argument is in `src/stamp/index.ts`; it was verified
against the old formula on 3,000 randomized journals (equal/missing
seq and timestamps, both sources) with zero grading mismatches, and
the full stamp/provenance test suites pass unchanged. Post-fix
10,000-entry setup-after stamp: ~107 ms min on a *more* loaded host
than the 489 ms pre-fix min.

Related aggregate-stamp quadratics fixed in the same pass:
per-test provenance overlap checks (was O(tests²) range scans, now
merged-interval sets), outside-slice computation (was per-index
Set fills, O(tests × entries) on forged overlapping provenance,
now interval union + sweep), and aggregate reason dedupe (was
`Array.includes` per reason, now a Set).

### 2. Seed verification — O(seeds²)

`verifySeededObjects` checked each expected ref with
`ids.includes(id)` over the full seed list. At 10,000 seeded
objects with expected refs (mock client, zero RPC latency) that
measured **4.2–7.4 s**. It is now a Set lookup: **~0.18 s** min for
the same case, dominated by the fetch itself. The BFS queue in
`dynamicFieldClosure` and the fork operation lock also moved from
`Array.shift()` (O(queue) memmove per pop) to head indices; order
is unchanged.

### 3. Seed fetch round-trips — sequential chunks

`fetchObjects` fetched 50-id chunks strictly sequentially: 10,000
ids = 200 sequential round-trips before any per-object work.
Chunks now run with bounded concurrency (8 in flight) and merge in
chunk order, so `objects` iteration order, `missing` order, and
error behaviour (lowest-index chunk error thrown, no new chunks
launched after a failure) are identical to the sequential version.
Against a real fork the win is round-trip latency × ~8; against a
zero-latency mock it is roughly neutral, as expected.

## Scaling snapshot (offline, mock/pure surfaces)

Post-fix mins from the Wave 10 run (shared host — see method note;
treat as order-of-magnitude):

| surface | size | min |
|---|---|---|
| `computeStamp` exec-only | 10,000 entries | ~278 ms |
| `computeStamp` setup-after-exploit | 10,000 entries | ~107 ms |
| `computeStamp` aggregate + 100 per-test | 10,000 entries | ~702 ms |
| `computeRecordIntegrity` | 10,000 journal entries | ~602 ms |
| `generateReport` | 10,000 journal entries (1.07 MB out) | ~1,029 ms |
| `suggestSeeds` | 10,000 addresses + 10,000 objects | ~17 ms |
| `validateSeedManifest` | 10,000 seeds | ~19 ms |
| `fetchObjects` (mock) | 10,000 ids, 200 chunks | ~86 ms |
| `verifySeededObjects` (mock) | 10,000 ids + expected refs | ~180 ms |
| `dynamicFieldClosure` (mock) | 5,000-object cap | ~21 ms |
| `Actor.execute` PTB overhead (mock RPC) | per execute | ~0.7 ms |

`Actor.execute` here is SDK overhead only (gas-coin selection, PTB
build, fidelity scan, journal/taint) against a zero-latency mock —
engine execution and RPC latency are excluded and dominate in real
runs. Measure those with `scripts/bench.mjs` plus your own fork
test timings.

## Known bounds (design limitations, not bugs)

- **Report generation is linear but heavy-constant.** A 10k-entry
  record renders every journal entry (~1 MB of Markdown) and
  `generateReport` re-verifies the integrity hash-chain and
  recomputes the stamp from scratch — deliberately: a regenerated
  report must never trust the stored stamp or skip tamper checks.
  Expect ~0.1 ms/entry all-in on a quiet machine; if you need a
  summary, render from `computeStamp` counts instead of the full
  report.
- **Integrity computation canonicalizes the record more than
  once** (per-entry chain links plus the whole-record digest).
  Linear, but the constant is real at 10k+ entries. The digest
  format is a compatibility contract, so this is not optimized by
  changing what is hashed.
- **Per-test stamps cost the sum of slice sizes.** With honest
  provenance the slices partition the journal, so aggregate
  stamping is ~2× a whole-journal stamp. Forged provenance with
  many overlapping full-length slices makes each per-test stamp
  re-grade its slice — the output itself (one stamp with digest
  lists per test) is that large, so this is bounded by output size,
  but a hostile record can still make report regeneration slow.
  Treat run records from untrusted sources accordingly.
- **Enumeration helpers are cursor-sequential by construction**
  (`listDynamicFields`, coin selection): each page depends on the
  previous cursor. `dynamicFieldClosure` walks breadth-first one
  node at a time and is capped (`maxObjects` 5,000, `maxDepth` 8
  by default) — the cap, not CPU, is the bound that matters.
- **Seed boot cost is upstream.** Seeding an address expands to
  every object it owns inside the engine; SuiForge's seed helpers
  are linear and cheap by comparison. Seed object IDs, not whale
  addresses, when you can (see [limitations.md](limitations.md) §7).
