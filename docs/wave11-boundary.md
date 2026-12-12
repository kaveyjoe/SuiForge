# Liquidation boundary finder (Wave 11, Track A)

By SuiZero. Module: `src/exploit/boundary.ts` · Tests:
`test/wave11-boundary.test.mjs` (18 tests, fully offline).

Finds the exact parameter value at which a position flips from safe to
liquidatable on a **locally forked Sui mainnet state**: given an async
`probe(value) -> { liquidatable, evidence }`, a range, and a
tolerance/step, it returns the bracket
`[lastSafe, firstLiquidatable]` by binary search or linear scan.

Fidelity, as everywhere in SuiForge: exact state, exact execution —
not exact network, time, randomness, or economics. A bracket is
evidence about the fork at its pin, not a mainnet guarantee. Labels
alone never GREEN: this module computes no stamp, only a stamp *cap*
implied by a manipulated parameter (below).

## Existing APIs this builds on (audit)

| Capability | Where | Facts that shaped this module |
|---|---|---|
| Snapshot / revert | `Fork.snapshot()` / `Fork.revert(id)` in `src/sdk/index.ts` | Owned-engine only — attach mode throws (no owned dataDir). Each call stops the engine, copies the dataDir, restarts. Taint kinds `snapshot`/`revert` are neutral in the stamp. Taint/journal are in-memory and survive reverts. |
| Warp | `Fork.warp(seconds)` in `src/sdk/index.ts`, `Engine.warp` in `src/engine/index.ts` | Advances the Clock (0x6) only; epoch/validators/rewards do not move. Taint kind `warp`: RED in exploit phase, YELLOW in setup. Warping makes oracle prices *more* stale, never fresher. |
| Oracle | `src/oracle/index.ts` | `checkStaleness` / `assertPricesFresh` / `planOracleRefresh`; Navi stale-price abort is 1502 `invalid_price` (`NAVI_STALE_ORACLE_ABORT_CODE`), validity window 15,000 ms. Refresh strategies carry their own `stampImpact` (feeder impersonation = YELLOW setup cheatcode). |
| Stamp / taint | `computeStamp()` in `src/stamp/index.ts`; taint kinds in `src/sdk/index.ts` / `src/sdk/taint.ts` | Privileged cheatcodes (impersonate/deal/warp/advance/epoch/randomness/bridge-read) are RED in exploit, YELLOW in setup; `snapshot`/`revert` neutral; a revert between exploit steps caps an aggregate at YELLOW (separately-reverted states are not one continuous sequence). |
| Navi acceptance | `tests/acceptance/navi/`, `tests/acceptance/navi-withdraw/` | Deposit proven @354854233 (YELLOW); deposit/withdraw/borrow/repay proven @354861165 with the real oracle prologue (`oracle_pro::update_single_price_v3`); without it, price-reading calls abort 1502. **Liquidation / health-factor boundary explicitly not proven** in both proofs and in `docs/fidelity.md`. |

Consequences baked into the design:

- Hooks are injectable callbacks (`forkBoundaryHooks(fork)` adapts the
  SDK Fork) so the search is unit-testable without a fork, and so the
  expensive stop/copy/restart per revert is the caller's explicit
  choice. One baseline snapshot; revert before every probe after the
  first; restore after the search.
- A probe error is **unknown**, never safe. A stale-oracle abort 1502
  must not be read as "not liquidatable".
- Probes run in separately-reverted states, so the result says so and
  a stamp-bearing claim must be re-run once, continuously, at
  `firstLiquidatable`.
- The module imports nothing from the SDK (structural typing only) —
  no import cycle when the coordinator wires exports.

## API

```ts
import {
  findLiquidationBoundary,
  forkBoundaryHooks,
  boundaryStampCap,
  formatBoundaryResult,
} from 'suiforge'; // coordinator wires the export; today: dist/exploit/boundary.js

const result = await findLiquidationBoundary({
  probe,                 // async (value, ctx) => ({ liquidatable, evidence? } | boolean)
  min, max,              // finite, min < max
  direction,             // 'increasing' (default: borrow amount, warp seconds)
                         // 'decreasing' (collateral oracle price)
  mode,                  // 'binary-search' (default) | 'linear-scan'
  tolerance,             // binary stop width; default (max-min)/1024
  step,                  // grid anchored at min; binary quantizes to it and
                         // stops at adjacent grid points (exact bracket);
                         // linear walks it (default: tolerance, else range/100)
  maxProbes,             // hard guard, default 64
  monotonicitySamples,   // binary only: evenly spaced pre-samples (ends
                         // included, reused not re-probed); default 0
  onProbeError,          // 'abort' (default) | 'continue' (linear only;
                         // binary aborts — an unknown midpoint cannot
                         // narrow a bracket honestly)
  stopAtFirstLiquidatable, // linear only; default false (full walk checks
                         // monotonicity past the first transition)
  hooks,                 // { snapshot, revert } — forkBoundaryHooks(fork)
  restoreAfter,          // default true when hooks given
  parameter: {
    name, kind,          // 'oracle-price' | 'time' | 'borrow-amount' | …
    unit,
    manipulated,         // default true for oracle-price/time, else false
    manipulation,        // 'warp' | 'feeder-impersonation' | 'oracle-refresh'
                         // | 'keeper-ptb' | 'deal' | 'impersonate' | …
    phase,               // 'setup' | 'exploit'
  },
});
```

Result (`BoundaryResult`): `status`, `bracket`
(`{ lastSafe, firstLiquidatable, width, withinTolerance, exact }` or
null), `transitions`, `monotonicity`
(`{ consistent, violations, coverage, note }`), per-probe records
(`probes[]`: value, status, `liquidatable` — null on error — evidence
stored as returned, error text, `revertedBefore`), counts,
`stampCap`, `snapshotId`, `restored`, `hookError`, `notes`,
`fidelity`. `formatBoundaryResult(result)` renders it for reports.

Statuses: `bracketed`, `all-safe`, `all-liquidatable`,
`non-monotonic`, `probe-error`, `max-probes-exceeded`, `hook-error`.
Runtime failures return a structured result; only malformed options
throw `BoundaryInputError`.

## Semantics that keep the bracket honest

- **Exact means at the requested resolution.** With `step: 1` over
  integers, `lastSafe=36, firstLiquidatable=37, exact=true`. With
  tolerance only, the bracket straddles the threshold within
  tolerance. Neither says anything about mainnet economics.
- **Non-monotonic data gets no bracket.** If a lower-stress value is
  liquidatable and a higher-stress value is safe again, status is
  `non-monotonic`, `bracket` is null, and `transitions`/`violations`
  show every flip. Investigate (oracle deviation bands, rate kinks,
  probe state leakage) — do not average.
- **Monotonicity coverage is stated, not implied.** Binary search
  checks probed points only; an interior liquidatable island between
  safe endpoints can be missed (`all-safe` then means "probed points
  safe", and the notes say so). `monotonicitySamples` widens coverage
  at probe cost; linear scan checks every grid point it walks.
- **Errors leave gaps, not classifications.** Linear `continue` keeps
  walking past a failed probe; the bracket widens past the gap,
  `exact` goes false, and a note names the unclassified gap.
- **Guard hits are labelled.** `max-probes-exceeded` may still carry a
  wider-than-tolerance bracket with `withinTolerance: false`.
- **Hook failure stops probing.** No probe ever runs on state whose
  revert failed. A failed final restore is reported in `hookError`
  with a do-not-continue note.

## Stamp cap for manipulated parameters

`boundaryStampCap(parameter)` mirrors `src/stamp/index.ts`:

| Manipulation | Phase | Cap |
|---|---|---|
| warp / feeder-impersonation / deal / impersonate | exploit | **RED** (privileged cheatcode, `EXPLOIT_RED_KINDS`) |
| any manipulation | setup | **YELLOW** (setup cheatcode) |
| manipulation, phase undeclared | — | **YELLOW**, `mayGradeWorse: true` |
| declared permissionless / read-only | — | none from the search itself |

`oracle-price` and `time` default to `manipulated: true` — a
hypothetical price or a moved Clock is not pin state. A cap is a
ceiling disclosure, never a stamp: labels alone never GREEN, and the
authoritative stamp is `computeStamp()` over the fork's actual taint
journal. Snapshot/revert themselves are taint-neutral; what taints is
the manipulation inside each probe, plus the separately-reverted
states caveat above.

## Mapping to the Navi acceptance proof (coordinator demo phase)

Not run here — no heavy mainnet fork in this track. The mapping onto
`tests/acceptance/navi-withdraw/` (pin 354861165, deposit/borrow
proven, liquidation unproven):

1. Setup phase: seed storage/pool/oracle closure as the existing
   proof does; ephemeral account, deal, deposit collateral, borrow —
   the position whose boundary is being measured. Baseline
   `fork.snapshot()` here (owned engine required).
2. Probe(price), direction `decreasing`, kind `oracle-price`: hooks
   revert to baseline; apply the candidate price with a *fresh*
   timestamp via the oracle prologue shape the proof already uses
   (`oracle_pro::update_single_price_v3`) or feeder impersonation in
   setup; then attempt the liquidation / read the health factor.
   Evidence per probe: digest, events, health factor, abort code.
   **Abort 1502 means the price was stale — throw, do not return
   `liquidatable: false`.** Check freshness with
   `assertPricesFresh` (`src/oracle/index.ts`) before classifying.
3. The liquidation entrypoint itself is not in the acceptance proofs;
   verify its exact package/function signature the way navi-withdraw
   verified `entry_withdraw_v2` / `entry_borrow_v2` (GraphQL package
   function parameters) before the demo — do not guess it.
4. Expect the stamp cap to bite: feeder-set prices in setup cap
   YELLOW; warping or impersonating inside the exploit phase grades
   RED. A GREEN claim would need the price move itself to be
   permissionless and reachable at the pin, which a boundary search
   by construction does not show. Finish with one continuous re-run
   at `firstLiquidatable` for the report.
5. Cost note: every probe is a dataDir stop/copy/restart via
   snapshot/revert. Binary search with a coarse step (or
   `monotonicitySamples` kept small) is the affordable mode on a real
   fork; linear scan is for cheap probes and monotonicity audits.

## Coordinator integration (not done in this track)

- Export from `src/sdk/index.ts` and/or add a `./exploit` subpath in
  `package.json` (both coordinator-owned; untouched here).
- Demo phase: Navi liquidation boundary on a real fork per above.
- Full-tree `tsc` at time of writing was blocked by parallel tracks'
  in-progress files (`src/exploit/contention.ts`,
  `src/exploit/invariants.ts`); this module compiles clean standalone
  under `--strict` and its 18 tests pass against the emitted
  `dist/exploit/boundary.js`.
