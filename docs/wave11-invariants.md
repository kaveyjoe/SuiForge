# Invariant framework (Wave 11, Track I)

By SuiZero.

Check properties that must hold before/after every step of an exploit
sequence executed against **locally forked state**, and across the
sequence as a whole. A violation produces a finding record stamped
**RED**, with the violating step index, before/after values, and a
minimal reproducing sequence.

Claim discipline, up front:

- A violation stamps RED. A pass stamps **nothing** (`stamp: null`) —
  passing invariants over the state a reader chose to expose is not
  proof of safety, and step/phase labels alone never make anything
  GREEN. This module never emits GREEN.
- Everything speaks only about locally forked state **as reported by
  the injected state reader**. Accounts, objects, or fields the reader
  omits are invisible to every invariant. Reader completeness is
  caller-asserted, not verified here.
- Fail-closed: missing state fields, unreadable amounts, and throwing
  predicates are violations, never silent passes.

## Import

Until the integration track re-exports this from the SDK entry point,
import the module directly:

```js
import {
  balanceConservation,
  totalSupplyUnchanged,
  backingRatioAtLeast,
  ownershipUnchanged,
  nonNegative,
  customInvariant,
  builtinInvariants,
  runInvariantSequence,
  createInvariantChecker,
  evaluateInvariants,
  minimizeSequence,
} from 'suiforge/dist/exploit/invariants.js'; // in-repo: ../dist/exploit/invariants.js
```

## State shape

The reader returns a plain-data snapshot. Keys are opaque strings —
an address, an object id, or `address:coinType`. Amounts are
`bigint`, safe-integer `number`, or signed decimal `string`; floats,
unsafe integers, and hex strings are rejected. All math is exact
bigint arithmetic, so boundaries are decided correctly beyond
`Number.MAX_SAFE_INTEGER`.

```js
{
  balances:    { [accountOrObjectKey]: amount },
  totalSupply: amount | { [coinType]: amount },
  backing:     { assets, liabilities },        // aliases: reserves / backedSupply
  owners:      { [objectId]: ownerAddress | null },
  values:      { [field]: amount },            // extra non-negative fields
  // ...any extra fields custom predicates want
}
```

Snapshots are deep-cloned (plain objects/arrays/Map/Set/Date) at read
time, so a reader returning a live mutated object cannot rewrite the
"before" state. Non-plain objects are kept as-is — keep state plain.

## Built-in invariants

| Factory | Checks | Notes |
| --- | --- | --- |
| `balanceConservation({keys?, expectedDelta?, tolerance?})` | Sum over accounts/objects changes by exactly `expectedDelta` (default 0) ± `tolerance` | New/disappearing keys count from/to 0, so minting into a fresh account is caught. Scope `keys` to exclude the gas payer, or set `expectedDelta: -gas`. Initial check expects 0; initial→final expects `expectedDelta × stepsExecuted`. |
| `totalSupplyUnchanged({coinType?, tolerance?})` | Supply scalar or per-coin record unchanged | Missing supply (or missing `coinType` entry) fails closed. |
| `backingRatioAtLeast({minBps? \| threshold?, assets?, liabilities?})` | `assets / liabilities ≥ threshold` as an exact rational | Default 10000 bps = 100%. Custom selectors read backing from any state shape. Zero liabilities + non-negative assets passes vacuously; negative amounts fail. |
| `ownershipUnchanged({objectIds?, expectedOwners?})` | Tracked owners do not change | Appearing/vanishing/moving objects violate. Hex addresses compare case-insensitively. `expectedOwners` pins owners in every checked state, initial included. Scope `objectIds` when legitimate transfers/mints happen elsewhere. |
| `nonNegative({balanceKeys?, valueKeys?, includeSupplyAndBacking?, underflowCeiling?})` | No negative amounts; no balance/value above the u64 ceiling (wrapped-underflow signature) | Default ceiling `2^64 − 1` applies to balances/values only, not supply/backing. Aggregated balances that can legitimately exceed u64 must raise it or pass `underflowCeiling: null`. |
| `customInvariant({id, name, predicate})` | Caller predicate over `{before, after, initial, phase, stepIndex, step, stepLabel, stepsExecuted}` | Return `boolean` or `{ok, detail, beforeValue, afterValue, expected?}`. Throwing = violation. |

`builtinInvariants()` returns all five built-ins with defaults —
only use it when the reader exposes every field; a missing field
fails closed by design.

## Running a sequence

State access is injectable: a `readState` reader plus either an
`executeStep(step, {index, label})` executor or steps with a
`run({index, label})` method (executor wins when both exist).

```js
const result = await runInvariantSequence({
  invariants: [
    balanceConservation({ keys: ['vault', 'attacker'] }),
    backingRatioAtLeast({ minBps: 10_000 }),
    ownershipUnchanged({ objectIds: ['0xcap…'] }),
    customInvariant({
      id: 'attacker-profit-capped',
      name: 'attacker gains at most the deposit',
      predicate: ({ initial, after }) => ({
        ok: after.balances.attacker - initial.balances.attacker <= 1_000n,
        detail: 'attacker profit bound',
        beforeValue: initial.balances.attacker,
        afterValue: after.balances.attacker,
      }),
    }),
  ],
  steps: [
    { label: 'deposit', run: async () => { /* fork execute */ } },
    { label: 'withdraw', run: async () => { /* fork execute */ } },
  ],
  readState: async () => ({
    balances: { vault: await fork.balance(vault), attacker: await fork.balance(attacker) },
    backing: { assets: /* … */, liabilities: /* … */ },
    owners: { '0xcap…': /* … */ },
  }),
  minimize: true,
  reset: async () => { /* revert fork to pre-sequence snapshot */ },
});
```

Checks run, in order:

1. **Initial** (`phase: 'initial'`, `stepIndex: -1`): state invariants
   (backing, non-negative, pinned ownership, custom) against the
   starting state; transition invariants see `before === after`.
2. **Every step** (`phase: 'step'`): read before, execute, read
   after, check. Default `stopOnViolation: true` halts at the first
   violating step so the finding localizes it; set it false to
   collect findings across the whole sequence.
3. **Final** (`phase: 'final'`, `stepIndex: steps.length`):
   initial → final across the sequence, catching drift no single
   step showed. Skipped when the run already halted on a violation
   or a step error. Disable with `checkFinalAgainstInitial: false`;
   disable the initial check with `checkInitial: false`.

An executor that throws does not skip checking: the after-state is
still read and checked (a violation on a failed step stands as a
finding), then the run stops with `status: 'error'` (or `'violation'`
if a finding exists) and `stepError {stepIndex, stepLabel, message}`.
Reader failures likewise return `status: 'error'`, never a pass.

`createInvariantChecker({invariants, readState, executeStep, …})`
binds the setup once and exposes `.run(steps, overrides?)` plus
`.evaluate(before, after, ctx?)`. `evaluateInvariants(invariants,
before, after, ctx?)` is the standalone single-transition check.

## Finding record

```js
result.status            // 'pass' | 'violation' | 'error'
result.stamp             // RED stamp on violation, null otherwise — never GREEN
result.finding           // first finding (result.findings has all)
finding.invariantId / invariantName / invariantKind
finding.phase            // 'initial' | 'step' | 'final'
finding.stepIndex        // -1 initial, step position, steps.length final
finding.stepLabel
finding.detail           // flattened single-line explanation with numbers
finding.beforeValue / afterValue / expected   // JSON-safe (bigint → string)
finding.beforeState / afterState              // serialized snapshots
finding.reproducingSequence / reproducingStepIndices  // prefix incl. violating step
finding.minimalSequence / minimalStepIndices          // after minimization
finding.minimization     // {attempted, complete, attempts, originalLength, minimalLength, reason?}
finding.stamp            // {color: 'RED', summary, reasons}
finding.claim            // locally-forked-state claim boundary
```

The whole result is JSON-serializable (bigints serialized to decimal
strings), ready to embed in a PoC report.

## Minimization

With `minimize: true`, the first finding's reproducing prefix is
delta-minimized: chunks (halving down to single steps) are removed
while the same invariant still violates on replay. The result is
**1-minimal** — no single remaining step can be removed — not proven
globally minimal.

Minimization needs a way to replay from a clean start; a live fork
cannot be rewound by the executor alone. Supply one of:

- `replay(candidateSteps)` → `boolean`, or a run result whose
  `findings` are matched by invariant id; or
- `reset()` restoring pre-sequence state (e.g. fork snapshot revert),
  reusing `readState`/`executeStep` (or step `run()` methods).

Without either, the prefix is reported unminimized with
`minimization.attempted: false` and the reason recorded. If the
prefix does not re-violate on replay (nondeterministic executor, or
reset did not restore state), the prefix is kept and
`minimization.complete: false` says why. Replay attempts are capped
by `maxMinimizationAttempts` (default 256); hitting the cap also
yields `complete: false`. `minimizeSequence(steps, reproduces,
{maxAttempts})` is exported standalone.

## Fences

- Reader completeness is caller-asserted: omitted accounts/objects
  are invisible; conservation over a partial key set proves nothing
  about the rest.
- Passing is not safety and earns no stamp; labels alone never GREEN.
- Gas/fees are real balance movement: scope keys or use
  `expectedDelta`/`tolerance`, or conservation will (correctly) fire.
- Ownership with unscoped keys fires on legitimate mints/transfers;
  scope `objectIds` or pin `expectedOwners`.
- The u64 underflow ceiling assumes per-object-scale balances;
  aggregated balances need a raised/disabled ceiling.
- Custom predicates see the initial check as `before === after`;
  branch on `ctx.phase` for transition-only logic.
- Minimization is greedy 1-minimal within an attempt budget, and only
  as trustworthy as the replay/reset restoring identical start state.
- Not yet re-exported from the SDK/CLI entry points (integration
  track owns that wiring); import the module path above.
