# Shared-object contention modelling (Wave 11, Track L)

By SuiZero.

`src/exploit/contention.ts` answers one question: **does the outcome of
a set of transactions change when they execute in a different order?**
It enumerates or samples orderings of transactions that touch shared
objects, executes each ordering sequentially through an injectable
executor, resets state between orderings, and compares per-transaction
outcomes (success/abort, abort code, balances, object versions) plus
optional final state. When two orderings disagree, the report carries
**both orderings, both outcome sets, and the exact diff** as evidence.

## The honest fence

> Fork execution is **sequential**. This models transaction ordering
> sensitivity, **not** real network consensus, validator scheduling,
> congestion, or MEV. It does not prove any ordering is obtainable on
> mainnet, that a race can be won, or that a sandwich/backrun is
> feasible. Labels alone never GREEN: every report is capped at
> `provenanceCap: 'YELLOW'` with `greenEligible: false`, including an
> exhaustive exploration.

Read results accordingly:

| Result | What it means | What it does not mean |
|---|---|---|
| `ordering-sensitive` | Ordering matters for these txs under sequential execution; evidence pair attached | The favourable ordering can be obtained live, or anyone can force it |
| `no-sensitivity-observed` | No explored ordering differed from the baseline, within the declared sets and executor | The set is order-insensitive on mainnet (the verdict is deliberately never named that) |
| `exhaustive` coverage | Every ordering of the declared set was executed sequentially | A network claim of any kind; GREEN is still not eligible |
| `sampled` coverage | `explored / totalPossible` orderings ran, seed recorded | Unsampled orderings behave the same |

Further fences, repeated in every report's `warnings`:

- **Declared read/write sets are caller-asserted.** The module does not
  inspect PTB inputs. Undeclared access is unmodelled, and the
  contention graph is only as complete as the declarations. For the
  same reason the graph is *not* used to prune orderings: pruning
  disconnected components would assume the completeness that is
  unproven.
- **No reset hook, no reliable comparison.** Without `reset`, state
  from one ordering contaminates the next; the report says so instead
  of silently trusting the comparison. A reset that *throws* aborts
  the exploration (fail closed) rather than manufacturing evidence on
  un-reset state.
- **Outcome values are compared as reported.** Per-tx
  `balances`/`objectVersions` must be attributable to that tx (amount
  received, version produced). Final-state values belong in the
  `snapshot` hook. Reporting a post-tx pool balance per-tx manufactures
  false sensitivity, because position alone changes it.

## API

```ts
import {
  buildContentionGraph,
  enumerateOrderings,
  exploreContention,
  expectOrderingSensitive,
  expectNoOrderingSensitivityObserved,
  formatContentionReport,
  CONTENTION_FENCE,
} from './contention.js'; // path depends on final sdk wiring

const report = await exploreContention(
  [
    { id: 'alice-withdraw', writes: [poolId], payload: aliceTx },
    { id: 'bob-withdraw',   writes: [poolId], payload: bobTx },
    { id: 'oracle-read',    reads:  [oracleId], payload: readTx },
  ],
  // Injectable executor: run one tx on the fork, report its outcome.
  // Throwing is captured as status 'error'; return 'abort' for Move aborts.
  async (tx, { orderingIndex, position, ordering }) => {
    const result = await runOnFork(tx.payload);
    return {
      status: result.success ? 'success' : 'abort',
      abortCode: result.abortCode,
      balances: { received: result.received },       // attributable to this tx
      objectVersions: { [poolId]: result.poolVersion },
    };
  },
  {
    // Restore identical starting state before EVERY ordering.
    reset: async () => { await restoreForkSnapshot(); },
    // Optional final state, compared across orderings.
    snapshot: async () => ({
      balances: { [poolId]: await poolBalance() },
      objectVersions: { [poolId]: await poolVersion() },
    }),
    maxOrderings: 120,   // cap; default 120 (= 5!, exhaustive to 5 txs)
    seed: 1,             // sampling seed; deterministic
    stopOnFirstSensitivity: false,
    compareErrorText: true, // set false if errors embed digests/positions
    label: 'pool withdraw race',
  },
);

console.log(formatContentionReport(report));
const evidence = expectOrderingSensitive(report); // throws if none observed
```

### Transactions and declared sets

Each tx is `{ id, label?, reads?, writes?, payload? }`. Object IDs are
trimmed and lower-cased, de-duplicated and sorted; an object in both
sets counts as written. Duplicate tx IDs are rejected. `payload` is
opaque and handed to the executor untouched. Symbolic object names are
accepted for modelling, but canonical Sui IDs are preferred in real
reports.

### Contention graph

`buildContentionGraph(txs)` returns nodes, edges, connected components,
and contended objects. An edge exists when two txs share an object and
**at least one writes it** (write-write or write-read, classified per
edge as `writeWrite` / `writeRead` / `readWrite`). Read-read sharing
creates no edge: it cannot order the pair. `contendedObjects` lists
objects with at least one writer and at least two touchers, with their
writers and readers.

### Enumeration, sampling, coverage

`enumerateOrderings(ids, { maxOrderings, seed })` is deterministic:

- If `n! <= maxOrderings`, every ordering is enumerated
  (lexicographic; identity first) and coverage is `exhaustive`, ratio 1.
- Otherwise exactly `maxOrderings` distinct orderings are sampled with
  a seeded PRNG (mulberry32; number or string seeds). The identity
  ordering is always first and the reverse second (cap permitting) —
  baseline-vs-reverse is the cheapest sensitivity probe — followed by
  seeded shuffles. Same inputs + same seed = same orderings, every run.
- Coverage reports `mode`, exact `totalPossible` (n! as a decimal
  string), `planned`, `explored`, `cap`, `seed`, `coverageRatio`, and
  `stoppedEarly`. `expectNoOrderingSensitivityObserved(report,
  { requireExhaustive: true })` refuses to bless a sampled exploration.

The default cap is 120; the hard ceiling is 100,000 so a typo cannot
schedule a million fork runs.

### Comparison and evidence

Outcomes are normalised (integers to exact decimal strings, so `100`,
`'0100'`, and `100n` are equal) and keyed by tx ID, so a mere position
change is not a diff. A run's fingerprint covers per-tx
status/abortCode/error/balances/objectVersions plus final state. The
first run that differs from the baseline becomes the evidence pair:
`orderingA`, `orderingB`, `outcomesA`, `outcomesB`, final states, and
`diffs` (`{ scope, txId?, field, a, b }`, e.g.
`tx alice-withdraw status: success -> abort`). A sensitivity flag
without both orderings would be an assertion; the pair is the
re-runnable artefact.

## Worked example (from the tests)

A pool holds 100; Alice and Bob each withdraw 80. Sequentially, whoever
goes first succeeds and the other aborts — final pool balance is 20
either way, so the sensitivity is per-tx, not final-state:

```
SuiForge contention exploration [pool race] — By SuiZero
Fence: Sequential ordering-sensitivity model only: ...
Verdict: ordering-sensitive (provenance cap YELLOW, green-eligible: no)
Coverage: exhaustive, explored 2 of 2 orderings (cap 120, seed 1, ratio 1)
Contention graph: 1 edge(s), 1 component(s), contended objects: 0xpool
  edge alice-withdraw <-> bob-withdraw via 0xpool
Evidence (both orderings):
  A [alice-withdraw, bob-withdraw]: alice-withdraw=success ...; bob-withdraw=abort abortCode=7
  B [bob-withdraw, alice-withdraw]: bob-withdraw=success ...; alice-withdraw=abort abortCode=7
  diff tx alice-withdraw status: success -> abort
  ...
```

What this proves: the second withdrawer loses, under sequential
execution from identical starting state. What it does not prove: that
Alice can get her transaction ordered first on mainnet. That is a
consensus/MEV claim, and this module makes no such claim.

## Tests

`test/wave11-contention.test.mjs` (24 tests, fully offline, injectable
closure executor): order-sensitive pair with both-orderings evidence,
commutative set passing exhaustive exploration, final-state-only and
object-version/abort-code sensitivity, integer normalisation,
exhaustive enumeration, sampling cap + seed determinism (including
cap-close-to-n!), coverage reporting, contention-graph correctness
(write-write/write-read edges, read-read none, components, contended
objects), reset semantics (per-ordering, missing-hook warning,
fail-closed throw), executor-throw capture, error-text comparison
toggle, async hooks, and the YELLOW/never-GREEN fence.
