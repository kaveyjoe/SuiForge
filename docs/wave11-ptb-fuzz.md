# PTB fuzzer (Wave 11, Track J)

By SuiZero. Structured, deterministic, seeded mutation fuzzing over
Programmable Transaction Blocks, for execution against **locally forked
state** — never mainnet.

Source: `src/exploit/ptb-fuzz.ts` · Tests: `test/wave11-ptb-fuzz.test.mjs`
(10 tests, offline mock executors).

## Claim discipline

- A fuzz result is only ever an **oracle verdict** — an invariant
  violation or an unexpected abort/success observed from an executor
  outcome. Program labels/tags are metadata; a label alone never makes
  anything GREEN or verified.
- Campaigns are **deterministic seeded** only: no `Math.random`, no
  wall-clock fields in reports. The same seed + corpus + mutator set
  regenerates the exact same programs, so a counterexample recorded as
  `{ seed, iteration }` replays bit-for-bit.
- This module executes nothing by itself. Execution is injected, so a
  finding's strength is exactly the executor's strength: a mock proves
  the harness; a fork Actor proves behaviour on locally forked state.

## Audit of existing PTB helpers (reused, not duplicated)

- `src/move/ptb-helpers.ts` — typed argument descriptors
  (`u64`/`address`/`objectId`/`clock`/…), `formatMoveTarget`,
  `validateTypeArgument`, `normalizeAddress`, `encodeArg`,
  `addMoveCall`/`moveCallTx`. The fuzzer reuses these for validation
  and BCS encoding. It had no structured multi-command PTB model,
  mutators, PRNG, or oracles — that is what this track adds.
- `src/move/index.ts` — `publishPackage` builds `tx.publish` +
  UpgradeCap transfer internally; `MoveCallSpec` is single-call. The
  fuzzer's `publish` command is generic (`{ modules, dependencies }`)
  and compiles nothing.

## Structured model

JSON-serializable; amounts are decimal strings (bigint-safe).

```ts
type FuzzCommand =
  | { kind: 'moveCall'; packageId; module; function; typeArguments?; args: FuzzArg[] }
  | { kind: 'transfer'; objects: FuzzArg[]; recipient: string }
  | { kind: 'splitCoins'; coin: FuzzArg; amounts: string[] }
  | { kind: 'mergeCoins'; destination: FuzzArg; sources: FuzzArg[] }
  | { kind: 'publish'; modules: string[]; dependencies: string[] };

type FuzzArg =
  | { kind: 'u8'|'u16'|'u32'|'u64'|'u128'|'u256'; value: string }
  | { kind: 'bool'|'string'|'address'|'id'; value }
  | { kind: 'object'; objectId }
  | { kind: 'gas' }
  | { kind: 'result'; command: number; index: number };
```

`validateProgram` rejects malformed amounts/addresses/targets and
dangling or forward result references. `buildTransaction(program)`
encodes the model into a `@mysten/sui` `Transaction` via ptb-helpers.
`serializeProgram`/`deserializeProgram`/`programFingerprint` (sha256)
round-trip and identify programs.

## PRNG and mutators

`SeededRng` (splitmix32 over a hashed seed): `nextUint32`, `nextInt`
(rejection-sampled), `nextBigInt`, `pick`, `chance`, `nextAddress`.
Per-iteration streams derive from `(seed, iteration)`
(`rngForIteration`), so replay is O(1).

Mutators (`MUTATOR_NAMES`): `amount-edge` (draws from `EDGE_AMOUNTS`:
0, 1, 2, …, 2^63, u64 max−1, u64 max), `amount-random` (mixed
magnitudes), `arg-swap`, `command-reorder`, `command-drop`,
`command-duplicate`, `recipient-mutation` (zero address, pool
addresses, fresh deterministic addresses). Structural mutators
deliberately do not rewrite result references: a dangling reference is
recorded as a `build-error` outcome, not silently repaired and not a
finding.

## Campaign, oracles, counterexamples

```ts
const report = await runCampaign({
  seed: 'track-j',
  iterations: 500,
  base: seedProgram,            // or a corpus array
  executor,                     // injectable
  oracles: [noFreeShares],
  recipients: [attacker],
});
```

Executors return `{ status: 'success'|'abort'|'error'|'build-error',
abortCode?, error?, digest?, state?, events?, balanceChanges? }`;
throws are normalized (abort codes parsed via `parseAbortCode`).
`executorFromActor(actor)` adapts a SuiForge Actor executing on locally
forked state (build failures → `build-error`, effects failure →
`abort` with code).

Oracles: `invariantOracle(name, check)` (check returns `true` = holds,
or a violation string; receives outcome incl. executor `state`),
`unexpectedAbortOracle({ allowedAbortCodes })`,
`unexpectedSuccessOracle({ when })`. Custom oracles are plain
functions returning a verdict or `null`.

The report carries coverage-ish accounting: mutators used, outcome
histogram, unique abort codes, command kinds exercised, edge amounts
hit — plus counterexamples with `{ seed, iteration, baseIndex,
mutatorsApplied, mutationDetails, program, fingerprint, outcome,
violations }`.

`replayCounterexample(recorded, config)` regenerates the program from
`(seed, iteration)`, verifies it matches the recorded fingerprint,
re-executes, and re-checks oracles. `generateIteration` exposes the
pure regeneration step.

## Shrinking

`shrinkCounterexample(program, { executor, oracles, maxEvaluations })`
greedily removes commands (result refs remapped; refs to a removed
command become the gas coin as a *candidate* the oracle must still
confirm), then shrinks amounts toward edge values smallest-first,
keeping a change only when re-execution still violates an oracle. It
throws on a non-counterexample input rather than manufacturing one.

## Candidate seed PTB from acceptance proofs

`tests/acceptance/navi/navi-deposit.fork.js` is the canonical
real-protocol seed: `splitCoins(tx.gas, [amount])` →
`incentive_v3::entry_deposit(clock, storage, pool, u8(0), coin,
u64(amount), incentive_v2, incentive_v3)`. In structured form that is
a `splitCoins` + `moveCall` pair with the coin threaded as
`{ kind: 'result', command: 0, index: 0 }` — the shape the unit tests
use. Other acceptance proofs (Cetus, DeepBook, Scallop, Suilend, …)
translate the same way.

## Fences

- No SDK/CLI export wiring in this track (coordinator phase): import
  from `src/exploit/ptb-fuzz.ts` / `dist/exploit/ptb-fuzz.js` directly.
- Real-protocol fork demonstration is coordinator phase: inject
  `executorFromActor(fork.as(addr))` with an invariant oracle over fork
  state reads. Unit tests here use mock executors only and prove the
  harness, determinism, oracles, shrinking, and replay — not any
  protocol behaviour.
- `publish` fuzzing mutates structure only; module bytecode mutation
  and compilation are out of scope.
