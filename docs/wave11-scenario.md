# Reproducible exploit scenarios

By SuiZero.

A scenario is a declarative, JSON-serializable description of an exploit
replay against **locally forked Sui mainnet state** (or a testnet/devnet
fork), plus a runner that replays it deterministically through an
injected step executor and compares the actual outcome against the
expected outcome **exactly as provided**. It is the reproducible-PoC
format: pin the checkpoint, declare the steps, declare what must be
true afterwards, and let the replay fail loudly — with a structured
diff — when reality disagrees.

Fidelity, as everywhere in SuiForge: **exact state, exact execution —
not exact network, time, randomness, or economics.** A passing replay
proves what happened on the locally forked state at the pin. It does
not prove mainnet ordering, timing, randomness, or economics.

Claim discipline:

- Only a mainnet fork can carry GREEN. Expecting GREEN on a
  testnet/devnet scenario is a schema error; an executor-reported
  GREEN off-mainnet is a replay mismatch.
- Labels alone never make GREEN. The runner never computes a stamp
  from setup/exploit phase labels — the actual stamp must be supplied
  by the executor (ultimately the stamp engine over the real journal).
  A scenario that expects a stamp the executor does not supply fails.

## Format

```json
{
  "schemaVersion": 1,
  "name": "example-drain",
  "network": "mainnet",
  "checkpoint": 354854233,
  "setup": [
    { "id": "fund", "action": "deal",
      "params": { "address": "0xattacker", "amount": "1000" } }
  ],
  "exploit": [
    { "id": "drain", "action": "move.call",
      "params": { "target": "0xpool::vault::drain" },
      "expect": { "status": "success", "digest": "ForkDigestDrain1" } }
  ],
  "assertions": [
    { "id": "attacker-paid", "kind": "gte",
      "path": ["balances", "0xattacker", "0x2::sui::SUI"],
      "expected": "2500" }
  ],
  "expected": {
    "stamp": { "color": "GREEN", "reasons": [], "network": "mainnet" },
    "outcome": {
      "digests": ["ForkDigestDrain1"],
      "balances": { "0xattacker": { "0x2::sui::SUI": "2500" } }
    }
  }
}
```

| Field | Meaning |
|---|---|
| `schemaVersion` | Must be `1`. |
| `name` | Non-empty scenario name. |
| `description` | Optional free text. |
| `network` | `mainnet` \| `testnet` \| `devnet` (lowercase). |
| `checkpoint` | Pinned checkpoint the fork state is taken from (positive integer). Part of the PoC — never "latest". |
| `setup` / `exploit` | Ordered steps. `exploit` must be non-empty. Step ids are unique across both phases. |
| `assertions` | Checks over the actual outcome (below). |
| `expected` | `{ stamp?, outcome? }` — compared exactly as provided. |

A step is `{ id, action, params?, expect? }`. `action` is an
executor-defined name (`move.call`, `deal`, `warp`, …); `params` is any
JSON object. `expect` may pin `status`
(`success` \| `failure` \| `aborted`, default `success`), `digest`,
`balances` (address → coin type → decimal-string balance), and
arbitrary `fields` reported by the executor.

Balances are always **decimal strings**, never JSON numbers — a float
cannot represent a u64 balance, and `"2500" !== 2500` in comparisons is
deliberate.

Assertions are `{ id, kind, path, expected?, message? }` where `kind`
is `equals`, `notEquals`, `gt`, `gte`, `lt`, `lte`, `exists`, or
`absent`, and `path` is an array of segments into the actual outcome —
so coin types containing `::` need no escaping. Ordered comparisons
accept two numbers or two integer decimal strings (compared via
BigInt, so u128 balances are exact). The actual outcome contains
`digests` (in execution order), `balances` (latest reported per
address/coin), `steps` (per-step results by id), any fields the
executor's `finalize` adds, and `stamp` when one is supplied.

Unknown fields, duplicate ids, non-JSON values (bigint, functions,
`undefined`, cycles, `__proto__` keys), and oversized scenarios are
schema errors. Validation collects **all** issues with paths, e.g.
`exploit[1].expect.digest: …`, instead of failing on the first one.

## Runner

```ts
import { runScenario, parseScenarioJson } from 'suiforge/exploit'; // see fence below

const scenario = parseScenarioJson(jsonText);
const record = await runScenario(scenario, executor);
```

The executor is injected, which keeps the format and comparison logic
unit-testable without a fork:

```ts
type ScenarioExecutor = {
  executeStep(step, ctx): Promise<StepResult> | StepResult;
  finalize?(ctx): Promise<{ outcome?, stamp? }> | { outcome?, stamp? };
  getStamp?(ctx): Promise<Stamp | undefined> | Stamp | undefined;
};
```

A bare `executeStep` function is also accepted. `ctx` carries the
phase, index, scenario name, network, checkpoint pin, and a snapshot of
prior step results. Steps are deep-cloned before hand-off, so an
executor cannot mutate the scenario (or its hash) mid-replay.

Replay is deterministic: setup steps then exploit steps, in declared
order, strictly sequential — never parallel, never reordered. On an
unexpected step status or an executor throw, replay **halts** and the
remaining steps are recorded as `skipped`: fork state after an
unexpected outcome is not the state the remaining steps were written
against. A step that declares `expect.status: "aborted"` and aborts
does not halt replay.

### Comparison and failure

Expected outcome, stamp, and per-step fields are compared **exactly as
provided**: every provided field must deep-equal the actual value
(digests and stamp reasons in order, balances as decimal strings).
Actual fields the scenario did not provide are recorded but do not
fail the replay — pin what the PoC claims, no more, no less.

Any mismatch throws `ScenarioReplayError` carrying:

- `diffs` — structured `{ kind, path, expected, actual, message }`
  entries (`step`, `step-error`, `assertion`, `outcome`, `stamp`);
- `record` — the full replay record (below).

Pass `{ throwOnMismatch: false }` to receive the failed record instead
of an exception.

### Evidence-ready record

`runScenario` returns (or attaches to the error) a
`ScenarioReplayRecord`: `kind: "suiforge.scenario-replay"`, producer,
name, network, checkpoint pin, `inputsHash` (SHA-256 of the scenario's
canonical JSON — key order does not matter, content does), the
fidelity statement, per-step records, per-assertion results, expected
vs actual outcome/stamp, and the diff list. It is JSON-serializable
and deliberately carries **no wall-clock timestamp**: identical inputs
and executor behaviour produce a byte-identical record, and an
evidence bundler stamps time when it seals the record.

## API

From `src/exploit/scenario.ts`:

- `parseScenario(input)` / `parseScenarioJson(text)` — validate and
  deep-clone, or throw `ScenarioValidationError` with all `issues`.
- `validateScenario(input)` — return the issue list (empty = valid).
- `runScenario(scenario, executor, options?)` — deterministic replay.
- `hashScenario(scenario)` / `canonicalJson(value)` — inputs identity.
- `ScenarioReplayError`, `ScenarioValidationError`,
  `SCENARIO_SCHEMA_VERSION`, `SCENARIO_FIDELITY`, and the
  `ExploitScenario` / `ScenarioExecutor` / `ScenarioReplayRecord`
  types.

## Fences

- No package export yet: `suiforge/exploit` is not wired in
  `package.json` (integration step). Until then, import the built
  module by path, as `examples/wave11-scenario.example.mjs` does.
- This module does not start a fork or execute transactions itself;
  binding `action` names to SDK/fork operations is the executor's job.
- It does not import the evidence-bundle module; the record is
  evidence-*ready* (inputs hash, step results, assertions) and a
  bundler can seal it as-is.
