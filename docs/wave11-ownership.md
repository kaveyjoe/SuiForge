# Ownership checks toolkit (Wave 11, Track K)

By SuiZero. Module: `src/exploit/ownership.ts` (not yet re-exported from
the SDK index — import from the built `dist/exploit/ownership.js` until
integration wires it up). Tests: `test/wave11-ownership.test.mjs`.

## Claim discipline

- Everything reasons about state on a **locally forked** chain, or a
  caller-supplied model of it. Nothing here proves anything about live
  mainnet.
- An unauthorized mutation that **succeeds is a RED finding**. One that
  aborts is the expected outcome for that one attempt — evidence, not a
  general proof of safety.
- **Labels alone never produce GREEN.** This module never emits GREEN:
  results are `ok` / `verdict: 'no-findings'` for the checks actually
  run, plus warnings when a check examined nothing. Finding severity
  RED/YELLOW here is this toolkit's severity, not the provenance stamp
  colour (`src/stamp`).

Owner parsing is not re-implemented: it delegates to the canonical
`parseObjectOwner` / `fetchObjects` in `src/sdk/objects.ts`, so
contradictory owner spellings classify as `unknown` and are refused,
never guessed. (Pre-existing consumers — `src/move/index.ts`
`resolveObjectArg`, `src/move/upgrade.ts` UpgradeCap preflight,
`src/cli/trace.ts` owner formatting — each handled owners ad hoc; this
toolkit is the shared classification/assertion layer above the parser.)

## Classification

`classifyOwnership(input, opts?)` accepts a fetched-object shape
(`{ objectId|id, type|objectType, owner }`), any raw owner spelling
`parseObjectOwner` accepts, or an existing classification. Kinds:

| kind | identifying fields | `mutableBy` |
|---|---|---|
| `address-owned` | `ownerAddress` | `owner-only` |
| `consensus-address-owned` | `ownerAddress`, `startVersion` | `owner-only` |
| `object-owned` | `parentObjectId` | `parent-object` |
| `shared` | `initialSharedVersion` | `anyone-shared` |
| `immutable` | — | `none-immutable` |
| `unknown` | — | `unknown` |

Capability objects: `isCapability` + `capabilityBasis`
(`explicit` | `type-pattern` | `none`). The type pattern matches a
struct name that is `Cap`/`Capability` or ends in `Cap`/`Capability`
with a capitalised stem (`TreasuryCap<…>`, `UpgradeCap`, `AdminCap`;
not `Capital`). It is a heuristic over a label — it can miss renamed
caps and flag innocent types — so pass `isCapability`,
`capabilityTypes`, or `capabilityTypePatterns` when you know.
`describeOwnership(c)` and `ownershipEquals(a, b)` round it out.

## Snapshots and transition assertions

```js
const before = await snapshotOwnershipFromFork(fork, [capId, vaultId]);
// … execute the transaction under test on the fork …
const after = await snapshotOwnershipFromFork(fork, [capId, vaultId]);
assertOwnershipTransition(before, after, {
  [capId]:   { before: ownerAddr, after: ownerAddr },
  [vaultId]: { before: 'shared', after: 'shared' },
});
```

- `snapshotOwnership(objects)` builds one from fetched objects;
  duplicate ids with contradictory owners throw. Unreadable fork ids
  land in `snapshot.missing`, never silently dropped.
- `checkOwnershipTransition(before, after, expectations?)` returns
  `{ ok, verdict, transitions, findings, warnings }`;
  `assertOwnershipTransition` throws `OwnershipAssertionError`
  carrying all findings. An expectation is a kind name, an owner
  address, or `{ kind, ownerAddress, parentObjectId, isCapability }`.
- A failed explicit expectation is RED. An owner change with no
  expectation covering it is an `unexpected-ownership-transition`
  finding (RED for capability objects, YELLOW otherwise;
  `allowTransition: true` permits it). Capability disappearance is
  RED; other disappearances/appearances are YELLOW. Empty-vs-empty
  warns that nothing was examined.
- `checkOwner` / `assertOwner` are the single-object forms.
  `diffOwnership(before, after)` lists appeared/disappeared/changed.

## Unauthorized-owner mutation harness

```js
const result = await attemptUnauthorizedMutation({
  object: capObject,                 // fetched shape / classification
  attackerAddress,
  description: 'mint as non-owner',
  executor: async ({ attackerAddress, objectId }) => {
    // Build + execute the mutation AS the attacker on the fork.
    // Throw on abort, or return the execution result.
  },
  readAfter: () => snapshotOwnershipFromFork(fork, [capId]),
});
if (!result.ok) { /* result.findings[0] is RED */ }
```

- The executor is injectable so the harness stays executor-agnostic.
  A returned value counts as an abort only when it positively reports
  failure (`status: 'failure'|'aborted'`, `ok: false`,
  `success: false`, `effects.status.status: 'failure'`, non-null
  `error`). Void / success-shaped returns count as **succeeded**
  (fail-closed) and raise a RED
  `unauthorized-mutation-succeeded` finding.
- The harness refuses mislabelled attempts instead of manufacturing
  findings: attacker == owner, attacker == parent object, unknown
  owner, or an invalid attacker address all throw before executing.
- Shared and immutable objects are attemptable: for shared objects
  ownership lets anyone pass them mutably, so the abort must come
  from function-level authorization — exactly what is being tested.
- `readAfter` catches owner movement even when the executor claims
  an abort. `assertUnauthorizedMutationAborts` is the throwing form;
  `attemptUnauthorizedMutations([...])` runs a batch sequentially
  (shared fork state) and aggregates findings.

## Capability-leak check (PTB model)

`checkCapabilityLeaks(ptb, opts?)` / `assertNoCapabilityLeaks` scan a
PTB model — Sui SDK `TransactionData` shape (`{ sender, inputs,
commands }`, `$kind` spellings), legacy `{ transactions: [...] }`, or
a plain `{ inputs: [{ objectId, type, owner }], commands: [{ kind,
… }] }` model. Watched capabilities come from `opts.capabilities`
and/or capability-typed inputs.

Flagged:

- `TransferObjects` of a capability to a non-owner recipient — RED
  (`capability-transferred-to-non-owner`). MakeMoveVec wrapping is
  tracked; pure-address recipients are decoded; a
  `tx_context::sender` result resolves to the sender.
- Transfer to a recipient that cannot be resolved from the model —
  YELLOW (`capability-recipient-unresolvable`): unproven, never
  assumed safe.
- Capability passed to a share function (`public_share_object`, …) —
  RED (`capability-shared`); to a freeze function — YELLOW
  (`capability-made-immutable`, bricked not leaked); to a
  transfer-like MoveCall with a non-owner address argument — RED.
- Capability entering as a shared-object input — RED
  (`capability-already-shared`).

Not flagged: passing a capability to an ordinary MoveCall (using it
is the point), transfer back to the owner/sender (unless
`allowTransferToSelf: false`), or to `opts.allowedRecipients`. If no
capability can be identified the result warns it examined nothing
(`requireCapability: true` turns that into a finding).

This is a static model check: it proves nothing about what the
called Move code does with the capability, and a cap returned from a
MoveCall and then transferred is only tracked through MakeMoveVec,
not through arbitrary call results.

## Fences

- No SDK/CLI index or `package.json` wiring yet (parallel-track
  boundary); integration must re-export deliberately.
- Capability detection by type name is a heuristic; explicit lists
  are the trustworthy path.
- One aborted attempt proves that attempt aborted on that fork state,
  nothing more. Severity RED here ≠ stamp RED.
