# Cross-object state transitions (Wave 11, 0.1.5)

By SuiZero. Execute against locally forked Sui mainnet state.
Exact state, exact execution — not exact network, time, randomness, or economics.

`suiforge/exploit` exports `CrossObjectTracker`, `captureSnapshots`,
`diffSnapshotSets`, cross-object invariants (sum conservation, sum-equals,
equality, monotonicity, custom) and timeline/graph serialization
(`buildTimeline`, `serializeTimeline`, `renderTimelineMarkdown`).

- Before/after snapshots of N watched objects via an injectable reader;
  absent objects are distinguished from reader failures (a reader throw
  propagates — unreadable is never diffed as unchanged).
- Bigint-safe field-level diffs (added/removed/changed, nested, arrays,
  metadata); tag-spoofing via user `$type` keys is escaped; functions and
  cycles throw rather than being silently omitted.
- Invariant evidence is structured pass/fail/error — missing fields or
  unavailable parsed fields are `error`, never a pass.
- Timeline nodes are objects; edges are steps carrying changed object IDs
  and field paths. Markdown rendering escapes labels/values.

Fences: reads are sequential, not atomic; evidence is reader-asserted;
labels alone never GREEN and this module does not grade a stamp.
