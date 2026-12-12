// Wave 11 Track L: shared-object contention modelling.
// Fully offline; executor is an injectable closure over a toy state.
// Imports the built module directly (sdk/cli wiring is another track).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  CONTENTION_FENCE,
  ContentionAssertionError,
  buildContentionGraph,
  createSeededRng,
  diffOrderingRuns,
  enumerateOrderings,
  expectNoOrderingSensitivityObserved,
  expectOrderingSensitive,
  exploreContention,
  formatContentionReport,
  normalizeContentionTxs,
} from '../dist/exploit/contention.js';

const POOL = '0xpool';

// Toy pool: balance 100, version 1. Withdraw 80 succeeds once, then aborts.
function poolModel() {
  const state = { balance: 100n, version: 1n };
  return {
    state,
    reset: () => {
      state.balance = 100n;
      state.version = 1n;
    },
    snapshot: () => ({
      balances: { [POOL]: state.balance },
      objectVersions: { [POOL]: state.version },
    }),
    executor: (tx) => {
      const amount = tx.payload.amount;
      if (state.balance < amount) {
        return { status: 'abort', abortCode: 7, error: 'insufficient' };
      }
      state.balance -= amount;
      state.version += 1n;
      return {
        status: 'success',
        balances: { received: amount },
        objectVersions: { [POOL]: state.version },
      };
    },
  };
}

const withdrawPair = () => [
  { id: 'alice-withdraw', writes: [POOL], payload: { amount: 80n } },
  { id: 'bob-withdraw', writes: [POOL], payload: { amount: 80n } },
];

// --- ordering sensitivity ---------------------------------------------------

test('order-sensitive pair detected with BOTH orderings + diff as evidence', async () => {
  const m = poolModel();
  const report = await exploreContention(withdrawPair(), m.executor, {
    reset: m.reset,
    snapshot: m.snapshot,
    label: 'pool race',
  });
  assert.equal(report.sensitive, true);
  assert.equal(report.verdict, 'ordering-sensitive');
  assert.equal(report.coverage.mode, 'exhaustive');
  assert.equal(report.coverage.explored, 2);
  assert.equal(report.coverage.totalPossible, '2');
  assert.equal(report.coverage.coverageRatio, 1);
  const ev = expectOrderingSensitive(report);
  assert.deepEqual(ev.orderingA, ['alice-withdraw', 'bob-withdraw']);
  assert.deepEqual(ev.orderingB, ['bob-withdraw', 'alice-withdraw']);
  // Alice succeeds in A, aborts in B (and vice versa for bob).
  const statusDiffs = ev.diffs.filter((d) => d.field === 'status');
  assert.equal(statusDiffs.length, 2);
  assert.deepEqual(
    statusDiffs.find((d) => d.txId === 'alice-withdraw'),
    { scope: 'tx', txId: 'alice-withdraw', field: 'status', a: 'success', b: 'abort' },
  );
  // Final pool balance is 20 either way: sensitivity is per-tx, not final.
  assert.equal(ev.diffs.some((d) => d.scope === 'final'), false);
  assert.equal(ev.finalStateA.balances[POOL], '20');
  assert.throws(() => expectNoOrderingSensitivityObserved(report), ContentionAssertionError);
});

test('order-insensitive (commutative) set passes exhaustive exploration', async () => {
  const m = poolModel();
  const txs = [
    { id: 'dep-a', writes: [POOL], payload: { amount: -10n } },
    { id: 'dep-b', writes: [POOL], payload: { amount: -5n } },
  ];
  // Negative "withdraw" = deposit; both always succeed. Per-tx received
  // is attributable; version produced differs by position, so drop it
  // from this executor to model a commutative outcome honestly.
  const executor = (tx) => {
    m.state.balance -= tx.payload.amount;
    m.state.version += 1n;
    return { status: 'success', balances: { deposited: -tx.payload.amount } };
  };
  const report = await exploreContention(txs, executor, {
    reset: m.reset,
    snapshot: m.snapshot,
  });
  assert.equal(report.sensitive, false);
  assert.equal(report.verdict, 'no-sensitivity-observed');
  assert.equal(report.evidence, null);
  expectNoOrderingSensitivityObserved(report, { requireExhaustive: true });
  assert.throws(() => expectOrderingSensitive(report), /expected ordering sensitivity/);
});

test('final-state-only sensitivity detected via snapshot', async () => {
  // Per-tx outcomes identical; final price depends on who writes last.
  let price = 0n;
  const report = await exploreContention(
    [
      { id: 'set-10', writes: ['0xoracle'] },
      { id: 'set-20', writes: ['0xoracle'] },
    ],
    (tx) => {
      price = tx.id === 'set-10' ? 10n : 20n;
      return { status: 'success' };
    },
    {
      reset: () => { price = 0n; },
      snapshot: () => ({ balances: { price } }),
    },
  );
  assert.equal(report.sensitive, true);
  assert.deepEqual(report.evidence.diffs, [
    { scope: 'final', txId: undefined, field: 'balance:price', a: '20', b: '10' },
  ]);
});

test('object-version and abort-code diffs are reported exactly', async () => {
  let version = 5n;
  const report = await exploreContention(
    [
      { id: 'x', writes: [POOL] },
      { id: 'y', writes: [POOL] },
    ],
    (tx) => {
      version += 1n;
      return tx.id === 'x'
        ? { status: 'success', objectVersions: { [POOL]: version } }
        : { status: 'abort', abortCode: version };
    },
    { reset: () => { version = 5n; } },
  );
  assert.equal(report.sensitive, true);
  const fields = report.evidence.diffs.map((d) => `${d.txId}:${d.field}`);
  assert.ok(fields.includes(`x:objectVersion:${POOL}`));
  assert.ok(fields.includes('y:abortCode'));
});

test('integer normalisation: 100, "0100" and 100n are not a diff', async () => {
  const forms = { a: 100, b: '0100' };
  const report = await exploreContention(
    [
      { id: 'a', writes: [POOL] },
      { id: 'b', writes: [POOL] },
    ],
    (tx) => ({ status: 'success', balances: { got: forms[tx.id] } }),
    { reset: () => {} },
  );
  assert.equal(report.sensitive, false);
});

// --- enumeration / sampling -------------------------------------------------

test('exhaustive enumeration: n=4 gives 24 unique orderings, identity first', () => {
  const { orderings, mode, totalPossible, coverageRatio } =
    enumerateOrderings(['a', 'b', 'c', 'd']);
  assert.equal(mode, 'exhaustive');
  assert.equal(totalPossible, '24');
  assert.equal(coverageRatio, 1);
  assert.equal(orderings.length, 24);
  assert.equal(new Set(orderings.map((o) => o.join(','))).size, 24);
  assert.deepEqual(orderings[0], ['a', 'b', 'c', 'd']);
});

test('sampling cap + seed determinism: same seed same orderings, cap honoured', () => {
  const ids = ['a', 'b', 'c', 'd', 'e', 'f', 'g', 'h']; // 40320 orderings
  const one = enumerateOrderings(ids, { maxOrderings: 20, seed: 42 });
  const two = enumerateOrderings(ids, { maxOrderings: 20, seed: 42 });
  const other = enumerateOrderings(ids, { maxOrderings: 20, seed: 43 });
  assert.equal(one.mode, 'sampled');
  assert.equal(one.totalPossible, '40320');
  assert.equal(one.orderings.length, 20);
  assert.equal(new Set(one.orderings.map((o) => o.join(','))).size, 20);
  assert.deepEqual(one.orderings, two.orderings);
  assert.notDeepEqual(one.orderings, other.orderings);
  // Baseline + reverse always included in sampled mode.
  assert.deepEqual(one.orderings[0], ids);
  assert.deepEqual(one.orderings[1], [...ids].reverse());
  assert.ok(one.coverageRatio > 0 && one.coverageRatio < 0.001);
  // String seeds are deterministic too.
  assert.deepEqual(
    enumerateOrderings(ids, { maxOrderings: 5, seed: 'wave11' }).orderings,
    enumerateOrderings(ids, { maxOrderings: 5, seed: 'wave11' }).orderings,
  );
});

test('sampling near-total cap still yields exactly cap distinct orderings', () => {
  // n=6, total 720, cap 700: rejection sampling would thrash; the
  // enumerate-and-shuffle path must deliver exactly 700 distinct.
  const ids = ['a', 'b', 'c', 'd', 'e', 'f'];
  const { orderings, mode } = enumerateOrderings(ids, { maxOrderings: 700, seed: 7 });
  assert.equal(mode, 'sampled');
  assert.equal(orderings.length, 700);
  assert.equal(new Set(orderings.map((o) => o.join(','))).size, 700);
});

test('sampled exploration reports coverage and refuses exhaustive claim', async () => {
  const txs = Array.from({ length: 8 }, (_, i) => ({
    id: `tx${i}`,
    writes: [POOL],
  }));
  const report = await exploreContention(txs, () => ({ status: 'success' }), {
    reset: () => {},
    maxOrderings: 16,
    seed: 99,
  });
  assert.equal(report.coverage.mode, 'sampled');
  assert.equal(report.coverage.planned, 16);
  assert.equal(report.coverage.explored, 16);
  assert.equal(report.coverage.seed, '99');
  assert.ok(report.warnings.some((w) => /Sampled exploration/.test(w)));
  expectNoOrderingSensitivityObserved(report);
  assert.throws(
    () => expectNoOrderingSensitivityObserved(report, { requireExhaustive: true }),
    /sampled/,
  );
});

test('seeded RNG is deterministic and in [0,1)', () => {
  const a = createSeededRng(123);
  const b = createSeededRng(123);
  const seqA = Array.from({ length: 100 }, () => a());
  assert.deepEqual(seqA, Array.from({ length: 100 }, () => b()));
  assert.ok(seqA.every((x) => x >= 0 && x < 1));
});

test('stopOnFirstSensitivity stops early and reports it', async () => {
  const m = poolModel();
  const txs = [
    ...withdrawPair(),
    { id: 'observer', reads: [POOL], payload: { amount: 0n } },
  ];
  const report = await exploreContention(txs, m.executor, {
    reset: m.reset,
    stopOnFirstSensitivity: true,
  });
  assert.equal(report.sensitive, true);
  assert.ok(report.coverage.explored < report.coverage.planned);
  assert.equal(report.coverage.stoppedEarly, true);
});

// --- contention graph -------------------------------------------------------

test('contention graph: write-write and write-read edge, read-read none', () => {
  const graph = buildContentionGraph([
    { id: 'writer', writes: ['0xA', '0xB'] },
    { id: 'reader', reads: ['0xa'] },
    { id: 'other-reader', reads: ['0xA'] },
    { id: 'isolated', writes: ['0xC'] },
    { id: 'writer2', writes: ['0xb'], reads: ['0xC'] },
  ]);
  const edgeKeys = graph.edges.map((e) => `${e.a}<->${e.b}`).sort();
  assert.deepEqual(edgeKeys, [
    'isolated<->writer2', // readWrite on 0xc
    'writer<->other-reader', // writeRead on 0xa
    'writer<->reader', // writeRead on 0xa
    'writer<->writer2', // writeWrite on 0xb
  ].sort());
  // reader vs other-reader share 0xa read-read: NO edge.
  assert.equal(
    graph.edges.some(
      (e) =>
        (e.a === 'reader' && e.b === 'other-reader') ||
        (e.a === 'other-reader' && e.b === 'reader'),
    ),
    false,
  );
  const ww = graph.edges.find((e) => e.a === 'writer' && e.b === 'writer2');
  assert.deepEqual(ww.writeWrite, ['0xb']);
  assert.deepEqual(ww.objects, ['0xb']);
  const wr = graph.edges.find((e) => e.a === 'writer' && e.b === 'reader');
  assert.deepEqual(wr.writeRead, ['0xa']);
  // Components: {writer, reader, other-reader, writer2, isolated} all
  // connected through writer2->isolated; single component in input order.
  assert.deepEqual(graph.components, [
    ['writer', 'reader', 'other-reader', 'isolated', 'writer2'],
  ]);
  const contended = Object.fromEntries(
    graph.contendedObjects.map((o) => [o.objectId, o]),
  );
  assert.deepEqual(contended['0xa'].writers, ['writer']);
  assert.deepEqual(contended['0xa'].readers, ['reader', 'other-reader']);
  assert.deepEqual(contended['0xb'].writers, ['writer', 'writer2']);
  // 0xc: one writer + one reader = contended.
  assert.deepEqual(contended['0xc'].writers, ['isolated']);
  assert.deepEqual(contended['0xc'].readers, ['writer2']);
});

test('graph components split disjoint sets; isolated tx is a singleton', () => {
  const graph = buildContentionGraph([
    { id: 'a', writes: ['0x1'] },
    { id: 'b', writes: ['0x1'] },
    { id: 'c', writes: ['0x2'] },
    { id: 'd', reads: ['0x3'] },
  ]);
  assert.deepEqual(graph.components, [['a', 'b'], ['c'], ['d']]);
  assert.equal(graph.edges.length, 1);
});

test('normalisation: case-fold, dedupe, sort, write wins over read', () => {
  const [tx] = normalizeContentionTxs([
    { id: ' t ', reads: ['0xB', '0xa', '0xA'], writes: ['0XA'] },
  ]);
  assert.equal(tx.id, 't');
  assert.deepEqual(tx.writes, ['0xa']);
  assert.deepEqual(tx.reads, ['0xb']); // 0xa removed: written, not read
});

// --- executor / reset semantics ---------------------------------------------

test('reset hook runs before every ordering and makes runs comparable', async () => {
  const m = poolModel();
  let resets = 0;
  const report = await exploreContention(withdrawPair(), m.executor, {
    reset: () => { resets++; m.reset(); },
  });
  assert.equal(resets, report.runs.length);
  assert.equal(report.resetProvided, true);
  assert.equal(report.warnings.some((w) => /No reset hook/.test(w)), false);
});

test('missing reset hook is warned, not silently trusted', async () => {
  const m = poolModel();
  const report = await exploreContention(withdrawPair(), m.executor);
  assert.equal(report.resetProvided, false);
  assert.ok(report.warnings.some((w) => /No reset hook/.test(w)));
});

test('executor throw captured as error outcome; ordering continues', async () => {
  const report = await exploreContention(
    [
      { id: 'boom', writes: [POOL] },
      { id: 'fine', writes: [POOL] },
    ],
    (tx) => {
      if (tx.id === 'boom') throw new Error('kaboom');
      return { status: 'success' };
    },
    { reset: () => {} },
  );
  for (const run of report.runs) {
    assert.equal(run.outcomes.length, 2);
    assert.equal(run.outcomes.find((o) => o.txId === 'boom').status, 'error');
    assert.equal(run.outcomes.find((o) => o.txId === 'boom').error, 'kaboom');
    assert.equal(run.outcomes.find((o) => o.txId === 'fine').status, 'success');
  }
  assert.equal(report.sensitive, false);
});

test('reset failure propagates (fail closed, no manufactured evidence)', async () => {
  await assert.rejects(
    exploreContention(withdrawPair(), () => ({ status: 'success' }), {
      reset: () => { throw new Error('cannot reset fork'); },
    }),
    /cannot reset fork/,
  );
});

test('compareErrorText off ignores unstable error text, keeps status', async () => {
  let n = 0;
  const executor = () => ({ status: 'abort', abortCode: 1, error: `digest-${n++}` });
  const txs = [
    { id: 'a', writes: [POOL] },
    { id: 'b', writes: [POOL] },
  ];
  const strict = await exploreContention(txs, executor, { reset: () => {} });
  assert.equal(strict.sensitive, true); // error text differs per position
  n = 0;
  const relaxed = await exploreContention(txs, executor, {
    reset: () => {},
    compareErrorText: false,
  });
  assert.equal(relaxed.sensitive, false);
});

test('async executor/reset/snapshot supported; context is accurate', async () => {
  const seen = [];
  const report = await exploreContention(
    withdrawPair(),
    async (tx, ctx) => {
      seen.push([ctx.orderingIndex, ctx.position, tx.id, ctx.ordering.join(',')]);
      return { status: 'success' };
    },
    { reset: async () => {}, snapshot: async () => ({ balances: { x: 1n } }) },
  );
  assert.equal(report.runs.length, 2);
  assert.deepEqual(seen[0], [0, 0, 'alice-withdraw', 'alice-withdraw,bob-withdraw']);
  assert.deepEqual(seen[3], [1, 1, 'alice-withdraw', 'bob-withdraw,alice-withdraw']);
  assert.equal(report.snapshotProvided, true);
});

// --- fence / report ---------------------------------------------------------

test('fence: YELLOW cap, never GREEN, even when exhaustive', async () => {
  const m = poolModel();
  const report = await exploreContention(withdrawPair(), m.executor, {
    reset: m.reset,
  });
  assert.equal(report.provenanceCap, 'YELLOW');
  assert.equal(report.greenEligible, false);
  assert.equal(report.fence, CONTENTION_FENCE);
  assert.match(report.fence, /does not model real network consensus/);
  assert.match(report.fence, /validator scheduling/);
  assert.match(report.fence, /MEV/);
  assert.match(report.fence, /never GREEN/);
  const text = formatContentionReport(report);
  assert.match(text, /By SuiZero/);
  assert.match(text, /ordering-sensitive/);
  assert.match(text, /A \[alice-withdraw, bob-withdraw\]/);
  assert.match(text, /B \[bob-withdraw, alice-withdraw\]/);
  assert.match(text, /diff tx alice-withdraw status: success -> abort/);
  assert.match(text, /green-eligible: no/);
  assert.doesNotMatch(text, /proven on mainnet/);
  // GREEN appears only inside the fence's "never GREEN".
  assert.equal(text.split('GREEN').length - 1, 1);
  assert.match(text, /never GREEN/);
});

test('single tx: one ordering, sensitivity undetectable, warned', async () => {
  const report = await exploreContention(
    [{ id: 'only', writes: [POOL] }],
    () => ({ status: 'success' }),
    { reset: () => {} },
  );
  assert.equal(report.coverage.explored, 1);
  assert.equal(report.sensitive, false);
  assert.ok(report.warnings.some((w) => /Fewer than two orderings/.test(w)));
});

test('diffOrderingRuns: position change alone is not a diff', async () => {
  const report = await exploreContention(
    [
      { id: 'a', writes: ['0x1'] },
      { id: 'b', writes: ['0x2'] },
    ],
    () => ({ status: 'success', balances: { got: 5n } }),
    { reset: () => {} },
  );
  assert.deepEqual(diffOrderingRuns(report.runs[0], report.runs[1]), []);
  assert.equal(report.runs[0].fingerprint, report.runs[1].fingerprint);
});

// --- validation -------------------------------------------------------------

test('validation: empty set, duplicate ids, bad cap, bad outcome, bad integer', async () => {
  assert.throws(() => buildContentionGraph([]), /at least one transaction/);
  assert.throws(
    () => buildContentionGraph([{ id: 'a' }, { id: 'a' }]),
    /duplicate tx id/,
  );
  assert.throws(() => enumerateOrderings(['a', 'b'], { maxOrderings: 0 }), /maxOrderings/);
  assert.throws(
    () => enumerateOrderings(['a', 'b'], { maxOrderings: 100_001 }),
    /maxOrderings/,
  );
  assert.throws(() => enumerateOrderings(['a', 'a']), /unique/);
  await assert.rejects(
    exploreContention([{ id: 'a' }], () => ({ status: 'maybe' }), { reset: () => {} }),
    /status 'success'/,
  );
  await assert.rejects(
    exploreContention(
      [{ id: 'a' }],
      () => ({ status: 'success', balances: { x: 1.5 } }),
      { reset: () => {} },
    ),
    /safe integer/,
  );
  await assert.rejects(
    exploreContention([{ id: 'a' }], null),
    /executor must be a function/,
  );
});
