// Wave 11 Track D: cross-object transition tracker.
// Fully offline; injectable in-memory reader, no fork, no network.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  CrossObjectInvariantError,
  CrossObjectTracker,
  captureSnapshots,
  decodeValue,
  diffSnapshotSets,
  diffValues,
  encodeValue,
  equalityInvariant,
  evaluateInvariant,
  fieldAsBigInt,
  fieldRef,
  getField,
  monotonicInvariant,
  normalizeSnapshot,
  parseFieldPath,
  renderTimelineMarkdown,
  serializeTimeline,
  sumConservationInvariant,
} from '../dist/exploit/cross-object.js';

const VAULT = '0x' + 'aa'.repeat(32);
const ATTACKER = '0x' + 'bb'.repeat(32);
const FEE = '0x' + 'cc'.repeat(32);
const SPECS = [
  { objectId: VAULT, label: 'vault' },
  { objectId: ATTACKER, label: 'attacker' },
  { objectId: FEE, label: 'feeSink' },
];
const NOW = () => '2026-12-12T00:00:00.000Z';

/** Mutable in-memory chain: id -> reader result (or absent). */
function makeChain(initial) {
  const state = new Map(Object.entries(initial));
  return {
    state,
    reader: async (id) => {
      const v = state.get(id);
      return v === undefined ? null : structuredClone(v);
    },
  };
}

const obj = (fields, version = '1') => ({
  version,
  digest: 'Digest' + version,
  type: '0x2::vault::Vault',
  fields,
});

// --- encode/decode + diff ---------------------------------------------------

test('encode/decode: bigint, bytes, undefined, $type spoof round-trip', () => {
  const value = {
    amount: 2n ** 100n + 5n,
    blob: new Uint8Array([1, 2, 255]),
    missing: undefined,
    spoof: { $type: 'bigint', value: '999' },
    nested: [{ x: -0 }, Number.NaN],
  };
  const encoded = encodeValue(value);
  assert.equal(JSON.stringify(encoded).includes('bigint'), true);
  const back = decodeValue(JSON.parse(JSON.stringify(encoded)));
  assert.equal(back.amount, 2n ** 100n + 5n);
  assert.deepEqual([...back.blob], [1, 2, 255]);
  assert.equal('missing' in back, true);
  assert.equal(back.missing, undefined);
  assert.deepEqual(back.spoof, { $type: 'bigint', value: '999' });
  assert.equal(Object.is(back.nested[0].x, -0), true);
  assert.equal(Number.isNaN(back.nested[1]), true);
});

test('encode: functions and cycles throw instead of dropping fields', () => {
  assert.throws(() => encodeValue({ f: () => 1 }), /not serializable/);
  const cyclic = { a: {} };
  cyclic.a.self = cyclic;
  assert.throws(() => encodeValue(cyclic), /circular/);
});

test('diffValues: added/removed/changed, nested, arrays, bigint exact', () => {
  const before = {
    balance: 1000n,
    vault: { shares: '500', paused: false, gone: 1 },
    items: [1n, 2n, 3n],
    same: { deep: [true] },
  };
  const after = {
    balance: 1000n - 1n,
    vault: { shares: '500', paused: true, fresh: 'x' },
    items: [1n, 9n],
    same: { deep: [true] },
  };
  const changes = diffValues(before, after, 'fields');
  const byPath = Object.fromEntries(changes.map((c) => [c.path, c]));
  assert.deepEqual(Object.keys(byPath).sort(), [
    'fields.balance',
    'fields.items[1]',
    'fields.items[2]',
    'fields.vault.fresh',
    'fields.vault.gone',
    'fields.vault.paused',
  ]);
  assert.equal(byPath['fields.balance'].kind, 'changed');
  assert.deepEqual(byPath['fields.balance'].before, { $type: 'bigint', value: '1000' });
  assert.deepEqual(byPath['fields.balance'].after, { $type: 'bigint', value: '999' });
  assert.equal(byPath['fields.vault.fresh'].kind, 'added');
  assert.equal(byPath['fields.vault.gone'].kind, 'removed');
  assert.equal(byPath['fields.items[2]'].kind, 'removed');
});

test('diffValues: identical (incl. huge bigint) is empty; type change is one entry', () => {
  const huge = 2n ** 200n;
  assert.deepEqual(diffValues({ a: huge, b: [1] }, { b: [1], a: huge }), []);
  const changes = diffValues({ a: { x: 1, y: 2 } }, { a: 7 }, 'fields');
  assert.equal(changes.length, 1);
  assert.equal(changes[0].path, 'fields.a');
  assert.equal(changes[0].kind, 'changed');
  // Added key with undefined value is distinct from absent.
  const added = diffValues({}, { a: undefined });
  assert.equal(added[0].kind, 'added');
  assert.deepEqual(added[0].after, { $type: 'undefined' });
});

test('parseFieldPath: dotted, indexed, quoted keys; malformed rejected', () => {
  assert.deepEqual(parseFieldPath('vault.items[2].amount'), ['vault', 'items', 2, 'amount']);
  assert.deepEqual(parseFieldPath('["a.b"].c'), ['a.b', 'c']);
  assert.deepEqual(parseFieldPath(''), []);
  assert.throws(() => parseFieldPath('a..b'), /bad field path/);
  assert.throws(() => parseFieldPath('a['), /bad field path/);
});

// --- snapshot normalization / capture ---------------------------------------

test('normalizeSnapshot: shapes (fields, plain, JSON-RPC, FetchedObject)', () => {
  const a = normalizeSnapshot({ objectId: VAULT }, obj({ balance: '10' }, '3'));
  assert.equal(a.present, true);
  assert.equal(a.version, '3');
  assert.deepEqual(a.fields, { balance: '10' });

  const plain = normalizeSnapshot({ objectId: VAULT }, { balance: 5n, version: '2' });
  assert.equal(plain.fieldsAvailable, true);
  assert.deepEqual(plain.fields.balance, { $type: 'bigint', value: '5' });

  const rpc = normalizeSnapshot(
    { objectId: VAULT },
    { data: { objectId: VAULT, version: '4', digest: 'D', content: { fields: { n: 1 } } } },
  );
  assert.equal(rpc.version, '4');
  assert.deepEqual(rpc.fields, { n: 1 });

  const fetched = normalizeSnapshot(
    { objectId: VAULT },
    { objectId: VAULT, version: '5', digest: 'D2', type: '0x2::x::Y', owner: { kind: 'shared' }, raw: {} },
  );
  assert.equal(fetched.present, true);
  assert.equal(fetched.fieldsAvailable, false); // BCS/meta only: honest fence
  assert.equal(fetched.fields, null);

  const absent = normalizeSnapshot({ objectId: VAULT }, null);
  assert.equal(absent.present, false);
});

test('normalizeSnapshot: mismatched id and reader error are refused', () => {
  assert.throws(
    () => normalizeSnapshot({ objectId: VAULT }, { objectId: ATTACKER, fields: {} }),
    /refusing the mismatched object/,
  );
  assert.throws(
    () => normalizeSnapshot({ objectId: VAULT }, { error: { message: 'boom' } }),
    /reader returned an error/,
  );
});

test('captureSnapshots: order, labels, duplicate specs rejected, throw aborts', async () => {
  const chain = makeChain({ [VAULT]: obj({ balance: '1' }) });
  const set = await captureSnapshots(chain.reader, SPECS, { seq: 0, at: NOW() });
  assert.deepEqual(set.objects.map((o) => o.label), ['vault', 'attacker', 'feeSink']);
  assert.equal(set.objects[1].present, false);
  await assert.rejects(
    captureSnapshots(chain.reader, [VAULT, VAULT]),
    /duplicate object id/,
  );
  await assert.rejects(
    captureSnapshots(async () => { throw new Error('rpc down'); }, SPECS),
    /reader failed.*unreadable is not absent/,
  );
});

// --- snapshot diff -----------------------------------------------------------

test('diffSnapshotSets: created/deleted/changed/unchanged/missing + meta', async () => {
  const chain = makeChain({
    [VAULT]: obj({ balance: 100n }, '1'),
    [ATTACKER]: obj({ balance: 0n }, '1'),
  });
  const before = await captureSnapshots(chain.reader, SPECS, { seq: 0, at: NOW() });
  chain.state.set(VAULT, obj({ balance: 40n }, '2'));
  chain.state.delete(ATTACKER);
  chain.state.set(FEE, obj({ balance: 60n }, '1'));
  const after = await captureSnapshots(chain.reader, SPECS, { seq: 1, at: NOW() });
  const diffs = diffSnapshotSets(before, after);
  const byLabel = Object.fromEntries(diffs.map((d) => [d.label, d]));
  assert.equal(byLabel.vault.status, 'changed');
  assert.ok(byLabel.vault.changes.some((c) => c.path === 'fields.balance' && c.kind === 'changed'));
  assert.ok(byLabel.vault.changes.some((c) => c.path === 'meta.version'));
  assert.equal(byLabel.attacker.status, 'deleted');
  assert.equal(byLabel.feeSink.status, 'created');
  assert.ok(byLabel.feeSink.changes.some((c) => c.path === 'fields.balance' && c.kind === 'added'));

  const same = diffSnapshotSets(after, after);
  assert.ok(same.every((d) => d.status === 'unchanged' || d.status === 'missing')); // absent on both sides = 'missing', never faked unchanged-present
});

// --- invariants ---------------------------------------------------------------

async function vaultScenario() {
  const chain = makeChain({
    [VAULT]: obj({ balance: 1000n, shares: '500' }),
    [ATTACKER]: obj({ balance: 10n }),
    [FEE]: obj({ balance: '0' }),
  });
  const tracker = new CrossObjectTracker({ reader: chain.reader, objects: SPECS, label: 'drain', now: NOW });
  await tracker.capture('before');
  return { chain, tracker };
}

test('sum conservation: pass with exact evidence, fail names the delta', async () => {
  const { chain, tracker } = await vaultScenario();
  const terms = [fieldRef('vault', 'balance'), fieldRef('attacker', 'balance'), fieldRef('feeSink', 'balance')];
  await tracker.transition('drain', async () => {
    chain.state.set(VAULT, obj({ balance: 100n, shares: '500' }, '2'));
    chain.state.set(ATTACKER, obj({ balance: 890n }, '2'));
    chain.state.set(FEE, obj({ balance: '20' }, '2'));
    return 'DigestDrain';
  }, { phase: 'exploit', invariants: [sumConservationInvariant('funds conserved', terms)] });
  const pass = tracker.invariants.at(-1);
  assert.equal(pass.status, 'pass');
  assert.equal(pass.evidence.beforeSum, '1010');
  assert.equal(pass.evidence.afterSum, '1010');
  assert.equal(pass.evidence.delta, '0');

  // Second step mints from nowhere: conservation must FAIL, not error.
  await tracker.transition('mint', async () => {
    chain.state.set(ATTACKER, obj({ balance: 990n }, '3'));
  });
  const fail = tracker.checkInvariant(sumConservationInvariant('funds conserved', terms));
  assert.equal(fail.status, 'fail');
  assert.equal(fail.pass, false);
  assert.equal(fail.evidence.delta, '100');
  assert.throws(
    () => tracker.assertInvariant(sumConservationInvariant('funds conserved', terms)),
    CrossObjectInvariantError,
  );
});

test('equality + sum-equals: numeric spellings compare exactly', async () => {
  const { tracker } = await vaultScenario();
  const eq = tracker.checkInvariant({
    kind: 'equality', label: 'shares are half balance',
    refs: [fieldRef('vault', 'shares'), fieldRef(VAULT, 'fields.shares')],
  });
  assert.equal(eq.status, 'pass');
  const sum = tracker.checkInvariant({
    kind: 'sum-equals', label: 'total', expected: 1010n,
    terms: [fieldRef('vault', 'balance'), fieldRef('attacker', 'balance')],
  });
  assert.equal(sum.status, 'pass');
  const bad = tracker.checkInvariant({
    kind: 'sum-equals', label: 'total', expected: '9999',
    terms: [fieldRef('vault', 'balance')],
  });
  assert.equal(bad.status, 'fail');
  assert.match(bad.message, /difference -8999/);
});

test('monotonic: pass over history, fail pinpoints the breaking snapshot', async () => {
  const { chain, tracker } = await vaultScenario();
  for (const [i, bal] of [900n, 800n, 850n].entries()) {
    await tracker.transition(`step-${i}`, async () => {
      chain.state.set(VAULT, obj({ balance: bal, shares: '500' }, String(i + 2)));
    });
  }
  const dec = tracker.checkInvariant(
    monotonicInvariant('vault only drains', fieldRef('vault', 'balance'), 'non-increasing'),
  );
  assert.equal(dec.status, 'fail');
  assert.match(dec.message, /broke non-increasing at snapshot seq 3/);
  const inc = evaluateInvariant(
    monotonicInvariant('attacker grows', fieldRef('attacker', 'balance'), 'non-decreasing'),
    { snapshots: tracker.snapshots },
  );
  assert.equal(inc.status, 'pass');
});

test('invariants: missing field / absent object / no-fields => error, never pass', async () => {
  const { chain, tracker } = await vaultScenario();
  const missing = tracker.checkInvariant({
    kind: 'sum-equals', label: 'nope', expected: 0,
    terms: [fieldRef('vault', 'nonexistent')],
  });
  assert.equal(missing.status, 'error');
  assert.equal(missing.pass, false);

  chain.state.delete(FEE);
  await tracker.transition('delete fee sink');
  const absent = tracker.checkInvariant({
    kind: 'sum-equals', label: 'fee', expected: 0,
    terms: [fieldRef('feeSink', 'balance')],
  });
  assert.equal(absent.status, 'error');
  assert.match(absent.message, /absent/);

  // Meta-only object (no parsed fields): field invariant errors.
  const metaOnly = new CrossObjectTracker({
    reader: async () => ({ objectId: VAULT, version: '1', digest: 'D', raw: {} }),
    objects: [VAULT], now: NOW,
  });
  await metaOnly.capture();
  const noFields = metaOnly.checkInvariant({
    kind: 'sum-equals', label: 'x', expected: 0, terms: [fieldRef(VAULT, 'balance')],
  });
  assert.equal(noFields.status, 'error');
  assert.match(noFields.message, /no parsed fields/);
});

test('custom invariant + malformed spec throws before recording', async () => {
  const { tracker } = await vaultScenario();
  const ok = tracker.checkInvariant({
    kind: 'custom', label: 'vault solvent',
    check: ({ after, getField: gf, fieldAsBigInt: fb }) => {
      const bal = fb(gf(after, fieldRef('vault', 'balance')));
      return { pass: bal >= 500n, detail: `balance ${bal}`, evidence: { balance: bal.toString() } };
    },
  });
  assert.equal(ok.status, 'pass');
  assert.equal(ok.evidence.balance, '1000');
  assert.throws(
    () => tracker.checkInvariant({ kind: 'equality', refs: [fieldRef('vault', 'balance')] }),
    /at least 2/,
  );
  assert.throws(
    () => evaluateInvariant({ kind: 'bogus' }, {}),
    /unknown invariant kind/,
  );
});

test('fieldAsBigInt / getField: exact coercion, float and hex rejected', async () => {
  assert.equal(fieldAsBigInt(encodeValue(5n)), 5n);
  assert.equal(fieldAsBigInt('00042'), 42n);
  assert.equal(fieldAsBigInt(7), 7n);
  assert.throws(() => fieldAsBigInt(1.5), /safe integer/);
  assert.throws(() => fieldAsBigInt('0x10'), /not an exact integer/);
  const { tracker } = await vaultScenario();
  assert.deepEqual(getField(tracker.latest, fieldRef('vault', 'meta.version')), '1');
  assert.throws(
    () => getField(tracker.latest, fieldRef('nope', 'balance')),
    /not in this snapshot set/,
  );
});

// --- tracker / timeline / graph ----------------------------------------------

test('tracker: timeline ordering, nodes/edges, JSON round-trip bigint-free', async () => {
  const { chain, tracker } = await vaultScenario();
  await tracker.transition('setup deposit', async () => {
    chain.state.set(VAULT, obj({ balance: 1100n, shares: '550' }, '2'));
  }, { phase: 'setup' });
  const step2 = await tracker.transition('exploit drain', async () => {
    chain.state.set(VAULT, obj({ balance: 100n, shares: '550' }, '3'));
    chain.state.set(ATTACKER, obj({ balance: 1010n }, '2'));
    return { digest: 'DigestExploit' };
  }, { phase: 'exploit' });
  assert.equal(step2.step, 2);
  assert.equal(step2.digest, 'DigestExploit');
  assert.deepEqual(tracker.steps.map((s) => s.step), [1, 2]);
  assert.deepEqual(tracker.snapshots.map((s) => s.seq), [0, 1, 2]);

  const timeline = tracker.timeline();
  assert.equal(timeline.kind, 'suiforge-cross-object-timeline');
  assert.match(timeline.fence, /locally forked state/);
  assert.match(timeline.fence, /never make this GREEN/);
  const vaultNode = timeline.nodes.find((n) => n.label === 'vault');
  assert.deepEqual(vaultNode.changedInSteps, [1, 2]);
  assert.equal(vaultNode.present, true);
  assert.equal(timeline.edges.length, 2);
  assert.deepEqual(
    timeline.edges[1].changedFields[VAULT].filter((p) => p.startsWith('fields.')),
    ['fields.balance'],
  );
  assert.ok(timeline.edges[1].objectIds.includes(ATTACKER));
  assert.ok(!timeline.edges[1].objectIds.includes(FEE)); // unchanged: not an endpoint

  const json = serializeTimeline(timeline);
  const parsed = JSON.parse(json); // throws if any bigint leaked
  assert.equal(parsed.steps[1].label, 'exploit drain');
  assert.deepEqual(JSON.parse(JSON.stringify(tracker)), parsed);
});

test('tracker: aborted/error action recorded as error step, state still captured', async () => {
  const { chain, tracker } = await vaultScenario();
  await assert.rejects(
    tracker.transition('reverting exploit', async () => {
      chain.state.set(VAULT, obj({ balance: 999n, shares: '500' }, '2')); // gas-ish move
      throw new Error('MoveAbort code 7');
    }),
    /MoveAbort/,
  );
  const step = tracker.steps.at(-1);
  assert.equal(step.status, 'error');
  assert.match(step.error, /MoveAbort/);
  assert.equal(step.diffs.find((d) => d.label === 'vault').status, 'changed');

  const recorded = await tracker.transition('aborted result', async () => ({
    digest: 'DigestAbort',
    effects: { status: { success: false, error: { description: 'abort 3' } } },
  }), { onError: 'record' });
  assert.equal(recorded.status, 'error');
  assert.match(recorded.error, /transaction aborted/);
});

test('tracker: recordTransition enforces ordering and ownership', async () => {
  const { tracker } = await vaultScenario();
  const first = tracker.snapshots[0];
  const second = await tracker.capture('second');
  const step = tracker.recordTransition('manual', first, second);
  assert.equal(step.step, 1);
  assert.throws(() => tracker.recordTransition('backwards', second, first), /timeline order/);
  const foreign = await captureSnapshots(async () => null, SPECS, { seq: 99, at: NOW() });
  assert.throws(() => tracker.recordTransition('foreign', first, foreign), /this tracker/);
});

test('markdown: nodes, diffs, invariant evidence, fence, escaping', async () => {
  const chain = makeChain({
    [VAULT]: obj({ balance: 1000n, note: 'a|b\nc' }),
    [ATTACKER]: obj({ balance: 0n }),
    [FEE]: obj({ balance: '0' }),
  });
  const tracker = new CrossObjectTracker({ reader: chain.reader, objects: SPECS, label: 'drain | PoC', now: NOW });
  await tracker.capture('before');
  await tracker.transition('drain', async () => {
    chain.state.set(VAULT, obj({ balance: 0n, note: 'drained' }, '2'));
    chain.state.set(ATTACKER, obj({ balance: 1000n }, '2'));
  }, {
    phase: 'exploit',
    digest: 'DigestDrain',
    invariants: [sumConservationInvariant('funds conserved', [
      fieldRef('vault', 'balance'), fieldRef('attacker', 'balance'),
    ])],
  });
  const md = tracker.toMarkdown();
  assert.match(md, /^## Cross-object transitions — drain \\\| PoC/m);
  assert.match(md, /locally forked state/);
  assert.match(md, /never make this GREEN/);
  assert.match(md, /\| vault \(0xaaaa/);
  assert.match(md, /Step 1: drain \[exploit\] — digest `DigestDrain`/);
  assert.match(md, /`fields\.balance` \| changed \| 1000n → 0n/);
  assert.match(md, /\*\*PASS\*\* \| funds conserved \(step 1\)/);
  // Field data cannot break the table: pipe/newline escaped or gone.
  assert.ok(!md.includes('a|b\nc'));
  assert.equal(renderTimelineMarkdown(tracker.timeline(), { headingLevel: 3 }).startsWith('### '), true);
});

test('markdown: empty tracker renders honestly, no fabricated steps', () => {
  const tracker = new CrossObjectTracker({
    reader: async () => null, objects: SPECS, now: NOW,
  });
  const md = tracker.toMarkdown();
  assert.match(md, /No transitions recorded/);
  assert.match(md, /No invariants checked/);
});
