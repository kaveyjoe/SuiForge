// Wave 11 Track H: reproducible exploit scenarios (declarative format +
// deterministic replay through an injected executor; no fork needed).
import assert from 'node:assert/strict';
import test from 'node:test';

import {
  ScenarioReplayError,
  ScenarioValidationError,
  canonicalJson,
  hashScenario,
  parseScenario,
  parseScenarioJson,
  runScenario,
  validateScenario,
} from '../dist/exploit/scenario.js';

const ATTACKER = '0xattacker';
const SUI = '0x2::sui::SUI';

function baseScenario(overrides = {}) {
  return {
    schemaVersion: 1,
    name: 'example-drain',
    description: 'Declarative replay fixture (fake executor, no fork).',
    network: 'mainnet',
    checkpoint: 354_854_233,
    setup: [
      { id: 'fund', action: 'deal', params: { address: ATTACKER, amount: '1000' } },
    ],
    exploit: [
      {
        id: 'drain',
        action: 'move.call',
        params: { target: '0xpool::vault::drain' },
        expect: { status: 'success', digest: 'ForkDigestDrain1' },
      },
    ],
    assertions: [
      { id: 'attacker-paid', kind: 'gte', path: ['balances', ATTACKER, SUI], expected: '2500' },
      { id: 'stamp-green', kind: 'equals', path: ['stamp', 'color'], expected: 'GREEN' },
    ],
    expected: {
      stamp: { color: 'GREEN', reasons: [], network: 'mainnet' },
      outcome: {
        digests: ['ForkDigestDrain1'],
        balances: { [ATTACKER]: { [SUI]: '2500' } },
      },
    },
    ...overrides,
  };
}

/** Deterministic fake executor: same steps in, same results out. */
function fakeExecutor(calls = []) {
  return {
    executeStep(step, ctx) {
      calls.push(`${ctx.phase}:${step.id}`);
      if (step.id === 'fund')
        return { status: 'success', balances: { [ATTACKER]: { [SUI]: '1000' } } };
      return {
        status: 'success',
        digest: 'ForkDigestDrain1',
        balances: { [ATTACKER]: { [SUI]: '2500' } },
        fields: { drained: '1500' },
      };
    },
    finalize() {
      return {
        stamp: {
          color: 'GREEN',
          reasons: [],
          summary: 'GREEN: permissionless exploit on mainnet fork at pin',
          network: 'mainnet',
        },
      };
    },
  };
}

test('deterministic replay pass: order, exact outcome/stamp, evidence record', async () => {
  const scenario = baseScenario();
  const calls1 = [];
  const calls2 = [];
  const r1 = await runScenario(scenario, fakeExecutor(calls1));
  const r2 = await runScenario(structuredClone(scenario), fakeExecutor(calls2));

  assert.equal(r1.ok, true);
  assert.deepEqual(r1.diffs, []);
  assert.deepEqual(calls1, ['setup:fund', 'exploit:drain']);
  assert.deepEqual(calls2, calls1);
  // Byte-identical records across replays (no wall clock in the record).
  assert.equal(canonicalJson(r1), canonicalJson(r2));
  // Evidence-ready fields.
  assert.equal(r1.kind, 'suiforge.scenario-replay');
  assert.equal(r1.producer, 'SuiForge');
  assert.equal(r1.network, 'mainnet');
  assert.equal(r1.checkpoint, 354_854_233);
  assert.match(r1.inputsHash, /^[0-9a-f]{64}$/);
  assert.equal(r1.inputsHash, hashScenario(parseScenario(scenario)));
  assert.ok(r1.fidelity.includes('Exact state, exact execution'));
  assert.ok(r1.fidelity.includes('not exact network, time, randomness, or economics'));
  assert.deepEqual(r1.steps.map((s) => s.status), ['success', 'success']);
  assert.ok(r1.assertions.every((a) => a.ok));
  assert.equal(r1.actual.stamp.color, 'GREEN');
  // JSON round-trip: the whole record is serializable.
  assert.deepEqual(JSON.parse(JSON.stringify(r1)), r1);
});

test('inputs hash is key-order independent but content sensitive', () => {
  const a = parseScenario(baseScenario());
  // Rebuild with reversed top-level key order explicitly.
  const reordered = {};
  for (const k of Object.keys(baseScenario()).reverse()) reordered[k] = baseScenario()[k];
  assert.equal(hashScenario(parseScenario(reordered)), hashScenario(a));
  const changed = baseScenario({ checkpoint: 354_854_234 });
  assert.notEqual(hashScenario(parseScenario(changed)), hashScenario(a));
});

test('mismatch: structured diff, fails loudly, record attached to error', async () => {
  const scenario = baseScenario();
  scenario.expected.outcome.balances[ATTACKER][SUI] = '9999';
  scenario.expected.outcome.digests = ['ForkDigestOther'];

  await assert.rejects(runScenario(scenario, fakeExecutor()), (err) => {
    assert.ok(err instanceof ScenarioReplayError);
    assert.match(err.message, /replay mismatch/);
    assert.equal(err.record.ok, false);
    const balance = err.diffs.find((d) => d.path.join('.') === `outcome.balances.${ATTACKER}.${SUI}`);
    assert.ok(balance, JSON.stringify(err.diffs));
    assert.equal(balance.kind, 'outcome');
    assert.equal(balance.expected, '9999');
    assert.equal(balance.actual, '2500');
    const digest = err.diffs.find((d) => d.path.join('.') === 'outcome.digests[0]' || d.path.join('.') === 'outcome.digests.0');
    assert.ok(digest, JSON.stringify(err.diffs));
    assert.equal(digest.expected, 'ForkDigestOther');
    assert.equal(digest.actual, 'ForkDigestDrain1');
    return true;
  });

  // Opt-out returns the failed record instead of throwing.
  const record = await runScenario(scenario, fakeExecutor(), { throwOnMismatch: false });
  assert.equal(record.ok, false);
  assert.ok(record.diffs.length >= 2);
});

test('schema validation: clear, collected issues', () => {
  const bad = {
    schemaVersion: 2,
    name: '',
    network: 'Mainnet',
    checkpoint: -5,
    setup: [{ id: 'dup', action: 'deal' }],
    exploit: [
      { id: 'dup', action: '' },
      { id: 'x', action: 'move.call', bogus: true, expect: { status: 'ok' } },
    ],
    assertions: [{ id: 'a', kind: 'equals', path: [] }],
    expected: {
      stamp: { color: 'GREEN' },
      outcome: { balances: { [ATTACKER]: { [SUI]: 2500 } }, digests: 'nope' },
    },
    extraTop: 1,
  };
  const issues = validateScenario(bad);
  const paths = issues.map((i) => i.path);
  for (const p of [
    'schemaVersion', 'name', 'network', 'checkpoint', 'extraTop',
    'exploit[0].id', 'exploit[0].action', 'exploit[1].bogus',
    'exploit[1].expect.status', 'assertions[0].path', 'assertions[0].expected',
    `expected.outcome.balances.${ATTACKER}.${SUI}`, 'expected.outcome.digests',
  ]) assert.ok(paths.includes(p), `missing issue for ${p}: ${paths.join(', ')}`);
  assert.throws(() => parseScenario(bad), ScenarioValidationError);

  // Non-JSON values are rejected, not silently dropped.
  const withBigint = baseScenario();
  withBigint.setup[0].params.amount = 1000n;
  assert.ok(validateScenario(withBigint).some((i) => i.message.includes('not JSON-serializable')));
  const withProto = JSON.parse(JSON.stringify(baseScenario()).replace('"fund"', '"fund"'));
  withProto.setup[0].params = JSON.parse('{"__proto__": {"x": 1}}');
  assert.ok(validateScenario(withProto).some((i) => i.message.includes('forbidden')));

  // Empty exploit, malformed JSON text.
  assert.ok(validateScenario(baseScenario({ exploit: [] })).some((i) => i.path === 'exploit'));
  assert.throws(() => parseScenarioJson('{nope'), /not valid JSON/);
  assert.equal(parseScenarioJson(JSON.stringify(baseScenario())).name, 'example-drain');
});

test('claim discipline: expected GREEN off-mainnet is a schema error', () => {
  const testnet = baseScenario({ network: 'testnet' });
  const issues = validateScenario(testnet);
  assert.ok(
    issues.some((i) => i.path === 'expected.stamp.color' && i.message.includes('mainnet')),
    JSON.stringify(issues),
  );
  // YELLOW on testnet is fine.
  const ok = baseScenario({
    network: 'testnet',
    assertions: [],
    expected: { stamp: { color: 'YELLOW', network: 'testnet' } },
  });
  assert.deepEqual(validateScenario(ok), []);
});

test('assertion failure: reported as structured diff, exact semantics', async () => {
  const scenario = baseScenario({
    assertions: [
      // "2500" !== 2500: exact equality, no coercion.
      { id: 'type-strict', kind: 'equals', path: ['balances', ATTACKER, SUI], expected: 2500 },
      { id: 'too-high', kind: 'gt', path: ['balances', ATTACKER, SUI], expected: '3000' },
      { id: 'missing', kind: 'exists', path: ['balances', '0xnobody', SUI] },
    ],
    expected: {},
  });
  const record = await runScenario(scenario, fakeExecutor(), { throwOnMismatch: false });
  assert.equal(record.ok, false);
  assert.deepEqual(record.assertions.map((a) => a.ok), [false, false, false]);
  assert.deepEqual(
    record.diffs.filter((d) => d.kind === 'assertion').length,
    3,
  );
  assert.match(record.diffs[0].message, /type-strict/);
});

test('expected-stamp mismatch: color/reasons exact; missing stamp never inferred', async () => {
  // Actual YELLOW vs expected GREEN, reasons compared in order.
  const yellow = fakeExecutor();
  yellow.finalize = () => ({
    stamp: { color: 'YELLOW', reasons: ['stale pin'], summary: 'YELLOW', network: 'mainnet' },
  });
  const record = await runScenario(baseScenario(), yellow, { throwOnMismatch: false });
  assert.equal(record.ok, false);
  const color = record.diffs.find((d) => d.kind === 'stamp' && d.path.join('.') === 'stamp.color');
  assert.equal(color.expected, 'GREEN');
  assert.equal(color.actual, 'YELLOW');
  assert.ok(record.diffs.some((d) => d.path.join('.') === 'stamp.reasons'));

  // No stamp supplied at all: labels alone never make GREEN — loud diff.
  const noStamp = { executeStep: fakeExecutor().executeStep };
  const r2 = await runScenario(baseScenario(), noStamp, { throwOnMismatch: false });
  assert.equal(r2.ok, false);
  assert.equal(r2.actual.stamp, undefined);
  assert.ok(
    r2.diffs.some((d) => d.kind === 'stamp' && d.message.includes('never inferred')),
    JSON.stringify(r2.diffs),
  );
});

test('executor-reported GREEN off-mainnet is a mismatch even if unopposed', async () => {
  const scenario = baseScenario({
    network: 'devnet',
    assertions: [],
    expected: { outcome: { digests: ['ForkDigestDrain1'] } },
  });
  const exec = fakeExecutor();
  exec.finalize = () => ({
    stamp: { color: 'GREEN', reasons: [], summary: 'GREEN', network: 'devnet' },
  });
  const record = await runScenario(scenario, exec, { throwOnMismatch: false });
  assert.equal(record.ok, false);
  assert.ok(record.diffs.some((d) => d.kind === 'stamp' && d.message.includes('capped at YELLOW')));
});

test('unexpected step status / executor throw halts replay, rest skipped', async () => {
  const scenario = baseScenario({
    exploit: [
      { id: 'drain', action: 'move.call' },
      { id: 'sweep', action: 'move.call' },
    ],
    assertions: [],
    expected: {},
  });
  const aborting = {
    executeStep(step) {
      if (step.id === 'fund') return { status: 'success' };
      return { status: 'aborted', error: 'MoveAbort(7)' };
    },
  };
  const r1 = await runScenario(scenario, aborting, { throwOnMismatch: false });
  assert.equal(r1.ok, false);
  assert.deepEqual(r1.steps.map((s) => s.status), ['success', 'aborted', 'skipped']);
  assert.ok(r1.diffs.some((d) => d.kind === 'step' && d.message.includes('halted')));

  // An expected abort does not halt.
  const expectedAbort = structuredClone(scenario);
  expectedAbort.exploit[0].expect = { status: 'aborted' };
  const r2 = await runScenario(expectedAbort, {
    executeStep(step) {
      return step.id === 'drain' ? { status: 'aborted' } : { status: 'success' };
    },
  });
  assert.equal(r2.ok, true);
  assert.deepEqual(r2.steps.map((s) => s.status), ['success', 'aborted', 'success']);

  const throwing = {
    executeStep() {
      throw new Error('fork RPC unreachable');
    },
  };
  const r3 = await runScenario(scenario, throwing, { throwOnMismatch: false });
  assert.equal(r3.ok, false);
  assert.deepEqual(r3.steps.map((s) => s.status), ['error', 'skipped', 'skipped']);
  assert.ok(r3.diffs.some((d) => d.kind === 'step-error' && d.message.includes('fork RPC unreachable')));
});

test('executor cannot mutate the scenario or its hash mid-replay', async () => {
  const scenario = baseScenario();
  const before = hashScenario(parseScenario(scenario));
  const mutating = {
    executeStep(step, ctx) {
      step.action = 'tampered';
      ctx.priorResults.fund = { status: 'failure' };
      return fakeExecutor().executeStep(
        { id: step.id },
        ctx,
      );
    },
    finalize: fakeExecutor().finalize,
  };
  const record = await runScenario(scenario, mutating);
  assert.equal(record.ok, true);
  assert.equal(record.inputsHash, before);
  assert.equal(scenario.exploit[0].action, 'move.call');
});
