// Wave 11 Track J: structured PTB fuzzer tests. Fully offline:
// mock executors only; no fork, no network. Deterministic seeds.
import assert from 'node:assert/strict';
import { test } from 'node:test';

import {
  EDGE_AMOUNTS,
  MUTATOR_NAMES,
  PtbFuzzError,
  SeededRng,
  U64_MAX,
  buildTransaction,
  deserializeProgram,
  executorFromActor,
  generateIteration,
  invariantOracle,
  mutate,
  parseAbortCode,
  programFingerprint,
  replayCounterexample,
  runCampaign,
  serializeProgram,
  shrinkCounterexample,
  unexpectedAbortOracle,
  unexpectedSuccessOracle,
  validateProgram,
} from '../dist/exploit/ptb-fuzz.js';

const PKG = `0x${'aa'.repeat(32)}`;
const POOL = `0x${'bb'.repeat(32)}`;
const RECIP = `0x${'11'.repeat(32)}`;
const ATTACKER = `0x${'22'.repeat(32)}`;

// Navi-shaped seed PTB: splitCoins(gas) -> entry_deposit(..., coin, u64(amount))
const naviLike = () => ({
  label: 'navi-deposit-shaped',
  commands: [
    { kind: 'splitCoins', coin: { kind: 'gas' }, amounts: ['1000000000'] },
    {
      kind: 'moveCall',
      packageId: PKG,
      module: 'incentive_v3',
      function: 'entry_deposit',
      typeArguments: ['0x2::sui::SUI'],
      args: [
        { kind: 'object', objectId: '0x6' },
        { kind: 'object', objectId: POOL },
        { kind: 'u8', value: '0' },
        { kind: 'result', command: 0, index: 0 },
        { kind: 'u64', value: '1000000000' },
      ],
    },
    { kind: 'transfer', objects: [{ kind: 'result', command: 0, index: 0 }], recipient: RECIP },
  ],
});

const amountOf = (p) => BigInt(p.commands.find((c) => c.kind === 'splitCoins')?.amounts[0] ?? '0');

// Mock vault: deposits of 0 succeed and mint shares (invariant break);
// amounts over the pool balance abort 7; everything else succeeds.
const vaultExecutor = async (program) => {
  const amount = amountOf(program);
  if (amount > 5_000_000_000n) return { status: 'abort', abortCode: '7', error: 'MoveAbort(_, 7)' };
  return { status: 'success', state: { sharesMinted: amount === 0n ? 1000n : amount } };
};
const noFreeShares = invariantOracle('no-free-shares', ({ outcome, program }) => {
  if (outcome.status !== 'success') return true;
  return amountOf(program) !== 0n || 'zero-amount deposit minted shares';
});

test('seeded PRNG is deterministic and bounded', () => {
  const a = new SeededRng('wave11');
  const b = new SeededRng('wave11');
  const seqA = Array.from({ length: 100 }, () => a.nextUint32());
  const seqB = Array.from({ length: 100 }, () => b.nextUint32());
  assert.deepEqual(seqA, seqB);
  const c = new SeededRng('wave11-other');
  assert.notDeepEqual(seqA, Array.from({ length: 100 }, () => c.nextUint32()));
  const r = new SeededRng(42);
  for (let i = 0; i < 500; i++) {
    const v = r.nextInt(7);
    assert.ok(v >= 0 && v < 7);
    const big = r.nextBigInt(U64_MAX + 1n);
    assert.ok(big >= 0n && big <= U64_MAX);
  }
  assert.match(new SeededRng(1).nextAddress(), /^0x[0-9a-f]{64}$/);
});

test('validateProgram rejects dangling refs, bad amounts, bad targets', () => {
  assert.throws(() => validateProgram({ commands: [
    { kind: 'transfer', objects: [{ kind: 'result', command: 0, index: 0 }], recipient: RECIP },
  ] }), PtbFuzzError);
  assert.throws(() => validateProgram({ commands: [
    { kind: 'splitCoins', coin: { kind: 'gas' }, amounts: [(U64_MAX + 1n).toString()] },
  ] }), PtbFuzzError);
  assert.throws(() => validateProgram({ commands: [
    { kind: 'moveCall', packageId: '0xzz', module: 'm', function: 'f', args: [] },
  ] }));
  assert.equal(validateProgram(naviLike()).commands.length, 3);
  const round = deserializeProgram(serializeProgram(naviLike()));
  assert.equal(programFingerprint(round), programFingerprint(naviLike()));
});

test('buildTransaction encodes all command kinds offline', () => {
  const program = {
    sender: RECIP,
    commands: [
      { kind: 'splitCoins', coin: { kind: 'gas' }, amounts: ['5', '7'] },
      { kind: 'mergeCoins', destination: { kind: 'result', command: 0, index: 0 }, sources: [{ kind: 'result', command: 0, index: 1 }] },
      { kind: 'publish', modules: ['AA=='], dependencies: ['0x1', '0x2'] },
      { kind: 'transfer', objects: [{ kind: 'result', command: 2, index: 0 }], recipient: RECIP },
      { kind: 'moveCall', packageId: PKG, module: 'm', function: 'f', args: [{ kind: 'u64', value: '0' }, { kind: 'address', value: ATTACKER }] },
    ],
  };
  const kinds = buildTransaction(program).getData().commands.map((c) => c.$kind);
  assert.deepEqual(kinds, ['SplitCoins', 'MergeCoins', 'Publish', 'TransferObjects', 'MoveCall']);
  // Dangling reference after mutation is a build error, not a crash.
  assert.throws(() => buildTransaction({ commands: [
    { kind: 'transfer', objects: [{ kind: 'result', command: 3, index: 0 }], recipient: RECIP },
  ] }), PtbFuzzError);
});

test('amount-edge mutator hits 0, 1 and u64 max across seeds', () => {
  const seen = new Set();
  for (let seed = 0; seed < 400; seed++) {
    const { program, noop } = mutate(naviLike(), 'amount-edge', new SeededRng(seed));
    assert.equal(noop, false);
    for (const cmd of program.commands) {
      if (cmd.kind === 'splitCoins') seen.add(cmd.amounts[0]);
      if (cmd.kind === 'moveCall') for (const a of cmd.args) if (a.kind === 'u64') seen.add(a.value);
    }
  }
  for (const edge of ['0', '1', U64_MAX.toString(), (U64_MAX - 1n).toString()]) {
    assert.ok(seen.has(edge), `edge ${edge} never produced`);
  }
  assert.ok(EDGE_AMOUNTS.includes(0n) && EDGE_AMOUNTS.includes(1n) && EDGE_AMOUNTS.includes(U64_MAX));
});

test('every mutator is deterministic and structurally sound', () => {
  for (const name of MUTATOR_NAMES) {
    const one = mutate(naviLike(), name, new SeededRng('fixed'), { recipients: [ATTACKER] });
    const two = mutate(naviLike(), name, new SeededRng('fixed'), { recipients: [ATTACKER] });
    assert.deepEqual(one, two, name);
  }
  // Recipient mutation can reach the zero address and the pool.
  const recipients = new Set();
  for (let seed = 0; seed < 200; seed++) {
    const { program } = mutate(naviLike(), 'recipient-mutation', new SeededRng(seed), { recipients: [ATTACKER] });
    recipients.add(program.commands.find((c) => c.kind === 'transfer').recipient);
  }
  assert.ok(recipients.has(`0x${'0'.repeat(64)}`));
  assert.ok(recipients.has(ATTACKER));
  // Drop/duplicate/reorder change command count/order as named.
  assert.equal(mutate(naviLike(), 'command-drop', new SeededRng(3)).program.commands.length, 2);
  assert.equal(mutate(naviLike(), 'command-duplicate', new SeededRng(3)).program.commands.length, 4);
});

test('campaign determinism: same seed, same campaign; different seed differs', async () => {
  const config = {
    seed: 'track-j',
    iterations: 120,
    base: naviLike(),
    executor: vaultExecutor,
    oracles: [noFreeShares],
    recipients: [ATTACKER],
  };
  const first = await runCampaign(config);
  const second = await runCampaign(config);
  assert.deepEqual(first, second);
  assert.equal(first.iterationsRun, 120);
  const total = Object.values(first.coverage.outcomes).reduce((a, b) => a + b, 0);
  assert.equal(total, 120);
  assert.ok(Object.keys(first.coverage.mutatorsUsed).length >= 5);
  assert.ok(first.coverage.edgeAmountsHit.includes('0'));
  const other = await runCampaign({ ...config, seed: 'track-j-2' });
  assert.notDeepEqual(
    first.counterexamples.map((c) => c.fingerprint),
    other.counterexamples.map((c) => c.fingerprint),
  );
});

test('oracle detection: invariant, unexpected abort, unexpected success', async () => {
  const report = await runCampaign({
    seed: 7, iterations: 200, base: naviLike(), executor: vaultExecutor,
    oracles: [noFreeShares], mutators: ['amount-edge'], mutationsPerIteration: 1,
  });
  assert.ok(report.counterexamples.length > 0, 'zero-amount invariant break not found');
  for (const ce of report.counterexamples) {
    assert.equal(ce.violations[0].oracle, 'no-free-shares');
    assert.equal(amountOf(ce.program), 0n);
    assert.equal(ce.seed, 7);
    assert.ok(Number.isInteger(ce.iteration));
  }
  assert.ok(report.coverage.uniqueAbortCodes.includes('7'));

  const abortReport = await runCampaign({
    seed: 7, iterations: 50, base: naviLike(), executor: vaultExecutor,
    oracles: [unexpectedAbortOracle({ allowedAbortCodes: ['1'] })],
    mutators: ['amount-edge'], mutationsPerIteration: 1,
  });
  assert.ok(abortReport.counterexamples.every((c) => c.outcome.status === 'abort' && c.outcome.abortCode === '7'));
  assert.ok(abortReport.counterexamples.length > 0);

  const successReport = await runCampaign({
    seed: 7, iterations: 200, base: naviLike(), executor: vaultExecutor,
    oracles: [unexpectedSuccessOracle({ when: ({ program }) => amountOf(program) === 0n })],
    mutators: ['amount-edge'], mutationsPerIteration: 1,
  });
  assert.ok(successReport.counterexamples.length > 0);
  assert.ok(successReport.counterexamples.every((c) => c.outcome.status === 'success'));
});

test('replay reproduces a recorded counterexample exactly', async () => {
  const config = {
    base: naviLike(), executor: vaultExecutor, oracles: [noFreeShares],
    mutators: ['amount-edge'], mutationsPerIteration: 1,
  };
  const report = await runCampaign({ seed: 'replay-me', iterations: 100, ...config });
  assert.ok(report.counterexamples.length > 0);
  const ce = report.counterexamples[0];
  const replay = await replayCounterexample(ce, config);
  assert.equal(replay.programMatchesRecorded, true);
  assert.equal(replay.reproduced, true);
  assert.deepEqual(replay.program, ce.program);
  // generateIteration alone regenerates without executing predecessors.
  const regen = generateIteration('replay-me', ce.iteration, naviLike(), {
    mutators: ['amount-edge'], mutationsPerIteration: 1,
  });
  assert.equal(programFingerprint(regen.program), ce.fingerprint);
});

test('shrinker removes commands and shrinks amounts toward edge', async () => {
  const bloated = {
    commands: [
      { kind: 'splitCoins', coin: { kind: 'gas' }, amounts: ['0'] },
      { kind: 'moveCall', packageId: PKG, module: 'm', function: 'noop', args: [{ kind: 'u64', value: '999999999' }] },
      { kind: 'transfer', objects: [{ kind: 'result', command: 0, index: 0 }], recipient: RECIP },
      { kind: 'mergeCoins', destination: { kind: 'gas' }, sources: [{ kind: 'result', command: 0, index: 0 }] },
    ],
  };
  const shrunk = await shrinkCounterexample(bloated, { executor: vaultExecutor, oracles: [noFreeShares] });
  assert.ok(shrunk.shrunkCommands < shrunk.originalCommands, JSON.stringify(shrunk.program));
  assert.equal(shrunk.violations[0].oracle, 'no-free-shares');
  assert.equal(amountOf(shrunk.program), 0n);

  // Amount shrinking: any success with recipient=attacker is the bug;
  // a huge split amount should shrink to an edge value (0).
  const bigAmount = {
    commands: [
      { kind: 'splitCoins', coin: { kind: 'gas' }, amounts: ['4000000000'] },
      { kind: 'transfer', objects: [{ kind: 'result', command: 0, index: 0 }], recipient: ATTACKER },
    ],
  };
  const toAttacker = invariantOracle('no-attacker-transfer', ({ outcome, program }) =>
    outcome.status !== 'success' ||
    !program.commands.some((c) => c.kind === 'transfer' && c.recipient === ATTACKER) ||
    'funds reached attacker');
  const shrunk2 = await shrinkCounterexample(bigAmount, { executor: vaultExecutor, oracles: [toAttacker] });
  assert.equal(amountOf(shrunk2.program), 0n);
  assert.ok(shrunk2.evaluations > 0);

  // Refuses to shrink a non-counterexample (no manufactured findings).
  await assert.rejects(
    shrinkCounterexample(naviLike(), { executor: vaultExecutor, oracles: [noFreeShares] }),
    PtbFuzzError,
  );
});

test('executorFromActor maps effects/aborts/build-errors; abort parsing', async () => {
  const okActor = { execute: async () => ({ digest: 'abc', effects: { status: { success: true } } }) };
  assert.equal((await executorFromActor(okActor)(naviLike(), {})).status, 'success');
  const abortActor = { execute: async () => ({ effects: { status: { success: false, error: 'MoveAbort(0x2::coin, 7)' } } }) };
  const aborted = await executorFromActor(abortActor)(naviLike(), {});
  assert.deepEqual([aborted.status, aborted.abortCode], ['abort', '7']);
  const throwing = { execute: async () => { throw new Error('MoveAbort(_, 42)'); } };
  assert.equal((await executorFromActor(throwing)(naviLike(), {})).abortCode, '42');
  const dangling = { commands: [{ kind: 'transfer', objects: [{ kind: 'result', command: 5, index: 0 }], recipient: RECIP }] };
  assert.equal((await executorFromActor(okActor)(dangling, {})).status, 'build-error');
  assert.equal(parseAbortCode('aborted with code 13'), '13');
  assert.equal(parseAbortCode('no abort here'), undefined);
});
