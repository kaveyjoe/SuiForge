// wave11-scenario.example.mjs — reproducible exploit scenario replay.
//
// By SuiZero. Runs WITHOUT a fork: the step executor is injected, so
// this example uses a deterministic fake executor to demonstrate the
// declarative format, exact expected-outcome/stamp comparison, and the
// evidence-ready record. A real executor binds step actions to the
// SDK against locally forked Sui mainnet state at the pinned
// checkpoint, and supplies the actual stamp from the stamp engine —
// phase labels alone never make GREEN.
//
// Run after `npm run build`:
//   node examples/wave11-scenario.example.mjs
//
// Fence: `suiforge/exploit` is not yet a package export, so this
// imports the built module by relative path.

import { runScenario } from '../dist/exploit/scenario.js';

const ATTACKER = '0xattacker';
const SUI = '0x2::sui::SUI';

// The scenario is plain JSON: it can live in a .json file next to a
// bug report and be replayed byte-for-byte (inputsHash binds it).
const scenario = {
  schemaVersion: 1,
  name: 'example-drain',
  description: 'Fake-executor demonstration; no fork, no real funds.',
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
};

// Deterministic fake executor. In production this is where SDK calls
// against the locally forked state happen, and finalize() returns the
// stamp computed from the real journal.
const executor = {
  executeStep(step) {
    if (step.id === 'fund')
      return { status: 'success', balances: { [ATTACKER]: { [SUI]: '1000' } } };
    return {
      status: 'success',
      digest: 'ForkDigestDrain1',
      balances: { [ATTACKER]: { [SUI]: '2500' } },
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

const record = await runScenario(scenario, executor);
console.log(`scenario "${record.name}" on ${record.network} @ ${record.checkpoint}: ok=${record.ok}`);
console.log(`inputsHash ${record.inputsHash}`);
console.log(record.fidelity);
console.log(JSON.stringify(record, null, 2));
