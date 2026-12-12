// Wave 10 protocol integration breadth — OFFLINE MOCK patterns only.
//
// Acceptance proofs (tests/acceptance/, read-only) cover live-fork
// execution for: Navi deposit/withdraw/borrow, Cetus swap + LP
// lifecycle, DeepBook place/cancel + crossing fill, Haedal
// stake/unstake, Scallop deposit/withdraw, Suilend obligation,
// Aftermath weighted swap, Cetus aggregator single route.
// Examples cover basic status/advance, Cetus swap, impersonate/warp,
// Move counter publish.
//
// Not covered there (multi-hop aggregator routing, LP fee collect,
// orderbook partial-fill/self-match shapes, lending liquidation /
// stale-oracle abort shapes, LST epoch fence, regulated-coin
// denylist path) is exercised here at the layers that consume
// protocol-shaped data offline: PTB provenance extraction, fidelity
// signal detection, stamp grading, report rendering, and the
// expectEvent/expectAbort assertion helpers. All package/object ids
// are synthetic mocks; nothing here is live protocol evidence and
// no stamp/report claim in these tests proves mainnet behaviour.
import assert from 'node:assert/strict';
import test from 'node:test';

import {
  detectFidelitySignals,
  expectAbort,
  expectEvent,
  provenanceFromResult,
  provenanceFromTxData,
} from '../dist/sdk/index.js';
import { computeStamp, stampOptionsForPin } from '../dist/stamp/index.js';
import { generateReport } from '../dist/report/index.js';

const at = '2026-12-11T12:00:00.000Z';
const T = Date.parse(at);
const AGG = '0x' + 'a'.repeat(64);   // mock aggregator package
const CLMM = '0x' + 'b'.repeat(64);  // mock CLMM package
const BOOK = '0x' + 'c'.repeat(64);  // mock orderbook package
const LEND = '0x' + 'd'.repeat(64);  // mock lending package
const POOL = '0x' + '1'.repeat(64);
const POSITION = '0x' + '2'.repeat(64);
const BM = '0x' + '3'.repeat(64);    // mock balance manager

const moveCall = (pkg, module, fn) => ({
  $kind: 'MoveCall', MoveCall: { package: pkg, module, function: fn },
});
const shared = (objectId, initialSharedVersion = '7') => ({
  Object: { SharedObject: { objectId, initialSharedVersion, mutable: true } },
});
const freshOpts = {
  ...stampOptionsForPin(T - 60_000, T),
  forkedAtCheckpoint: 1000, pinnedCheckpoint: 1000, requestedCheckpoint: 1000,
  seedManifestVerified: true, network: 'mainnet',
};
const exec = (seq, o = {}) => ({
  kind: o.kind ?? 'execute', phase: o.phase ?? 'exploit', digest: 'D' + seq,
  detail: o.detail ?? 'exec', at, seq, impersonated: false,
  ...(o.targets ? { targets: o.targets } : {}),
  ...(o.objectInputs ? { objectInputs: o.objectInputs } : {}),
  ...(o.objectChanges ? { objectChanges: o.objectChanges } : {}),
  ...(o.balanceChanges ? { balanceChanges: o.balanceChanges } : {}),
});
// Taint execute details carry digest=… so stamp dedupes taint+journal.
const phaseEntry = { kind: 'phase', phase: 'exploit', detail: 'phase setup->exploit', phaseFrom: 'setup', phaseTo: 'exploit', at, seq: 0 };
const taintExec = (seq) => ({ kind: 'execute', phase: 'exploit', detail: `exec digest=D${seq + 1}`, at, seq: seq + 2 });

function record(journal, taint, o = {}) {
  return {
    schemaVersion: 1, id: 'run-mock', startedAt: at, network: 'mainnet',
    checkpoint: 1000, forkedAtCheckpoint: 1000, requestedCheckpoint: 1000,
    pinTimestampMs: T - 60_000, seedAddresses: [], seedObjects: [],
    seedManifestVerified: true, journal, taint,
    tests: [{ name: 'mock', ok: true }], command: 'suiforge test mock', ...o,
  };
}

test('mock aggregator multi-hop: provenance targets + clean fidelity + step counting', () => {
  // One PTB, three hops: aggregator route -> CLMM flash swap -> book swap.
  const data = {
    commands: [
      moveCall(AGG, 'router', 'swap'),
      moveCall(CLMM, 'pool', 'flash_swap'),
      moveCall(BOOK, 'pool', 'swap_exact_base_for_quote'),
      moveCall(CLMM, 'pool', 'repay_flash_swap'),
    ],
    inputs: [shared(POOL), shared(BM)],
  };
  const prov = provenanceFromTxData(data);
  assert.deepEqual(prov.targets, [
    `${AGG}::router::swap`,
    `${CLMM}::pool::flash_swap`,
    `${BOOK}::pool::swap_exact_base_for_quote`,
    `${CLMM}::pool::repay_flash_swap`,
  ]);
  assert.deepEqual(prov.objectInputs.map((o) => o.id), [POOL, BM]);
  assert.deepEqual(detectFidelitySignals(data), [], 'no system/random/epoch dependence');

  // Two routed txs + one slippage abort: all three are recorded
  // exploit steps, none privileged; stamp stays GREEN-eligible.
  const journal = [
    phaseEntry,
    exec(1, { targets: prov.targets, objectInputs: prov.objectInputs, detail: 'route hop 1+2' }),
    exec(3, { targets: [`${AGG}::router::swap`], detail: 'route hop 3' }),
    exec(5, { kind: 'execute-error', detail: 'slippage abort 1001' }),
  ];
  const taint = [taintExec(0), taintExec(2), taintExec(4)];
  const stamp = computeStamp(taint, { ...freshOpts, journal });
  assert.equal(stamp.color, 'GREEN');
  assert.equal(stamp.counts.exploitSteps, 3);
  assert.deepEqual(stamp.counts.exploitDigests, ['D1', 'D3', 'D5']);
  const md = generateReport(record(journal, taint));
  assert.match(md, /router::swap/);
  assert.match(md, /slippage abort 1001/);
});

test('mock LP lifecycle: position NFT create/mutate/delete renders + balances exact', async () => {
  const open = provenanceFromResult({
    digest: 'D1',
    objectChanges: [
      { objectId: POSITION, change: 'created', versionAfter: '1' },
      { objectId: POOL, change: 'mutated', versionBefore: '7', versionAfter: '8' },
    ],
    balanceChanges: [
      { address: '0xabc', coinType: '0x2::sui::SUI', amount: '-1000000000' },
      { address: '0xabc', coinType: `${CLMM}::position::Position`, amount: '1' },
    ],
  });
  assert.deepEqual(open.objectChanges.map((c) => c.change), ['created', 'mutated']);
  const close = provenanceFromResult({
    effects: { changedObjects: [{ objectId: POSITION, change: 'deleted', versionBefore: '3' }] },
    balanceChanges: [{ owner: { AddressOwner: '0xabc' }, coin_type: '0x2::sui::SUI', amount: '999000000' }],
  });
  assert.equal(close.objectChanges[0].change, 'deleted');
  assert.equal(close.balanceChanges[0].address, '0xabc');

  const journal = [
    phaseEntry,
    exec(1, { detail: 'open position + add liquidity', objectChanges: open.objectChanges, balanceChanges: open.balanceChanges }),
    exec(3, { detail: 'collect fees', balanceChanges: [{ address: '0xabc', coinType: '0x2::sui::SUI', amount: '12345' }] }),
    exec(5, { detail: 'remove liquidity + close position', objectChanges: close.objectChanges }),
  ];
  const md = generateReport(record(journal, [taintExec(0), taintExec(2), taintExec(4)], {
    balances: [{ address: '0xabc', coinType: '0x2::sui::SUI', before: '2000000000', after: '1999012345' }],
  }));
  assert.match(md, new RegExp(`created ${POSITION} v\\?->v1`));
  assert.match(md, new RegExp(`deleted ${POSITION}`));
  assert.match(md, /collect fees/);
  assert.match(md, /\| -987655 \|/, 'exact balance delta rendered');
  // Fee-collect event assertion shape used by LP tests.
  const ev = expectEvent(
    { events: [{ type: `${CLMM}::pool::CollectFeeEvent`, parsedJson: { amount: '12345' } }] },
    'CollectFeeEvent',
  );
  assert.equal(ev.parsedJson.amount, '12345');
});

test('mock orderbook: place/partial-fill/cancel shapes, self-match abort, fill event', async () => {
  const journal = [
    phaseEntry,
    exec(1, { detail: 'place limit ask 2 SUI', objectInputs: [{ id: BM }], targets: [`${BOOK}::pool::place_limit_order`] }),
    exec(3, {
      detail: 'crossing partial fill (half)',
      balanceChanges: [
        { address: '0xabc', coinType: '0x2::sui::SUI', amount: '-1000000000' },
        { address: '0xabc', coinType: `${BOOK}::deep::DEEP`, amount: '-144' },
      ],
    }),
    exec(5, { detail: 'cancel remainder', targets: [`${BOOK}::pool::cancel_order`] }),
  ];
  const stamp = computeStamp([taintExec(0), taintExec(2), taintExec(4)], { ...freshOpts, journal });
  assert.equal(stamp.color, 'GREEN');
  assert.equal(stamp.counts.exploitSteps, 3);
  const md = generateReport(record(journal, [taintExec(0), taintExec(2), taintExec(4)]));
  assert.match(md, /place_limit_order/);
  assert.match(md, /DEEP -144/, 'taker fee balance change rendered');

  const fill = expectEvent(
    { events: { events: [{ eventType: `${BOOK}::order::OrderFilled`, parsedJson: { filled: '1000000000' } }] } },
    'OrderFilled',
  );
  assert.equal(fill.parsedJson.filled, '1000000000');
  // Self-match / market-order abort shapes parse by code and substring.
  await expectAbort(Promise.resolve({
    digest: 'Dx',
    effects: { status: { status: 'failure', error: { description: `MoveAbort(${BOOK}::pool, 42)` } } },
  }), 42);
  await assert.rejects(
    expectAbort(Promise.resolve({ digest: 'Dy', effects: { status: { status: 'success' } } }), 42),
    /expected abort/,
  );
});

test('mock lending: validator-read YELLOW (not RED), stale-oracle abort shape', async () => {
  // Canonical lending paths pass 0x5 permissionlessly: YELLOW, no watermark.
  const journal = [
    phaseEntry,
    exec(1, {
      detail: 'borrow against obligation',
      targets: [`${LEND}::lending::borrow`],
      objectInputs: [{ id: '0x5' }, { id: POOL }],
    }),
    exec(3, { kind: 'execute-error', detail: 'liquidation abort: stale oracle' }),
  ];
  const taint = [taintExec(0), taintExec(2)];
  const stamp = computeStamp(taint, { ...freshOpts, journal });
  assert.equal(stamp.color, 'YELLOW');
  assert.match(stamp.reasons.join(' '), /validator-read/);
  const md = generateReport(record(journal, taint));
  assert.match(md, /🟡 YELLOW/);
  assert.doesNotMatch(md, /WATERMARK — PRIVILEGED/);
  await expectAbort(Promise.resolve({
    effects: { status: { success: false, error: { description: 'abort code 1025: stale xOracle' } } },
  }), 1025);
});

test('mock LST/epoch fence + regulated-coin denylist grading', () => {
  // Stake reads validator state (YELLOW); an epoch-dependent unstake
  // claim is RED (fictional epoch transition); denylist is YELLOW.
  const stake = computeStamp([taintExec(0)], {
    ...freshOpts,
    journal: [phaseEntry, exec(1, { detail: 'stake', objectInputs: [{ id: '0x5' }] })],
  });
  assert.equal(stake.color, 'YELLOW');
  const epochData = { commands: [moveCall('0x2', 'tx_context', 'epoch')], inputs: [] };
  assert.deepEqual(detectFidelitySignals(epochData).map((s) => s.kind), ['epoch']);
  const unstake = computeStamp([taintExec(0)], {
    ...freshOpts,
    journal: [phaseEntry, exec(1, { detail: 'claim unstake ticket', targets: ['0x2::tx_context::epoch'] })],
  });
  assert.equal(unstake.color, 'RED');
  const regulated = computeStamp([taintExec(0)], {
    ...freshOpts,
    journal: [phaseEntry, exec(1, { detail: 'regulated coin transfer', objectInputs: [{ id: '0x403' }] })],
  });
  assert.equal(regulated.color, 'YELLOW');
  assert.match(regulated.reasons.join(' '), /denylist-read/);
});
