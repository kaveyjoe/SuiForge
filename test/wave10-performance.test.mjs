// Wave 10 (Engineer 10): performance regressions on large journals /
// seed sets. Each case was measured before the fix (docs/performance.md):
//  - computeStamp interleaving check was O(setup x exploit): a journal
//    of half exploit executes + half setup deals scaled ~3.5x per
//    doubling instead of ~2x.
//  - verifySeededObjects scanned ids.includes() per expected ref:
//    4-7 s at 10,000 seeded objects.
//  - fetchObjects ran 50-id chunks strictly sequentially (200 round
//    trips at 10k ids); now bounded-concurrency, order preserved.
// Timing assertions use min-of-reps and generous bounds/ratios so a
// shared CI host does not flake them; the correctness assertions are
// the load-bearing part.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { computeStamp } from '../dist/stamp/index.js';
import {
  fetchObjects,
  verifySeededObjects,
  dynamicFieldClosure,
} from '../dist/sdk/index.js';

const iso = (i) => new Date(1_700_000_000_000 + i * 1000).toISOString();
const OPTS = {
  network: 'mainnet',
  pinnedAt: 1_700_000_000_000,
  now: 1_700_000_001_000,
  journal: [],
};

function setupAfterJournal(n) {
  return [
    ...Array.from({ length: n / 2 }, (_, i) => ({
      kind: 'execute', phase: 'exploit', detail: `execute digest=x${i}`,
      at: iso(i), seq: i,
    })),
    ...Array.from({ length: n / 2 }, (_, i) => ({
      kind: 'deal', phase: 'setup', detail: 'deal 1 SUI',
      at: iso(n / 2 + i), seq: n / 2 + i,
    })),
  ];
}

function minTimeMs(fn, reps = 3) {
  fn(); // warmup
  let best = Infinity;
  for (let i = 0; i < reps; i++) {
    const t0 = performance.now();
    fn();
    best = Math.min(best, performance.now() - t0);
  }
  return best;
}

test('wave10 perf: stamp interleaving scales linearly, grading unchanged', () => {
  // Correctness: setup deals after all exploit steps are YELLOW
  // (setup), never RED-interleaved; a setup deal between exploit
  // steps is RED. Equal-seq / missing-seq ties keep old semantics.
  const after = computeStamp(setupAfterJournal(100), OPTS);
  assert.equal(after.color, 'YELLOW');
  assert.ok(!after.reasons.some((r) => r.includes('setup-labelled')));

  const interleaved = computeStamp([
    { kind: 'execute', phase: 'exploit', detail: 'execute digest=a', at: iso(0), seq: 0 },
    { kind: 'deal', phase: 'setup', detail: 'deal', at: iso(1), seq: 1 },
    { kind: 'execute', phase: 'exploit', detail: 'execute digest=b', at: iso(2), seq: 2 },
  ], OPTS);
  assert.equal(interleaved.color, 'RED');
  assert.ok(interleaved.reasons.some((r) => r.includes('setup-labelled deal')));

  // Same-source position alone (no seq, equal timestamps) still proves
  // interleaving; a setup deal before every exploit step does not.
  const positionOnly = computeStamp([
    { kind: 'execute', phase: 'exploit', detail: 'execute digest=a', at: iso(0) },
    { kind: 'deal', phase: 'setup', detail: 'deal', at: iso(0) },
    { kind: 'execute', phase: 'exploit', detail: 'execute digest=b', at: iso(0) },
  ], OPTS);
  assert.equal(positionOnly.color, 'RED');

  const t5k = minTimeMs(() => computeStamp(setupAfterJournal(5000), OPTS));
  const t20k = minTimeMs(() => computeStamp(setupAfterJournal(20000), OPTS));
  // Linear is ~4x for 4x entries; the old quadratic was ~16x.
  assert.ok(
    t20k < t5k * 9 + 250,
    `stamp scaling regressed: 5k=${t5k.toFixed(1)}ms 20k=${t20k.toFixed(1)}ms`,
  );
});

test('wave10 perf: verifySeededObjects at 10k seeds is not quadratic', async () => {
  const ids = Array.from({ length: 10000 }, (_, i) =>
    '0x' + (i + 1).toString(16).padStart(64, '0'));
  const client = {
    core: {
      async getObjects({ objectIds }) {
        return {
          objects: objectIds.map((id) => ({
            id, version: '7',
            digest: 'BbvPhyEDGsJaKDdbiHStukGoMWvNnB5kfRumDTCKvQ6K',
            type: '0x2::coin::Coin<0x2::sui::SUI>',
            owner: { AddressOwner: ids[0] },
          })),
        };
      },
    },
  };
  const expected = Object.fromEntries(ids.map((id) => [id, { version: '7' }]));
  const t0 = performance.now();
  const verified = await verifySeededObjects(client, ids, expected);
  const elapsed = performance.now() - t0;
  assert.equal(verified.length, 10000);
  assert.ok(elapsed < 3000, `verifySeededObjects 10k took ${elapsed.toFixed(0)}ms`);
});

test('wave10 perf: fetchObjects bounded concurrency, order preserved', async () => {
  const ids = Array.from({ length: 1000 }, (_, i) =>
    '0x' + (i + 1).toString(16).padStart(64, '0'));
  let inFlight = 0;
  let maxInFlight = 0;
  const client = {
    core: {
      async getObjects({ objectIds }) {
        inFlight++;
        maxInFlight = Math.max(maxInFlight, inFlight);
        // Later chunks finish first: merge order must not follow
        // completion order.
        const first = parseInt(objectIds[0].slice(2), 16);
        await new Promise((r) => setTimeout(r, Math.max(0, 20 - first / 50)));
        inFlight--;
        return {
          objects: objectIds.map((id, i) =>
            i === 0 && first === 501
              ? { error: { message: 'gone' } }
              : {
                  id, version: '7',
                  digest: 'BbvPhyEDGsJaKDdbiHStukGoMWvNnB5kfRumDTCKvQ6K',
                  owner: { AddressOwner: ids[0] },
                }),
        };
      },
    },
  };
  const { objects, missing } = await fetchObjects(client, ids);
  assert.ok(maxInFlight > 1, 'chunks run concurrently');
  assert.ok(maxInFlight <= 8, `concurrency bounded (saw ${maxInFlight})`);
  assert.equal(objects.size, 999);
  assert.deepEqual(missing.map((m) => m.objectId), [ids[500]]);
  const keys = [...objects.keys()];
  assert.deepEqual(keys, ids.filter((id) => id !== ids[500]));
});

test('wave10 perf: dynamicFieldClosure BFS order preserved at cap', async () => {
  const root = '0x' + 'aa'.repeat(32);
  const child = (i) => '0x' + (i + 1).toString(16).padStart(64, '0');
  const fork = {
    client: {
      core: {
        async getDynamicFields({ parentId, cursor }) {
          if (parentId !== root || cursor)
            return { dynamicFields: [], hasNextPage: false, cursor: null };
          return {
            dynamicFields: Array.from({ length: 4999 }, (_, i) => ({
              id: child(i),
              name: { type: 'u64', bcs: new Uint8Array([1]) },
            })),
            hasNextPage: false, cursor: null,
          };
        },
      },
    },
  };
  const res = await dynamicFieldClosure(fork, [root]);
  assert.equal(res.seedObjects.length, 5000);
  assert.equal(res.seedObjects[0], root);
  assert.equal(res.seedObjects[1], child(0));
  assert.equal(res.seedObjects[4999], child(4998));
});

test('wave10 perf: aggregate provenance overlap/outside grading unchanged', () => {
  const journal = Array.from({ length: 6 }, (_, i) => ({
    kind: 'execute', phase: 'exploit', digest: `d${i}`,
    impersonated: false, detail: 'execute', at: iso(i), seq: i,
  }));
  const prov = (id, range) => ({
    testId: id, testName: id, snapshotId: null,
    journalIndexRange: range, taintIndexRange: [0, 0],
    journalSeqRange: [range[0], range[1] - 1], taintSeqRange: null,
    reverted: false, attached: false,
    isolation: { requested: true, available: true, achieved: true },
  });
  // Overlapping ranges: second test flagged, aggregate not GREEN.
  const overlapped = computeStamp([], {
    ...OPTS, journal, provenance: [prov('a', [0, 4]), prov('b', [2, 6])],
  });
  assert.notEqual(overlapped.color, 'GREEN');
  assert.ok(overlapped.reasons.some((r) => r.includes('overlap')));
  // Adjacent (touching) ranges do not overlap.
  const adjacent = computeStamp([], {
    ...OPTS, journal, provenance: [prov('a', [0, 3]), prov('b', [3, 6])],
  });
  assert.ok(!adjacent.reasons.some((r) => r.includes('overlap')));
});
