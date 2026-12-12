#!/usr/bin/env node
/**
 * SuiForge offline benchmark — no engine binary, no network.
 *
 * Measures the pure/mock surfaces that scale with journal and seed size:
 *   1. stamp      computeStamp on 1k/2.5k/5k/10k-entry journals
 *                 (exec-only, alternating setup/exploit, setup-after-exploit)
 *   2. per-test   computeStamp with 100-test provenance over 10k entries
 *   3. report     generateReport + computeRecordIntegrity at 10k entries
 *   4. seeds      suggestSeeds / validateSeedManifest / preflightSeedCheck,
 *                 fetchObjects + verifySeededObjects (mock client, chunked
 *                 at 50), dynamicFieldClosure BFS (mock client)
 *   5. PTB        Actor.execute overhead against a zero-latency mock client
 *                 (SDK build/journal/taint path only — NOT engine latency;
 *                 use scripts/bench.mjs with a real sui-fork for boot /
 *                 status / warp / RSS against a live fork)
 *
 * Method: each case is warmed up once, then timed `reps` times; the
 * reported number is the median (min also shown — the host may be shared,
 * so treat absolute ms as machine-local and scaling ratios as the signal).
 *
 * Usage: npm run build && node scripts/bench-offline.mjs [--json] [--reps N]
 * Exit codes: 0 ok, 2 usage, 3 infra (missing dist/).
 */
import { existsSync } from 'node:fs';
import { arch, cpus, platform, totalmem } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { performance } from 'node:perf_hooks';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const argv = process.argv.slice(2);
let json = false;
let reps = 5;
for (let i = 0; i < argv.length; i++) {
  if (argv[i] === '--json') json = true;
  else if (argv[i] === '--reps') reps = Number(argv[++i]);
  else if (argv[i] === '-h' || argv[i] === '--help') {
    console.log('Usage: node scripts/bench-offline.mjs [--json] [--reps N]');
    process.exit(0);
  } else {
    console.error(`suiforge bench-offline: unknown argument: ${argv[i]}`);
    process.exit(2);
  }
}
if (!Number.isInteger(reps) || reps < 1 || reps > 50) {
  console.error('suiforge bench-offline: --reps must be an integer in 1..50');
  process.exit(2);
}
if (!existsSync(join(ROOT, 'dist', 'stamp', 'index.js'))) {
  console.error('suiforge bench-offline: dist/ missing — run `npm run build` first');
  process.exit(3);
}

const { computeStamp } = await import(join(ROOT, 'dist/stamp/index.js'));
const { generateReport, computeRecordIntegrity } = await import(
  join(ROOT, 'dist/report/index.js')
);
const { suggestSeeds, preflightSeedCheck } = await import(
  join(ROOT, 'dist/engine/autoseed.js')
);
const { validateSeedManifest } = await import(
  join(ROOT, 'dist/engine/seed-guard.js')
);
const { Fork, fetchObjects, verifySeededObjects, dynamicFieldClosure } =
  await import(join(ROOT, 'dist/sdk/index.js'));
const { Transaction } = await import('@mysten/sui/transactions');

const results = [];
async function bench(name, n, fn) {
  await fn(); // warmup (JIT + caches), untimed
  const samples = [];
  for (let i = 0; i < reps; i++) {
    const t0 = performance.now();
    await fn();
    samples.push(performance.now() - t0);
  }
  samples.sort((a, b) => a - b);
  const medianMs = samples[samples.length >> 1];
  const row = {
    name,
    n,
    reps,
    medianMs: Math.round(medianMs * 100) / 100,
    minMs: Math.round(samples[0] * 100) / 100,
    perEntryUs: Math.round((medianMs * 1000) / n * 10) / 10,
  };
  results.push(row);
  if (!json)
    console.log(
      `${name.padEnd(38)} n=${String(n).padStart(6)}  median ${row.medianMs.toFixed(2).padStart(9)} ms  min ${row.minMs.toFixed(2).padStart(9)} ms  ${row.perEntryUs} us/entry`,
    );
  return row;
}

const iso = (i) => new Date(1_700_000_000_000 + i * 1000).toISOString();
const stampOpts = {
  network: 'mainnet',
  pinnedAt: 1_700_000_000_000,
  now: 1_700_000_001_000,
};

// --- 1. Stamp scaling -------------------------------------------------------
for (const n of [1000, 2500, 5000, 10000]) {
  const execOnly = Array.from({ length: n }, (_, i) => ({
    kind: 'execute', phase: 'exploit', detail: `execute digest=x${i}`,
    at: iso(i), seq: i,
  }));
  await bench('stamp exec-only (taint)', n, () =>
    computeStamp(execOnly, { ...stampOpts, journal: [] }));

  // Half exploit executes, then half setup deals: every setup entry must
  // be checked for interleaving against every exploit marker. This was
  // O(setup x exploit) before the Wave 10 fix (see docs/performance.md).
  const setupAfter = [
    ...Array.from({ length: n / 2 }, (_, i) => ({
      kind: 'execute', phase: 'exploit', detail: `execute digest=x${i}`,
      at: iso(i), seq: i,
    })),
    ...Array.from({ length: n / 2 }, (_, i) => ({
      kind: 'deal', phase: 'setup', detail: 'deal 1 SUI',
      at: iso(n / 2 + i), seq: n / 2 + i,
    })),
  ];
  await bench('stamp setup-after-exploit', n, () =>
    computeStamp(setupAfter, { ...stampOpts, journal: [] }));

  const alternating = [];
  for (let i = 0; i < n / 2; i++) {
    alternating.push({
      kind: 'execute', phase: 'exploit', detail: `execute digest=x${i}`,
      at: iso(2 * i), seq: 2 * i,
    });
    alternating.push({
      kind: 'deal', phase: 'setup', detail: 'deal 1 SUI',
      at: iso(2 * i + 1), seq: 2 * i + 1,
    });
  }
  await bench('stamp alternating setup/exploit', n, () =>
    computeStamp(alternating, { ...stampOpts, journal: [] }));
}

// --- 2/3. Per-test provenance, report, integrity at 10k ---------------------
{
  const n = 10000;
  const journal = Array.from({ length: n }, (_, i) => ({
    kind: 'execute', phase: 'exploit', digest: `d${i}`, impersonated: false,
    detail: 'execute', at: iso(i), seq: i,
    targets: ['0x2::coin::split'], objectInputs: [{ id: '0x6' }],
  }));
  const provenance = Array.from({ length: 100 }, (_, k) => ({
    testId: `t${k}`, testName: `t${k}`, snapshotId: null,
    journalIndexRange: [k * 100, (k + 1) * 100], taintIndexRange: [0, 0],
    journalSeqRange: [k * 100, (k + 1) * 100 - 1], taintSeqRange: null,
    reverted: true, attached: false,
    isolation: { requested: true, available: true, achieved: true },
  }));
  await bench('stamp aggregate+100 per-test', n, () =>
    computeStamp([], { ...stampOpts, journal, provenance }));

  const rec = {
    id: 'bench', title: 'bench', startedAt: iso(0), network: 'mainnet',
    checkpoint: 1, forkedAtCheckpoint: 1, pinTimestampMs: 1_700_000_000_000,
    command: 'bench', schemaVersion: 2, seedAddresses: [], seedObjects: [],
    journal, taint: [], tests: [{ name: 't', ok: true }], balances: [],
  };
  rec.integrity = computeRecordIntegrity(rec);
  await bench('computeRecordIntegrity', n, () => computeRecordIntegrity(rec));
  let reportBytes = 0;
  await bench('generateReport', n, () => {
    reportBytes = generateReport(rec).length;
  });
  if (!json) console.log(`  (report output: ${reportBytes} bytes)`);
}

// --- 4. Seed enumeration ------------------------------------------------------
for (const n of [1000, 10000]) {
  const ids = Array.from({ length: n }, (_, i) =>
    '0x' + (i + 1).toString(16).padStart(64, '0'));
  await bench('suggestSeeds (addr+obj)', n, () =>
    suggestSeeds({ addresses: ids, objects: ids.map((id) => id.replace('0x0', '0x1')) }));
  await bench('validateSeedManifest', n, () =>
    validateSeedManifest({ seedAddresses: ids, seedObjects: [] }));
  await bench('preflightSeedCheck', n, () =>
    preflightSeedCheck(
      { seedAddresses: ids, seedObjects: [] },
      { addresses: ids, objects: [] },
    ));

  // Mock client: zero-latency getObjects, chunked at 50 by fetchObjects.
  let getObjectsCalls = 0;
  const client = {
    core: {
      async getObjects({ objectIds }) {
        getObjectsCalls++;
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
  await bench('fetchObjects (mock, 50/chunk)', n, () =>
    fetchObjects(client, ids));
  const expected = Object.fromEntries(ids.map((id) => [id, { version: '7' }]));
  await bench('verifySeededObjects (mock)', n, () =>
    verifySeededObjects(client, ids, expected));
  if (!json)
    console.log(`  (getObjects calls so far: ${getObjectsCalls} = ceil(n/50) per fetch, sequential)`);
}
{
  // dynamicFieldClosure BFS: root with 4,999 field children (cap 5,000).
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
  await bench('dynamicFieldClosure BFS (mock)', 5000, () =>
    dynamicFieldClosure(fork, [root]));
}

// --- 5. PTB execute overhead (mock client, zero RPC latency) ----------------
{
  const ACTOR = '0x' + '11'.repeat(32);
  const RECIP = '0x' + '22'.repeat(32);
  const coinContent = Buffer.alloc(40);
  coinContent.writeBigUInt64LE(1_000_000_000n, 32);
  const client = {
    core: {
      async getOwnedObjects() {
        return {
          objects: [{
            id: '0xaaa', version: '7',
            digest: 'BbvPhyEDGsJaKDdbiHStukGoMWvNnB5kfRumDTCKvQ6K',
            type: '0x2::coin::Coin<0x2::sui::SUI>',
            owner: { AddressOwner: ACTOR },
            content: Promise.resolve(new Uint8Array(coinContent)),
          }],
          hasNextPage: false, cursor: null,
        };
      },
      async getAllBalances() {
        return { balances: [], hasNextPage: false, cursor: null };
      },
    },
    transactionExecutionService: {
      async executeTransaction() {
        return {
          response: {
            transaction: {
              digest: 'OkDigest11111111111111111111111111111111111',
              effects: { status: { success: true } },
              balanceChanges: [], events: { events: [] },
              checkpoint: 354795673n,
            },
          },
        };
      },
    },
  };
  const fork = new Fork({ rpcUrl: 'http://127.0.0.1:19000', client });
  fork.phase('exploit');
  const actor = fork.as(ACTOR);
  const perRep = 200;
  await bench('Actor.execute PTB (mock RPC)', perRep, async () => {
    for (let i = 0; i < perRep; i++) {
      const tx = new Transaction();
      const [coin] = tx.splitCoins(tx.gas, [1_000_000]);
      tx.transferObjects([coin], RECIP);
      await actor.execute(tx);
    }
  });
  if (!json)
    console.log(
      `  (journal entries after bench: ${fork.journal.length}; ` +
        'per-entry cost above is SDK overhead only, engine/RPC excluded)',
    );
}

if (json) {
  console.log(JSON.stringify({
    tool: 'suiforge-bench-offline',
    version: 1,
    startedAt: new Date().toISOString(),
    host: {
      platform: platform(), arch: arch(), node: process.version,
      cpu: cpus()[0]?.model ?? null, cpuCount: cpus().length,
      totalMemBytes: totalmem(),
    },
    results,
  }, null, 2));
}
