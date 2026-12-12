// Wave 10 SFR-05/06: STATE_COMPLETENESS + balance false-zero.
// Repro vs 0.1.2 (pre-fix): seeded A, unseeded B enumerating empty;
// expectBalance(fork,B,SUI,0n) PASSED silently, fork.stateCompleteness
// undefined, report had no STATE_COMPLETENESS and never mentioned B.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  createFork, expectBalance, fetchBalance, fetchObjects, SUI_COIN_TYPE,
  UnseededBalanceAssertionError,
} from '../dist/sdk/index.js';
import { generateReport, writeRunRecord, readRunRecord } from '../dist/report/index.js';
import { createTestHelpers } from '../dist/runner/index.js';

const A = '0x' + 'a'.repeat(64), B = '0x' + 'b'.repeat(64);
const OBJ = '0x' + 'c'.repeat(64), MISSING = '0x' + 'd'.repeat(64);

function mockClient() {
  return { core: {
    getOwnedObjects: async ({ address }) => ({
      objects: address === A ? [{ id: '0x1', type: '0x2::coin::Coin<0x2::sui::SUI>' }] : [],
      hasNextPage: false,
    }),
    getAllBalances: async ({ address }) => ({
      balances: address === A ? [{ coinType: '0x2::sui::SUI', balance: '999' }] : [],
      hasNextPage: false,
    }),
    getObjects: async ({ objectIds }) => ({
      objects: objectIds.map((id) => id === OBJ
        ? { id, version: '7', digest: '11111111111111111111111111111111', type: '0x2::coin::Coin<0x2::sui::SUI>', owner: { AddressOwner: A } }
        : { error: 'not found' }),
    }),
    getDynamicFields: async () => ({ dynamicFields: [], hasNextPage: false }),
  } };
}
async function seededFork(opts = {}) {
  const fork = await createFork({ rpcUrl: 'http://127.0.0.1:19141', ...opts });
  fork.client = mockClient();
  fork.declareSeedManifest({ seedAddresses: [A], seedObjects: [OBJ] });
  return fork;
}
const baseRecord = (extra = {}) => ({
  id: 'run-w10', startedAt: '2026-12-12T00:00:00.000Z', network: 'mainnet',
  checkpoint: 1, seedAddresses: [A], seedObjects: [OBJ],
  journal: [], taint: [], tests: [{ name: 't', ok: true }],
  command: 'suiforge test', ...extra,
});

test('false-zero: unseeded balance assertion warns + tracks, strict throws', async () => {
  const fork = await seededFork();
  await fork.checkSeededAddresses([A]);
  await fork.verifySeedObjects([OBJ]);
  assert.equal(fork.stateCompleteness.status, 'seeded-enumerated');
  // Seeded assertion: clean, no warning recorded.
  await expectBalance(fork, A, SUI_COIN_TYPE, 999n);
  assert.equal(fork.stateCompleteness.unseededReads.length, 0);
  // Unseeded false-zero: passes by default but NEVER silently.
  await expectBalance(fork, B, SUI_COIN_TYPE, 0n);
  const sc = fork.stateCompleteness;
  assert.equal(sc.indicator, 'STATE_COMPLETENESS');
  assert.equal(sc.status, 'incomplete');
  assert.equal(sc.seededAddressesEnumeratedNonEmpty, true);
  assert.equal(sc.seededObjectsVerified, true);
  assert.ok(sc.unseededReads.some((w) => w.kind === 'balance-assertion' && w.address === B && w.seedStatus === 'unseeded'));
  assert.ok(fork.journal.some((j) => j.kind === 'unseeded-read' && j.detail.includes(B)));
  // Plain read also tracked (deduped by kind+address).
  assert.equal(await fetchBalance(fork, B), 0n);
  assert.ok(fork.stateCompleteness.unseededReads.some((w) => w.kind === 'balance' && w.address === B));
  // Strict per-call and strict fork both throw, even though 0 matches.
  await assert.rejects(expectBalance(fork, B, SUI_COIN_TYPE, 0n, { strict: true }),
    (e) => e instanceof UnseededBalanceAssertionError && /false-zero/.test(e.message));
  const strictFork = await seededFork({ strictSeeds: true });
  await assert.rejects(strictFork.expectBalance(B, SUI_COIN_TYPE, 0n), /strictSeeds/);
  // allowUnseeded acknowledges: passes in strict, still tracked.
  await expectBalance(strictFork, B, SUI_COIN_TYPE, 0n, { allowUnseeded: true });
  assert.ok(strictFork.stateCompleteness.unseededReads.length > 0);
});

test('unknown manifest: assertion warns as seed-status-unknown, status not clean', async () => {
  const fork = await createFork({ rpcUrl: 'http://127.0.0.1:19141' });
  fork.client = mockClient();
  assert.equal(fork.stateCompleteness.status, 'unknown');
  assert.equal(fork.stateCompleteness.manifestKnown, false);
  await expectBalance(fork, B, SUI_COIN_TYPE, 0n);
  const sc = fork.stateCompleteness;
  assert.equal(sc.status, 'incomplete');
  assert.ok(sc.unseededReads.some((w) => w.seedStatus === 'unknown' && w.address === B));
  await assert.rejects(expectBalance(fork, B, SUI_COIN_TYPE, 0n, { strict: true }), /seed-status-unknown/);
});

test('object + dynamic-field reads tracked; limits hit recorded', async () => {
  const fork = await seededFork();
  const { missing } = await fetchObjects(fork, [OBJ, MISSING]);
  assert.equal(missing.length, 1);
  assert.ok(fork.stateCompleteness.unseededReads.some((w) => w.kind === 'object' && w.objectId === MISSING));
  // Empty dynamic-field enumeration of unseeded parent.
  await fork.listDynamicFields(B);
  assert.ok(fork.stateCompleteness.unseededReads.some((w) => w.kind === 'dynamic-fields' && w.objectId === B));
  // Closure truncation = dynamic-field limit.
  fork.client = { core: { getDynamicFields: async () => ({
    dynamicFields: [{ id: OBJ, name: { type: 'u64', bcs: new Uint8Array(8) } }],
    hasNextPage: false,
  }) } };
  const closure = await fork.dynamicFieldClosure([A], { maxDepth: 0 });
  assert.equal(closure.truncated, true);
  assert.ok(fork.stateCompleteness.dynamicFieldLimits.length > 0);
  assert.ok(fork.journal.some((j) => j.kind === 'dynamic-field-limit'));
  assert.equal(fork.stateCompleteness.status, 'incomplete');
});

test('every run record + report carries STATE_COMPLETENESS; legacy derives honestly', async () => {
  const fork = await seededFork();
  await fork.checkSeededAddresses([A]);
  await fork.verifySeedObjects([OBJ]);
  await expectBalance(fork, B, SUI_COIN_TYPE, 0n); // false-zero warning
  const dir = mkdtempSync(join(tmpdir(), 'w10-'));
  const path = writeRunRecord(dir, baseRecord({
    seedVerification: [...fork.seedVerification],
    stateCompleteness: JSON.parse(JSON.stringify(fork.stateCompleteness)),
    journal: [...fork.journal],
  }));
  const rec = readRunRecord(path);
  assert.equal(rec.stateCompleteness.indicator, 'STATE_COMPLETENESS');
  assert.equal(rec.stateCompleteness.status, 'incomplete');
  assert.ok(rec.stateCompleteness.unseededReads.some((w) => w.address === B));
  const md = generateReport(rec);
  assert.match(md, /## STATE_COMPLETENESS/);
  assert.match(md, /STATE_COMPLETENESS: incomplete/);
  assert.ok(md.includes(B));
  assert.match(md, /Seeded addresses enumerated non-empty \| yes/);
  // No snapshot supplied: writeRunRecord still materialises it.
  const path2 = writeRunRecord(dir, { ...baseRecord(), id: 'run-w10b' });
  const rec2 = JSON.parse(readFileSync(path2, 'utf8'));
  assert.equal(rec2.stateCompleteness.indicator, 'STATE_COMPLETENESS');
  assert.equal(rec2.stateCompleteness.status, 'incomplete'); // unchecked seeds
  // Legacy record (no field, unknown manifest): report derives unknown.
  const legacy = generateReport(baseRecord({ seedAddresses: null, seedObjects: null }));
  assert.match(legacy, /STATE_COMPLETENESS: unknown/);
  // Forged clean snapshot contradicted by journal is downgraded.
  const forged = generateReport(baseRecord({
    seedVerification: [{ address: A, empty: false, unverifiable: false }],
    stateCompleteness: {
      indicator: 'STATE_COMPLETENESS', status: 'seeded-enumerated', manifestKnown: true,
      seedAddresses: [A], seedObjects: [OBJ], seededAddressesEnumeratedNonEmpty: true,
      seededObjectsVerified: true, seedVerification: null,
      unseededReads: [], dynamicFieldLimits: [], unknownSeedStatusReads: [], warnings: [],
    },
    journal: [{ kind: 'unseeded-read', detail: `unseeded-read kind=balance-assertion address=${B} seedStatus=unseeded — x`, at: '2026-12-12T00:00:00.000Z' }],
  }));
  assert.match(forged, /STATE_COMPLETENESS: incomplete/);
});

test('runner fallback (listBalances-only) warns/tracks and strict throws', async () => {
  const fork = await seededFork({ strictSeeds: true });
  fork.client = { core: { listBalances: async () => ({ balances: [], hasNextPage: false }) } };
  const t = createTestHelpers(fork);
  await assert.rejects(t.expectBalance(B, '0x2::sui::SUI', 0n), /false-zero|strictSeeds/);
  assert.ok(fork.stateCompleteness.unseededReads.some((w) => w.kind === 'balance-assertion'));
  // Missing object via runner tracked too.
  fork.client = { core: { getObject: async () => ({ error: 'not found' }) } };
  await assert.rejects(t.expectObject(MISSING, () => true), /not found/);
  assert.ok(fork.stateCompleteness.unseededReads.some((w) => w.kind === 'object' && w.objectId === MISSING));
});
