// Builder G tests: per-test isolation, gas/duration, forge-style
// formatting, extended t helpers. Imports from ../dist/... per
// run `npm run build` first.
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';

import {
  createTestHelpers,
  formatResults,
  runForkTests,
} from '../dist/runner/index.js';

function writeTests(files) {
  const dir = mkdtempSync(join(tmpdir(), 'suiforge-runner-'));
  for (const [name, body] of Object.entries(files)) {
    writeFileSync(join(dir, name), body);
  }
  return dir;
}

/** Fake fork with snapshot/revert counters, order log and state restore. */
function fakeFork(overrides = {}) {
  const fork = {
    journal: [],
    order: [],
    snapshots: 0,
    reverts: [],
    state: 'pristine',
    async snapshot() {
      fork.snapshots++;
      fork.order.push('snapshot');
      fork.journal.push({ kind: 'snapshot', gasUsed: 999_999 });
      return `snap-${fork.snapshots}:${fork.state}`;
    },
    async revert(id) {
      fork.reverts.push(id);
      fork.order.push('revert');
      fork.journal.push({ kind: 'revert', gasUsed: 888_888 });
      fork.state = String(id).split(':')[1];
    },
    ...overrides,
  };
  return fork;
}

test('isolation: snapshot before / revert after each test, state restored', async () => {
  const dir = writeTests({
    'iso.fork.js': `export const tests = [
       ['mutates', async (fork) => {
          fork.order.push('test:mutates');
          fork.state = 'dirty';
        }],
       ['sees pristine', async (fork, t) => {
          fork.order.push('test:sees pristine');
          t.assertEqual(fork.state, 'pristine');
        }],
     ];\n`,
  });
  const fork = fakeFork();
  const results = await runForkTests({ dir, fork });
  assert.deepEqual(
    results.map((r) => [r.name, r.ok]),
    [
      ['iso › mutates', true],
      ['iso › sees pristine', true],
    ],
  );
  assert.deepEqual(fork.order, [
    'snapshot',
    'test:mutates',
    'revert',
    'snapshot',
    'test:sees pristine',
    'revert',
  ]);
  assert.equal(fork.snapshots, 2);
  assert.deepEqual(fork.reverts, ['snap-1:pristine', 'snap-2:pristine']);
  // Snapshot/revert journal gas is harness gas, not test gas.
  for (const r of results) {
    assert.equal(r.gasUsed, undefined);
    assert.equal(typeof r.durationMs, 'number');
    assert.ok(r.durationMs >= 0);
  }
});

test('isolation: revert runs even when the test throws', async () => {
  const dir = writeTests({
    'boom.fork.js': `export default async (fork) => {
       fork.order.push('test');
       throw new Error('kaboom');
     };\n`,
  });
  const fork = fakeFork();
  const [r] = await runForkTests({ dir, fork });
  assert.equal(r.ok, false);
  assert.ok(r.detail.includes('kaboom'));
  assert.deepEqual(fork.order, ['snapshot', 'test', 'revert']);
});

test('isolation opt-out: { isolation: false } never snapshots', async () => {
  const dir = writeTests({
    'shared.fork.js': `export const tests = [
       ['first', async (fork) => { fork.state = 'dirty'; }],
       ['second sees it', async (fork, t) => t.assertEqual(fork.state, 'dirty')],
     ];\n`,
  });
  const fork = fakeFork();
  const results = await runForkTests({ dir, fork, isolation: false });
  assert.ok(results.every((r) => r.ok), JSON.stringify(results));
  assert.equal(fork.snapshots, 0);
  assert.deepEqual(fork.reverts, []);
});

test('isolation default off when fork has no snapshot/revert; explicit true warns loudly', async () => {
  const dir = writeTests({
    'plain.fork.js': 'export default async (fork, t) => t.assert(true);\n',
  });
  // Legacy plain-object fork: exact legacy result shape, no warning.
  assert.deepEqual(await runForkTests({ dir, fork: {} }), [
    { name: 'plain', ok: true },
  ]);
  const [warned] = await runForkTests({ dir, fork: {}, isolation: true });
  assert.equal(warned.ok, true);
  assert.ok(warned.warning.includes('WITHOUT isolation'), warned.warning);
  assert.ok(warned.detail.includes('WARNING'));
});

test('snapshot failure: test still runs, loud warning, no revert attempted', async () => {
  const dir = writeTests({
    'snapfail.fork.js': `export default async (fork, t) => {
       fork.order.push('test');
       t.assert(true);
     };\n`,
  });
  const fork = fakeFork({
    async snapshot() {
      fork.snapshots++;
      fork.order.push('snapshot');
      throw new Error('attach mode: no owned engine');
    },
  });
  const [r] = await runForkTests({ dir, fork });
  assert.equal(r.ok, true);
  assert.deepEqual(fork.order, ['snapshot', 'test']);
  assert.deepEqual(fork.reverts, []);
  assert.ok(r.warning.includes('isolation snapshot failed'), r.warning);
  assert.ok(r.warning.includes('attach mode'), r.warning);
  assert.ok(r.detail.includes('WARNING'), r.detail);
  assert.ok(formatResults([r]).includes('WARNING'));
});

test('revert failure fails a passing test and is never swallowed', async () => {
  const dir = writeTests({
    'revfail.fork.js': 'export default async (fork, t) => t.assert(true);\n',
  });
  const fork = fakeFork({
    async revert() {
      throw new Error('engine restart died');
    },
  });
  const [r] = await runForkTests({ dir, fork });
  assert.equal(r.ok, false);
  assert.ok(r.detail.includes('isolation revert failed'), r.detail);
  assert.ok(r.detail.includes('engine restart died'), r.detail);
  assert.ok(r.detail.includes('polluted'), r.detail);
});

test('revert failure after a failing test keeps both failures', async () => {
  const dir = writeTests({
    'both.fork.js': `export default async () => { throw new Error('test broke'); };\n`,
  });
  const fork = fakeFork({
    async revert() {
      throw new Error('revert broke');
    },
  });
  const [r] = await runForkTests({ dir, fork });
  assert.equal(r.ok, false);
  assert.ok(r.detail.includes('test broke'), r.detail);
  assert.ok(r.detail.includes('revert broke'), r.detail);
});

test('gas: sums journal-delta gasUsed (number/bigint/string/effects), excludes prior entries', async () => {
  const dir = writeTests({
    'gas.fork.js': `export const tests = [
       ['spender', async (fork) => {
          fork.journal.push({ kind: 'execute', gasUsed: 100 });
          fork.journal.push({ kind: 'execute', gasUsed: 250n });
          fork.journal.push({ kind: 'execute', gasUsed: '50' });
          fork.journal.push({ kind: 'execute', effects: { gasUsed: {
            computationCost: '1000', storageCost: '200', storageRebate: '300',
          } } });
          fork.journal.push({ kind: 'warp' }); // no gas data
        }],
       ['idle', async () => {}],
     ];\n`,
  });
  const fork = fakeFork({ journal: [{ kind: 'execute', gasUsed: 777_777 }] });
  const results = await runForkTests({ dir, fork, isolation: false });
  assert.equal(results[0].gasUsed, 100 + 250 + 50 + (1000 + 200 - 300));
  assert.equal(results[1].gasUsed, undefined);
  assert.equal(typeof results[0].durationMs, 'number');
});

test('formatResults: forge-style PASS/FAIL lines + summary', () => {
  const out = formatResults([
    { name: 'testDrain', ok: true, gasUsed: 12345, durationMs: 7 },
    { name: 'testNoGas', ok: true, durationMs: 3 },
    { name: 'testBare', ok: true },
    { name: 'testBoom', ok: false, detail: 'MoveAbort code 7', durationMs: 1 },
    { name: 'testWarn', ok: true, warning: 'ran WITHOUT isolation' },
    { name: 'testQuietFail', ok: false },
  ]);
  assert.deepEqual(out.split('\n'), [
    '[PASS] testDrain (gas: 12345, 7ms)',
    '[PASS] testNoGas (3ms)',
    '[PASS] testBare',
    '[FAIL] testBoom: MoveAbort code 7',
    '[PASS] testWarn — WARNING: ran WITHOUT isolation',
    '[FAIL] testQuietFail',
    '4 passed, 2 failed',
  ]);
  assert.equal(formatResults([]), '0 passed, 0 failed');
});

test('t.expectEvent: match, wrong type, and no-events are distinct', () => {
  const t = createTestHelpers();
  const result = {
    events: [{ type: '0xabc::pool::Drained', parsedJson: { amount: '5' } }],
  };
  assert.equal(t.expectEvent(result, '::pool::Drained').parsedJson.amount, '5');
  assert.throws(() => t.expectEvent(result, '::pool::Filled'), /no event type includes/);
  assert.throws(() => t.expectEvent({ effects: {} }, 'Drained'), /no events present/);
  // gRPC-shaped buckets
  const grpc = { transaction: { events: { events: [{ eventType: '0x1::m::E' }] } } };
  assert.ok(t.expectEvent(grpc, '::m::E'));
});

test('t.expectBalance: listBalances fallback, coin-type normalization, pagination', async () => {
  const padded =
    '0x0000000000000000000000000000000000000000000000000000000000000002::sui::SUI';
  const fork = {
    client: {
      async listBalances({ cursor }) {
        if (!cursor) {
          return {
            balances: [{ coinType: padded, balance: '600' }],
            hasNextPage: true,
            cursor: 'page2',
          };
        }
        return {
          balances: [
            // Distinct type on page 2: a second SUI entry would be a
            // malformed duplicate and throw (see wave9 tests), not sum.
            { coinType: '0xabc::coin::COIN', balance: '9' },
          ],
          hasNextPage: false,
          cursor: null,
        };
      },
    },
  };
  const t = createTestHelpers(fork);
  await t.expectBalance(fork, '0xattacker', '0x2::sui::SUI', 600n);
  await t.expectBalance('0xattacker', padded, 600); // bound-fork form
  await t.expectBalance(fork, '0xattacker', '0xabc::coin::COIN', 9n);
  await assert.rejects(
    t.expectBalance(fork, '0xattacker', '0x2::sui::SUI', 999n),
    /expected 999, got 600/,
  );
  await assert.rejects(
    createTestHelpers().expectBalance('0xattacker', '0x2::sui::SUI', 1n),
    /needs a bound fork/,
  );
});

test('t.expectObject: predicate fn, subset, mismatch, not-found', async () => {
  const fork = {
    client: {
      core: {
        async getObject({ objectId }) {
          if (objectId === '0xmissing') return { object: null };
          return {
            object: {
              id: objectId,
              type: '0xabc::vault::Vault',
              fields: { balance: '42', paused: false },
            },
          };
        },
      },
    },
  };
  const t = createTestHelpers(fork);
  const obj = await t.expectObject(fork, '0xvault', (o) => o.fields.balance === '42');
  assert.equal(obj.type, '0xabc::vault::Vault');
  await t.expectObject('0xvault', { fields: { paused: false } }); // bound + subset
  await assert.rejects(
    t.expectObject(fork, '0xvault', (o) => o.fields.paused),
    /did not match predicate/,
  );
  await assert.rejects(
    t.expectObject(fork, '0xvault', { fields: { balance: '1' } }),
    /did not match predicate/,
  );
  await assert.rejects(t.expectObject(fork, '0xmissing', () => true), /not found/);
  await assert.rejects(
    t.expectObject(fork, '0xvault', () => {
      throw new Error('predicate bug');
    }),
    /predicate .* threw: predicate bug/,
  );
});

test('extended helpers work inside runForkTests (SDK-delegated paths)', async () => {
  const dir = writeTests({
    'helpers.fork.js': `export default async (fork, t) => {
       t.expectEvent({ events: [{ type: '0x1::pool::Drained' }] }, 'Drained');
       await t.expectBalance(fork, '0xattacker', '0x2::sui::SUI', 1000n);
       await t.expectObject(fork, '0xvault', (o) => o.fields.balance === '42');
       await t.expectAbort(Promise.reject(new Error('MoveAbort code 7')), 7);
     };\n`,
  });
  const fork = fakeFork({
    client: {
      async listBalances() {
        return { balances: [{ coinType: '0x2::sui::SUI', balance: '1000' }] };
      },
      core: {
        async getObject({ objectId }) {
          return { object: { id: objectId, fields: { balance: '42' } } };
        },
      },
    },
  });
  const [r] = await runForkTests({ dir, fork });
  assert.equal(r.ok, true, r.detail);
});
