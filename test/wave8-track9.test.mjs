// Wave 8 Track 9: proxy/impact/oracle + SDK/runner balance error semantics.
// Partial results anywhere are bugs: malformed pages, cursor aliases,
// vacuous oracle checks, and aborted actions must never read as success.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { Transaction } from '@mysten/sui/transactions';
import {
  fetchBalance, selectCoinObjects, normalizeCoinType, expectAbort,
  expectBricked, expectWorks, measureDelta, expectBalanceLossBy,
} from '../dist/sdk/index.js';
import { BalanceProxy } from '../dist/proxy/index.js';
import {
  assertPricesFresh, assertVerdictsFresh, verifyOracleRefresh,
  checkStaleness, normalizeTimestampMs, extractMoveAbortCode,
  validateOracleSeedClosure, oracleRefreshCall, buildOracleRefreshTx,
  addOracleRefreshCalls, OracleInputError,
} from '../dist/oracle/index.js';
import { createTestHelpers } from '../dist/runner/index.js';

const ADDR = '0x' + 'a'.repeat(64);
const OTHER = '0x' + 'b'.repeat(64);
const SUI = '0x2::sui::SUI';
const COIN_OBJ =
  '0x0000000000000000000000000000000000000000000000000000000000000002::coin::Coin<' +
  '0x0000000000000000000000000000000000000000000000000000000000000002::sui::SUI>';
const balanceFork = (pages, method = 'getAllBalances') => {
  let i = 0;
  return { client: { core: { [method]: async () => pages[Math.min(i++, pages.length - 1)] } } };
};

test('fetchBalance: malformed page/entry never reads as 0 or partial', async () => {
  await assert.rejects(fetchBalance(balanceFork([{}]), ADDR), /refusing to treat it as empty/);
  await assert.rejects(fetchBalance(balanceFork([null]), ADDR), /refusing to treat it as empty/);
  await assert.rejects(
    fetchBalance(balanceFork([{ balances: 'nope' }]), ADDR), /not an array/);
  // data-shape is a real alias (proxy/runner accept it), not a silent 0.
  assert.equal(
    await fetchBalance(balanceFork([{ data: [{ coinType: SUI, balance: '5' }] }]), ADDR), 5n);
  for (const balance of ['-5', '0x10', '1.5', (1n << 64n).toString()]) {
    await assert.rejects(
      fetchBalance(balanceFork([{ balances: [{ coinType: SUI, balance }] }]), ADDR),
      /refusing|outside u64/, balance);
  }
  await assert.rejects(
    fetchBalance(balanceFork([{ balances: [{ coinType: SUI }] }]), ADDR),
    /no balance field/);
  await assert.rejects(
    fetchBalance(balanceFork([{ balances: [{ balance: '5' }] }]), ADDR),
    /no coin type/);
});

test('fetchBalance: listBalances-only client and cursor aliases paginate fully', async () => {
  assert.equal(
    await fetchBalance(balanceFork([{ balances: [{ coinType: SUI, balance: '5' }] }], 'listBalances'), ADDR),
    5n);
  // nextCursor without hasNextPage must be followed, not truncated.
  const fork = balanceFork([
    { balances: [{ coinType: '0x2::o::O', balance: '1' }], nextCursor: 'c1' },
    { balances: [{ coinType: SUI, balance: '7' }] },
  ]);
  assert.equal(await fetchBalance(fork, ADDR), 7n);
  await assert.rejects(
    fetchBalance(balanceFork([{ balances: [], hasNextPage: true, cursor: 'a', nextCursor: 'b' }]), ADDR),
    /conflicting cursors/);
});

test('SDK normalizeCoinType is as strict as the proxy parser', async () => {
  for (const bad of ['garbage', '0x2::sui::SUI trailing', '0x2::coin::Coin<garbage>', '0x' + 'f'.repeat(65) + '::sui::SUI']) {
    assert.throws(() => normalizeCoinType(bad), /invalid coin type/, bad);
  }
  await assert.rejects(
    fetchBalance(balanceFork([{ balances: [{ coinType: SUI, balance: '5' }] }]), ADDR, 'garbage'),
    /invalid coin type/);
});

test('selectCoinObjects: malformed/foreign/duplicate coins never silently drop or zero', async () => {
  const client = (objects) => ({ core: { getOwnedObjects: async () => ({ objects }) } });
  await assert.rejects(
    selectCoinObjects({ core: { getOwnedObjects: async () => ({}) } }, ADDR, SUI),
    /refusing to treat it as empty/);
  // Foreign-owned coin with no content/version: was returned as balance 0.
  await assert.rejects(
    selectCoinObjects(client([{ id: '0x1', type: COIN_OBJ, owner: { AddressOwner: OTHER } }]), ADDR, SUI),
    /refusing to count it/);
  await assert.rejects(
    selectCoinObjects(client([{ type: COIN_OBJ, version: '1', digest: 'd', balance: '5' }]), ADDR, SUI),
    /no id\/objectId/);
  await assert.rejects(
    selectCoinObjects(client([{ id: '0x1', version: '1', digest: 'd' }]), ADDR, SUI),
    /no type/);
  await assert.rejects(
    selectCoinObjects(client([{ id: '0x1', type: '0x2::coin::Coin<garbage>', version: '1', digest: 'd' }]), ADDR, SUI),
    /invalid coin type/);
  await assert.rejects(
    selectCoinObjects(client([{ id: '0x1', type: COIN_OBJ, balance: '5' }]), ADDR, SUI),
    /no usable version\/digest/);
  await assert.rejects(
    selectCoinObjects(client([{ id: '0x1', type: COIN_OBJ, version: '1', digest: 'd' }]), ADDR, SUI),
    /refusing to report its balance as 0/);
  const dup = (balance, version) => ({ id: '0x1', type: COIN_OBJ, version, digest: 'd', balance });
  await assert.rejects(
    selectCoinObjects(client([dup('5', '1'), dup('9', '2')]), ADDR, SUI),
    /twice with different/);
  // Identical repeat across pages counts once; explicit balance works.
  const coins = await selectCoinObjects(client([dup('5', '1'), dup('5', '1')]), ADDR, SUI);
  assert.equal(coins.length, 1);
  assert.equal(coins[0].balance, 5n);
  await assert.rejects(selectCoinObjects(client([]), ADDR, SUI, { limit: -1 }), /limit/);
  // nextCursor alias without hasNextPage is followed.
  let i = 0;
  const paged = { core: { getOwnedObjects: async () =>
    i++ ? { objects: [dup('5', '1')] } : { objects: [], nextCursor: 'c1' } } };
  assert.equal((await selectCoinObjects(paged, ADDR, SUI)).length, 1);
});

test('proxy: conflicting args, id-less/conflicting coins, BCS byte wrap refused', async () => {
  const proxy = new BalanceProxy(
    { core: { listBalances: async () => ({ balances: [{ coinType: SUI, balance: '5' }] }) } },
    [ADDR, OTHER]);
  await assert.rejects(proxy.getBalance({ address: ADDR, owner: OTHER }), /conflicting address and owner/);
  await assert.rejects(
    proxy.getBalance({ address: ADDR, coinType: '0x2::o::O' }, SUI), /conflicting coinType/);
  await assert.rejects(
    proxy.listBalances({ address: ADDR, limit: 1 }, { limit: 2 }), /conflicting limit/);
  const fallback = (objects) =>
    new BalanceProxy({ core: { getOwnedObjects: async () => ({ objects }) } }, [ADDR]);
  await assert.rejects(
    fallback([{ type: COIN_OBJ, balance: '5' }, { type: COIN_OBJ, balance: '5' }]).getBalance(ADDR),
    /no id\/objectId/);
  await assert.rejects(
    fallback([
      { id: '0x1', type: COIN_OBJ, balance: '5' },
      { id: '0x1', type: COIN_OBJ, balance: '9' },
    ]).getBalance(ADDR),
    /twice with different/);
  const wrapped = new Array(40).fill(0); wrapped[32] = 256;
  await assert.rejects(
    fallback([{ id: '0x1', type: COIN_OBJ, content: wrapped }]).getBalance(ADDR),
    /non-byte/);
  // addSeedAddresses is atomic.
  const p2 = new BalanceProxy({ core: { listBalances: async () => ({ balances: [] }) } }, []);
  assert.throws(() => p2.addSeedAddresses([ADDR, 'garbage']), /invalid Sui address/);
  assert.equal(p2.isSeeded(ADDR), false);
});

test('impact: aborted resolved result is not measured impact', async () => {
  const aborted = { effects: { status: { success: false, error: { description: 'abort code 7' } } } };
  await assert.rejects(measureDelta(async () => 100n, async () => aborted), /action aborted/);
  let n = 0;
  await assert.rejects(
    expectBalanceLossBy(async () => (n++ ? 90n : 100n), async () => aborted, 10n),
    /action aborted/);
  // abort_code field and "abort 7" wording pin like other helpers.
  const err = new Error('failed'); err.abort_code = 7;
  assert.equal(await expectBricked(async () => { throw err; }, { match: 7 }), err);
  await expectBricked(async () => { throw new Error('Move abort 7'); }, { match: 7 });
  // success+error contradiction is a failure everywhere.
  await assert.rejects(
    expectWorks(async () => ({ effects: { status: { success: true, error: { description: 'x' } } } })),
    /but it failed/);
  // Wrapped transaction.effects shape recognised by SDK expectAbort too.
  const wrapped = { transaction: { effects: { status: { success: false, error: { description: 'abort code 7' } } } } };
  assert.equal(await expectAbort(Promise.resolve(wrapped), 7), wrapped);
});

test('oracle: empty freshness/verification never passes vacuously', () => {
  assert.throws(() => assertPricesFresh([], 1000), OracleInputError);
  assert.throws(() => assertVerdictsFresh([]), /empty check proves nothing/);
  assert.equal(verifyOracleRefresh([], [], 1000).ok, false);
  const before = checkStaleness([{ asset: 'A', price: '1', updatedAtMs: 0 }], 100_000);
  const extra = verifyOracleRefresh(before, [
    { asset: 'A', price: '1', updatedAtMs: 100_000 },
    { asset: 'B', price: '1', updatedAtMs: 0 },
  ], 100_000);
  assert.equal(extra.ok, false);
  assert.deepEqual(extra.stillUnusable, ['B']);
});

test('oracle: unit/abort-code/seed-closure strictness', () => {
  assert.throws(
    () => normalizeTimestampMs(1_700_000_000, { unit: 'us', referenceMs: 1_700_000_000_000 }),
    /not 'ms' or 's'/);
  assert.equal(extractMoveAbortCode({ abortCode: 1502.5 }), null);
  assert.equal(extractMoveAbortCode({ abortCode: -1502 }), null);
  assert.equal(extractMoveAbortCode(new Error('abort code 1502.5')), null);
  assert.equal(extractMoveAbortCode({ abortCode: 1502 }), 1502);
  assert.deepEqual(validateOracleSeedClosure(['price']).present, []);
  assert.deepEqual(validateOracleSeedClosure(['oracle']).present, []);
});

test('oracle refresh: nested type garbage, callback partial PTB, wrong strategy refused', () => {
  assert.throws(
    () => oracleRefreshCall({
      packageId: '0x2', module: 'm', function: 'f',
      typeArguments: ['0x2::pool::LP<garbage,0xZZ::a::B>'],
    }),
    /malformed refresh type argument/);
  assert.equal(
    oracleRefreshCall({
      packageId: '0x2', module: 'm', function: 'f',
      typeArguments: ['vector<u8>', '0x2::pool::LP<0x2::sui::SUI, u64>'],
    }).typeArguments.length, 2);
  const tx = new Transaction();
  assert.throws(
    () => addOracleRefreshCalls(tx, [
      { packageId: '0x2', module: 'm', function: 'f' },
      { packageId: '0x2', module: 'm', function: 'g',
        args: (t) => { t.splitCoins(t.gas, [1]); throw new Error('boom'); } },
    ]),
    /not.*args callbacks|descriptor\/raw/);
  assert.equal(tx.getData().commands.length, 0, 'no partial refresh left in caller tx');
  assert.throws(
    () => buildOracleRefreshTx({
      strategy: 'none-needed',
      calls: [{ packageId: '0x2', module: 'm', function: 'f', priceSource: 'x' }],
    }),
    /does not build a refresh PTB/);
});

test('runner expectBalance fallback: partial/malformed pages throw, never pass', async () => {
  const forkWith = (pages) => {
    let i = 0;
    return { client: { listBalances: async () => pages[Math.min(i++, pages.length - 1)] } };
  };
  // hasNextPage without cursor was a silent partial (600 of 1000).
  await assert.rejects(
    createTestHelpers(forkWith([
      { balances: [{ coinType: SUI, balance: '600' }], hasNextPage: true, cursor: null },
    ])).expectBalance(ADDR, SUI, 600n),
    /partial/);
  await assert.rejects(
    createTestHelpers(forkWith([{}])).expectBalance(ADDR, SUI, 0n), /partial/);
  await assert.rejects(
    createTestHelpers(forkWith([{ balances: [{ coinType: SUI }] }])).expectBalance(ADDR, SUI, 0n),
    /no balance field/);
  await assert.rejects(
    createTestHelpers(forkWith([{ balances: [{ coinType: SUI, balance: '-5' }] }]))
      .expectBalance(ADDR, SUI, 0n),
    /non-negative/);
  // Endless pagination exhausts loudly instead of returning a partial
  // result. Distinct coin type per page: repeating one type would
  // (correctly) trip the duplicate-entry refusal first.
  let n = 0;
  const endless = { client: { listBalances: async () => ({
    balances: [{ coinType: `0x${(n + 3).toString(16)}::o::O`, balance: '1' }],
    hasNextPage: true, cursor: `c${n++}`,
  }) } };
  await assert.rejects(
    createTestHelpers(endless).expectBalance(ADDR, SUI, 0n), /truncated at 20 pages/);
});
