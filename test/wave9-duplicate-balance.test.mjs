// Wave 9 cluster 2: duplicate-balance semantics unification.
//
// One rule everywhere a listBalances/getAllBalances enumeration is read
// (SDK fetchBalance/expectBalance, runner t.expectBalance fallback,
// BalanceProxy): the enumeration carries at most one entry per coin
// type — each entry is already that type's total (coin objects +
// address balance), not a part to be summed. A repeat of the same
// normalized coin type (same page or later page, short/padded/spacing
// variants, wanted/queried type or not) is malformed upstream data and
// throws with the same core message; it is never summed, since summing
// would double-count a repeated page/entry.
//
// The one legitimate aggregation is kept distinct: summing distinct
// Coin<T> *objects* in BalanceProxy's getOwnedObjects fallback, where
// each object (id de-duplicated/conflict-checked) is a part of a total.
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { expectBalance, fetchBalance } from '../dist/sdk/index.js';
import { createTestHelpers } from '../dist/runner/index.js';
import {
  BalanceProxy,
  BalanceProxyUnavailableError,
  SUI_COIN_TYPE,
} from '../dist/proxy/index.js';

const ADDR = '0x' + 'a'.repeat(64);
const TOK = '0xabc::tok::TOK';
const DUP = /duplicate balance entry for .* in listBalances\/getAllBalances enumeration; refusing to double-count \(a balance enumeration carries at most one entry per coin type\)/;

/** Paginated balance-enumeration responder from an array of pages. */
function paged(pages) {
  return async ({ cursor }) => {
    const idx = cursor === null || cursor === undefined ? 0 : Number(cursor);
    return {
      balances: pages[idx] ?? [],
      hasNextPage: idx + 1 < pages.length,
      cursor: idx + 1 < pages.length ? String(idx + 1) : null,
    };
  };
}

// ---------------------------------------------------------------- SDK ---

test('sdk fetchBalance: duplicate coin type throws, never sums', async () => {
  const cases = [
    // Same page, wanted type.
    [[{ coinType: '0x2::sui::SUI', balance: '5' },
      { coinType: '0x2::sui::SUI', balance: '5' }]],
    // Cross-page, short vs padded form of the wanted type.
    [[{ coinType: '0x2::sui::SUI', balance: '5' }],
     [{ coinType: SUI_COIN_TYPE, balance: '7' }]],
    // Duplicate of a non-wanted type still poisons the enumeration.
    [[{ coinType: '0x2::sui::SUI', balance: '5' },
      { coinType: TOK, balance: '1' },
      { coinType: '0x0000000000000000000000000000000000000000000000000000000000000abc::tok::TOK', balance: '2' }]],
    // Spacing variants of a generic type are the same type.
    [[{ coinType: '0xabc::pool::LP<0x2::sui::SUI,0x2::sui::SUI>', balance: '3' },
      { coinType: '0xabc::pool::LP<0x2::sui::SUI, 0x2::sui::SUI>', balance: '4' }]],
  ];
  for (const pages of cases) {
    for (const method of ['listBalances', 'getAllBalances']) {
      const fork = { client: { core: { [method]: paged(pages) } } };
      await assert.rejects(fetchBalance(fork, ADDR), DUP, method);
      await assert.rejects(expectBalance(fork, ADDR, '0x2::sui::SUI', 12n), DUP, method);
    }
  }
});

test('sdk fetchBalance: distinct types across pages read normally', async () => {
  const fork = { client: { core: { listBalances: paged([
    [{ coinType: '0x2::sui::SUI', balance: '5' }],
    [{ coinType: TOK, balance: '7' }],
  ]) } } };
  assert.equal(await fetchBalance(fork, ADDR), 5n);
  assert.equal(await fetchBalance(fork, ADDR, TOK), 7n);
  assert.equal(await fetchBalance(fork, ADDR, '0xdef::nope::NOPE'), 0n);
});

// ------------------------------------------------------------- runner ---

test('runner expectBalance fallback: duplicate coin type throws, never sums', async () => {
  const cases = [
    // Same page, wanted type (600 + 400 must not become a passing 1000).
    [[{ coinType: '0x2::sui::SUI', balance: '600' },
      { coinType: SUI_COIN_TYPE, balance: '400' }]],
    // Cross-page duplicate.
    [[{ coinType: '0x2::sui::SUI', balance: '600' }],
     [{ coinType: '0x2::sui::SUI', balance: '400' }]],
    // Duplicate of a non-wanted type.
    [[{ coinType: '0x2::sui::SUI', balance: '600' },
      { coinType: TOK, balance: '1' },
      { coinType: TOK, balance: '2' }]],
  ];
  for (const pages of cases) {
    // listBalances-only client forces the runner's own fallback path.
    const fork = { client: { listBalances: paged(pages) } };
    const t = createTestHelpers(fork);
    await assert.rejects(t.expectBalance(fork, ADDR, '0x2::sui::SUI', 1000n), DUP);
    await assert.rejects(t.expectBalance(ADDR, '0x2::sui::SUI', 600n), DUP);
  }
});

test('runner expectBalance via SDK delegation: duplicate throws identically', async () => {
  // getAllBalances present => delegates to SDK expectBalance.
  const fork = { client: { core: { getAllBalances: paged([
    [{ coinType: '0x2::sui::SUI', balance: '600' },
     { coinType: SUI_COIN_TYPE, balance: '400' }],
  ]) } } };
  const t = createTestHelpers(fork);
  await assert.rejects(t.expectBalance(fork, ADDR, '0x2::sui::SUI', 1000n), DUP);
});

test('runner expectBalance fallback: distinct types across pages pass', async () => {
  const fork = { client: { listBalances: paged([
    [{ coinType: SUI_COIN_TYPE, balance: '600' }],
    [{ coinType: TOK, balance: '9' }],
  ]) } };
  const t = createTestHelpers(fork);
  await t.expectBalance(fork, ADDR, '0x2::sui::SUI', 600n);
  await t.expectBalance(ADDR, TOK, 9n);
});

// -------------------------------------------------------------- proxy ---

test('proxy: duplicate coin type throws on every balance read, never sums', async () => {
  const cases = [
    [[{ coinType: '0x2::sui::SUI', balance: '1000' },
      { coinType: SUI_COIN_TYPE, balance: '250' }]],           // same page
    [[{ coinType: '0x2::sui::SUI', balance: '1000' }],
     [{ coinType: SUI_COIN_TYPE, balance: '250' }]],           // cross-page
    [[{ coinType: '0x2::sui::SUI', balance: '1000' },
      { coinType: TOK, balance: '1' },
      { coinType: TOK, balance: '2' }]],                       // non-queried type
    [[{ coinType: '0xabc::pool::LP<0x2::sui::SUI,0x2::sui::SUI>', balance: '3' },
      { coinType: '0xabc::pool::LP<0x2::sui::SUI, 0x2::sui::SUI>', balance: '4' }]],
  ];
  for (const pages of cases) {
    for (const method of ['listBalances', 'getAllBalances']) {
      const proxy = new BalanceProxy(
        { core: { [method]: paged(pages) } }, [ADDR]);
      for (const read of [
        () => proxy.getBalance(ADDR),
        () => proxy.listBalances(ADDR),
        () => proxy.getAllBalances(ADDR),
      ]) {
        await assert.rejects(read, (err) => {
          assert.ok(err instanceof BalanceProxyUnavailableError);
          assert.match(err.message, DUP);
          return true;
        });
      }
    }
  }
});

test('proxy: distinct types across pages read normally', async () => {
  const proxy = new BalanceProxy({ core: { listBalances: paged([
    [{ coinType: '0x2::sui::SUI', balance: '1000' }],
    [{ coinType: TOK, balance: '250' }],
  ]) } }, [ADDR]);
  assert.equal((await proxy.getBalance(ADDR)).balance, '1000');
  assert.equal((await proxy.listBalances(ADDR)).balances.length, 2);
});

// ------------------------------------------- legitimate aggregation ---

function coinObject(id, balance) {
  const content = Buffer.alloc(40); // UID(32) || balance u64 LE
  content.writeBigUInt64LE(BigInt(balance), 32);
  return {
    id,
    version: '7',
    digest: 'BbvPhyEDGsJaKDdbiHStukGoMWvNnB5kfRumDTCKvQ6K',
    type: '0x2::coin::Coin<0x2::sui::SUI>',
    owner: { AddressOwner: ADDR },
    content: Promise.resolve(new Uint8Array(content)),
  };
}

test('proxy fallback: distinct coin objects still sum (parts, not totals)', async () => {
  const objects = [coinObject('0x01', 300), coinObject('0x02', 200),
    { id: '0x03', version: '7', digest: 'x', type: '0x2::coin::Coin<0x2::sui::SUI>',
      owner: { AddressOwner: ADDR }, balance: '50' }];
  const proxy = new BalanceProxy(
    { core: { async getOwnedObjects() {
      return { objects, hasNextPage: false, cursor: null };
    } } }, [ADDR]);
  assert.equal((await proxy.getBalance(ADDR)).balance, '550');
  assert.equal((await proxy.listBalances(ADDR)).balances[0].balance, '550');
});

test('proxy fallback: identical repeated coin object counts once; sum past u64 throws', async () => {
  const repeated = coinObject('0x01', 300);
  const proxy = new BalanceProxy(
    { core: { async getOwnedObjects() {
      return { objects: [repeated, { ...repeated }], hasNextPage: false, cursor: null };
    } } }, [ADDR]);
  assert.equal((await proxy.getBalance(ADDR)).balance, '300');

  const max = (1n << 64n) - 1n;
  const over = new BalanceProxy(
    { core: { async getOwnedObjects() {
      return { objects: [
        { id: '0x01', version: '7', digest: 'x', type: '0x2::coin::Coin<0x2::sui::SUI>',
          owner: { AddressOwner: ADDR }, balance: max.toString() },
        { id: '0x02', version: '7', digest: 'y', type: '0x2::coin::Coin<0x2::sui::SUI>',
          owner: { AddressOwner: ADDR }, balance: '1' },
      ], hasNextPage: false, cursor: null };
    } } }, [ADDR]);
  await assert.rejects(() => over.getBalance(ADDR),
    /aggregated balance .*summed over distinct coin objects.*exceeds u64/);
});
