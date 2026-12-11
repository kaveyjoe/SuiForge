// BalanceProxy unit tests: fully offline, fake client-like objects.
// Covers the Gate0 contract: getBalance/getCoins broken on the fork,
// listBalances works, unseeded enumeration silently empty -> the proxy
// must synthesize from listBalances and refuse unseeded addresses loudly.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  BalanceProxy,
  BalanceProxyUnavailableError,
  SUI_COIN_TYPE,
  UnseededAddressError,
  createBalanceProxy,
  normalizeAddress,
  normalizeCoinType,
} from '../dist/proxy/index.js';

const SEEDED = '0xc69be1643c03894535d653664282da5ef18ecce0c996c634d2cf012f0c66eb6f';
const UNSEEDED = '0x1111111111111111111111111111111111111111111111111111111111111111';
const OTHER = '0xabc0000000000000000000000000000000000000000000000000000000000001';
const USDC_SHORT = '0xdba34672e30cb80736381cd2bf43cf89544b89232a9788e2b148410f1d6b404::usdc::USDC';
const USDC = normalizeCoinType(USDC_SHORT);
const SUI_COIN_OBJECT = `0x2::coin::Coin<0x2::sui::SUI>`;

function coinObject(id, balance, type = SUI_COIN_OBJECT) {
  const content = Buffer.alloc(40); // UID(32) || balance u64 LE
  content.writeBigUInt64LE(BigInt(balance), 32);
  return {
    id,
    version: '7',
    digest: 'BbvPhyEDGsJaKDdbiHStukGoMWvNnB5kfRumDTCKvQ6K',
    type,
    owner: { AddressOwner: SEEDED },
    content: Promise.resolve(new Uint8Array(content)),
  };
}

/** Fake client: paginated listBalances + getOwnedObjects, call recording. */
function fakeClient({ pages = [[]], objects = [] } = {}) {
  const calls = { listBalances: [], getOwnedObjects: [] };
  const client = {
    core: {
      async listBalances({ address, cursor }) {
        calls.listBalances.push({ address, cursor });
        const idx = cursor === null ? 0 : Number(cursor);
        return {
          balances: pages[idx] ?? [],
          hasNextPage: idx + 1 < pages.length,
          cursor: idx + 1 < pages.length ? String(idx + 1) : null,
        };
      },
      async getOwnedObjects({ address, cursor }) {
        calls.getOwnedObjects.push({ address, cursor });
        return { objects, hasNextPage: false, cursor: null };
      },
    },
  };
  return { client, calls };
}

test('normalize: 0x2::sui::SUI == padded form; names keep case; garbage throws', () => {
  assert.equal(normalizeCoinType('0x2::sui::SUI'), SUI_COIN_TYPE);
  assert.equal(normalizeCoinType(SUI_COIN_TYPE), SUI_COIN_TYPE);
  assert.equal(
    normalizeCoinType('0x2::coin::Coin<0x2::sui::SUI>'),
    `0x${'0'.repeat(63)}2::coin::Coin<${SUI_COIN_TYPE}>`,
  );
  assert.match(normalizeCoinType('0xabc::Win98ai::WIN98AI'), /::Win98ai::WIN98AI$/);
  assert.throws(() => normalizeCoinType('SUI'), /invalid coin type/);
  assert.throws(() => normalizeCoinType('0x2::sui'), /invalid coin type/);
  assert.equal(normalizeAddress('0x2'), `0x${'0'.repeat(63)}2`);
  assert.throws(() => normalizeAddress('0xzz'), /invalid Sui address/);
});

test('getBalance: synthesized from listBalances, short/padded SUI unified, pages aggregated', async () => {
  const { client, calls } = fakeClient({
    pages: [
      [
        { coinType: '0x2::sui::SUI', balance: '1000' },
        { coinType: USDC_SHORT, balance: '55' },
      ],
      // Duplicate SUI entry in padded form on page 2 must sum, not replace.
      [{ coinType: SUI_COIN_TYPE, balance: 250n }],
    ],
  });
  const proxy = new BalanceProxy(client, { seedAddresses: [SEEDED] });

  assert.deepEqual(await proxy.getBalance(SEEDED, '0x2::sui::SUI'), {
    coinType: SUI_COIN_TYPE,
    balance: '1250',
    totalBalance: '1250',
  });
  // Default coin type is SUI; object-arg form works too.
  assert.equal((await proxy.getBalance({ owner: SEEDED })).balance, '1250');
  assert.equal((await proxy.getBalance(SEEDED, USDC)).balance, '55');
  assert.ok(calls.listBalances.length >= 2, 'paginated upstream');
  assert.ok(calls.listBalances.every((c) => c.address === SEEDED));
});

test('seeded zero is a real zero: missing entry / empty list only for seeded', async () => {
  const { client } = fakeClient({ pages: [[]] });
  const proxy = new BalanceProxy(client, [SEEDED]); // array-of-seeds form
  assert.deepEqual(await proxy.getBalance(SEEDED, USDC_SHORT), {
    coinType: USDC,
    balance: '0',
    totalBalance: '0',
  });
  assert.deepEqual(await proxy.listBalances(SEEDED), {
    balances: [],
    hasNextPage: false,
    cursor: null,
  });
});

test('unseeded address: loud UnseededAddressError, upstream never called, never silent zero', async () => {
  const { client, calls } = fakeClient({
    pages: [[{ coinType: '0x2::sui::SUI', balance: '999' }]],
    objects: [coinObject('0x01', 5)],
  });
  const proxy = new BalanceProxy(client, { seedAddresses: [SEEDED] });

  for (const read of [
    () => proxy.getBalance(UNSEEDED),
    () => proxy.listBalances(UNSEEDED),
    () => proxy.getAllBalances({ address: UNSEEDED }),
    () => proxy.getCoins(UNSEEDED),
  ]) {
    await assert.rejects(read, (err) => {
      assert.ok(err instanceof UnseededAddressError);
      assert.equal(err.name, 'UnseededAddressError');
      assert.equal(err.code, 'UNSEEDED_ADDRESS');
      assert.equal(err.address, UNSEEDED);
      assert.deepEqual(err.seedAddresses, [SEEDED]);
      assert.match(err.message, /unseeded address/);
      assert.match(err.message, /silently empty/);
      return true;
    });
  }
  assert.equal(calls.listBalances.length, 0, 'no upstream call for unseeded');
  assert.equal(calls.getOwnedObjects.length, 0, 'no upstream call for unseeded');

  // No seeds at all: every address is unseeded (fail-closed, not open).
  const bare = createBalanceProxy(client);
  await assert.rejects(() => bare.getBalance(SEEDED), UnseededAddressError);

  // Fresh on-fork address: explicit addSeedAddress unblocks it.
  proxy.addSeedAddress(UNSEEDED);
  assert.equal(proxy.isSeeded(UNSEEDED), true);
  assert.equal((await proxy.getBalance(UNSEEDED)).balance, '999');
});

test('seed matching is normalization-insensitive (short / uppercase seeds)', async () => {
  const { client } = fakeClient({
    pages: [[{ coinType: '0x2::sui::SUI', balance: '7' }]],
  });
  const proxy = new BalanceProxy(client, {
    seedAddresses: [SEEDED.toUpperCase().replace('0X', '0x'), '0x2', SEEDED],
  });
  assert.deepEqual(proxy.seedAddresses, [SEEDED, normalizeAddress('0x2')]);
  assert.equal((await proxy.getBalance(SEEDED)).balance, '7');
  assert.throws(() => proxy.addSeedAddress('nope'), /invalid Sui address/);
});

test('listBalances: normalized aggregated entries + limit/cursor paging over the aggregate', async () => {
  const { client } = fakeClient({
    pages: [
      [
        { coinType: '0x2::sui::SUI', balance: '10' },
        { coinType: USDC_SHORT, balance: '20' },
        { coinType: OTHER.replace('0x', '0x') + '::tok::TOK', balance: '30' },
      ],
    ],
  });
  const proxy = new BalanceProxy(client, { seedAddresses: [SEEDED] });

  const all = await proxy.listBalances(SEEDED);
  assert.deepEqual(
    all.balances.map((b) => b.coinType),
    [SUI_COIN_TYPE, USDC, normalizeCoinType(`${OTHER}::tok::TOK`)],
  );
  assert.equal(all.hasNextPage, false);

  const page1 = await proxy.listBalances({ address: SEEDED, limit: 2 });
  assert.equal(page1.balances.length, 2);
  assert.equal(page1.hasNextPage, true);
  const page2 = await proxy.listBalances(SEEDED, { limit: 2, cursor: page1.cursor });
  assert.equal(page2.balances.length, 1);
  assert.equal(page2.hasNextPage, false);
  assert.equal(page2.cursor, null);
  await assert.rejects(
    () => proxy.listBalances(SEEDED, { limit: 2, cursor: 'bogus' }),
    /invalid listBalances cursor/,
  );
});

test('getAllBalances-only and top-level (no .core) clients both work', async () => {
  const coreOnly = {
    core: {
      async getAllBalances({ address }) {
        assert.equal(address, SEEDED);
        return {
          balances: [{ coinType: '0x2::sui::SUI', balance: '42' }],
          hasNextPage: false,
          cursor: null,
        };
      },
    },
  };
  assert.equal(
    (await new BalanceProxy(coreOnly, [SEEDED]).getBalance(SEEDED)).balance,
    '42',
  );

  const topLevel = {
    async listBalances() {
      return [{ coin_type: '0x2::sui::SUI', totalBalance: '43' }]; // array + snake_case
    },
  };
  assert.equal(
    (await new BalanceProxy(topLevel, [SEEDED]).getBalance(SEEDED)).balance,
    '43',
  );
});

test('getOwnedObjects fallback: Coin<T> enumeration, BCS balances, non-coins ignored', async () => {
  const objects = [
    coinObject('0x01', 300),
    coinObject('0x02', 200),
    coinObject('0x03', 9, `0x2::coin::Coin<${USDC_SHORT}>`),
    { id: '0x04', type: `${OTHER}::nft::Thing`, content: Promise.resolve(new Uint8Array(40)) },
    // Explicit balance field (core CoinResponse shape) beats BCS.
    { id: '0x05', type: SUI_COIN_OBJECT, balance: '50' },
  ];
  const client = {
    core: {
      async getOwnedObjects() {
        return { objects, hasNextPage: false, cursor: null };
      },
    },
  };
  const proxy = new BalanceProxy(client, { seedAddresses: [SEEDED] });
  assert.equal((await proxy.getBalance(SEEDED)).balance, '550');
  assert.equal((await proxy.getBalance(SEEDED, USDC_SHORT)).balance, '9');

  const coins = await proxy.getCoins(SEEDED, '0x2::sui::SUI');
  assert.deepEqual(coins.objects.map((o) => o.id), ['0x01', '0x02', '0x05']);
  assert.equal(coins.hasNextPage, false);
});

test('no usable upstream surface: loud unavailable error, not zero', async () => {
  const proxy = new BalanceProxy({ core: {} }, { seedAddresses: [SEEDED] });
  await assert.rejects(() => proxy.getBalance(SEEDED), (err) => {
    assert.ok(err instanceof BalanceProxyUnavailableError);
    assert.match(err.message, /neither/);
    return true;
  });
  await assert.rejects(() => proxy.getCoins(SEEDED), BalanceProxyUnavailableError);
  assert.throws(() => new BalanceProxy(null), BalanceProxyUnavailableError);
});

test('upstream pagination pathology fails loudly instead of truncating', async () => {
  const looping = {
    core: {
      async listBalances() {
        return {
          balances: [{ coinType: '0x2::sui::SUI', balance: '1' }],
          hasNextPage: true,
          cursor: 'same-forever',
        };
      },
    },
  };
  await assert.rejects(
    () => new BalanceProxy(looping, [SEEDED]).getBalance(SEEDED),
    /repeated cursor/,
  );

  let n = 0;
  const endless = {
    core: {
      async listBalances() {
        n += 1;
        return {
          balances: [{ coinType: '0x2::sui::SUI', balance: '1' }],
          hasNextPage: true,
          cursor: `page-${n}`,
        };
      },
    },
  };
  await assert.rejects(
    () => new BalanceProxy(endless, { seedAddresses: [SEEDED], maxPages: 3 }).getBalance(SEEDED),
    /maxPages=3/,
  );
});

test('malformed upstream balances are refused, never guessed', async () => {
  for (const balance of ['1.5', '-3', 'abc', 1.5]) {
    const client = {
      core: {
        async listBalances() {
          return {
            balances: [{ coinType: '0x2::sui::SUI', balance }],
            hasNextPage: false,
            cursor: null,
          };
        },
      },
    };
    await assert.rejects(
      () => new BalanceProxy(client, [SEEDED]).getBalance(SEEDED),
      BalanceProxyUnavailableError,
    );
  }
});

test('getCoinInfo: SUI exact, unknown synthesized without fabricated decimals, override wins', async () => {
  const { client } = fakeClient();
  const proxy = new BalanceProxy(client, {
    seedAddresses: [SEEDED],
    coinMetadata: { [USDC_SHORT]: { decimals: 6, name: 'USD Coin', symbol: 'USDC' } },
  });

  const sui = await proxy.getCoinInfo('0x2::sui::SUI');
  assert.equal(sui.coinType, SUI_COIN_TYPE);
  assert.equal(sui.synthesized, true);
  assert.equal(sui.source, 'known');
  assert.deepEqual(sui.metadata, {
    decimals: 9,
    name: 'Sui',
    symbol: 'SUI',
    description: 'The native token of the Sui blockchain.',
  });
  assert.equal(sui.treasury, null);

  // Caller-supplied metadata, keyed by short form, found via padded form.
  const usdc = await proxy.getCoinInfo({ coinType: USDC });
  assert.equal(usdc.source, 'caller-supplied');
  assert.equal(usdc.metadata.decimals, 6);
  assert.deepEqual(await proxy.getCoinMetadata(USDC_SHORT), usdc.metadata);

  // Unknown coin: derived name/symbol, decimals absent (never invented),
  // and no seed check (coin info is not address state).
  const unknown = await proxy.getCoinInfo(`${OTHER}::win98ai::WIN98AI`);
  assert.equal(unknown.source, 'synthesized-from-type');
  assert.deepEqual(unknown.metadata, { name: 'WIN98AI', symbol: 'WIN98AI' });
  assert.equal('decimals' in unknown.metadata, false);

  await assert.rejects(() => proxy.getCoinInfo('not-a-coin'), /invalid coin type/);
});

test('invalid owner / coin type throw before any upstream call', async () => {
  const { client, calls } = fakeClient();
  const proxy = new BalanceProxy(client, { seedAddresses: [SEEDED] });
  await assert.rejects(() => proxy.getBalance('0xzz'), /invalid Sui address/);
  await assert.rejects(() => proxy.getBalance(SEEDED, 'SUI'), /invalid coin type/);
  await assert.rejects(() => proxy.listBalances({}), /owner address is required/);
  assert.equal(calls.listBalances.length, 0);
});
