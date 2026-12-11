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

test('getBalance: synthesized from listBalances, short/padded SUI unified, pages collected', async () => {
  const { client, calls } = fakeClient({
    pages: [
      [
        { coinType: '0x2::sui::SUI', balance: '1000' },
        { coinType: USDC_SHORT, balance: '55' },
      ],
      // Distinct coin type on page 2 (a duplicate SUI entry here would
      // be malformed upstream data and throw — see wave9 tests).
      [{ coinType: `${OTHER}::tok::TOK`, balance: 250n }],
    ],
  });
  const proxy = new BalanceProxy(client, { seedAddresses: [SEEDED] });

  assert.deepEqual(await proxy.getBalance(SEEDED, '0x2::sui::SUI'), {
    coinType: SUI_COIN_TYPE,
    balance: '1000',
    totalBalance: '1000',
  });
  // Default coin type is SUI; object-arg form works too.
  assert.equal((await proxy.getBalance({ owner: SEEDED })).balance, '1000');
  assert.equal((await proxy.getBalance(SEEDED, `${OTHER}::tok::TOK`)).balance, '250');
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

test('listBalances: normalized entries + limit/cursor paging over the collected list', async () => {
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
  // Distinct coin type per page: repeating one type would (correctly)
  // trip the duplicate-entry refusal before the cursor pathology.
  let loopN = 0;
  const looping = {
    core: {
      async listBalances() {
        loopN += 1;
        return {
          balances: [{ coinType: `0x${loopN.toString(16)}::tok::TOK`, balance: '1' }],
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
          balances: [{ coinType: `0x${n.toString(16)}::tok::TOK`, balance: '1' }],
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

// --- Engineer 24 hardening: upstream data is never silently repaired ---

function balanceClient(responder) {
  return { core: { async listBalances(args) { return responder(args); } } };
}
const onePage = (balances) => () => ({ balances, hasNextPage: false, cursor: null });

test('hardening: malformed upstream pages/entries fail loudly, never empty/zero', async () => {
  const badPages = [
    null, undefined, 42, 'oops', {}, { balances: null }, { balances: 'x' },
    { data: {} }, { error: { message: 'boom' } },
  ];
  for (const page of badPages) {
    const proxy = new BalanceProxy(balanceClient(() => page), [SEEDED]);
    await assert.rejects(() => proxy.getBalance(SEEDED), BalanceProxyUnavailableError, JSON.stringify(page));
    await assert.rejects(() => proxy.listBalances(SEEDED), BalanceProxyUnavailableError);
  }
  const badEntries = [
    [{ balance: '5' }],                                   // no coin type: was skipped
    [{ coinType: '', balance: '5' }],
    [{ coinType: 'garbage', balance: '5' }],
    [{ coinType: '0x2::sui::SUI' }],                      // no balance: was 0
    [{ coinType: '0x2::sui::SUI', balance: null }],
    [{ coinType: '0x2::sui::SUI', balance: (2n ** 64n).toString() }], // > u64
    [null],
  ];
  for (const entries of badEntries) {
    const proxy = new BalanceProxy(balanceClient(onePage(entries)), [SEEDED]);
    await assert.rejects(() => proxy.getBalance(SEEDED), BalanceProxyUnavailableError, JSON.stringify(entries));
  }
  // u64 max itself is legal; a duplicate entry (even one that would
  // sum past u64) is malformed and refused as a duplicate, not summed.
  const max = (2n ** 64n - 1n).toString();
  const ok = new BalanceProxy(balanceClient(onePage([{ coinType: '0x2::sui::SUI', balance: max }])), [SEEDED]);
  assert.equal((await ok.getBalance(SEEDED)).balance, max);
  const over = new BalanceProxy(balanceClient(onePage([
    { coinType: '0x2::sui::SUI', balance: max },
    { coinType: SUI_COIN_TYPE, balance: '1' },
  ])), [SEEDED]);
  await assert.rejects(() => over.getBalance(SEEDED), /duplicate balance entry/);
});

test('hardening: hasNextPage without cursor / non-boolean hasNextPage is truncation, refused', async () => {
  for (const page of [
    { balances: [{ coinType: '0x2::sui::SUI', balance: '1' }], hasNextPage: true, cursor: null },
    { balances: [], hasNextPage: true, cursor: '' },
    { balances: [], hasNextPage: 'true', cursor: 'x' },
    { balances: [], hasNextPage: true, cursor: { evil: true } },
  ]) {
    const proxy = new BalanceProxy(balanceClient(() => page), [SEEDED]);
    await assert.rejects(() => proxy.listBalances(SEEDED), BalanceProxyUnavailableError, JSON.stringify(page));
  }
  // Self-loop cursor refused on the page that repeats it.
  const selfLoop = balanceClient(({ cursor }) => ({
    balances: [], hasNextPage: true, cursor: cursor ?? 'a',
  }));
  await assert.rejects(() => new BalanceProxy(selfLoop, [SEEDED]).listBalances(SEEDED), /repeated cursor/);
});

test('hardening: coin-type grammar fully parsed; spacing variants unify', async () => {
  for (const bad of [
    '0x2::coin::Coin<garbage>', '0x2::coin::Coin<>', '0x2::coin::Coin<0xZZ::a::B>',
    '0x2::sui::SUI>', '0x2::sui::SUI<0x2::sui::SUI', '0x2::sui::SUI trailing',
    '0x2::sui::SUI,', 'vector<u8>', 'u64', '0x2::sui::SUI<<u8>>',
    `0x${'f'.repeat(65)}::sui::SUI`,
  ]) {
    assert.throws(() => normalizeCoinType(bad), /invalid coin type/, bad);
  }
  // Multi-arg generics + primitives + vector args parse and canonicalize.
  const lp = normalizeCoinType('0xabc::pool::LP<0x2::sui::SUI,0xdba34672e30cb80736381cd2bf43cf89544b89232a9788e2b148410f1d6b404::usdc::USDC>');
  assert.equal(lp, normalizeCoinType('0xabc::pool::LP< 0x2::sui::SUI , 0xdba34672e30cb80736381cd2bf43cf89544b89232a9788e2b148410f1d6b404::usdc::USDC >'));
  assert.match(normalizeCoinType('0xabc::x::Y<vector<u8>, bool>'), /Y<vector<u8>, bool>$/);
  // Spacing variants normalize to the same coin type, so two such
  // entries in one enumeration are a duplicate and throw (never summed
  // into one entry, never kept as two).
  const proxy = new BalanceProxy(balanceClient(onePage([
    { coinType: '0xabc::pool::LP<0x2::sui::SUI,0x2::sui::SUI>', balance: '3' },
    { coinType: '0xabc::pool::LP<0x2::sui::SUI, 0x2::sui::SUI>', balance: '4' },
  ])), [SEEDED]);
  await assert.rejects(() => proxy.listBalances(SEEDED), /duplicate balance entry/);
  // A garbage coin type queried directly throws instead of reading 0.
  await assert.rejects(() => proxy.getBalance(SEEDED, '0x2::coin::Coin<garbage>'), /invalid coin type/);
});

test('hardening: caller coinMetadata validated — no invented/rounded decimals pass through', async () => {
  const { client } = fakeClient();
  for (const decimals of [-1, 256, 6.5, '6', NaN, Infinity]) {
    assert.throws(
      () => new BalanceProxy(client, { coinMetadata: { [USDC_SHORT]: { decimals } } }),
      /decimals.*0-255/,
      String(decimals),
    );
  }
  assert.throws(
    () => new BalanceProxy(client, { coinMetadata: { [USDC_SHORT]: { symbol: 6 } } }),
    /must be a string/,
  );
  // Same coin in two address forms with conflicting decimals: ambiguous, refused.
  assert.throws(
    () => new BalanceProxy(client, {
      coinMetadata: { [USDC_SHORT]: { decimals: 6 }, [USDC]: { decimals: 9 } },
    }),
    /conflicting coinMetadata/,
  );
  // Unknown keys dropped, not forwarded as chain data; id normalized.
  const proxy = new BalanceProxy(client, {
    coinMetadata: { [USDC_SHORT]: { decimals: 6, symbol: 'USDC', totalSupply: '999', id: '0x2' } },
  });
  const info = await proxy.getCoinInfo(USDC_SHORT);
  assert.deepEqual(info.metadata, { decimals: 6, symbol: 'USDC', id: normalizeAddress('0x2') });
  // decimals: 0 is a real value, kept (not treated as absent).
  const zero = new BalanceProxy(client, { coinMetadata: { [USDC_SHORT]: { decimals: 0 } } });
  assert.equal((await zero.getCoinInfo(USDC_SHORT)).metadata.decimals, 0);
});

test('hardening: constructor arg shapes validated (bare string is not a seed list)', () => {
  const { client } = fakeClient();
  assert.throws(() => new BalanceProxy(client, SEEDED), /bare string/);
  assert.throws(() => new BalanceProxy(client, null), /options must be/);
  assert.throws(() => new BalanceProxy(client, { seedAddresses: SEEDED }), /not a bare string/);
  assert.throws(() => new BalanceProxy(client, { coinMetadata: [] }), /keyed by coin type/);
  assert.throws(() => new BalanceProxy(client, { pageSize: 0 }), /pageSize/);
});

test('hardening: listBalances paging args validated before upstream; forged cursor refused', async () => {
  const { client, calls } = fakeClient({ pages: [[{ coinType: '0x2::sui::SUI', balance: '1' }]] });
  const proxy = new BalanceProxy(client, [SEEDED]);
  await assert.rejects(() => proxy.listBalances(SEEDED, { limit: 0 }), /limit/);
  await assert.rejects(() => proxy.listBalances(SEEDED, { limit: 1.5 }), /limit/);
  await assert.rejects(() => proxy.listBalances(SEEDED, { cursor: '-1' }), /invalid listBalances cursor/);
  assert.equal(calls.listBalances.length, 0, 'no upstream call for malformed paging args');
  await assert.rejects(() => proxy.listBalances(SEEDED, { limit: 1, cursor: '99' }), /past the end/);
  // Cursor exactly at end is the legitimate empty final page.
  const end = await proxy.listBalances(SEEDED, { limit: 1, cursor: '1' });
  assert.deepEqual(end, { balances: [], hasNextPage: false, cursor: null });
});

test('hardening: owned-object fallback — foreign owner, malformed Coin, dupes, BCS length', async () => {
  const ownedClient = (objects) => ({
    core: { async getOwnedObjects() { return { objects, hasNextPage: false, cursor: null }; } },
  });
  // Foreign-owned coin must not inflate this address.
  const foreign = coinObject('0x01', 500);
  foreign.owner = { $kind: 'AddressOwner', AddressOwner: UNSEEDED };
  await assert.rejects(
    () => new BalanceProxy(ownedClient([foreign]), [SEEDED]).getBalance(SEEDED),
    /owned by/,
  );
  const shared = coinObject('0x01', 500);
  shared.owner = { $kind: 'Shared', Shared: { initialSharedVersion: '1' } };
  await assert.rejects(
    () => new BalanceProxy(ownedClient([shared]), [SEEDED]).getBalance(SEEDED),
    /owned by/,
  );
  // Malformed Coin<T> / typeless object: refused, not skipped as non-coin.
  await assert.rejects(
    () => new BalanceProxy(ownedClient([{ id: '0x01', type: '0x2::coin::Coin<garbage>', balance: '5' }]), [SEEDED]).getBalance(SEEDED),
    /malformed/,
  );
  await assert.rejects(
    () => new BalanceProxy(ownedClient([{ id: '0x01', balance: '5' }]), [SEEDED]).getBalance(SEEDED),
    /no type/,
  );
  // Identical repeat across the enumeration counts once; conflicting repeat refused.
  const dup = [coinObject('0x01', 300), coinObject('0x01', 300)];
  assert.equal((await new BalanceProxy(ownedClient(dup), [SEEDED]).getBalance(SEEDED)).balance, '300');
  const conflict = [coinObject('0x01', 300), { ...coinObject('0x01', 300), version: '8' }];
  await assert.rejects(
    () => new BalanceProxy(ownedClient(conflict), [SEEDED]).getBalance(SEEDED),
    /twice with different/,
  );
  // BCS longer than 40 bytes is not a Coin: never decode trailing bytes.
  const long = coinObject('0x01', 300);
  long.content = Promise.resolve(new Uint8Array(48));
  await assert.rejects(
    () => new BalanceProxy(ownedClient([long]), [SEEDED]).getBalance(SEEDED),
    /exactly-40-byte/,
  );
  // JSON-RPC shape: { data: { objectId, type, owner, content: { fields: { balance } } } }
  const rpcShape = [{
    data: {
      objectId: '0x01', type: SUI_COIN_OBJECT, version: '7', digest: 'x',
      owner: { AddressOwner: SEEDED },
      content: { dataType: 'moveObject', fields: { balance: '77' } },
    },
  }];
  assert.equal((await new BalanceProxy(ownedClient(rpcShape), [SEEDED]).getBalance(SEEDED)).balance, '77');
  // Malformed owned-object page refused, not empty.
  const badPage = { core: { async getOwnedObjects() { return { objects: null }; } } };
  await assert.rejects(
    () => new BalanceProxy(badPage, [SEEDED]).getBalance(SEEDED),
    BalanceProxyUnavailableError,
  );
});

test('hardening: removeSeedAddress re-arms the unseeded refusal', async () => {
  const { client } = fakeClient({ pages: [[{ coinType: '0x2::sui::SUI', balance: '7' }]] });
  const proxy = new BalanceProxy(client, [SEEDED]);
  assert.equal((await proxy.getBalance(SEEDED)).balance, '7');
  assert.equal(proxy.removeSeedAddress(SEEDED), true);
  assert.equal(proxy.removeSeedAddress(SEEDED), false);
  await assert.rejects(() => proxy.getBalance(SEEDED), UnseededAddressError);
});
