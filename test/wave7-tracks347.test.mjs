// Wave 7 Tracks 3/4/7 unit regressions.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { Transaction } from '@mysten/sui/transactions';
import { fetchBalance, selectCoinObjects } from '../dist/sdk/index.js';
import { encodeArg, objectId } from '../dist/move/ptb-helpers.js';

const ADDR = '0x' + 'a'.repeat(64);

test('track3: coin enumeration truncation throws, never silent partial', async () => {
  const client = { core: { getOwnedObjects: async ({ cursor }) => ({
    objects: [], hasNextPage: true, cursor: `c-${Math.random()}`,
  }) } };
  await assert.rejects(selectCoinObjects(client, ADDR, '0x2::sui::SUI'), /truncated/);
});

test('track3: balance duplicate entry throws, never double-counts', async () => {
  const fork = { client: { core: { getAllBalances: async () => ({
    balances: [
      { coinType: '0x2::sui::SUI', balance: '5' },
      { coinType: '0x2::sui::SUI', balance: '5' },
    ],
    hasNextPage: false, cursor: null,
  }) } } };
  await assert.rejects(fetchBalance(fork, ADDR), /double-count/);
});

test('track4: explicit mutable without initialSharedVersion throws, not dropped', () => {
  const tx = new Transaction();
  assert.throws(
    () => encodeArg(tx, objectId('0x' + 'b'.repeat(64), { mutable: false })),
    /mutable=false without initialSharedVersion/,
  );
});
