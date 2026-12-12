// Wave 11D: @mysten/sui 3.x core API regression tests. By SuiZero.
// 3.x renamed core.getOwnedObjects({address}) to
// core.listOwnedObjects({owner, include:{content}}) and
// core.getDynamicFields to core.listDynamicFields. A client exposing
// ONLY the 3.x names (stock SuiGrpcClient 3.1.2) must work; legacy
// 1.x names remain supported for custom clients.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { selectGasCoins, SUI_COIN_TYPE } from '../dist/sdk/index.js';
import { BalanceProxy } from '../dist/proxy/index.js';

const OWNER =
  '0xc69be1643c03894535d653664282da5ef18ecce0c996c634d2cf012f0c66eb6f';
const COIN_ID =
  '0x00000000000000000000000000000000000000000000000000000000000000aa';
const SUI_COIN_OBJECT =
  '0x0000000000000000000000000000000000000000000000000000000000000002::coin::Coin<' +
  SUI_COIN_TYPE +
  '>';

function coin3x(balance) {
  const content = Buffer.alloc(40); // UID(32) || balance u64 LE
  Buffer.from(COIN_ID.slice(2), 'hex').copy(content, 0);
  content.writeBigUInt64LE(BigInt(balance), 32);
  return {
    objectId: COIN_ID,
    version: '7',
    digest: 'BbvPhyEDGsJaKDdbiHStukGoMWvNnB5kfRumDTCKvQ6K',
    type: SUI_COIN_OBJECT,
    owner: { AddressOwner: OWNER },
    content: new Uint8Array(content),
  };
}

test('mysten3: selectGasCoins uses listOwnedObjects({owner, include.content})', async () => {
  const calls = [];
  const client = {
    core: {
      async listOwnedObjects(opts) {
        calls.push(opts);
        return { objects: [coin3x(5_000_000_000)], hasNextPage: false, cursor: null };
      },
    },
  };
  const coins = await selectGasCoins(client, OWNER);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].owner, OWNER);
  assert.equal(calls[0].address, undefined);
  assert.deepEqual(calls[0].include, { content: true });
  assert.equal(coins.length, 1);
  assert.equal(String(coins[0].balance), '5000000000');
});

test('mysten3: BalanceProxy getCoins enumerates via listOwnedObjects only', async () => {
  const calls = [];
  const client = {
    core: {
      async listOwnedObjects(opts) {
        calls.push(opts);
        return { objects: [coin3x(7_000_000)], hasNextPage: false, cursor: null };
      },
    },
  };
  const proxy = new BalanceProxy(client, { seedAddresses: [OWNER] });
  const { objects: coins } = await proxy.getCoins({ address: OWNER });
  assert.equal(calls.length, 1);
  assert.equal(calls[0].owner, OWNER);
  assert.deepEqual(calls[0].include, { content: true });
  assert.equal(coins.length, 1);
  assert.equal(coins[0].objectId, COIN_ID);
});

test('mysten3: BalanceProxy balance fallback works with listOwnedObjects only', async () => {
  const client = {
    core: {
      async listOwnedObjects() {
        return { objects: [coin3x(9_000_000)], hasNextPage: false, cursor: null };
      },
    },
  };
  const proxy = new BalanceProxy(client, { seedAddresses: [OWNER] });
  const { balances } = await proxy.getAllBalances({ address: OWNER });
  assert.equal(balances.length, 1);
  assert.equal(String(balances[0].balance), '9000000');
});
