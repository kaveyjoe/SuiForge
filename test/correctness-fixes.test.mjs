// Post-0.1.1 verified correctness issues 1-4 regressions.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { Transaction } from '@mysten/sui/transactions';
import {
  createFork, fetchBalance, selectCoinObjects, verifyObjectAtCheckpoint,
} from '../dist/sdk/index.js';
import { computeStamp } from '../dist/stamp/index.js';

const ADDR = '0x' + 'a'.repeat(64);
const SUI = '0x2::sui::SUI';
const balanceFork = (pages) => {
  let i = 0;
  return { client: { core: { getAllBalances: async () => pages[Math.min(i++, pages.length - 1)] } } };
};

test('fetchBalance: hasNextPage with missing/invalid cursor throws, never partial', async () => {
  const page = { balances: [{ coinType: SUI, balance: '5' }], hasNextPage: true };
  await assert.rejects(fetchBalance(balanceFork([{ ...page, cursor: null }]), ADDR), /no cursor.*partial/);
  await assert.rejects(fetchBalance(balanceFork([{ ...page, cursor: '' }]), ADDR), /invalid cursor.*partial/);
  await assert.rejects(fetchBalance(balanceFork([{ ...page, cursor: 42 }]), ADDR), /invalid cursor.*partial/);
  await assert.rejects(
    fetchBalance(balanceFork([{ balances: [], hasNextPage: 'yes', cursor: 'c1' }]), ADDR),
    /not a boolean/,
  );
});

test('fetchBalance: repeated cursor and page-limit exhaustion throw', async () => {
  const loop = { balances: [], hasNextPage: true, cursor: 'same' };
  await assert.rejects(fetchBalance(balanceFork([loop, loop]), ADDR), /cursor loop/);
  let n = 0;
  const endless = { client: { core: { getAllBalances: async () => ({
    balances: [], hasNextPage: true, cursor: `c${n++}`,
  }) } } };
  await assert.rejects(fetchBalance(endless, ADDR), /truncated at 20 pages/);
  // Complete pagination still reads exactly.
  const ok = balanceFork([
    { balances: [{ coinType: SUI, balance: '5' }], hasNextPage: true, cursor: 'c1' },
    { balances: [{ coinType: '0x2::other::OTHER', balance: '9' }], hasNextPage: false, cursor: null },
  ]);
  assert.equal(await fetchBalance(ok, ADDR), 5n);
});

test('selectCoinObjects: hasNextPage with missing cursor throws, never partial', async () => {
  const client = { core: { getOwnedObjects: async () => ({
    objects: [], hasNextPage: true, cursor: null,
  }) } };
  await assert.rejects(selectCoinObjects(client, ADDR, SUI), /no cursor.*partial/);
});

test('verifyObjectAtCheckpoint: rejects non-pin checkpoint unless explicit', async () => {
  const fork = {
    status: async () => ({ forkedAtCheckpoint: 100 }),
    client: { core: { getObjects: async () => ({ objects: [{
      id: '0x6', version: '7', digest: 'D', type: '0x2::clock::Clock',
      owner: { Shared: { initial_shared_version: '1' } },
    }] }) } },
  };
  const fetchFn = async () => ({ json: async () => ({
    data: { object: { version: '7', digest: 'D' } },
  }) });
  await assert.rejects(
    verifyObjectAtCheckpoint(fork, '0x6', 99, { fetchFn }),
    /does not equal the fork's actual starting checkpoint 100/,
  );
  const pinned = await verifyObjectAtCheckpoint(fork, '0x6', 100, { fetchFn });
  assert.equal(pinned.matches, true);
  assert.equal(pinned.forkedAtCheckpoint, 100);
  const arbitrary = await verifyObjectAtCheckpoint(fork, '0x6', 99, {
    fetchFn, allowArbitraryCheckpoint: true,
  });
  assert.equal(arbitrary.checkpoint, 99);
  // Unknown pin fails closed too.
  const noStatus = { ...fork, status: async () => { throw new Error('down'); } };
  await assert.rejects(
    verifyObjectAtCheckpoint(noStatus, '0x6', 100, { fetchFn }),
    /cannot establish the fork's actual starting checkpoint/,
  );
});

test('phase bound at submission: flip during pending RPC cannot downgrade', async () => {
  const fork = await createFork({ rpcUrl: 'http://127.0.0.1:19141' });
  const sender = '0x' + 'b'.repeat(64);
  const tx = new Transaction();
  tx.setSender(sender);
  tx.setGasPayment([{ objectId: '0x' + 'c'.repeat(64), version: '1', digest: '11111111111111111111111111111111' }]);
  tx.setGasBudget(1_000_000);
  tx.setGasPrice(100);
  const bytes = await tx.build();
  let release;
  fork.client = { core: { executeTransaction: () => new Promise((res) => {
    release = () => res({ transaction: { digest: 'DIGEST1', effects: { status: { success: true } } } });
  }) } };
  fork.phase('exploit');
  const pending = fork.as(sender).execute(bytes);
  // Flip back to setup while the RPC is still pending.
  fork.phase('setup');
  release();
  await pending;
  const journal = fork.journal.find((e) => e.kind === 'execute');
  const taint = fork.taint.find((e) => e.kind === 'execute');
  assert.equal(journal.phase, 'exploit');
  assert.equal(taint.phase, 'exploit');
  const stamp = computeStamp(fork.taint, {
    journal: fork.journal, checkpointAgeMs: 0, forkedAtCheckpoint: 100,
  });
  assert.equal(stamp.color, 'RED');
  // Warp likewise: bound at call, not at completion.
  let releaseWarp;
  fork.engine = { warp: () => new Promise((res) => {
    releaseWarp = () => res({ digest: 'W1', status: { timestampMs: 1, checkpoint: 101 } });
  }) };
  fork.phase('exploit');
  const warping = fork.warp(3600);
  fork.phase('setup');
  releaseWarp();
  await warping;
  assert.equal(fork.taint.find((e) => e.kind === 'warp').phase, 'exploit');
});
