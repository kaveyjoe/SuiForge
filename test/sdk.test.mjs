// SDK unit tests: fully offline (mock client / mock engine).
// E2E (real sui-fork boot) is guarded by FORKSUI_E2E=1 and expects
// FORKSUI_ENGINE to point at a sui-fork binary.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Transaction } from '@mysten/sui/transactions';
import {
  Actor,
  Fork,
  MainnetRefusalError,
  SUI_COIN_TYPE,
  TransactionAbortError,
  createFork,
  expectAbort,
  expectBalance,
  expectEvent,
  normalizeAddress,
  normalizeCoinType,
  selectGasCoins,
} from '../dist/sdk/index.js';

const ACTOR = '0xc69be1643c03894535d653664282da5ef18ecce0c996c634d2cf012f0c66eb6f';
const RECIP = '0x1111111111111111111111111111111111111111111111111111111111111111';
const SUI_COIN_OBJECT =
  '0x0000000000000000000000000000000000000000000000000000000000000002::coin::Coin<' +
  SUI_COIN_TYPE +
  '>';

function coinObject(id, balance, type = SUI_COIN_OBJECT) {
  const content = Buffer.alloc(40); // UID(32) || balance u64 LE
  content.writeBigUInt64LE(BigInt(balance), 32);
  return {
    id,
    version: '7',
    digest: 'BbvPhyEDGsJaKDdbiHStukGoMWvNnB5kfRumDTCKvQ6K',
    type,
    owner: { AddressOwner: ACTOR },
    content: Promise.resolve(new Uint8Array(content)),
  };
}

/** Mock gRPC client: records execute requests, serves canned objects/balances. */
function mockClient({ coinsByAddress = {}, balances = [], abort = null } = {}) {
  const calls = { execute: [], owned: [], balances: [] };
  const client = {
    core: {
      async getOwnedObjects({ address, cursor }) {
        calls.owned.push({ address, cursor });
        const objects = coinsByAddress[address] ?? coinsByAddress['*'] ?? [];
        // Two pages when a cursor is requested back, to exercise pagination.
        if (objects.length > 2 && !cursor) {
          return { objects: objects.slice(0, 2), hasNextPage: true, cursor: 'page2' };
        }
        if (cursor === 'page2') {
          return { objects: objects.slice(2), hasNextPage: false, cursor: null };
        }
        return { objects, hasNextPage: false, cursor: null };
      },
      async getAllBalances({ address }) {
        calls.balances.push(address);
        return { balances, hasNextPage: false, cursor: null };
      },
    },
    transactionExecutionService: {
      async executeTransaction(request) {
        calls.execute.push(request);
        const transaction = abort
          ? {
              digest: 'AbortDigest1111111111111111111111111111111',
              effects: {
                status: {
                  success: false,
                  error: {
                    description: abort.description,
                    errorDetails: {
                      oneofKind: 'abort',
                      abort: { abortCode: BigInt(abort.code) },
                    },
                  },
                },
              },
              balanceChanges: [],
            }
          : {
              digest: 'OkDigest11111111111111111111111111111111111',
              effects: { status: { success: true } },
              balanceChanges: [],
              events: {
                events: [
                  { eventType: '0xabc::vault::Deposit', packageId: '0xabc' },
                ],
              },
              checkpoint: 354795673n,
            };
        return { response: { transaction } };
      },
    },
  };
  return { client, calls };
}

function mockFork(clientOpts, forkOpts = {}) {
  const { client, calls } = mockClient(clientOpts);
  const fork = new Fork({
    rpcUrl: 'http://127.0.0.1:19000',
    client,
    ...forkOpts,
  });
  return { fork, calls };
}

test('safety: createFork refuses mainnet / non-loopback RPC before anything', async () => {
  for (const rpcUrl of [
    'https://fullnode.mainnet.sui.io:443',
    'http://0.0.0.0:9000',
    'http://192.168.1.10:9000',
    'https://sui-mainnet.example.com',
    'not-a-url',
  ]) {
    await assert.rejects(
      createFork({ rpcUrl }),
      (err) => err instanceof MainnetRefusalError && err.name === 'MainnetRefusalError',
      `expected MainnetRefusalError for ${rpcUrl}`,
    );
  }
  // Fork constructor itself is also guarded (no client on non-loopback).
  assert.throws(
    () => new Fork({ rpcUrl: 'https://fullnode.mainnet.sui.io:443', client: {} }),
    MainnetRefusalError,
  );
});

test('attach mode offline: taint/journal shapes, phase, dedupe, close no-op', async () => {
  const fork = await createFork({ rpcUrl: 'http://127.0.0.1:19000' });
  assert.equal(fork.engine, null);
  assert.equal(fork.currentPhase, 'setup');

  const actor = fork.as(ACTOR);
  assert.ok(actor instanceof Actor);
  assert.equal(actor.impersonated, true);
  fork.as(ACTOR); // same address+phase: no duplicate taint row
  fork.phase('exploit');
  fork.as(RECIP);
  assert.throws(() => fork.phase('mainnet'), /phase must be/);

  assert.equal(fork.taint.length, 2);
  for (const entry of fork.taint) {
    assert.deepEqual(Object.keys(entry).sort(), ['at', 'detail', 'kind', 'phase']);
    assert.equal(entry.kind, 'impersonate');
    assert.ok(!Number.isNaN(Date.parse(entry.at)), 'taint at is ISO time');
  }
  assert.equal(fork.taint[0].phase, 'setup');
  assert.equal(fork.taint[1].phase, 'exploit');
  assert.match(fork.taint[0].detail, new RegExp(ACTOR));

  assert.ok(fork.journal.length >= 2);
  for (const entry of fork.journal) {
    assert.equal(typeof entry.kind, 'string');
    assert.equal(typeof entry.detail, 'string');
    assert.ok(!Number.isNaN(Date.parse(entry.at)));
  }
  assert.equal(fork.journal[0].kind, 'attach');

  // Attach mode owns nothing: snapshot/revert refuse, close is a no-op.
  await assert.rejects(fork.snapshot(), /owned engine/);
  await assert.rejects(fork.revert('snap-1'), /owned engine/);
  await assert.rejects(fork.ephemeral(), /needs a whale/);
  await fork.close();
  await fork.close(); // idempotent
});

test('normalizeAddress / normalizeCoinType: padded, case-safe comparison', () => {
  assert.equal(normalizeAddress('0x2'), `0x${'0'.repeat(63)}2`);
  assert.equal(normalizeAddress(ACTOR.toUpperCase().replace('0X', '0x')), ACTOR);
  assert.throws(() => normalizeAddress('0xzz'), /invalid Sui address/);
  assert.throws(() => normalizeAddress(''), /invalid Sui address/);
  assert.equal(normalizeCoinType('0x2::sui::SUI'), SUI_COIN_TYPE);
  assert.equal(
    normalizeCoinType('0x2::coin::Coin<0x2::sui::SUI>'),
    SUI_COIN_OBJECT,
  );
  // Module/type case is preserved (case-sensitive in Move).
  assert.match(normalizeCoinType('0xabc::Win98ai::WIN98AI'), /::Win98ai::WIN98AI$/);
});

test('selectGasCoins: BCS balance (last 8 LE), SUI-only, sorted, paginated', async () => {
  const { client, calls } = mockClient({
    coinsByAddress: {
      [ACTOR]: [
        coinObject('0xaaa', 5_000_000n),
        coinObject('0xbbb', 30_000_000n),
        coinObject('0xccc', 999_000_000n, '0x2::coin::Coin<0xabc::win::WIN>'),
        coinObject('0xddd', 12_000_000n),
      ],
    },
  });
  const coins = await selectGasCoins(client, ACTOR);
  assert.deepEqual(
    coins.map((c) => [c.objectId, c.balance]),
    [
      ['0xbbb', 30_000_000n],
      ['0xddd', 12_000_000n],
      ['0xaaa', 5_000_000n],
    ],
  );
  assert.equal(coins[0].version, '7');
  assert.equal(calls.owned.length, 2, 'followed pagination cursor');
});

test('Actor.execute: empty signatures, auto gas price/budget/payment, taint+journal', async () => {
  const { fork, calls } = mockFork({
    coinsByAddress: {
      [ACTOR]: [
        coinObject('0xaaa', 30_000_000n),
        coinObject('0xbbb', 30_000_000n),
        coinObject('0xccc', 1_000_000n),
      ],
    },
  });
  fork.phase('exploit');
  const actor = fork.as(ACTOR);
  const tx = new Transaction();
  const [coin] = tx.splitCoins(tx.gas, [5_000_000]);
  tx.transferObjects([coin], RECIP);

  const result = await actor.execute(tx);
  assert.equal(result.digest, 'OkDigest11111111111111111111111111111111111');
  assert.equal(calls.execute.length, 1);
  const request = calls.execute[0];
  assert.deepEqual(request.signatures, [], 'empty signatures = impersonation');
  assert.ok(request.transaction.bcs.value instanceof Uint8Array);
  assert.ok(request.transaction.bcs.value.length > 0);
  assert.ok(request.readMask.paths.includes('events'));
  assert.ok(request.readMask.paths.includes('balance_changes'));

  const data = tx.getData();
  assert.equal(data.sender, ACTOR);
  assert.equal(Number(data.gasData.price), 100);
  // Default budget 50M, covered by the two 30M coins; third coin unused.
  assert.equal(Number(data.gasData.budget), 50_000_000);
  assert.equal(data.gasData.payment.length, 2);

  const executeTaint = fork.taint.filter((t) => t.kind === 'execute');
  assert.equal(executeTaint.length, 1);
  assert.equal(executeTaint[0].phase, 'exploit');
  const executeJournal = fork.journal.filter((j) => j.kind === 'execute');
  assert.equal(executeJournal.length, 1);
  assert.equal(executeJournal[0].digest, result.digest);
});

test('Actor.execute: budget capped at gas-coin total; no coins = clear error', async () => {
  const { fork } = mockFork({
    coinsByAddress: { [ACTOR]: [coinObject('0xaaa', 8_892_000n)] },
  });
  const actor = fork.as(ACTOR);
  const tx = new Transaction();
  const [coin] = tx.splitCoins(tx.gas, [1_000_000]);
  tx.transferObjects([coin], RECIP);
  await actor.execute(tx);
  assert.equal(Number(tx.getData().gasData.budget), 8_892_000);

  const { fork: emptyFork } = mockFork({ coinsByAddress: {} });
  await assert.rejects(
    emptyFork.as(ACTOR).transferSui(RECIP, 1_000_000),
    /no SUI coin objects.*seed-bounded/s,
  );
});

test('Actor.execute: address balance tops up gas — one coin, full budget', async () => {
  // Rich address balance, tiny coin objects (the seeded-actor shape):
  // merging all coins into gas payment would destroy coin-object
  // liquidity, so selection must be minimal and budget uncapped by coins.
  const { fork } = mockFork({
    coinsByAddress: {
      [ACTOR]: [
        coinObject('0xaaa', 988_000n),
        coinObject('0xbbb', 988_000n),
        coinObject('0xccc', 988_000n),
      ],
    },
    balances: [{ coinType: '0x2::sui::SUI', balance: '109912774960' }],
  });
  const tx = new Transaction();
  const [coin] = tx.splitCoins(tx.gas, [500_000]);
  tx.transferObjects([coin], RECIP);
  await fork.as(ACTOR).execute(tx);
  const data = tx.getData();
  assert.equal(Number(data.gasData.budget), 50_000_000);
  assert.equal(data.gasData.payment.length, 1, 'single gas coin; address balance tops up');
});

test('deal + ephemeral: whale-funded, deal tainted, ephemeral execute clean', async () => {
  const whale = ACTOR;
  const { fork, calls } = mockFork(
    {
      coinsByAddress: {
        [whale]: [coinObject('0x1111', 100_000_000n)],
        '*': [coinObject('0x2222', 10_000_000n)],
      },
    },
    { whale },
  );
  fork.phase('setup');
  const attacker = await fork.ephemeral(5_000_000n);
  assert.match(attacker.address, /^0x[0-9a-f]{64}$/);
  assert.equal(attacker.impersonated, false);
  assert.deepEqual(
    fork.taint.map((t) => t.kind),
    ['deal'],
    'only the deal is tainted; no impersonate/execute rows for setup funding',
  );
  assert.equal(fork.taint[0].phase, 'setup');
  assert.match(fork.taint[0].detail, /deal 5000000 MIST/);

  fork.phase('exploit');
  const result = await attacker.transferSui(RECIP, 1_000_000n);
  assert.ok(result.digest);
  assert.equal(calls.execute.length, 2);
  assert.deepEqual(calls.execute[1].signatures, []);
  assert.equal(
    fork.taint.filter((t) => t.kind === 'execute').length,
    0,
    'ephemeral (own funds) execute is not tainted',
  );
  assert.ok(fork.journal.some((j) => j.kind === 'ephemeral'));
  assert.ok(fork.journal.some((j) => j.kind === 'deal' && j.digest));
});

test('deal: insufficient coin objects and missing source fail clearly', async () => {
  const { fork } = mockFork(
    { coinsByAddress: { [ACTOR]: [coinObject('0xaaa', 1_000_000n)] } },
    { whale: ACTOR },
  );
  await assert.rejects(
    fork.deal(RECIP, 5_000_000n),
    /holds 1000000 MIST in SUI coin objects.*[Aa]ddress-balance/s,
  );
  await assert.rejects(fork.deal(ACTOR, 1n), /source and recipient/);
  const { fork: noWhale } = mockFork({});
  await assert.rejects(noWhale.deal(RECIP, 1n), /needs a source/);
});

test('expectAbort: thrown abort, code match/mismatch, success rejection', async () => {
  const { fork } = mockFork(
    { coinsByAddress: { [ACTOR]: [coinObject('0xaaa', 50_000_000n)] },
      abort: { code: 42, description: 'MoveAbort in vault::withdraw, abort code 42' } },
  );
  const actor = fork.as(ACTOR);
  const err = await expectAbort(actor.transferSui(RECIP, 1_000_000n), 42);
  assert.ok(err instanceof TransactionAbortError);
  assert.equal(err.abortCode, 42n);
  assert.ok(err.result.digest, 'result attached to abort error');
  await expectAbort(actor.transferSui(RECIP, 1_000_000n), 'vault::withdraw');
  await assert.rejects(
    expectAbort(actor.transferSui(RECIP, 1_000_000n), 7),
    /expected abort 7, got error:.*abort code 42/,
  );

  const { fork: okFork } = mockFork({
    coinsByAddress: { [ACTOR]: [coinObject('0xaaa', 50_000_000n)] },
  });
  await assert.rejects(
    expectAbort(okFork.as(ACTOR).transferSui(RECIP, 1_000_000n)),
    /expected abort but transaction succeeded/,
  );
  // Resolved-with-failure-status shape is also accepted.
  const resolved = await expectAbort(
    Promise.resolve({
      digest: 'x',
      effects: {
        status: {
          success: false,
          error: { description: 'abort code 9', errorDetails: { abort: { abortCode: 9n } } },
        },
      },
    }),
    9,
  );
  assert.equal(resolved.digest, 'x');
});

test('expectEvent: match, mismatch listing, no-events honesty', () => {
  const result = {
    events: { events: [{ eventType: '0xabc::vault::Deposit' }] },
  };
  assert.equal(expectEvent(result, '::vault::Deposit').eventType, '0xabc::vault::Deposit');
  assert.throws(() => expectEvent(result, '::vault::Withdraw'), /saw: 0xabc::vault::Deposit/);
  assert.throws(
    () => expectEvent({ effects: { eventsDigest: 'EvDigest123' } }, 'Deposit'),
    /no events present in result.*eventsDigest EvDigest123/s,
  );
});

test('expectBalance: getAllBalances path, short/padded type, missing = 0', async () => {
  const { fork, calls } = mockFork({
    balances: [
      { coinType: '0x2::sui::SUI', balance: '123456' },
      { coinType: '0xabc::win::WIN', balance: '7' },
    ],
  });
  await expectBalance(fork, ACTOR, SUI_COIN_TYPE, 123456n);
  await expectBalance(fork, ACTOR, '0x2::sui::SUI', 123456n);
  assert.equal(await fork.balance(ACTOR, '0xabc::win::WIN'), 7n);
  await expectBalance(fork, ACTOR, '0xdef::nope::NOPE', 0n);
  await assert.rejects(
    expectBalance(fork, ACTOR, SUI_COIN_TYPE, 1n),
    /expected 1, got 123456/,
  );
  assert.ok(calls.balances.length >= 4, 'went through getAllBalances');
});

test('snapshot/revert: stop-copy-restart with mock engine, traversal refused', async () => {
  const root = await mkdtemp(join(tmpdir(), 'forksui-sdk-test-'));
  const dataDir = join(root, 'data');
  const { mkdir } = await import('node:fs/promises');
  await mkdir(dataDir, { recursive: true });
  await writeFile(join(dataDir, 'state.txt'), 'before');

  let stops = 0;
  let starts = 0;
  const engine = {
    config: { dataDir },
    rpcUrl: 'http://127.0.0.1:19000',
    async stop() { stops++; },
    async start() {
      starts++;
      return { epoch: 1, checkpoint: 10, timestampMs: 1, forkedAtCheckpoint: 10, rpcUrl: this.rpcUrl };
    },
    async warp(seconds) {
      return {
        digest: 'WarpDigest1111111111111111111111111111111',
        status: { epoch: 1, checkpoint: 11, timestampMs: seconds * 1000, forkedAtCheckpoint: 10, rpcUrl: this.rpcUrl },
      };
    },
    async advanceCheckpoint() {
      return { epoch: 1, checkpoint: 12, timestampMs: 2, forkedAtCheckpoint: 10, rpcUrl: this.rpcUrl };
    },
    async status() {
      return { epoch: 1, checkpoint: 12, timestampMs: 2, forkedAtCheckpoint: 10, rpcUrl: this.rpcUrl };
    },
  };
  const { client } = mockClient({});
  const fork = new Fork({ rpcUrl: engine.rpcUrl, client, engine });

  const id = await fork.snapshot();
  assert.match(id, /^snap-\d+-[0-9a-f]{8}$/);
  await writeFile(join(dataDir, 'state.txt'), 'after');
  await fork.revert(id);
  assert.equal(await readFile(join(dataDir, 'state.txt'), 'utf8'), 'before');
  assert.equal(stops, 2);
  assert.equal(starts, 2);
  assert.deepEqual(
    fork.taint.map((t) => t.kind),
    ['snapshot', 'revert'],
  );

  await assert.rejects(fork.revert('../etc'), /invalid snapshot id/);
  await assert.rejects(fork.revert('snap-does-not-exist'), /not found/);

  await fork.warp(3600);
  await fork.advanceCheckpoint();
  assert.deepEqual(
    fork.taint.map((t) => t.kind),
    ['snapshot', 'revert', 'warp', 'advance'],
  );
  assert.ok(fork.journal.some((j) => j.kind === 'warp' && j.digest));
  await assert.rejects(fork.warp(0), /positive number/);
  await assert.rejects(fork.warp(-5), /positive number/);
});

test('attach warp without binary fails with the unblocker named', async () => {
  const fork = await createFork({
    rpcUrl: 'http://127.0.0.1:19000',
    binaryPath: '/nonexistent/sui-fork',
  });
  await assert.rejects(fork.warp(60), /need the sui-fork binary.*FORKSUI_ENGINE/s);
  await assert.rejects(fork.status(), /need the sui-fork binary/);
});

// ---------------------------------------------------------------------------
// E2E: real engine boot. Guarded; set FORKSUI_E2E=1 and FORKSUI_ENGINE.
// ---------------------------------------------------------------------------
const e2e = process.env.FORKSUI_E2E === '1';
test(
  'e2e: boot fork @354795672, impersonate transfer, warp, snapshot/revert',
  { skip: e2e ? false : 'set FORKSUI_E2E=1 (and FORKSUI_ENGINE) to run', timeout: 300_000 },
  async () => {
    const root = await mkdtemp(join(tmpdir(), 'forksui-sdk-e2e-'));
    const fork = await createFork({
      checkpoint: 354795672,
      port: Number(process.env.FORKSUI_E2E_PORT ?? 19099),
      dataDir: join(root, 'data'),
      seedAddresses: [ACTOR],
      whale: ACTOR,
      binaryPath: process.env.FORKSUI_ENGINE,
    });
    try {
      const status = await fork.status();
      assert.equal(status.forkedAtCheckpoint, 354795672);
      assert.ok(status.epoch > 0);

      fork.phase('setup');
      const ephemeral = await fork.ephemeral(1_000_000n);
      fork.phase('exploit');
      const actor = fork.as(ACTOR);
      const transfer = await actor.transferSui(ephemeral.address, 1_000_000n);
      assert.ok(transfer.digest, 'impersonated transfer digest');
      assert.equal(transfer.effects.status.success, true);
      console.log('e2e transfer digest', transfer.digest);
      console.log('e2e balanceChanges', JSON.stringify(transfer.balanceChanges));

      const snapshotId = await fork.snapshot();
      const beforeWarp = await fork.status();
      await fork.warp(3600);
      const afterWarp = await fork.status();
      assert.ok(
        afterWarp.timestampMs >= beforeWarp.timestampMs + 3_600_000,
        `warp +1h: ${beforeWarp.timestampMs} -> ${afterWarp.timestampMs}`,
      );
      assert.equal(afterWarp.epoch, beforeWarp.epoch, 'warp does not advance epoch');

      await fork.revert(snapshotId);
      const afterRevert = await fork.status();
      assert.equal(afterRevert.forkedAtCheckpoint, 354795672);
      console.log(
        'e2e status beforeWarp/afterWarp/afterRevert',
        beforeWarp.timestampMs,
        afterWarp.timestampMs,
        afterRevert.timestampMs,
      );
      // Seed scope must survive the snapshot/revert resume: the actor's
      // coins are still enumerable and spendable after revert.
      const afterRevertTransfer = await actor.transferSui(ephemeral.address, 500_000n);
      assert.ok(afterRevertTransfer.digest, 'post-revert impersonated transfer digest');
      console.log('e2e post-revert transfer digest', afterRevertTransfer.digest);
      console.log('e2e taint', JSON.stringify(fork.taint));
    } finally {
      await fork.close();
    }
  },
);
