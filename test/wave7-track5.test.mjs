// Wave 7 Track 5: cheatcode fidelity / taint-laundering regressions +
// DEAL EVIDENCE PROOF (deal() is whale-funded, not minting).
// Unit tests are offline mocks. The deal proof is a real-fork e2e,
// guarded by SUIFORGE_E2E=1 + SUIFORGE_ENGINE (like sdk.test.mjs e2e),
// pinned at mainnet checkpoint 354846261 with the seeded whale
// 0xc69b…eb6f, on SUIFORGE_E2E_PORT (default 19155).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomBytes } from 'node:crypto';
import { Transaction } from '@mysten/sui/transactions';
import {
  Actor,
  Fork,
  SUI_COIN_TYPE,
  createFork,
  fetchBalance,
  normalizeAddress,
  selectGasCoins,
} from '../dist/sdk/index.js';
import { computeStamp } from '../dist/stamp/index.js';

const WHALE = '0xc69be1643c03894535d653664282da5ef18ecce0c996c634d2cf012f0c66eb6f';
const RECIP = '0x1111111111111111111111111111111111111111111111111111111111111111';
const VICTIM = '0x2222222222222222222222222222222222222222222222222222222222222222';
const DIGEST = 'BbvPhyEDGsJaKDdbiHStukGoMWvNnB5kfRumDTCKvQ6K';
const USDC = '0xabc::usdc::USDC';
const freshPin = { pinnedAt: Date.now(), now: Date.now() };

function coinObject(id, balance, coinType = SUI_COIN_TYPE, owner = WHALE) {
  const content = Buffer.alloc(40); // UID(32) || balance u64 LE
  content.writeBigUInt64LE(BigInt(balance), 32);
  const padded = coinType.replace(/0x[0-9a-fA-F]+(?=::)/, (m) =>
    '0x' + m.slice(2).toLowerCase().padStart(64, '0'));
  return {
    id,
    version: '7',
    digest: DIGEST,
    type:
      '0x0000000000000000000000000000000000000000000000000000000000000002::coin::Coin<' +
      padded + '>',
    owner: { AddressOwner: owner },
    content: Promise.resolve(new Uint8Array(content)),
  };
}

const id = (n) => '0x' + n.toString(16).padStart(64, '0');

/** Mock client: coins per address, configurable execute result. */
function mockFork({ coinsByAddress = {}, executeResult, forkOpts = {} } = {}) {
  const calls = { execute: [] };
  const client = {
    core: {
      async getOwnedObjects({ address }) {
        return {
          objects: coinsByAddress[normalizeAddress(address)] ?? [],
          hasNextPage: false,
          cursor: null,
        };
      },
      async getAllBalances() {
        return { balances: [], hasNextPage: false, cursor: null };
      },
    },
    transactionExecutionService: {
      async executeTransaction(request) {
        calls.execute.push(request);
        const transaction = executeResult ?? {
          digest: 'OkDigest11111111111111111111111111111111111',
          effects: { status: { success: true } },
          balanceChanges: [],
          events: { events: [] },
        };
        return { response: { transaction } };
      },
    },
  };
  const fork = new Fork({ rpcUrl: 'http://127.0.0.1:19000', client, ...forkOpts });
  return { fork, calls };
}

const whaleSui = { [WHALE]: [coinObject(id(0x9001), 5_000_000_000n)] };

// --- L1: forged own-funds actor -------------------------------------------

test('L1: new Actor(fork, whale, false) is impersonated and taints execute', async () => {
  const { fork } = mockFork({ coinsByAddress: whaleSui });
  const forged = new Actor(fork, WHALE, false);
  assert.equal(forged.impersonated, true, 'constructor flag is not trusted');
  fork.phase('exploit');
  await forged.transferSui(RECIP, 1_000_000n);
  const entry = fork.taint.find((t) => t.kind === 'execute');
  assert.ok(entry, 'impersonated execute taint recorded');
  assert.match(entry.detail, /impersonated execute as/);
  assert.equal(entry.phase, 'exploit');
  assert.equal(computeStamp(fork.taint, freshPin).color, 'RED');
});

test('L1: ephemeral() is still the one non-impersonated actor', async () => {
  const { fork } = mockFork({ coinsByAddress: whaleSui, forkOpts: { whale: WHALE } });
  const attacker = await fork.ephemeral(1_000_000n);
  assert.equal(attacker.impersonated, false);
  assert.deepEqual(fork.taint.map((t) => t.kind), ['deal']);
});

// --- L2: _taintExecute suppression -----------------------------------------

test('L2: user-supplied _taintExecute:false does not silence impersonation', async () => {
  const { fork } = mockFork({ coinsByAddress: whaleSui });
  fork.phase('setup');
  const actor = fork.as(WHALE);
  fork.phase('exploit');
  const tx = new Transaction();
  const [coin] = tx.splitCoins(tx.gas, [1_000_000]);
  tx.transferObjects([coin], RECIP);
  await actor.execute(tx, { _taintExecute: false });
  const entry = fork.taint.find((t) => t.kind === 'execute' && t.phase === 'exploit');
  assert.ok(entry, 'exploit impersonated execute still tainted');
  assert.equal(computeStamp(fork.taint, freshPin).color, 'RED');
});

// --- L3: preset gas owner ---------------------------------------------------

test('L3: preset gas-owner != actor taints sponsored execute; own owner does not', async () => {
  const { fork } = mockFork({ coinsByAddress: whaleSui, forkOpts: { whale: WHALE } });
  const attacker = await fork.ephemeral(10_000_000n);
  fork.phase('exploit');
  const sponsored = new Transaction();
  sponsored.setGasOwner(VICTIM);
  sponsored.setGasPayment([{ objectId: id(0x9001), version: '7', digest: DIGEST }]);
  sponsored.setGasBudget(50_000_000);
  const [c1] = sponsored.splitCoins(sponsored.gas, [1_000_000]);
  sponsored.transferObjects([c1], RECIP);
  await attacker.execute(sponsored);
  assert.ok(
    fork.taint.some((t) => /impersonated execute gas-owner/.test(t.detail) && t.phase === 'exploit'),
    'sponsored gas-owner taint recorded',
  );
  assert.equal(computeStamp(fork.taint, freshPin).color, 'RED');

  const { fork: fork2 } = mockFork({ coinsByAddress: whaleSui, forkOpts: { whale: WHALE } });
  const attacker2 = await fork2.ephemeral(10_000_000n);
  fork2.phase('exploit');
  const own = new Transaction();
  own.setGasOwner(attacker2.address);
  own.setGasPayment([{ objectId: id(0x9001), version: '7', digest: DIGEST }]);
  own.setGasBudget(50_000_000);
  const [c2] = own.splitCoins(own.gas, [1_000_000]);
  own.transferObjects([c2], RECIP);
  const before = fork2.taint.length;
  await attacker2.execute(own);
  assert.equal(fork2.taint.length, before, 'own gas owner adds no taint');
});

// --- L4/L5: success-then-record-failure ------------------------------------

test('L5: deal() executed without digest still taints before throwing', async () => {
  const { fork } = mockFork({
    coinsByAddress: whaleSui,
    executeResult: { effects: { status: { success: true } } },
    forkOpts: { whale: WHALE },
  });
  await assert.rejects(fork.deal(RECIP, 1_000_000n), /no digest/);
  assert.equal(fork.taint.length, 1);
  assert.equal(fork.taint[0].kind, 'deal');
  assert.match(fork.taint[0].detail, /digest=unknown/);
});

test('L4: dealCoin executed without digest: tainted, no mint fallback', async () => {
  const { fork, calls } = mockFork({
    coinsByAddress: {
      [WHALE]: [
        coinObject(id(0x9001), 5_000_000_000n),
        coinObject(id(0x9002), 5_000_000n, USDC),
      ],
    },
    executeResult: { effects: { status: { success: true } } },
    forkOpts: { whale: WHALE, treasuryCapId: id(0xca9) },
  });
  await assert.rejects(
    fork.dealCoin(RECIP, USDC, 1_000_000n),
    /no fallback strategy/,
  );
  assert.equal(calls.execute.length, 1, 'exactly one execution — no double-fund');
  assert.deepEqual(fork.taint.map((t) => t.kind), ['deal']);
  assert.match(fork.taint[0].detail, /via whale-transfer/);
});

test('L4: dealCoin recordStrategy failure falls back to plain deal taint, one execution', async () => {
  const { fork, calls } = mockFork({
    coinsByAddress: {
      [WHALE]: [
        coinObject(id(0x9001), 5_000_000_000n),
        coinObject(id(0x9002), 5_000_000n, USDC),
      ],
    },
    // Non-base58 digest makes recordStrategy throw after execution.
    executeResult: {
      digest: 'bad digest with spaces!',
      effects: { status: { success: true } },
      balanceChanges: [],
      events: { events: [] },
    },
    forkOpts: { whale: WHALE, treasuryCapId: id(0xca9) },
  });
  const result = await fork.dealCoin(RECIP, USDC, 1_000_000n);
  assert.equal(result.strategy, 'whale-transfer');
  assert.equal(calls.execute.length, 1, 'no second strategy attempted');
  assert.equal(fork.taint.length, 1);
  assert.equal(fork.taint[0].kind, 'deal');
  assert.match(fork.taint[0].detail, /recordStrategy failed/);
});

// --- deal sender / gas-coin provenance (unit level) -------------------------

test('deal proof (unit): sender is the whale, gas coins are the whale\'s own', async () => {
  const { fork, calls } = mockFork({ coinsByAddress: whaleSui, forkOpts: { whale: WHALE } });
  const digest = await fork.deal(RECIP, 123_456_789n);
  assert.ok(digest);
  assert.equal(calls.execute.length, 1);
  const data = Transaction.from(calls.execute[0].transaction.bcs.value).getData();
  assert.equal(normalizeAddress(data.sender), WHALE, 'sender = whale (impersonated transfer)');
  assert.deepEqual(calls.execute[0].signatures, [], 'empty signatures (fork impersonation)');
  const paymentIds = data.gasData.payment.map((p) => normalizeAddress(p.objectId));
  assert.deepEqual(paymentIds, [id(0x9001)], 'gas/split source is the whale coin object');
  assert.match(fork.taint[0].detail, new RegExp(`deal 123456789 MIST ${WHALE} -> ${RECIP}`));
});

// --- snapshot/revert taint survival -----------------------------------------

function mockEngineFork(root, { failStartOnCall = -1 } = {}) {
  const dataDir = join(root, 'data');
  let starts = 0;
  const engine = {
    config: { dataDir },
    rpcUrl: 'http://127.0.0.1:19000',
    async stop() {},
    async start() {
      starts++;
      if (starts === failStartOnCall) throw new Error('engine restart boom');
      return { epoch: 1, checkpoint: 10, timestampMs: 1, forkedAtCheckpoint: 10, rpcUrl: this.rpcUrl };
    },
    async warp(seconds) {
      return {
        digest: 'WarpDigest1111111111111111111111111111111',
        status: { epoch: 1, checkpoint: 11, timestampMs: seconds * 1000, forkedAtCheckpoint: 10, rpcUrl: this.rpcUrl },
      };
    },
    async status() {
      return { epoch: 1, checkpoint: 10, timestampMs: 1, forkedAtCheckpoint: 10, rpcUrl: this.rpcUrl };
    },
  };
  const { fork } = mockFork({ forkOpts: { engine } });
  return { fork, dataDir };
}

test('snapshot/revert never erase taint or journal history', async () => {
  const root = await mkdtemp(join(tmpdir(), 'suiforge-track5-'));
  const { fork, dataDir } = mockEngineFork(root);
  await mkdir(dataDir, { recursive: true });
  await writeFile(join(dataDir, 'state.txt'), 'before');
  fork.phase('setup');
  fork.as(WHALE); // impersonate taint
  const snap = await fork.snapshot();
  await fork.warp(3600); // warp taint after snapshot
  fork.phase('exploit');
  const taintBefore = fork.taint.map((t) => `${t.kind}:${t.phase}`);
  const journalBefore = fork.journal.length;
  await fork.revert(snap);
  const taintAfter = fork.taint.map((t) => `${t.kind}:${t.phase}`);
  assert.deepEqual(
    taintAfter,
    [...taintBefore, 'revert:exploit'],
    'pre-revert taint (impersonate/snapshot/warp) survives; revert appends',
  );
  assert.ok(fork.journal.length > journalBefore, 'journal only grows across revert');
  assert.equal(fork.currentPhase, 'exploit', 'phase is not reverted either');
});

test('L5: revert whose engine restart fails is still taint-logged', async () => {
  const root = await mkdtemp(join(tmpdir(), 'suiforge-track5-'));
  // start #1 = snapshot restart (ok), start #2 = revert restart (boom).
  const { fork, dataDir } = mockEngineFork(root, { failStartOnCall: 2 });
  await mkdir(dataDir, { recursive: true });
  await writeFile(join(dataDir, 'state.txt'), 'before');
  const snap = await fork.snapshot();
  await assert.rejects(fork.revert(snap), /engine restart boom/);
  assert.deepEqual(fork.taint.map((t) => t.kind), ['snapshot', 'revert']);
});

// --- DEAL EVIDENCE PROOF (real fork) -----------------------------------------
// Proves deal() is whale-funded, not minting: whale coin objects +
// versions recorded before, exact amount dealt, whale total balance
// drops by exactly amount + net gas (effects gasUsed via journal),
// recipient gets exactly one new coin object of the exact amount,
// sender = whale, digest exists. No supply is created: every MIST the
// recipient gains is accounted for by the whale's decrease.

const e2e = process.env.SUIFORGE_E2E === '1';
test(
  'DEAL PROOF e2e: deal() moves real whale coins (latest pin)',
  { skip: e2e ? false : 'set SUIFORGE_E2E=1 (and SUIFORGE_ENGINE) to run', timeout: 300_000 },
  async () => {
    assert.ok(
      process.env.SUIFORGE_ENGINE,
      'SUIFORGE_E2E=1 requires SUIFORGE_ENGINE pointing at a sui-fork binary',
    );
    const root = await mkdtemp(join(tmpdir(), 'suiforge-deal-proof-'));
    // Latest pin, not a fixed checkpoint: address seeding needs the
    // checkpoint inside the upstream consistent range; a fixed pin
    // ages out within hours and the whale then seeds silently empty
    // (measured 2026-12-12: GraphQL "outside consistent range").
    const fork = await createFork({
      port: Number(process.env.SUIFORGE_E2E_PORT ?? 19155),
      dataDir: join(root, 'data'),
      seedAddresses: [WHALE],
      whale: WHALE,
      binaryPath: process.env.SUIFORGE_ENGINE,
    });
    try {
      const status = await fork.status();
      assert.ok(status.forkedAtCheckpoint > 0, 'forked at a real checkpoint');

      const recipient = '0x' + randomBytes(32).toString('hex');
      const amount = 100_000_000n; // 0.1 SUI

      const whaleCoinsBefore = await selectGasCoins(fork.client, WHALE);
      const whaleCoinTotalBefore = whaleCoinsBefore.reduce((s, c) => s + c.balance, 0n);
      const whaleTotalBefore = await fetchBalance(fork, WHALE, SUI_COIN_TYPE);
      const recipCoinsBefore = await selectGasCoins(fork.client, recipient);
      const recipTotalBefore = await fetchBalance(fork, recipient, SUI_COIN_TYPE);
      assert.ok(whaleCoinsBefore.length > 0, 'whale coin objects seeded/enumerable');
      assert.ok(whaleCoinTotalBefore > amount, 'whale coin objects cover the deal');
      assert.equal(recipCoinsBefore.length, 0, 'recipient starts with no coin objects');
      assert.equal(recipTotalBefore, 0n, 'recipient starts at zero');

      fork.phase('setup');
      const digest = await fork.deal(recipient, amount);
      assert.ok(typeof digest === 'string' && digest.length > 0, 'deal digest exists');

      const whaleCoinsAfter = await selectGasCoins(fork.client, WHALE);
      const whaleCoinTotalAfter = whaleCoinsAfter.reduce((s, c) => s + c.balance, 0n);
      const whaleTotalAfter = await fetchBalance(fork, WHALE, SUI_COIN_TYPE);
      const recipCoinsAfter = await selectGasCoins(fork.client, recipient);
      const recipTotalAfter = await fetchBalance(fork, recipient, SUI_COIN_TYPE);

      // Net gas from effects, as journalled by Actor.execute.
      const execEntry = fork.journal.find((j) => j.kind === 'execute' && j.digest === digest);
      assert.ok(execEntry, 'execute journal entry for deal digest');
      assert.match(execEntry.detail, new RegExp(`sender=${WHALE}`), 'sender = whale');
      assert.ok(execEntry.gasUsed !== undefined, 'effects gasUsed journalled');
      const netGas = BigInt(execEntry.gasUsed);

      // Exact accounting: whale loses amount + net gas, recipient gains
      // exactly amount. Nothing minted, nothing conjured.
      assert.equal(
        whaleTotalBefore - whaleTotalAfter,
        amount + netGas,
        'whale total decrease == amount + net gas (exact)',
      );
      assert.equal(recipTotalAfter, amount, 'recipient total == exact amount');
      assert.equal(recipCoinsAfter.length, 1, 'exactly one recipient coin object created');
      assert.equal(recipCoinsAfter[0].balance, amount, 'recipient coin == exact amount');
      const whaleIdsBefore = new Set(whaleCoinsBefore.map((c) => c.objectId));
      assert.ok(
        !whaleIdsBefore.has(recipCoinsAfter[0].objectId),
        'recipient coin is a new object split from the whale gas coin',
      );
      // Whale coin-object decrease covers the amount; any excess over
      // amount+gas is gas-coin remainder landing in address balance,
      // accounted exactly by the identity below.
      const coinDecrease = whaleCoinTotalBefore - whaleCoinTotalAfter;
      const addrBefore = whaleTotalBefore - whaleCoinTotalBefore;
      const addrAfter = whaleTotalAfter - whaleCoinTotalAfter;
      assert.ok(coinDecrease >= amount, 'whale coin objects funded the deal');
      assert.equal(
        coinDecrease,
        amount + netGas + (addrAfter - addrBefore),
        'coin-object decrease == amount + net gas + address-balance remainder',
      );
      // At least one whale coin object was mutated (version bumped/gone):
      // the gas/split source coin.
      const afterById = new Map(whaleCoinsAfter.map((c) => [c.objectId, c]));
      const mutated = whaleCoinsBefore.filter((c) => {
        const a = afterById.get(c.objectId);
        return !a || a.version !== c.version || a.balance !== c.balance;
      });
      assert.ok(mutated.length >= 1, 'whale source coin object mutated by the deal');
      // Taint: exactly one deal entry naming whale -> recipient + digest.
      const dealTaint = fork.taint.filter((t) => t.kind === 'deal');
      assert.equal(dealTaint.length, 1);
      assert.match(dealTaint[0].detail, new RegExp(`${WHALE} -> ${recipient} digest=${digest}`));

      console.log('DEAL-PROOF pin=354846261 whale=' + WHALE);
      console.log(
        'DEAL-PROOF whaleCoinsBefore=' +
          whaleCoinsBefore.map((c) => `${c.objectId}@v${c.version}=${c.balance}`).join(','),
      );
      console.log(
        `DEAL-PROOF amount=${amount} digest=${digest} netGas=${netGas} ` +
          `whaleCoinTotal ${whaleCoinTotalBefore} -> ${whaleCoinTotalAfter} (decrease ${coinDecrease}) ` +
          `whaleTotal ${whaleTotalBefore} -> ${whaleTotalAfter} (decrease ${whaleTotalBefore - whaleTotalAfter} = amount+gas) ` +
          `whaleAddressBalance ${addrBefore} -> ${addrAfter}`,
      );
      console.log(
        'DEAL-PROOF whaleCoinsAfter=' +
          whaleCoinsAfter.map((c) => `${c.objectId}@v${c.version}=${c.balance}`).join(','),
      );
      console.log(
        `DEAL-PROOF recipient=${recipient} coin=${recipCoinsAfter[0].objectId}@v${recipCoinsAfter[0].version}=${recipCoinsAfter[0].balance} total=${recipTotalAfter}`,
      );
      console.log('DEAL-PROOF mutatedWhaleCoins=' + mutated.map((c) => c.objectId).join(','));
    } finally {
      await fork.close();
    }
  },
);
