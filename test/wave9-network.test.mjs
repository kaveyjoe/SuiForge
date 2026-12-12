// Wave 9 cluster 10 — multi-network support (mainnet/testnet/devnet).
//
// Ground truth (2026-12-12, pinned sui-fork 1.85.3, max protocol 145):
// upstream --network accepts mainnet|testnet|devnet|custom-URL; all
// three graphql.<network>.sui.io hosts answer live; mainnet (protocol
// 145) boots at latest, testnet latest (epoch 1310, protocol 146)
// panics but a pin in epoch 1309 (protocol 144, e.g. checkpoint
// 416100000) boots, devnet's then-current incarnation was protocol
// 146 from epoch 0 so nothing in it booted. The gated e2e below boots
// testnet at that pin; devnet is covered by the panic-translation unit
// test + docs fence, never faked.
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';

import {
  assertNetwork,
  explorerCheckpointUrl,
  explorerObjectUrl,
  graphqlUrlForNetwork,
  isNetwork,
  NETWORKS,
} from '../dist/network.js';
import { computeStamp, formatStamp } from '../dist/stamp/index.js';
import { generateReport, validateRunRecord } from '../dist/report/index.js';
import { createFork, verifyObjectAtCheckpoint } from '../dist/sdk/index.js';
import { Engine, explainProtocolVersionPanic } from '../dist/engine/index.js';
import { validateConfig } from '../dist/cli/config-schema.js';
import { main } from '../dist/cli/main.js';
import { Transaction } from '@mysten/sui/transactions';

const NOW = Date.parse('2026-12-11T12:00:00.000Z');
const freshOpts = {
  pinnedAt: NOW - 3_600_000,
  now: NOW,
  forkedAtCheckpoint: 416100000,
};
const cleanTaint = [
  { kind: 'execute', phase: 'exploit', detail: 'benign', at: '2026-12-11T00:00:00.000Z', seq: 2 },
];

// ------------------------------------------------------------------ enum
test('network enum: exactly mainnet|testnet|devnet, reject everything else', () => {
  assert.deepEqual([...NETWORKS], ['mainnet', 'testnet', 'devnet']);
  for (const n of NETWORKS) {
    assert.equal(isNetwork(n), true);
    assert.equal(assertNetwork(n), n);
  }
  assert.equal(assertNetwork(undefined), 'mainnet');
  assert.equal(assertNetwork(' testnet '), 'testnet');
  for (const bad of ['Mainnet', 'main', 'localnet', '', 'https://graphql.example.com/graphql', 42, null, {}]) {
    assert.equal(isNetwork(bad), false, String(bad));
    assert.throws(() => assertNetwork(bad), /invalid network/, String(bad));
  }
  // Custom GraphQL URL: upstream accepts it, SuiForge fences it by name.
  assert.throws(
    () => assertNetwork('https://graphql.mainnet.sui.io/graphql'),
    /custom GraphQL URL.*fences to named networks/s,
  );
});

test('per-network GraphQL + explorer endpoints', () => {
  assert.equal(graphqlUrlForNetwork('mainnet'), 'https://graphql.mainnet.sui.io/graphql');
  assert.equal(graphqlUrlForNetwork('testnet'), 'https://graphql.testnet.sui.io/graphql');
  assert.equal(graphqlUrlForNetwork('devnet'), 'https://graphql.devnet.sui.io/graphql');
  assert.equal(
    explorerCheckpointUrl('testnet', 416100000),
    'https://suiscan.xyz/testnet/checkpoint/416100000',
  );
  assert.equal(explorerObjectUrl('devnet', '0x6'), 'https://suiscan.xyz/devnet/object/0x6');
  assert.throws(() => explorerCheckpointUrl('mainnet', 0), /positive integer/);
  assert.throws(() => graphqlUrlForNetwork('bogus'), /invalid network/);
});

test('config validation: enum enforced, non-mainnet warns + cannot GREEN', () => {
  const base = { port: 9000, seedAddresses: ['0x1'], seedObjects: [], checkpoint: 10 };
  assert.equal(validateConfig({ ...base, network: 'testnet' }).ok, true);
  assert.match(
    validateConfig({ ...base, network: 'devnet' }).warnings.join('\n'),
    /cannot carry a GREEN stamp/,
  );
  assert.equal(validateConfig({ ...base, network: 'bogus' }).ok, false);
  assert.equal(validateConfig({ ...base, network: 'https://x.example/graphql' }).ok, false);
});

test('engine + SDK reject unknown network before spawning/client', async () => {
  assert.throws(
    () => new Engine({ dataDir: '/tmp/x', network: 'bogus' }),
    /invalid ForkConfig\.network/,
  );
  await assert.rejects(
    createFork({ rpcUrl: 'http://127.0.0.1:9', network: 'localnet' }),
    /invalid createFork network/,
  );
  const fork = await createFork({ rpcUrl: 'http://127.0.0.1:9', network: 'testnet' });
  assert.equal(fork.network, 'testnet');
  assert.match(fork.journal[0].detail, /attach .* network=testnet/);
});

// ------------------------------------------------------------------ stamp
test('stamp: mainnet clean run GREENs and summary names mainnet', () => {
  const s = computeStamp(cleanTaint, { ...freshOpts, network: 'mainnet' });
  assert.equal(s.color, 'GREEN');
  assert.equal(s.network, 'mainnet');
  assert.match(s.summary, /^mainnet fork — permissionless exploit/);
});

test('stamp: testnet/devnet clean runs cap at YELLOW, summary names network', () => {
  for (const network of ['testnet', 'devnet']) {
    const s = computeStamp(cleanTaint, { ...freshOpts, network });
    assert.equal(s.color, 'YELLOW', network);
    assert.equal(s.network, network);
    assert.match(s.summary, new RegExp(`^${network} fork — `));
    assert.match(s.reasons.join('\n'), new RegExp(`fork network is ${network}, not mainnet`));
    assert.doesNotMatch(formatStamp(s), /🟢/);
  }
});

test('stamp: unknown/null network fails closed to YELLOW; legacy call unchanged', () => {
  for (const network of [null, 'bogus', 'Mainnet', 42]) {
    const s = computeStamp(cleanTaint, { ...freshOpts, network });
    assert.equal(s.color, 'YELLOW', String(network));
    assert.match(s.summary, /^unknown-network fork — /);
  }
  const legacy = computeStamp(cleanTaint, freshOpts);
  assert.equal(legacy.color, 'GREEN');
  assert.doesNotMatch(legacy.summary, /fork —/);
  // Forged stored GREEN naming testnet never renders green.
  assert.match(
    formatStamp({ color: 'GREEN', reasons: [], summary: 'x', network: 'testnet' }),
    /^🟡 YELLOW — testnet fork — /,
  );
});

// ------------------------------------------------------------------ report
function record(network) {
  return {
    schemaVersion: 1,
    id: 'run-test',
    startedAt: '2026-12-11T12:00:00.000Z',
    network,
    checkpoint: 416100000,
    forkedAtCheckpoint: 416100000,
    requestedCheckpoint: 416100000,
    pinTimestampMs: NOW - 3_600_000,
    configSnapshot: { network, port: 9000 },
    seedAddresses: [],
    seedObjects: [],
    seedManifestVerified: true,
    engineBinaryPinned: true, engineBinarySha256: 'sha256:f80b43e8938405899d3faaf4f4d442c2e2581dc16c80381cdc6fc28aa2bf7a3f',
    journal: [
      { kind: 'phase', phase: 'exploit', detail: 'phase setup->exploit', phaseFrom: 'setup', phaseTo: 'exploit', at: '2026-12-11T00:00:00.000Z', seq: 0 },
      { kind: 'execute', phase: 'exploit', detail: 'benign', at: '2026-12-11T00:00:00.000Z', digest: 'D1', impersonated: false, seq: 1 },
    ],
    taint: cleanTaint,
    tests: [{ name: 't', ok: true }],
    command: 'suiforge test',
  };
}

test('report: testnet record renders YELLOW, explorer+graphql rows, no mainnet claim', () => {
  const md = generateReport(record('testnet'));
  assert.match(md, /## Fork stamp \(testnet — not mainnet equivalence\)/);
  assert.match(md, /🟡 YELLOW — testnet fork — /);
  assert.doesNotMatch(md, /🟢 GREEN/);
  assert.match(md, /\| GraphQL \(verification\) \| https:\/\/graphql\.testnet\.sui\.io\/graphql \|/);
  assert.match(md, /https:\/\/suiscan\.xyz\/testnet\/checkpoint\/416100000/);
  assert.match(md, /\*\*Anything about mainnet\*\* — this fork ran on testnet/);
});

test('report: devnet record fences resets; mainnet record unchanged shape', () => {
  const dn = generateReport(record('devnet'));
  assert.match(dn, /## Fork stamp \(devnet — not mainnet equivalence\)/);
  assert.match(dn, /Reproducibility after a devnet reset/);
  const mn = generateReport(record('mainnet'));
  assert.match(mn, /## Mainnet-equivalence stamp/);
  assert.match(mn, /🟢 GREEN — mainnet fork — /);
  assert.match(mn, /suiscan\.xyz\/mainnet\/checkpoint\/416100000/);
});

test('record validation: v1 network must be enum and match configSnapshot', () => {
  assert.throws(() => validateRunRecord(record('bogus'), 'x'), /"network" must be one of/);
  const mismatch = record('testnet');
  mismatch.configSnapshot.network = 'mainnet';
  assert.throws(() => validateRunRecord(mismatch, 'x'), /disagrees with record "network"/);
  assert.equal(validateRunRecord(record('devnet'), 'x').network, 'devnet');
});

// ------------------------------------------------------- verifyObjectAtCheckpoint
test('verifyObjectAtCheckpoint queries the fork network GraphQL, refuses cross-network', async () => {
  const seen = [];
  const fetchFn = async (url) => {
    seen.push(url);
    return { json: async () => ({ data: { object: { version: '7', digest: 'D' } } }) };
  };
  const mkFork = (network) => ({
    network,
    status: async () => ({ forkedAtCheckpoint: 100 }),
    client: {
      core: {
        getObjects: async () => ({
          objects: [{ id: '0x6', version: '7', digest: 'D', type: '0x2::clock::Clock', owner: { Shared: { initial_shared_version: '1' } } }],
        }),
      },
    },
  });
  for (const network of NETWORKS) {
    const r = await verifyObjectAtCheckpoint(mkFork(network), '0x6', 100, { fetchFn });
    assert.equal(r.network, network);
    assert.equal(r.graphqlUrl, `https://graphql.${network}.sui.io/graphql`);
    assert.equal(r.upstreamVersion, '7');
    assert.equal(r.mainnetVersion, '7'); // deprecated alias = upstream
    assert.equal(r.matches, true);
  }
  assert.deepEqual(seen, NETWORKS.map((n) => `https://graphql.${n}.sui.io/graphql`));
  await assert.rejects(
    verifyObjectAtCheckpoint(mkFork('testnet'), '0x6', 100, { fetchFn, network: 'mainnet' }),
    /refusing to verify a testnet fork against mainnet/,
  );
});

// ------------------------------------------------------- protocol panic fence
test('explainProtocolVersionPanic names network, versions, remedy; null otherwise', () => {
  const log =
    "thread 'main' panicked at crates/sui-protocol-config/src/lib.rs:2725:9:\n" +
    'Network protocol version is ProtocolVersion(146), but the maximum supported version by the binary is 145. Please upgrade the binary.';
  const tn = explainProtocolVersionPanic(log, 'testnet');
  assert.match(tn, /cannot fork testnet at the latest checkpoint/);
  assert.match(tn, /protocol version 146.*at most 145/);
  assert.match(tn, /Pin a testnet checkpoint from before the protocol-146 upgrade/);
  const dn = explainProtocolVersionPanic(log, 'devnet', 123);
  assert.match(dn, /cannot fork devnet at checkpoint 123/);
  assert.match(dn, /Devnet resets onto the newest protocol/);
  assert.equal(explainProtocolVersionPanic('some other failure', 'mainnet'), null);
});

// ------------------------------------------------------------------ CLI
async function runMain(cwd, args) {
  let out = '';
  let err = '';
  const code = await main(args, {
    cwd,
    stdout: (s) => { out += s; },
    stderr: (s) => { err += s; },
    env: { ...process.env },
  });
  return { code, out, err };
}

test('CLI init --network testnet writes config + caveat; bogus network rejected, nothing written', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'suiforge-net-'));
  try {
    const ok = await runMain(dir, ['init', '--network', 'testnet', '--checkpoint', '416100000']);
    assert.equal(ok.code, 0, ok.err);
    assert.match(ok.out, /network: testnet/);
    assert.match(readFileSync(join(dir, 'suiforge.toml'), 'utf8'), /network = "testnet"/);

    const dir2 = mkdtempSync(join(tmpdir(), 'suiforge-net-'));
    try {
      const bad = await runMain(dir2, ['init', '--network', 'bogus']);
      assert.notEqual(bad.code, 0);
      assert.throws(() => readFileSync(join(dir2, 'suiforge.toml'), 'utf8'));
    } finally {
      rmSync(dir2, { recursive: true, force: true });
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('CLI doctor names network, GraphQL endpoint and caveat (offline)', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'suiforge-net-'));
  try {
    writeFileSync(
      join(dir, 'suiforge.toml'),
      'network = "devnet"\ncheckpoint = 100\nport = 19199\nseed_addresses = []\nseed_objects = []\n',
    );
    const r = await runMain(dir, ['--json', 'doctor']);
    const parsed = JSON.parse(r.out);
    const row = parsed.checks.find((c) => c.name === 'network');
    assert.ok(row, JSON.stringify(parsed.checks.map((c) => c.name)));
    assert.equal(row.status, 'warn');
    assert.match(row.detail, /devnet \(graphql https:\/\/graphql\.devnet\.sui\.io\/graphql/);
    assert.match(row.detail, /devnet resets wipe all state/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// ------------------------------------------------------------------ gated e2e
const e2eEnabled = process.env.SUIFORGE_E2E === '1';
const TESTNET_PIN = Number(process.env.SUIFORGE_TESTNET_CHECKPOINT ?? 416100000);
// Owner of a 1-SUI coin object at the pin (coin
// 0x00000007f5…f0a, version 319605, balance 1000000000 MIST, verified
// via testnet GraphQL object(atCheckpoint: 416100000)). Seeded so
// impersonation can pay gas from a real coin object — active testnet
// senders at the pin hold SUI only as address balance (SIP-58), which
// splitCoins/gas selection cannot spend.
const TESTNET_SENDER =
  '0x281ddf9f8c21b006cb81d9640708c8da2b14dce2cb0abf9c910020c21a23788d';
const TESTNET_COIN =
  '0x00000007f5caee6f65c753e3f0aaba65caf09010ed3ea05d72e7a0770bae3f0a';

async function freePort() {
  const server = createServer();
  await new Promise((res) => server.listen(0, '127.0.0.1', res));
  const { port } = server.address();
  await new Promise((res) => server.close(res));
  return port;
}

test(
  'e2e: boot testnet fork at pin, exact status/Clock, benign PTB, GraphQL verify',
  { skip: e2eEnabled ? false : 'set SUIFORGE_E2E=1 (and SUIFORGE_ENGINE) to run' },
  async () => {
    assert.ok(process.env.SUIFORGE_ENGINE, 'SUIFORGE_E2E=1 requires SUIFORGE_ENGINE');
    const dataDir = mkdtempSync(join(tmpdir(), 'suiforge-testnet-'));
    const fork = await createFork({
      network: 'testnet',
      checkpoint: TESTNET_PIN,
      port: await freePort(),
      dataDir: join(dataDir, 'data'),
      binaryPath: process.env.SUIFORGE_ENGINE,
      seedAddresses: [TESTNET_SENDER],
      seedObjects: ['0x6', TESTNET_COIN],
    });
    try {
      assert.equal(fork.network, 'testnet');
      const status = await fork.status();
      assert.equal(status.forkedAtCheckpoint, TESTNET_PIN);
      if (TESTNET_PIN === 416100000) assert.equal(status.epoch, 1309);
      // Independent object-level proof against testnet GraphQL.
      const verified = await verifyObjectAtCheckpoint(fork, '0x6', TESTNET_PIN);
      assert.equal(verified.network, 'testnet');
      assert.equal(verified.graphqlUrl, 'https://graphql.testnet.sui.io/graphql');
      assert.equal(verified.matches, true, JSON.stringify(verified));
      if (TESTNET_PIN === 416100000) {
        assert.equal(verified.forkVersion, '1122468714');
        assert.equal(verified.forkDigest, 'JDnjn3xako4s14xnkj3wiWLmesxGuSQir6wAwUZBFesu');
      }
      // Benign PTB against forked state: read Clock timestamp_ms.
      const actor = fork.as(TESTNET_SENDER);
      const tx = new Transaction();
      tx.moveCall({
        target: '0x2::clock::timestamp_ms',
        arguments: [tx.object('0x6')],
      });
      const result = await actor.execute(tx);
      assert.ok(result.digest, 'PTB result has no digest');
      console.log(
        `testnet e2e: pin=${status.forkedAtCheckpoint} epoch=${status.epoch} ` +
          `clockVersion=${verified.forkVersion} clockDigest=${verified.forkDigest} ` +
          `ptbDigest=${result.digest}`,
      );
    } finally {
      await fork.close?.().catch(() => {});
      await fork.engine?.stop().catch(() => {});
      rmSync(dataDir, { recursive: true, force: true });
    }
  },
);
