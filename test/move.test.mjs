// Move publish subsystem tests (CONTRACTS §F). Offline by default:
// compiler is a mock suiBin script; the real-compiler build of the
// example runs only when a sui CLI is discoverable; full fork e2e is
// guarded by FORKSUI_E2E=1.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

import {
  buildMoveCallTx,
  buildPackage,
  clockArg,
  findSuiBinary,
  hashFileIfExists,
  moveCall,
  parsePublishEffects,
  publishPackage,
  resolveObjectArg,
} from '../dist/move/index.js';

const PRODUCT_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const EXAMPLE_DIR = join(PRODUCT_ROOT, 'examples', 'move-counter');
const ACTOR =
  '0xc69be1643c03894535d653664282da5ef18ecce0c996c634d2cf012f0c66eb6f';
const PKG_ID = `0x${'aa'.repeat(32)}`;
const CAP_ID = `0x${'bb'.repeat(32)}`;

const BUILD_JSON = JSON.stringify({
  modules: ['oRzrCw=='],
  dependencies: [
    '0x0000000000000000000000000000000000000000000000000000000000000001',
    '0x0000000000000000000000000000000000000000000000000000000000000002',
  ],
  digest: [1, 2, 3, 255],
});

function tempPackage(t, { publishedToml } = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'forksui-move-test-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  writeFileSync(join(dir, 'Move.toml'), '[package]\nname = "x"\nedition = "2024"\n');
  mkdirSync(join(dir, 'sources'));
  if (publishedToml !== undefined) {
    writeFileSync(join(dir, 'Published.toml'), publishedToml);
  }
  return dir;
}

function mockSui(t, scriptBody) {
  const dir = mkdtempSync(join(tmpdir(), 'forksui-mock-sui-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const bin = join(dir, 'sui');
  writeFileSync(bin, `#!/bin/sh\n${scriptBody}\n`);
  chmodSync(bin, 0o755);
  return bin;
}

const sha256 = (path) =>
  createHash('sha256').update(readFileSync(path)).digest('hex');

test('buildPackage parses compiler JSON, passes safe flags, never client publish', async (t) => {
  const dir = tempPackage(t, { publishedToml: '[published.mainnet]\n' });
  const argsFile = join(dir, 'args.txt');
  const suiBin = mockSui(
    t,
    `printf '%s\\n' "$@" > ${JSON.stringify(argsFile)}\n` +
      `echo 'BUILDING x' >&2\nprintf '%s' '${BUILD_JSON}'`,
  );
  const before = sha256(join(dir, 'Published.toml'));
  const built = await buildPackage(dir, { suiBin });
  assert.deepEqual(built.modules, ['oRzrCw==']);
  assert.equal(built.dependencies.length, 2);
  assert.deepEqual(built.digest, [1, 2, 3, 255]);
  assert.equal(built.digestHex, '0x010203ff');
  assert.equal(built.usedBuildEnv, true);
  assert.match(built.stderr, /BUILDING x/);
  const args = readFileSync(argsFile, 'utf8').trim().split('\n');
  assert.deepEqual(args.slice(0, 2), ['move', 'build']);
  assert.ok(args.includes('--dump-bytecode-as-base64'));
  assert.ok(args.includes('--no-tree-shaking'), 'compiler must not RPC (tree-shaking)');
  assert.ok(args.includes('--build-env') && args.includes('mainnet'));
  assert.ok(!args.includes('client') && !args.includes('publish'));
  // Published.toml hash guard: untouched.
  assert.equal(sha256(join(dir, 'Published.toml')), before);
});

test('buildPackage falls back without --build-env on old CLI', async (t) => {
  const dir = tempPackage(t);
  const suiBin = mockSui(
    t,
    `case " $* " in *" --build-env "*) echo "error: unexpected argument '--build-env'" >&2; exit 2;; esac\n` +
      `printf '%s' '${BUILD_JSON}'`,
  );
  const built = await buildPackage(dir, { suiBin });
  assert.equal(built.usedBuildEnv, false);
  assert.deepEqual(built.modules, ['oRzrCw==']);
});

test('buildPackage surfaces real compile errors (no silent retry)', async (t) => {
  const dir = tempPackage(t);
  const suiBin = mockSui(t, `echo 'error[E03001]: unbound variable' >&2; exit 1`);
  await assert.rejects(buildPackage(dir, { suiBin }), /unbound variable/);
});

test('buildPackage hash-guard throws if Published.toml is created/modified', async (t) => {
  const dir = tempPackage(t, { publishedToml: '[published.mainnet]\n' });
  // Mock compiler that corrupts Published.toml like `sui client publish` would.
  const suiBin = mockSui(
    t,
    `while [ $# -gt 0 ]; do if [ "$1" = "--path" ]; then echo 'corrupted' >> "$2/Published.toml"; fi; shift; done\n` +
      `printf '%s' '${BUILD_JSON}'`,
  );
  await assert.rejects(buildPackage(dir, { suiBin }), /REFUSING.*Published\.toml/s);
});

test('buildPackage rejects dir without Move.toml and missing binary', async (t) => {
  const empty = mkdtempSync(join(tmpdir(), 'forksui-move-empty-'));
  t.after(() => rmSync(empty, { recursive: true, force: true }));
  await assert.rejects(buildPackage(empty, { suiBin: '/bin/true' }), /no Move\.toml/);
  const dir = tempPackage(t);
  await assert.rejects(
    buildPackage(dir, { suiBin: join(dir, 'no-such-sui') }),
    /FORKSUI_SUI/,
  );
});

test('findSuiBinary: explicit > $FORKSUI_SUI', (t) => {
  assert.equal(findSuiBinary('/explicit/sui'), '/explicit/sui');
  const prev = process.env.FORKSUI_SUI;
  process.env.FORKSUI_SUI = '/env/sui';
  t.after(() => {
    if (prev === undefined) delete process.env.FORKSUI_SUI;
    else process.env.FORKSUI_SUI = prev;
  });
  assert.equal(findSuiBinary(), '/env/sui');
});

test('parsePublishEffects: gRPC PACKAGE_WRITE + UpgradeCap type in effects', async () => {
  const result = {
    digest: 'abc',
    effects: {
      changedObjects: [
        { objectId: `0x${'11'.repeat(32)}`, inputState: 2, outputState: 2, idOperation: 1 },
        { objectId: PKG_ID, inputState: 1, outputState: 3, idOperation: 2, outputOwner: { kind: 4 } },
        {
          objectId: CAP_ID,
          inputState: 1,
          outputState: 2,
          idOperation: 2,
          outputOwner: { kind: 1, address: ACTOR },
          objectType:
            '0x0000000000000000000000000000000000000000000000000000000000000002::package::UpgradeCap',
        },
      ],
    },
  };
  const parsed = await parsePublishEffects(result, { actorAddress: ACTOR });
  assert.equal(parsed.packageId, PKG_ID);
  assert.equal(parsed.upgradeCapId, CAP_ID);
});

test('parsePublishEffects: cap type resolved via getObjects lookup', async () => {
  const result = {
    effects: {
      changedObjects: [
        { objectId: PKG_ID, inputState: 1, outputState: 3, idOperation: 2 },
        { objectId: CAP_ID, inputState: 1, outputState: 2, idOperation: 2, outputOwner: { kind: 1, address: ACTOR } },
      ],
    },
  };
  const fork = {
    client: {
      core: {
        getObjects: async ({ objectIds }) => ({
          objects: objectIds.map((id) => ({
            id,
            type: '0x2::package::UpgradeCap',
          })),
        }),
      },
    },
  };
  const parsed = await parsePublishEffects(result, { fork, actorAddress: ACTOR });
  assert.equal(parsed.packageId, PKG_ID);
  assert.equal(parsed.upgradeCapId, CAP_ID);
});

test('publishPackage: PTB publish+transfer cap, journal, Pub.fork.toml record', async (t) => {
  const dir = tempPackage(t, { publishedToml: '[published.mainnet]\n' });
  const suiBin = mockSui(t, `printf '%s' '${BUILD_JSON}'`);
  const recordPath = join(dir, '.forksui', 'Pub.fork.toml');
  const journalEntries = [];
  const fork = {
    rpcUrl: 'http://127.0.0.1:19000',
    logJournal: (kind, detail, digest) => journalEntries.push({ kind, detail, digest }),
    status: async () => ({ forkedAtCheckpoint: 354795672 }),
  };
  let seenTx;
  let seenOpts;
  const actor = {
    address: ACTOR,
    execute: async (tx, opts) => {
      seenTx = tx;
      seenOpts = opts;
      return {
        digest: 'PublishDigest111',
        effects: {
          changedObjects: [
            { objectId: PKG_ID, inputState: 1, outputState: 3, idOperation: 2, outputOwner: { kind: 4 } },
            {
              objectId: CAP_ID,
              inputState: 1,
              outputState: 2,
              idOperation: 2,
              outputOwner: { kind: 1, address: ACTOR },
              objectType: '0x2::package::UpgradeCap',
            },
          ],
        },
      };
    },
  };
  const before = sha256(join(dir, 'Published.toml'));
  const res = await publishPackage(fork, actor, dir, { suiBin, recordPath });
  assert.equal(res.packageId, PKG_ID);
  assert.equal(res.upgradeCapId, CAP_ID);
  assert.equal(res.digest, 'PublishDigest111');
  assert.equal(res.recordPath, recordPath);
  assert.ok(seenOpts.gasBudget > 0n, 'publish requests a gas budget');
  const commands = JSON.stringify(seenTx.getData().commands);
  assert.match(commands, /Publish/);
  assert.match(commands, /TransferObjects/);
  const pureInputs = seenTx
    .getData()
    .inputs.filter((i) => i.Pure?.bytes)
    .map((i) => Buffer.from(i.Pure.bytes, 'base64').toString('hex'));
  assert.ok(
    pureInputs.includes(ACTOR.slice(2)),
    'UpgradeCap transferred to actor (address pure input)',
  );
  const record = readFileSync(recordPath, 'utf8');
  assert.match(record, /\[\[publish\]\]/);
  assert.ok(record.includes(`package_id = "${PKG_ID}"`));
  assert.ok(record.includes(`upgrade_cap_id = "${CAP_ID}"`));
  assert.ok(record.includes('forked_at_checkpoint = "354795672"'));
  assert.ok(journalEntries.some((e) => e.kind === 'move-publish' && e.digest === 'PublishDigest111'));
  assert.equal(sha256(join(dir, 'Published.toml')), before, 'Published.toml untouched');
});

test('publishPackage presets gas payment+budget backed by address balance', async (t) => {
  // Regression: seeded actor holds dust in coin objects but rich address
  // balance; Actor would cap budget at coin total and publish would abort
  // InsufficientGas (measured publish computation 1,030,100,000 MIST).
  const dir = tempPackage(t);
  const suiBin = mockSui(t, `printf '%s' '${BUILD_JSON}'`);
  const coinBytes = new Uint8Array(40);
  new DataView(coinBytes.buffer).setBigUint64(32, 988_000n, true);
  const fork = {
    rpcUrl: 'http://127.0.0.1:19000',
    client: {
      core: {
        getOwnedObjects: async () => ({
          objects: [
            {
              id: `0x${'cc'.repeat(32)}`,
              version: '7',
              digest: 'CoinDigest',
              type: '0x0000000000000000000000000000000000000000000000000000000000000002::coin::Coin<0x0000000000000000000000000000000000000000000000000000000000000002::sui::SUI>',
              content: coinBytes,
            },
          ],
          hasNextPage: false,
          cursor: null,
        }),
        getAllBalances: async () => ({
          balances: [
            {
              coinType:
                '0x0000000000000000000000000000000000000000000000000000000000000002::sui::SUI',
              balance: '109000000000',
            },
          ],
          hasNextPage: false,
          cursor: null,
        }),
      },
    },
  };
  let seenTx;
  const actor = {
    address: ACTOR,
    execute: async (tx) => {
      seenTx = tx;
      return {
        digest: 'PublishDigest222',
        effects: {
          changedObjects: [
            { objectId: PKG_ID, inputState: 1, outputState: 3, idOperation: 2, outputOwner: { kind: 4 } },
            {
              objectId: CAP_ID,
              inputState: 1,
              outputState: 2,
              idOperation: 2,
              outputOwner: { kind: 1, address: ACTOR },
              objectType: '0x2::package::UpgradeCap',
            },
          ],
        },
      };
    },
  };
  const res = await publishPackage(fork, actor, dir, {
    suiBin,
    recordPath: null,
  });
  assert.equal(res.packageId, PKG_ID);
  const gas = seenTx.getData().gasData;
  assert.equal(gas.payment.length, 1, 'gas payment preset to actor coins');
  assert.equal(
    BigInt(gas.budget),
    2_000_000_000n,
    'budget preset above coin-object total, backed by address balance',
  );
  assert.equal(Number(gas.price), 100);
});

test('buildMoveCallTx / moveCall compose and execute via actor', async () => {
  const tx = buildMoveCallTx({
    packageId: PKG_ID,
    module: 'counter',
    function: 'increment_by',
    args: (tx) => [tx.object(CAP_ID), tx.pure.u64(41)],
  });
  const commands = JSON.stringify(tx.getData().commands);
  assert.match(commands, /MoveCall/);
  assert.ok(commands.includes('increment_by') && commands.includes('counter'));

  let executed;
  const actor = {
    address: ACTOR,
    execute: async (tx2) => {
      executed = tx2;
      return { digest: 'CallDigest', effects: { status: { success: true } } };
    },
  };
  const res = await moveCall(actor, {
    packageId: PKG_ID,
    module: 'counter',
    function: 'create',
    args: () => [],
  });
  assert.equal(res.digest, 'CallDigest');
  assert.ok(executed);
  assert.throws(
    () => buildMoveCallTx({ packageId: PKG_ID, module: 'counter' }),
    /packageId, module, function/,
  );
});

test('resolveObjectArg / clockArg produce offline-buildable refs', async () => {
  const { Transaction } = await import('@mysten/sui/transactions');
  const sharedId = `0x${'dd'.repeat(32)}`;
  const ownedId = `0x${'ee'.repeat(32)}`;
  const fork = {
    client: {
      core: {
        getObjects: async ({ objectIds }) => ({
          objects: objectIds.map((id) =>
            id === sharedId
              ? {
                  id,
                  version: '9',
                  digest: 'SharedDigest',
                  owner: { $kind: 'Shared', Shared: { initialSharedVersion: '5' } },
                  type: `${PKG_ID}::counter::Counter`,
                }
              : {
                  id,
                  version: '3',
                  digest: 'OwnedDigest',
                  owner: { $kind: 'AddressOwner', AddressOwner: ACTOR },
                  type: '0x2::coin::Coin<0x2::sui::SUI>',
                },
          ),
        }),
      },
    },
  };
  const tx = new Transaction();
  const sharedArg = await resolveObjectArg(fork, tx, sharedId, { mutable: true });
  const ownedArg = await resolveObjectArg(fork, tx, ownedId);
  const clock = clockArg(tx);
  assert.ok(sharedArg && ownedArg && clock);
  const inputs = JSON.stringify(tx.getData().inputs);
  assert.match(inputs, /SharedObject/);
  assert.ok(inputs.includes(sharedId));
  assert.ok(inputs.includes('0000000000000000000000000000000000000000000000000000000000000006'));
  await assert.rejects(
    resolveObjectArg(
      { client: { core: { getObjects: async () => ({ objects: [new Error('not found')] }) } } },
      new Transaction(),
      sharedId,
    ),
    /not found on fork/,
  );
});

test('real compiler builds examples/move-counter (skips without sui CLI)', async (t) => {
  if (!findSuiBinary()) {
    t.skip('no sui CLI discoverable (PATH / FORKSUI_SUI / dev fallback)');
    return;
  }
  const published = join(EXAMPLE_DIR, 'Published.toml');
  const before = await hashFileIfExists(published);
  const built = await buildPackage(EXAMPLE_DIR);
  assert.equal(built.modules.length, 1, 'one counter module');
  assert.ok(
    built.dependencies.some((d) => /0x0*2$/.test(d)),
    `links Sui framework 0x2: ${built.dependencies.join(',')}`,
  );
  assert.equal(built.digest.length, 32);
  assert.equal(await hashFileIfExists(published), before, 'Published.toml untouched');
});

// Full e2e: real fork at the pinned checkpoint, seeded actor, publish +
// create/increment/warp-clock/deposit/abort via the worked example.
//   FORKSUI_E2E=1 FORKSUI_ENGINE=~/workspace/forksui/gate0/sui-fork \
//     node --test test/move.test.mjs
test(
  'e2e: publish + call move-counter on mainnet fork @354795672',
  { skip: process.env.FORKSUI_E2E !== '1', timeout: 600_000 },
  async (t) => {
    const { createFork } = await import('../dist/sdk/index.js');
    const { createTestHelpers } = await import('../dist/runner/index.js');
    const example = (await import('../examples/move-counter/counter.fork.js')).default;
    const gate0Engine = join(PRODUCT_ROOT, '..', 'gate0', 'sui-fork');
    const binaryPath =
      process.env.FORKSUI_ENGINE ?? (existsSync(gate0Engine) ? gate0Engine : undefined);
    const dataDir = mkdtempSync(join(tmpdir(), 'forksui-move-e2e-'));
    t.after(() => rmSync(dataDir, { recursive: true, force: true }));
    const fork = await createFork({
      checkpoint: 354795672,
      port: 19300 + Math.floor(Math.random() * 400),
      dataDir: join(dataDir, 'data'),
      seedAddresses: [ACTOR],
      seedObjects: ['0x6'],
      whale: ACTOR,
      binaryPath,
    });
    try {
      const status = await fork.status();
      assert.equal(status.forkedAtCheckpoint, 354795672);
      await example(fork, createTestHelpers(fork));
      const kinds = fork.journal.map((e) => e.kind);
      assert.ok(kinds.includes('move-publish'), `journal: ${kinds.join(',')}`);
    } finally {
      await fork.close();
    }
  },
);
