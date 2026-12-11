// Move publish subsystem tests. Offline by default:
// compiler is a mock suiBin script; the real-compiler build of the
// example runs only when a sui CLI is discoverable; full fork e2e is
// guarded by SUIFORGE_E2E=1.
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
  digest: Array.from({length:32},(_,i)=>i+1),
});

function tempPackage(t, { publishedToml } = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'suiforge-move-test-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  writeFileSync(join(dir, 'Move.toml'), '[package]\nname = "x"\nedition = "2024"\n');
  mkdirSync(join(dir, 'sources'));
  if (publishedToml !== undefined) {
    writeFileSync(join(dir, 'Published.toml'), publishedToml);
  }
  return dir;
}

function mockSui(t, scriptBody) {
  const dir = mkdtempSync(join(tmpdir(), 'suiforge-mock-sui-'));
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
  assert.deepEqual(built.digest, Array.from({length:32},(_,i)=>i+1));
  assert.equal(built.digestHex, '0x'+Array.from({length:32},(_,i)=>(i+1).toString(16).padStart(2,'0')).join(''));
  assert.equal(built.usedBuildEnv, true);
  assert.match(built.stderr, /BUILDING x/);
  const args = readFileSync(argsFile, 'utf8').trim().split('\n');
  assert.equal(args[0], 'move');
  assert.ok(args.includes('build'));
  // Wave 7: compiler isolated from user's sui config/keystore.
  const cfgAt = args.indexOf('--client.config');
  assert.ok(cfgAt > 0, 'passes --client.config');
  assert.ok(!args[cfgAt + 1].includes('.sui'), 'config is disposable, not ~/.sui');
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
  const empty = mkdtempSync(join(tmpdir(), 'suiforge-move-empty-'));
  t.after(() => rmSync(empty, { recursive: true, force: true }));
  await assert.rejects(buildPackage(empty, { suiBin: '/bin/true' }), /no Move\.toml/);
  const dir = tempPackage(t);
  await assert.rejects(
    buildPackage(dir, { suiBin: join(dir, 'no-such-sui') }),
    /SUIFORGE_SUI/,
  );
});

test('findSuiBinary: explicit > $SUIFORGE_SUI', (t) => {
  assert.equal(findSuiBinary('/explicit/sui'), '/explicit/sui');
  const prev = process.env.SUIFORGE_SUI;
  process.env.SUIFORGE_SUI = '/env/sui';
  t.after(() => {
    if (prev === undefined) delete process.env.SUIFORGE_SUI;
    else process.env.SUIFORGE_SUI = prev;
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
  const recordPath = join(dir, '.suiforge', 'Pub.fork.toml');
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
                  digest: 'Digest111aaa',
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
    t.skip('no sui CLI discoverable (PATH / SUIFORGE_SUI / dev fallback) — real-compiler build NOT verified, NOT passed');
    return;
  }
  const published = join(EXAMPLE_DIR, 'Published.toml');
  const before = await hashFileIfExists(published);
  // Wave 9: the real compiler leaves build/ (and, if absent, Move.lock)
  // in the example tree. Remove only what this test created, mirroring
  // the templates test below, so a compiler run leaves the tree clean.
  const hadBuild = existsSync(join(EXAMPLE_DIR, 'build'));
  const hadLock = existsSync(join(EXAMPLE_DIR, 'Move.lock'));
  t.after(() => {
    if (!hadBuild) rmSync(join(EXAMPLE_DIR, 'build'), { recursive: true, force: true });
    if (!hadLock) rmSync(join(EXAMPLE_DIR, 'Move.lock'), { force: true });
  });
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
//   SUIFORGE_E2E=1 SUIFORGE_ENGINE=~/workspace/suiforge/gate0/sui-fork \
//     node --test test/move.test.mjs
test(
  'e2e: publish + call + upgrade move-counter on mainnet fork @354795672',
  {
    // Honest gating (Wave 7): never a false pass, never an opaque fail.
    skip:
      process.env.SUIFORGE_E2E !== '1'
        ? 'set SUIFORGE_E2E=1 (and SUIFORGE_ENGINE + a sui CLI) to run'
        : !findSuiBinary()
          ? 'SUIFORGE_E2E=1 but no sui CLI discoverable (PATH / SUIFORGE_SUI) — Move publish e2e skipped, NOT passed'
          : false,
    timeout: 600_000,
  },
  async (t) => {
    const { createFork } = await import('../dist/sdk/index.js');
    const { createTestHelpers } = await import('../dist/runner/index.js');
    const example = (await import('../examples/move-counter/counter.fork.js')).default;
    const gate0Engine = join(PRODUCT_ROOT, '..', 'gate0', 'sui-fork');
    const binaryPath =
      process.env.SUIFORGE_ENGINE ?? (existsSync(gate0Engine) ? gate0Engine : undefined);
    const dataDir = mkdtempSync(join(tmpdir(), 'suiforge-move-e2e-'));
    t.after(() => rmSync(dataDir, { recursive: true, force: true }));
    const fork = await createFork({
      checkpoint: 354795672,
      port: Number(process.env.SUIFORGE_E2E_PORT ?? 19300 + Math.floor(Math.random() * 400)),
      dataDir: join(dataDir, 'data'),
      seedAddresses: [ACTOR],
      seedObjects: ['0x6', '0x0000000020119106c5b3975355506a23a10162c37ffc21060b4674a15ee2bc08', '0x0000000c5a4c479d615ef1035833f6ff74146025f05c2acb11f0ea00ef4d664d', '0x000000113178144a1655a9f70c1627699092a806ea9786f17d147c824c040fd4', '0x000000160265166cc0bdeab883be21ca6e33cfe79e031f38912ddc18782201fd', '0x0000001686baad299be0b6995b4ab2601820cee180636056316953bb6926b901', '0x000000187a915bbe7e8f423351c7da6a08e65eedda06315c4c6c6ff172b41169', '0x0000001ecbda6d1b354b6ac5e8a52bc43734695f27968b88e767fdc2e86fbba7', '0x000000236e700d312bb6dde7321d1a53af7644aa113a586836bbc8a1c11c2b09', '0x000000345fc316402e1935f325a431a82ccefa75fc37a5a9ff7050d6dbcabf80', '0x000000366a2667fe6f5d47c145bbb31dbff25087970cdcdcb8297249de88c808', '0x0000003865526066a7e5b903aa93f56df3bfb51a97473b3979cbc0d3ef825a92', '0x0000004c7ad6ed4f2ae43638473fba93840b71e3c60fb2fcb7e96b8a75371e29', '0x0000004cacbdb429c139c05b6d0aa24b5c0d3b396ff620ec61bc841a91f648ef', '0x00000052101512b963fd178af5536375051b9f21abc9eb91a04ef1e1820c9652', '0x0000006a1b2bc2d048afa68bc813f583ade41367b231e082ee05ed3bca19ac20', '0x000000865a2f9b6200f39d490f69fd3284f2dfcb50e5a3f8c9aab5ec3600f488', '0x000000970470d3009cc5837ad6316db414029282198a93ae76ec77262ceaaead', '0x0000009747d10b12cec5bb3ad079916b138573595bcdb3251ae16bd1b2da644d', '0x000000a2091ed8c38cd03cc3ba2710f5dc4ee1ae682f62f5c103c112ea963ffb', '0x000000a36f1bd0ddf40c6c3fa31bc91660c7f57701a8be76f8cbd96bfd6dbdde', '0x000000b759a5410913f35416848074011d0a9894f6c8e415d7a336f34cfb8ebc', '0x000000b879736acc27b82d40d4f83d57befe6d6415698bb625dddb99c07d9f19', '0x000000b9ab049dc6a2f80e8d850888470d65084c08bfc499172af3cabbead88f', '0x000000bc744c6cfe3f27a6c9f36ed20fc136d9055167cfb13a784928d11ffcef', '0x000000c95314d0884f1590c0f901c1293028238fe92b3d5b9187bdab6a9c722a', '0x000000f5f2ce63b237ca8db75aa4e6d50b7c1a024a3749d077165b87c73bc57b', '0x000000f8853d5c14d636c8437c9b71abe31ccb6867eadeceefa938c8c2c4374c', '0x08b1511b7e46c89b8671b7acb3a7b2efc4e65e012ec1056d3b7cc2c4a89d3208', '0x159329f18666723ac63976d786481de6711bf7023842fdd1e05c02bd40b1cad7', '0x1a28fab971cab1fe47f0fefa54f2bd42f0b8370050502786a813513623562ad2', '0x2e9109f4e7e6ba814be8c55586101da21a3d6751db4767a5dda4289ab6afd013', '0x4a81ddf70ccd92ea1f6e82ea645253bd31b093b081a2046d49371fab6d035e6c', '0x52f533db84d408fc486ce27e51fa560119d345ab1049c5cd139c52b2a652e557', '0x57dc32c26283581ae2801ae7724482f1f2f1a40d57ae33c9af7a34b89c8831b9', '0x644adbee534030c5a8a2dad13d4a8ed87120679917a5e22e931a35f023441360', '0x72ec8b1a3b05584e4582b3662d8ff7c68a128d66fd35becafa8f3701982854b4', '0x7544a7601ce393b9effc7f1543dadad10d82b991cbd3c81e7a1c9b797afc60b9', '0x81201705ce6fe2096deb8b9c98e4e511fd57e21de850ab02dcb5ff8d51eb6571', '0x829839049a91800402f9c0c223055554d8fdac8f56d1fec9a645fbfa95b98245', '0xaa48eacfbf8c4fea8be85d514c99b4f6aa5a983e3282996c2521bc0593433a3a', '0xb9760434da08718cdd41eb133227fcc31f57009a5d82d2fa1418a26cdf9b6bee', '0xc8a7d67fc30d4acf60a7e7d1002c08c6756b9851c427822ae740476693606a63', '0xfa535b3b99a3c85c4fc22745a50a53e07eccdda69255aa20dce2dbbe61fccc0b'], // explicit coins: address seeding at old pin can be silently empty
      whale: ACTOR,
      binaryPath,
    });
    try {
      const status = await fork.status();
      assert.equal(status.forkedAtCheckpoint, 354795672);
      await example(fork, createTestHelpers(fork));
      const kinds = fork.journal.map((e) => e.kind);
      assert.ok(kinds.includes('move-publish'), `journal: ${kinds.join(',')}`);
      // Wave 7: live UpgradeCap e2e — publish fresh, upgrade the same
      // (compatible) sources, handle must move to a NEW package id.
      const { handleFromPublish, upgradePackage, inspectUpgradeCap } =
        await import('../dist/move/index.js');
      const actor = fork.as(ACTOR);
      const pub = await publishPackage(fork, actor, EXAMPLE_DIR, {
        recordPath: join(dataDir, 'Pub.fork.toml'),
      });
      assert.ok(pub.upgradeCapId, 'publish returned UpgradeCap');
      assert.deepEqual(pub.warnings, []);
      const handle = handleFromPublish(pub);
      const up = await upgradePackage(fork, actor, EXAMPLE_DIR, handle, {
        recordPath: join(dataDir, 'Pub.fork.toml'),
      });
      assert.notEqual(up.packageId, pub.packageId, 'upgrade mints new package id');
      assert.equal(handle.latestId, up.packageId);
      assert.equal(handle.originalId, pub.packageId);
      assert.equal(handle.version, 2);
      const cap = await inspectUpgradeCap(fork, pub.upgradeCapId);
      console.log(
        `[move-e2e] publish=${pub.packageId} cap=${pub.upgradeCapId} ` +
          `upgrade=${up.packageId} capVersion=${cap?.version} capPackage=${cap?.packageId}`,
      );
      assert.ok(
        fork.journal.map((e) => e.kind).includes('move-upgrade'),
        'upgrade journaled',
      );
    } finally {
      await fork.close();
    }
  },
);

// ---------------------------------------------------------- Wave 3 (GAP 10)

test('GAP 10: SUI_COMPILER_PIN stays in sync with ENGINE_PIN', async () => {
  const { SUI_COMPILER_PIN } = await import('../dist/move/index.js');
  const { ENGINE_PIN, pinnedEngineVersion } = await import('../dist/engine/index.js');
  assert.equal(SUI_COMPILER_PIN, pinnedEngineVersion());
  assert.equal(ENGINE_PIN.tag, `mainnet-v${SUI_COMPILER_PIN}`);
});

test('GAP 10: probeSuiCompiler — version, broken named, absent, no PATH fallthrough', async (t) => {
  const { probeSuiCompiler } = await import('../dist/move/index.js');
  const good = mockSui(t, 'echo "sui 1.85.3-abc123"');
  const info = await probeSuiCompiler(good);
  assert.equal(info.version, '1.85.3-abc123');
  assert.equal(info.source, 'explicit');
  assert.match(info.raw, /sui 1\.85\.3/);

  const broken = await probeSuiCompiler(join(EXAMPLE_DIR, 'no-such-sui'));
  assert.equal(broken.version, null);
  assert.ok(broken.error, 'broken named binary reports error, not null info');

  const absent = await probeSuiCompiler(undefined, {
    env: { PATH: '' },
    allowDevFallback: false,
  });
  assert.equal(absent, null);

  // Set-but-broken SUIFORGE_SUI must not fall through to a PATH sui.
  const envBroken = await probeSuiCompiler(undefined, {
    env: { SUIFORGE_SUI: join(EXAMPLE_DIR, 'no-such-sui'), PATH: process.env.PATH },
    allowDevFallback: false,
  });
  assert.equal(envBroken.source, 'env');
  assert.equal(envBroken.version, null);
});

test('GAP 10: buildPackage records suiVersion; probe failure is not fatal', async (t) => {
  const dir = tempPackage(t);
  const versioned = mockSui(
    t,
    `if [ "$1" = "--version" ]; then echo "sui 1.85.3-abc123"; exit 0; fi\n` +
      `printf '%s' '${BUILD_JSON}'`,
  );
  const built = await buildPackage(dir, { suiBin: versioned });
  assert.equal(built.suiVersion, '1.85.3-abc123');
  assert.match(built.suiVersionRaw, /1\.85\.3/);

  // Mock with no version output (prints build JSON for --version too):
  // version records null, build still succeeds.
  const unversioned = mockSui(t, `printf '%s' '${BUILD_JSON}'`);
  const built2 = await buildPackage(dir, { suiBin: unversioned });
  assert.equal(built2.suiVersion, null);
  assert.deepEqual(built2.modules, ['oRzrCw==']);
});

test('GAP 10: expectedSuiVersion mismatch rejects before compiling', async (t) => {
  const dir = tempPackage(t);
  const argsFile = join(dir, 'build-args.txt');
  const suiBin = mockSui(
    t,
    `if [ "$1" = "--version" ]; then echo "sui 1.80.0-abc"; exit 0; fi\n` +
      `printf '%s\\n' "$@" > ${JSON.stringify(argsFile)}\n` +
      `printf '%s' '${BUILD_JSON}'`,
  );
  await assert.rejects(
    buildPackage(dir, { suiBin, expectedSuiVersion: '1.85.3' }),
    /does not match expected 1\.85\.3/,
  );
  assert.equal(existsSync(argsFile), false, 'compiler build never ran');
  // Suffix-tolerant match passes.
  const ok = await buildPackage(dir, { suiBin, expectedSuiVersion: '1.80.0' });
  assert.equal(ok.suiVersion, '1.80.0-abc');
});

test('GAP 10: publish record + journal carry compiler version (not path)', async (t) => {
  const dir = tempPackage(t);
  const suiBin = mockSui(
    t,
    `if [ "$1" = "--version" ]; then echo "sui 1.85.3-abc123"; exit 0; fi\n` +
      `printf '%s' '${BUILD_JSON}'`,
  );
  const recordPath = join(dir, '.suiforge', 'Pub.fork.toml');
  const journalEntries = [];
  const fork = {
    rpcUrl: 'http://127.0.0.1:19000',
    logJournal: (kind, detail, digest) => journalEntries.push({ kind, detail, digest }),
    status: async () => ({ forkedAtCheckpoint: 354795672 }),
  };
  const actor = {
    address: ACTOR,
    execute: async () => ({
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
    }),
  };
  const res = await publishPackage(fork, actor, dir, { suiBin, recordPath });
  assert.equal(res.built.suiVersion, '1.85.3-abc123');
  const record = readFileSync(recordPath, 'utf8');
  assert.ok(record.includes('compiler_version = "1.85.3-abc123"'), record);
  assert.ok(record.includes('compiler_build_env = "mainnet"'), record);
  assert.ok(!record.includes(suiBin), 'binary path not recorded');
  assert.ok(journalEntries.some((e) => /compiler sui 1\.85\.3-abc123/.test(e.detail)));
});

// ---------------------------------------------------------- Wave 7 (Track 6)

test('wave7: buildPackage rejects malformed digest / dependency ids', async (t) => {
  const dir = tempPackage(t);
  const badDigest = mockSui(t, `printf '%s' '{"modules":["oRzrCw=="],"dependencies":["0x2"],"digest":[1,2,3]}'`);
  await assert.rejects(buildPackage(dir, { suiBin: badDigest }), /malformed digest/);
  const badDep = mockSui(t, `printf '%s' '{"modules":["oRzrCw=="],"dependencies":["0x0000"],"digest":[${Array(32).fill(1).join(',')}]}'`);
  await assert.rejects(buildPackage(dir, { suiBin: badDep }), /malformed dependency/);
});

test('wave7: publish record-append failure warns, never throws post-execute', async (t) => {
  const dir = tempPackage(t);
  const suiBin = mockSui(t, `printf '%s' '${BUILD_JSON}'`);
  const blocker = join(dir, 'blocker');
  writeFileSync(blocker, 'not a directory');
  const actor = {
    address: ACTOR,
    execute: async () => ({
      digest: 'PublishDigestWave7',
      effects: { changedObjects: [
        { objectId: PKG_ID, inputState: 1, outputState: 3, idOperation: 2, outputOwner: { kind: 4 } },
        { objectId: CAP_ID, inputState: 1, outputState: 2, idOperation: 2,
          outputOwner: { kind: 1, address: ACTOR }, objectType: '0x2::package::UpgradeCap' },
      ] },
    }),
  };
  const res = await publishPackage(null, actor, dir, {
    suiBin,
    recordPath: join(blocker, 'Pub.fork.toml'),
  });
  assert.equal(res.packageId, PKG_ID, 'executed publish still returns packageId');
  assert.equal(res.recordPath, undefined);
  assert.equal(res.warnings.length, 1);
  assert.match(res.warnings[0], /DID execute.*do not retry/);
});

test('wave7 safety: no src/ invocation of sui client publish/upgrade', async () => {
  const { readdirSync, readFileSync: rf } = await import('node:fs');
  const files = [];
  const walk = (d) => {
    for (const e of readdirSync(d, { withFileTypes: true })) {
      const p = join(d, e.name);
      if (e.isDirectory()) walk(p);
      else if (e.name.endsWith('.ts')) files.push(p);
    }
  };
  walk(join(PRODUCT_ROOT, 'src'));
  assert.ok(files.length > 10);
  for (const f of files) {
    const src = rf(f, 'utf8');
    assert.ok(
      !/['"]client['"]\s*,\s*['"](publish|upgrade)['"]/.test(src),
      `${f} must never invoke sui client publish/upgrade`,
    );
    assert.ok(
      !/execFile\([^)]*['"]client['"]/.test(src),
      `${f} must never execFile sui client`,
    );
  }
  // The one compiler invocation site is move build with safe flags.
  const moveSrc = rf(join(PRODUCT_ROOT, 'src/move/index.ts'), 'utf8');
  assert.match(moveSrc, /'--client\.config'/);
  assert.match(moveSrc, /--no-tree-shaking/);
});

test('wave7: templates compile with real compiler (skips without sui CLI)', async (t) => {
  if (!findSuiBinary()) {
    t.skip('no sui CLI discoverable (PATH / SUIFORGE_SUI / dev fallback) — template compile NOT verified');
    return;
  }
  for (const name of ['attacker-package', 'fake-coin', 'flash-loan']) {
    const dir = join(PRODUCT_ROOT, 'templates', name);
    const hadLock = existsSync(join(dir, 'Move.lock'));
    t.after(() => {
      rmSync(join(dir, 'build'), { recursive: true, force: true });
      if (!hadLock) rmSync(join(dir, 'Move.lock'), { force: true });
    });
    const before = await hashFileIfExists(join(dir, 'Published.toml'));
    const built = await buildPackage(dir);
    assert.ok(built.modules.length >= 1, `${name}: ${built.modules.length} module(s)`);
    assert.equal(built.digest.length, 32, `${name} digest`);
    assert.equal(await hashFileIfExists(join(dir, 'Published.toml')), before,
      `${name}: Published.toml untouched`);
    console.log(`[template] ${name} modules=${built.modules.length} compiler=${built.suiVersion}`);
  }
});
