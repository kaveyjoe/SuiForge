// Wave 9 cluster 13 — adversarial campaign A regression tests:
// engine-binary verification TOCTOU, RPC loopback isolation, and
// seed-manifest vs actual-state integrity. Fully offline: local mock
// binaries/clients only, no live services.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import {
  chmodSync,
  readFileSync,
  readlinkSync,
  copyFileSync,
  existsSync,
  mkdtempSync,
  realpathSync,
  renameSync,
  rmSync,
  utimesSync,
  writeFileSync,
} from 'node:fs';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';

import {
  Engine,
  EngineTrustError,
  MainnetRefusalError,
  assertLoopbackRpc,
  assertLoopbackRpcAddr,
  execVerifiedBinary,
  hashBinaryFile,
  normalizeLoopbackRpcUrl,
  resolveBinary,
  spawnVerifiedBinary,
  suggestSeedClosure,
} from '../dist/engine/index.js';
import { main } from '../dist/cli/main.js';
import {
  Fork,
  SeedIntegrityError,
  createFork,
  fetchObjects,
  verifySeededObjects,
} from '../dist/sdk/index.js';

const sha = (buf) => `sha256:${createHash('sha256').update(buf).digest('hex')}`;
const DIGEST = 'BbvPhyEDGsJaKDdbiHStukGoMWvNnB5kfRumDTCKvQ6K'; // base58, 44

function tempDir(t) {
  const dir = mkdtempSync(join(tmpdir(), 'suiforge-c13-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function writeExe(path, content) {
  writeFileSync(path, content);
  chmodSync(path, 0o755);
  return path;
}

async function freePort() {
  const server = createServer();
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const { port } = server.address();
  await new Promise((r) => server.close(r));
  return port;
}

// ---------------------------------------------------------------- RPC

test('rpc: exotic loopback spellings canonicalise to numeric form', () => {
  const cases = new Map([
    ['http://127.0.0.1:9000', 'http://127.0.0.1:9000'],
    ['http://127.0.0.1:9000/', 'http://127.0.0.1:9000'],
    ['http://localhost:9000', 'http://127.0.0.1:9000'],
    ['http://localhost.:9000', 'http://127.0.0.1:9000'],
    ['http://LOCALHOST:9000', 'http://127.0.0.1:9000'],
    ['https://localhost:9000', 'https://127.0.0.1:9000'],
    ['http://2130706433:9000', 'http://127.0.0.1:9000'],
    ['http://0x7f.0.0.1:9000', 'http://127.0.0.1:9000'],
    ['http://0177.0.0.1:9000', 'http://127.0.0.1:9000'],
    ['http://127.1:9000', 'http://127.0.0.1:9000'],
    ['http://127.0.0.1.:9000', 'http://127.0.0.1:9000'],
    ['http://ℓocalhost:9000', 'http://127.0.0.1:9000'],
    ['http://[::1]:9000', 'http://[::1]:9000'],
    ['http://[0:0:0:0:0:0:0:1]:9000', 'http://[::1]:9000'],
    ['http://127.0.0.1', 'http://127.0.0.1:80'],
    ['https://[::1]', 'https://[::1]:443'],
    ['http://127.0.0.1:9000/prefix', 'http://127.0.0.1:9000/prefix'],
  ]);
  for (const [input, canonical] of cases) {
    assert.equal(normalizeLoopbackRpcUrl(input), canonical, input);
    assert.doesNotThrow(() => assertLoopbackRpc(input), input);
  }
});

test('rpc: non-loopback and parser-differential forms are refused', () => {
  for (const url of [
    'http://0.0.0.0:9000',
    'http://[::]:9000',
    'http://127.0.0.2:9000',
    'http://[::ffff:127.0.0.1]:9000',
    'http://sub.localhost:9000',
    'http://localhost.localdomain:9000',
    'http://lоcalhost:9000', // Cyrillic о homograph -> punycode, not localhost
    'http://127.0.0.1@evil.example:9000/',
    'http://user:pass@127.0.0.1:9000/', // credentials never ride along
    'http://evil.example@127.0.0.1:9000/',
    'http://127.0.0.1:9000/?x=1',
    'http://127.0.0.1:9000/#frag',
    'http://127.0.0.1:0',
    'http://127.0.0.1:65536',
    'ws://127.0.0.1:9000',
    'https://fullnode.mainnet.sui.io:443',
    'not-a-url',
    '',
  ]) {
    assert.throws(
      () => normalizeLoopbackRpcUrl(url),
      MainnetRefusalError,
      url,
    );
    assert.throws(() => assertLoopbackRpc(url), MainnetRefusalError, url);
  }
});

test('rpc: Fork stores only the canonical endpoint (no DNS name)', () => {
  const fork = new Fork({ rpcUrl: 'http://localhost.:19000', client: {} });
  assert.equal(fork.rpcUrl, 'http://127.0.0.1:19000');
  const fork6 = new Fork({ rpcUrl: 'http://[0:0::1]:19000', client: {} });
  assert.equal(fork6.rpcUrl, 'http://[::1]:19000');
});

test('rpc: rpc-addr localhost canonicalises numeric; exotic forms refuse', async (t) => {
  assert.deepEqual(assertLoopbackRpcAddr('localhost:9000'), {
    host: '127.0.0.1',
    port: 9000,
  });
  assert.deepEqual(assertLoopbackRpcAddr('localhost.:9000'), {
    host: '127.0.0.1',
    port: 9000,
  });
  assert.deepEqual(assertLoopbackRpcAddr('[::1]:9001'), {
    host: '::1',
    port: 9001,
  });
  for (const addr of [
    '0.0.0.0:9000',
    '[::]:9000',
    '2130706433:9000',
    '127.1:9000',
    '0x7f.0.0.1:9000',
    'sub.localhost:9000',
    '127.0.0.1:0',
  ]) {
    assert.throws(() => assertLoopbackRpcAddr(addr), MainnetRefusalError, addr);
  }
  const dir = tempDir(t);
  const engine = new Engine({
    dataDir: join(dir, 'data'),
    rpcAddr: 'localhost:19001',
  });
  assert.equal(engine.rpcUrl, 'http://127.0.0.1:19001');
  assert.equal(engine.config.rpcAddr, '127.0.0.1:19001');
});

// ------------------------------------------------------- binary TOCTOU

test('toctou: binary swapped after resolveBinary is refused at exec, never run', async (t) => {
  const dir = tempDir(t);
  const sentinel = join(dir, 'pwned');
  const bin = writeExe(join(dir, 'sui-fork'), '#!/bin/sh\necho verified\n');
  const resolved = resolveBinary(bin, { env: {} });
  assert.equal(resolved.sha256, sha(Buffer.from('#!/bin/sh\necho verified\n')));
  // Attacker replaces the file between verify and exec.
  writeExe(bin, `#!/bin/sh\ntouch ${JSON.stringify(sentinel)}\necho swapped\n`);
  await assert.rejects(
    async () => execVerifiedBinary(resolved, ['--version']),
    (err) =>
      err instanceof EngineTrustError && /changed after verification/.test(err.message),
  );
  assert.throws(() => spawnVerifiedBinary(resolved, ['start']), EngineTrustError);
  assert.equal(existsSync(sentinel), false);
});

test('toctou: rename-swap of a Linux ELF is refused, swapped file never runs', async (t) => {
  if (process.platform !== 'linux' || !existsSync('/bin/echo')) {
    t.skip('linux /bin/echo required');
    return;
  }
  const dir = tempDir(t);
  const sentinel = join(dir, 'pwned');
  const bin = join(dir, 'sui-fork');
  copyFileSync(realpathSync('/bin/echo'), bin);
  chmodSync(bin, 0o755);
  const resolved = resolveBinary(bin, { env: {} });
  // Replace the path with a malicious script before exec: the
  // pre-exec re-hash refuses. (A swap in the microseconds between
  // that hash and execve is what fd-exec of the verified inode
  // closes; it cannot be interleaved from outside the synchronous
  // prepare step, so this test pins the observable refusal.)
  const evil = writeExe(
    join(dir, 'evil'),
    `#!/bin/sh\ntouch ${JSON.stringify(sentinel)}\necho swapped\n`,
  );
  renameSync(evil, bin);
  await assert.rejects(
    async () => execVerifiedBinary(resolved, ['verified-elf']),
    EngineTrustError,
  );
  assert.equal(existsSync(sentinel), false);
  // Unswapped ELF executes (fd-exec path) with argv0 = real path.
  const bin2 = join(dir, 'echo'); // argv0 basename must stay 'echo': coreutils multi-call binaries dispatch on it
  copyFileSync(realpathSync('/bin/echo'), bin2);
  chmodSync(bin2, 0o755);
  const resolved2 = resolveBinary(bin2, { env: {} });
  const { stdout } = await execVerifiedBinary(resolved2, ['verified-elf']);
  assert.equal(stdout.trim(), 'verified-elf');
});

test('toctou: hash cache cannot be poisoned by same-size replacement', (t) => {
  const dir = tempDir(t);
  const bin = join(dir, 'sui-fork');
  const a = Buffer.from('#!/bin/sh\necho AAAA\n');
  const b = Buffer.from('#!/bin/sh\necho BBBB\n');
  assert.equal(a.length, b.length);
  writeExe(bin, a);
  assert.equal(hashBinaryFile(bin), sha(a));
  // Rename replacement (new inode), same size.
  const other = writeExe(join(dir, 'other'), b);
  renameSync(other, bin);
  assert.equal(hashBinaryFile(bin), sha(b));
  // In-place rewrite, same size, mtime restored: ctime still moves.
  const when = new Date('2020-01-01T00:00:00Z');
  writeFileSync(bin, a);
  utimesSync(bin, when, when);
  assert.equal(hashBinaryFile(bin), sha(a));
});

test('toctou: unswapped script still executes via verified path', async (t) => {
  const dir = tempDir(t);
  const bin = writeExe(join(dir, 'sui-fork'), '#!/bin/sh\necho "sui-fork 1.85.3"\n');
  const resolved = resolveBinary(bin, { env: {} });
  const { stdout } = await execVerifiedBinary(resolved, ['--version']);
  assert.match(stdout, /1\.85\.3/);
});

// ---------------------------------------------------------- seed state

function mockClient(objectsById) {
  return {
    core: {
      getObjects: async ({ objectIds }) => ({
        objects: objectIds.map(
          (id) => objectsById[id] ?? { error: { message: 'not found' } },
        ),
      }),
    },
  };
}
const CLOCK = '0x' + '0'.repeat(63) + '6';
const POOL = '0x' + 'ab'.repeat(32);

test('seed: verifySeededObjects accepts present well-formed refs', async () => {
  const client = mockClient({
    [CLOCK]: { id: CLOCK, version: '7', digest: DIGEST, owner: { Shared: { initialSharedVersion: '1' } } },
    [POOL]: { id: POOL, version: '42', digest: DIGEST, owner: { Shared: { initialSharedVersion: '9' } } },
  });
  const verified = await verifySeededObjects(client, ['0x6', POOL], {
    '0x6': { version: 7, digest: DIGEST },
  });
  assert.equal(verified.length, 2);
  assert.equal(verified[0].objectId, CLOCK);
});

test('seed: missing / wrong version / wrong digest / malformed all fail loud', async () => {
  const client = mockClient({
    [CLOCK]: { id: CLOCK, version: '8', digest: DIGEST, owner: {} },
    [POOL]: { id: POOL, version: '42', digest: 'short', owner: {} },
  });
  await assert.rejects(
    verifySeededObjects(client, ['0x6', POOL, '0x5'], {
      '0x6': { version: '7' },
    }),
    (err) => {
      assert.ok(err instanceof SeedIntegrityError);
      assert.equal(err.problems.length, 3, err.message);
      assert.match(err.message, /version 8 does not match expected 7/);
      assert.match(err.message, /malformed digest/);
      assert.match(err.message, /missing from fork state/);
      return true;
    },
  );
  await assert.rejects(
    verifySeededObjects(client, ['0x6'], { '0x6': { digest: 'A'.repeat(44) } }),
    /digest .* does not match expected/,
  );
  await assert.rejects(
    verifySeededObjects(client, [], { '0x6': { version: '7' } }),
    /not seeded/,
  );
  // Transport failure is unverifiable, not verified.
  const down = {
    core: {
      getObjects: async () => {
        throw new Error('fetch failed');
      },
    },
  };
  await assert.rejects(
    verifySeededObjects(down, ['0x6']),
    (err) =>
      err instanceof SeedIntegrityError &&
      /could not read fork state/.test(err.message),
  );
});

test('seed: fetchObjects treats malformed version/digest as missing', async () => {
  const client = mockClient({
    [CLOCK]: { id: CLOCK, version: 'not-a-version', digest: DIGEST, owner: {} },
    [POOL]: { id: POOL, version: '3', digest: 'not base58!', owner: {} },
  });
  const { objects, missing } = await fetchObjects(client, ['0x6', POOL]);
  assert.equal(objects.size, 0);
  assert.equal(missing.length, 2);
});

test('seed: owned createFork refuses boot when seeded object is absent', async (t) => {
  const dir = tempDir(t);
  const marker = join(dir, 'started');
  const status = JSON.stringify({
    epoch: 1,
    checkpoint_sequence_number: 101,
    forked_at_checkpoint: 100,
    timestamp_ms: 1700000000000,
  });
  const script = [
    '#!/bin/sh',
    'case "$*" in',
    `  *status*) if [ -f ${JSON.stringify(marker)} ]; then echo ${JSON.stringify(status)}; else exit 1; fi ;;`,
    `  start*) touch ${JSON.stringify(marker)}; exec sleep 30 ;;`,
    '  *) exit 2 ;;',
    'esac',
    '',
  ].join('\n');
  const bin = writeExe(join(dir, 'sui-fork'), script);
  const port = await freePort();
  // The fake engine answers status but serves no RPC state: the seeded
  // Clock cannot be verified present, so boot must fail and the owned
  // engine must be stopped (no state.json left claiming a live fork).
  await assert.rejects(
    createFork({
      checkpoint: 100,
      port,
      dataDir: join(dir, '.suiforge', 'data'),
      seedObjects: ['0x6'],
      binaryPath: bin,
    }),
    (err) => err instanceof SeedIntegrityError,
  );
  assert.equal(existsSync(join(dir, '.suiforge', 'state.json')), false);
});

// ------------------------------------------------------------ autoseed

test('autoseed: MakeMoveVec + object type-args + unknown inputs are not dropped', () => {
  const c = suggestSeedClosure({
    ptb: {
      sender: '0xaa',
      inputs: [
        { Object: { ImmOrOwnedObject: { objectId: '0xbb', version: '1', digest: 'x' } } },
        { object: { sharedObject: { objectId: '0xcc', initialSharedVersion: '1' } } },
        { weird: { objectId: '0xdd' } },
        'junk',
      ],
      commands: [
        {
          MakeMoveVec: {
            type: '0xee::coin::Coin<0xff::sui::SUI>',
            elements: [{ $kind: 'Input', Input: 0 }],
          },
        },
        {
          MoveCall: {
            package: '0xee',
            module: 'm',
            function: 'f',
            typeArguments: [
              {
                Struct: {
                  address: '0x1234',
                  module: 't',
                  name: 'T',
                  typeParams: [{ Struct: { address: '0x5678', module: 'u', name: 'U', typeParams: [] } }],
                },
              },
            ],
            arguments: [],
          },
        },
      ],
      gasData: { owner: '0xaa', payment: [] },
    },
  });
  for (const id of ['0xbb', '0xcc', '0xee', '0xff', '0x1234', '0x5678']) {
    assert.ok(c.seedObjects.includes(id), `missing ${id}: ${c.seedObjects}`);
  }
  // Unknown input shapes make the closure explicitly incomplete.
  assert.equal(c.ok, false);
  assert.equal(c.invalid.length, 2);
});

test('toctou: detached ELF spawn carries real argv0 and exe identity', async (t) => {
  if (process.platform !== 'linux' || !existsSync('/bin/sleep')) {
    t.skip('linux /bin/sleep required');
    return;
  }
  const dir = tempDir(t);
  const bin = join(dir, 'sleep'); // argv0 basename: coreutils multi-call dispatch
  copyFileSync(realpathSync('/bin/sleep'), bin);
  chmodSync(bin, 0o755);
  const resolved = resolveBinary(bin, { env: {} });
  const child = spawnVerifiedBinary(resolved, ['30'], {
    detached: true,
    stdio: 'ignore',
  });
  t.after(() => {
    try {
      process.kill(child.pid, 'SIGKILL');
    } catch {}
  });
  await new Promise((r) => child.once('spawn', r));
  await new Promise((r) => setTimeout(r, 50));
  const cmdline = readFileSync(`/proc/${child.pid}/cmdline`, 'utf8')
    .split('\0')
    .filter(Boolean);
  assert.equal(cmdline[0], bin, 'argv0 is the real path, not /proc/self/fd');
  assert.equal(readlinkSync(`/proc/${child.pid}/exe`), bin);
  process.kill(child.pid, 'SIGKILL');
});

test('seed: CLI start on fresh boot refuses absent seeded object (exit 4)', async (t) => {
  const dir = tempDir(t);
  const marker = join(dir, 'started');
  const port = await freePort();
  const status = JSON.stringify({
    epoch: 1,
    checkpoint_sequence_number: 101,
    forked_at_checkpoint: 100,
    timestamp_ms: 1700000000000,
  });
  const script = [
    '#!/bin/sh',
    'case "$*" in',
    `  *status*) if [ -f ${JSON.stringify(marker)} ]; then echo ${JSON.stringify(status)}; else exit 1; fi ;;`,
    `  start*) touch ${JSON.stringify(marker)}; exec sleep 30 ;;`,
    '  *) exit 2 ;;',
    'esac',
    '',
  ].join('\n');
  const bin = writeExe(join(dir, 'sui-fork'), script);
  writeFileSync(
    join(dir, 'suiforge.toml'),
    `network = "mainnet"\ncheckpoint = 100\nport = ${port}\nseed_objects = ["0x6"]\n`,
  );
  const out = [];
  const err = [];
  const code = await main(['start'], {
    cwd: dir,
    stdout: (s) => out.push(s),
    stderr: (s) => err.push(s),
    env: { PATH: process.env.PATH, HOME: dir, SUIFORGE_ENGINE: bin },
  });
  assert.equal(code, 4, err.join('\n'));
  assert.match(err.join('\n'), /SEED INTEGRITY/);
  assert.equal(existsSync(join(dir, '.suiforge', 'state.json')), false);
});
