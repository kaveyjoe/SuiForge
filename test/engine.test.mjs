import assert from 'node:assert/strict';
import { chmodSync, existsSync, mkdtempSync, rmSync, writeFileSync, mkdirSync } from 'node:fs';
import { createServer } from 'node:net';
import { spawn } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { gzipSync } from 'node:zlib';

import {
  ENGINE_PIN,
  Engine,
  MainnetRefusalError,
  assertLoopbackRpc,
  assertLoopbackRpcAddr,
  extractTarGzEntry,
  findBinary,
  readState,
} from '../dist/engine/index.js';

test('ENGINE_PIN shape: pinned tag and sha256 digests', () => {
  assert.equal(ENGINE_PIN.tag, 'mainnet-v1.85.3');
  assert.equal(
    ENGINE_PIN.manifestDigest,
    'sha256:14b9567daae9a0551a5a3e80023fb530dc6c67fd78a43fc55d02ac5491c3fa14',
  );
  assert.equal(
    ENGINE_PIN.layerDigest,
    'sha256:7733b197e9174a4d0d83624e4addd543bd38423f1a6ccf8da37dc0878a5b4e16',
  );
  assert.equal(
    ENGINE_PIN.binarySha256,
    'sha256:f80b43e8938405899d3faaf4f4d442c2e2581dc16c80381cdc6fc28aa2bf7a3f',
  );
  for (const digest of [
    ENGINE_PIN.manifestDigest,
    ENGINE_PIN.layerDigest,
    ENGINE_PIN.binarySha256,
  ]) {
    assert.match(digest, /^sha256:[0-9a-f]{64}$/);
  }
});

test('assertLoopbackRpc accepts loopback endpoints', () => {
  for (const url of [
    'http://127.0.0.1:9000',
    'http://127.0.0.1:19000/',
    'http://localhost:9000',
    'https://localhost:9000',
    'http://[::1]:9000',
  ]) {
    assert.doesNotThrow(() => assertLoopbackRpc(url), url);
  }
});

test('assertLoopbackRpc refuses mainnet and every non-loopback endpoint', () => {
  for (const url of [
    'https://fullnode.mainnet.sui.io:443',
    'https://fullnode.testnet.sui.io:443',
    'http://0.0.0.0:9000',
    'http://192.168.1.10:9000',
    'http://10.0.0.5:9000',
    'http://127.0.0.2:9000', // loopback /8 but not in the exact allowlist
    'https://example.com:9000',
    'ws://127.0.0.1:9000',
    'not-a-url',
    '',
  ]) {
    assert.throws(
      () => assertLoopbackRpc(url),
      (err) => err instanceof MainnetRefusalError && err.name === 'MainnetRefusalError',
      url,
    );
  }
});

test('assertLoopbackRpcAddr refuses non-loopback binds', () => {
  assert.deepEqual(assertLoopbackRpcAddr('127.0.0.1:9000'), {
    host: '127.0.0.1',
    port: 9000,
  });
  assert.deepEqual(assertLoopbackRpcAddr('[::1]:9001'), { host: '::1', port: 9001 });
  for (const addr of ['0.0.0.0:9000', '192.168.0.2:9000', 'fullnode.mainnet.sui.io:443', '127.0.0.1:0', '127.0.0.1']) {
    assert.throws(() => assertLoopbackRpcAddr(addr), MainnetRefusalError, addr);
  }
});

test('findBinary: explicit path and $SUIFORGE_ENGINE win; broken named binary -> null', () => {
  const dir = mkdtempSync(join(tmpdir(), 'suiforge-engine-test-'));
  const fake = join(dir, 'sui-fork');
  writeFileSync(fake, '#!/bin/sh\necho sui-fork 1.85.3-test\n');
  chmodSync(fake, 0o755);
  const saved = process.env.SUIFORGE_ENGINE;
  try {
    process.env.SUIFORGE_ENGINE = fake;
    assert.equal(findBinary(), fake);
    assert.equal(findBinary(fake), fake);
    // Explicit beats env.
    process.env.SUIFORGE_ENGINE = join(dir, 'does-not-exist');
    assert.equal(findBinary(fake), fake);
    // Named-but-broken must not silently fall through to another binary.
    assert.equal(findBinary(), null);
    assert.equal(findBinary(join(dir, 'nope')), null);
    const notExecutable = join(dir, 'not-executable');
    writeFileSync(notExecutable, 'x');
    chmodSync(notExecutable, 0o644);
    assert.equal(findBinary(notExecutable), null);
  } finally {
    if (saved === undefined) delete process.env.SUIFORGE_ENGINE;
    else process.env.SUIFORGE_ENGINE = saved;
    rmSync(dir, { recursive: true, force: true });
  }
});

test('Engine config: default port 9000, custom port, loopback-only rpcAddr, seed dedupe', () => {
  const dir = mkdtempSync(join(tmpdir(), 'suiforge-engine-test-'));
  try {
    const def = new Engine({ dataDir: join(dir, '.suiforge', 'data') });
    assert.equal(def.rpcUrl, 'http://127.0.0.1:9000');
    assert.equal(def.config.network, 'mainnet');

    const custom = new Engine({
      dataDir: join(dir, '.suiforge', 'data'),
      port: 19001,
      checkpoint: 354795672,
      seedAddresses: ['0xabc', '0xABC', '0x123'],
      seedObjects: ['0x6'],
    });
    assert.equal(custom.rpcUrl, 'http://127.0.0.1:19001');
    assert.deepEqual(custom.config.seedAddresses, ['0xabc', '0x123']);
    assert.deepEqual(custom.config.seedObjects, ['0x6']);

    assert.throws(
      () => new Engine({ dataDir: join(dir, 'd'), rpcAddr: '0.0.0.0:9000' }),
      MainnetRefusalError,
    );
    assert.throws(
      () => new Engine({ dataDir: join(dir, 'd'), rpcAddr: '192.168.1.5:9000' }),
      MainnetRefusalError,
    );
    assert.throws(() => new Engine({ dataDir: join(dir, 'd'), port: 0 }), /invalid port/);
    assert.throws(
      () => new Engine({ dataDir: join(dir, 'd'), seedAddresses: ['not-hex'] }),
      /invalid seed address/,
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('readState: reads <dir>/state.json, null when missing/corrupt', () => {
  const dir = mkdtempSync(join(tmpdir(), 'suiforge-engine-test-'));
  try {
    assert.equal(readState(dir), null);
    writeFileSync(join(dir, 'state.json'), JSON.stringify({ pid: 123, rpcUrl: 'http://127.0.0.1:9000' }));
    assert.equal(readState(dir).pid, 123);
    assert.equal(readState(join(dir, 'state.json')).pid, 123);
    writeFileSync(join(dir, 'state.json'), '{corrupt');
    assert.equal(readState(dir), null);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

/** Build a minimal ustar archive in memory (no deps), like an image layer. */
function makeTarGz(entries) {
  const blocks = [];
  for (const { name, data, prefix } of entries) {
    const body = Buffer.isBuffer(data) ? data : Buffer.from(data);
    const header = Buffer.alloc(512);
    header.write(name, 0, 100, 'utf8');
    header.write('0000755\0', 100, 8, 'ascii');
    header.write('0000000\0', 108, 8, 'ascii');
    header.write('0000000\0', 116, 8, 'ascii');
    header.write(body.length.toString(8).padStart(11, '0') + '\0', 124, 12, 'ascii');
    header.write('00000000000\0', 136, 12, 'ascii');
    header.write('        ', 148, 8, 'ascii');
    header.write('0', 156, 1, 'ascii');
    header.write('ustar\0', 257, 6, 'ascii');
    if (prefix) header.write(prefix, 345, 155, 'utf8');
    let checksum = 0;
    for (const b of header) checksum += b;
    header.write(checksum.toString(8).padStart(6, '0') + '\0 ', 148, 8, 'ascii');
    blocks.push(header, body);
    const pad = (512 - (body.length % 512)) % 512;
    if (pad) blocks.push(Buffer.alloc(pad));
  }
  blocks.push(Buffer.alloc(1024));
  return gzipSync(Buffer.concat(blocks));
}

test('extractTarGzEntry: finds usr/local/bin/sui-fork, ignores decoys, null when absent', () => {
  const payload = Buffer.from('\x7fELF-fake-sui-fork-binary');
  const layer = makeTarGz([
    { name: 'usr/local/bin/other-tool', data: 'decoy' },
    { name: './usr/local/bin/sui-fork', data: payload },
    { name: 'etc/hosts', data: '127.0.0.1 localhost' },
  ]);
  assert.deepEqual(extractTarGzEntry(layer, 'usr/local/bin/sui-fork'), payload);
  assert.equal(extractTarGzEntry(layer, 'usr/local/bin/missing'), null);

  // ustar prefix field (long paths split prefix/name).
  const prefixed = makeTarGz([
    { name: 'sui-fork', prefix: 'usr/local/bin', data: payload },
  ]);
  assert.deepEqual(extractTarGzEntry(prefixed, 'usr/local/bin/sui-fork'), payload);
});

async function freePort() {
  const server = createServer();
  await new Promise((resolvePromise) => server.listen(0, '127.0.0.1', resolvePromise));
  const { port } = server.address();
  await new Promise((resolvePromise) => server.close(resolvePromise));
  return port;
}

const e2eEnabled = process.env.SUIFORGE_E2E === '1';

test(
  'e2e: boot pinned fork, warp, advance checkpoint, stop',
  { skip: e2eEnabled ? false : 'set SUIFORGE_E2E=1 (and SUIFORGE_ENGINE) to run', timeout: 240_000 },
  async () => {
    assert.ok(
      process.env.SUIFORGE_ENGINE,
      'SUIFORGE_E2E=1 requires SUIFORGE_ENGINE pointing at a sui-fork binary',
    );
    const dir = mkdtempSync(join(tmpdir(), 'suiforge-engine-e2e-'));
    const dataDir = join(dir, '.suiforge', 'data');
    mkdirSync(dataDir, { recursive: true });
    const port = await freePort();
    const engine = new Engine({
      network: 'mainnet',
      checkpoint: 354795672,
      port,
      dataDir,
      binaryPath: process.env.SUIFORGE_ENGINE,
    });
    try {
      const status = await engine.start();
      assert.equal(status.forkedAtCheckpoint, 354795672);
      assert.ok(status.epoch > 0, `epoch ${status.epoch}`);
      assert.ok(status.checkpoint >= 354795672);
      assert.ok(status.timestampMs > 0);
      assert.equal(status.rpcUrl, `http://127.0.0.1:${port}`);
      assert.ok(status.pid > 0);
      assert.equal(await engine.isRunning(), true);

      const state = readState(join(dir, '.suiforge'));
      assert.ok(state, 'state.json written beside dataDir');
      assert.equal(state.pid, status.pid);
      assert.equal(state.forkedAtCheckpoint, 354795672);
      assert.equal(state.rpcUrl, engine.rpcUrl);

      const before = await engine.status();
      const warped = await engine.warp(60);
      assert.ok(warped.status.timestampMs >= before.timestampMs + 59_000,
        `warp moved clock ${before.timestampMs} -> ${warped.status.timestampMs}`);
      assert.ok(warped.status.checkpoint > before.checkpoint);
      // Warp must not advance epoch (DECISION N3).
      assert.equal(warped.status.epoch, before.epoch);

      const advanced = await engine.advanceCheckpoint();
      assert.ok(advanced.checkpoint > warped.status.checkpoint);
    } finally {
      await engine.stop();
    }
    assert.equal(await engine.isRunning(), false);
    assert.equal(existsSync(join(dir, '.suiforge', 'state.json')), false);
    rmSync(dir, { recursive: true, force: true });
  },
);

// ---------------------------------------------------------- Wave 3 (GAP 8/4)

test('GAP 8: Engine rejects checkpoint 0 (SDK createFork path)', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'suiforge-engine-test-'));
  try {
    assert.throws(
      () => new Engine({ dataDir: join(dir, 'd'), checkpoint: 0 }),
      /checkpoint must be positive \(> 0\)/,
    );
    const { createFork } = await import('../dist/sdk/index.js');
    await assert.rejects(
      createFork({ rpcUrl: 'http://127.0.0.1:9000', checkpoint: 0 }),
      /checkpoint must be positive \(> 0\)/,
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('GAP 4: adopt + warp preserve pinTimestampMs/startedAt in state.json', async (t) => {
  if (process.platform === 'win32') return t.skip('shebang fixture is POSIX');
  const dir = mkdtempSync(join(tmpdir(), 'suiforge-engine-pin-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const stateDir = join(dir, '.suiforge');
  const dataDir = join(stateDir, 'data');
  mkdirSync(dataDir, { recursive: true });
  const pinMs = 1_700_000_000_000;
  const warpedMs = pinMs + 7 * 24 * 3600 * 1000;
  // Fake engine: status always reports the warped Clock.
  const bin = join(dir, 'sui-fork');
  writeFileSync(
    bin,
    '#!/bin/sh\n' +
      `echo '{"epoch":10,"checkpoint":1005,"timestamp_ms":${warpedMs},"forked_at_checkpoint":1000}'\n`,
  );
  chmodSync(bin, 0o755);
  const engine = new Engine({
    checkpoint: 1000,
    port: 19131,
    dataDir,
    binaryPath: bin,
    binarySource: 'explicit',
  });
  // Recorded fork pid must be a real other process: state pid == our
  // own pid is invalid and never trusted/signalled (wave8).
  const sleeper = spawn('sleep', ['30'], { detached: true, stdio: 'ignore' });
  sleeper.unref();
  t.after(() => { try { process.kill(sleeper.pid, 'SIGKILL'); } catch {} });
  writeFileSync(
    join(stateDir, 'state.json'),
    JSON.stringify({
      pid: sleeper.pid,
      rpcUrl: engine.rpcUrl,
      dataDir,
      forkedAtCheckpoint: 1000,
      timestampMs: pinMs,
      pinTimestampMs: pinMs,
      startedAt: '2026-01-01T00:00:00.000Z',
    }),
  );
  // Adopt path rewrites state with warped status — pin must survive.
  const adopted = await engine.start();
  assert.equal(adopted.timestampMs, warpedMs);
  let state = readState(stateDir);
  assert.equal(state.pinTimestampMs, pinMs, 'adopt preserves pin time');
  assert.equal(state.timestampMs, warpedMs, 'current Clock still recorded');
  assert.equal(state.startedAt, '2026-01-01T00:00:00.000Z');
  // Warp rewrite likewise.
  await engine.warp(60);
  state = readState(stateDir);
  assert.equal(state.pinTimestampMs, pinMs, 'warp preserves pin time');
  assert.equal(state.startedAt, '2026-01-01T00:00:00.000Z');
});

test('stop() never drains the event loop silently (silent-0 regression)', async (t) => {
  // The engine child is unref'd (detached fork outlives `suiforge
  // start`); stop()'s grace timer was also unref'd, so awaiting stop
  // with nothing else pending drained the loop and the process exited
  // 0 mid-stop — `suiforge test` vanishing during snapshot isolation
  // with no results and no run record (measured, real engine).
  const { execFile } = await import('node:child_process');
  const { promisify } = await import('node:util');
  const { dirname } = await import('node:path');
  const { fileURLToPath } = await import('node:url');
  const dir = mkdtempSync(join(tmpdir(), 'suiforge-stop-drain-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  mkdirSync(join(dir, 'data'), { recursive: true });
  const marker = join(dir, 'running');
  const fake = join(dir, 'sui-fork');
  writeFileSync(
    fake,
    [
      '#!/bin/sh',
      'if [ "$1" = "--json" ]; then',
      `  if [ -f ${marker} ]; then`,
      `    echo '{"epoch":1338,"checkpoint":354863812,"timestamp_ms":1797011323493,"forked_at_checkpoint":354863812}'`,
      '    exit 0',
      '  fi',
      '  exit 1',
      'fi',
      `touch ${marker}`,
      `trap 'sleep 0.3; rm -f ${marker}; exit 0' TERM`,
      'while true; do sleep 0.05; done',
      '',
    ].join('\n'),
  );
  chmodSync(fake, 0o755);
  const distEngine = join(
    dirname(fileURLToPath(import.meta.url)),
    '..',
    'dist',
    'engine',
    'index.js',
  );
  const driver = join(dir, 'driver.mjs');
  writeFileSync(
    driver,
    [
      `import { Engine } from ${JSON.stringify(distEngine)};`,
      `const e = new Engine({ dataDir: ${JSON.stringify(join(dir, 'data'))}, port: 19197, binaryPath: ${JSON.stringify(fake)}, binarySource: 'env' });`,
      'await e.start();',
      "console.log('STARTED');",
      'await e.stop();',
      "console.log('STOPPED');",
      '',
    ].join('\n'),
  );
  const { stdout } = await promisify(execFile)(process.execPath, [driver], {
    timeout: 30_000,
  });
  assert.match(stdout, /STARTED/);
  assert.match(stdout, /STOPPED/, 'stop() settled instead of draining silently');
});
