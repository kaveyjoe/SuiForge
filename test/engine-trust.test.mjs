// GAP 5 / GAP 7 — engine binary provenance, digest gate, spawn lifecycle,
// pull verification. Fully offline: fake shell-script binaries, sentinel
// files prove non-execution, pull uses a stubbed fetchImpl.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { gzipSync } from 'node:zlib';

import {
  ENGINE_PIN,
  ENGINE_PINS,
  Engine,
  EngineTrustError,
  engineEnv,
  enginePinFor,
  pullEngine,
  readState,
  resolveBinary,
} from '../dist/engine/index.js';
import { checkEngineHealth } from '../dist/engine/health.js';
import { main } from '../dist/cli/main.js';
import { createFork } from '../dist/sdk/index.js';

const sha = (buf) => `sha256:${createHash('sha256').update(buf).digest('hex')}`;

function tempDir(t, prefix = 'suiforge-trust-') {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function writeExe(path, content) {
  mkdirSync(dirname(path), { recursive: true });
  // Simulate pull's layout: .suiforge + bin dirs not group/other-
  // writable (this VM's umask would otherwise create 0770 dirs the
  // ambient gate refuses).
  chmodSync(dirname(path), 0o755);
  if (dirname(dirname(path)).endsWith('.suiforge')) {
    chmodSync(dirname(dirname(path)), 0o755);
  }
  writeFileSync(path, content);
  chmodSync(path, 0o755);
  return path;
}

const STATUS_JSON = JSON.stringify({
  epoch: 1338,
  checkpoint_sequence_number: 354795672,
  forked_at_checkpoint: 354795672,
  timestamp_ms: 1700000000000,
});

/** Script that touches a sentinel if executed at all, then answers status. */
function sentinelScript(sentinel) {
  return [
    '#!/bin/sh',
    `touch ${JSON.stringify(sentinel)}`,
    `echo ${JSON.stringify(STATUS_JSON)}`,
    '',
  ].join('\n');
}

function pinsFor(scriptContent) {
  return {
    'linux-x64': { ...ENGINE_PIN, binarySha256: sha(Buffer.from(scriptContent)) },
    'linux-arm64': {
      ...ENGINE_PINS['linux-arm64'],
      binarySha256: sha(Buffer.from(scriptContent)),
    },
  };
}

async function freePort() {
  const server = createServer();
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const { port } = server.address();
  await new Promise((r) => server.close(r));
  return port;
}

// ------------------------------------------------------------------ pins

test('ENGINE_PINS: both linux arches fully pinned incl. binary sha256', () => {
  assert.equal(ENGINE_PINS['linux-x64'].tag, 'mainnet-v1.85.3');
  assert.equal(
    ENGINE_PINS['linux-x64'].binarySha256,
    'sha256:f80b43e8938405899d3faaf4f4d442c2e2581dc16c80381cdc6fc28aa2bf7a3f',
  );
  assert.equal(ENGINE_PINS['linux-arm64'].tag, 'mainnet-v1.85.3-arm64');
  assert.equal(
    ENGINE_PINS['linux-arm64'].manifestDigest,
    'sha256:eeab9b267fe325c6b333562f10e8420682130aee4d56fd5c923c6935f2f1028c',
  );
  assert.equal(
    ENGINE_PINS['linux-arm64'].layerDigest,
    'sha256:ac16fb4b7894a82d53544b3e8c77cb8d98bbe38a0c2559baaa71ee23c43a22a6',
  );
  assert.equal(
    ENGINE_PINS['linux-arm64'].binarySha256,
    'sha256:30bf62d24937c2ebc4e5e04c225c1d5c7ee801c247d5161ac2601d8e1f52ea5e',
  );
  for (const pin of Object.values(ENGINE_PINS)) {
    for (const d of [pin.manifestDigest, pin.layerDigest, pin.binarySha256]) {
      assert.match(d, /^sha256:[0-9a-f]{64}$/);
    }
  }
  assert.equal(ENGINE_PIN, ENGINE_PINS['linux-x64']);
  assert.equal(enginePinFor('darwin', 'arm64'), null);
  assert.equal(enginePinFor('linux', 'x64'), ENGINE_PINS['linux-x64']);
});

// ------------------------------------------------------- ambient refusal

test('planted project binary: resolveBinary refuses, never executes', (t) => {
  const project = tempDir(t);
  const sentinel = join(project, 'pwned');
  const planted = writeExe(
    join(project, '.suiforge', 'bin', 'sui-fork'),
    sentinelScript(sentinel),
  );
  assert.throws(
    () =>
      resolveBinary(undefined, {
        cwd: project,
        home: join(project, 'no-home'),
        pathEnv: '',
        env: {},
      }),
    (err) =>
      err instanceof EngineTrustError &&
      err.source === 'project' &&
      err.binaryPath === planted &&
      /does not match the pinned/.test(err.message) &&
      /suiforge engine pull/.test(err.message) &&
      /SUIFORGE_ENGINE=/.test(err.message),
  );
  assert.equal(existsSync(sentinel), false);
});

test('planted project binary: Engine.start refuses via threaded source, sentinel absent', async (t) => {
  const project = tempDir(t);
  const sentinel = join(project, 'pwned');
  const planted = writeExe(
    join(project, '.suiforge', 'bin', 'sui-fork'),
    sentinelScript(sentinel),
  );
  const engine = new Engine({
    dataDir: join(project, '.suiforge', 'data'),
    port: await freePort(),
    binaryPath: planted,
    binarySource: 'project',
  });
  await assert.rejects(engine.start(), EngineTrustError);
  await assert.rejects(engine.status(), EngineTrustError);
  assert.equal(existsSync(sentinel), false);
});

test('planted project binary: health board reports digest fail, does not execute', async (t) => {
  const project = tempDir(t);
  const sentinel = join(project, 'pwned');
  writeExe(join(project, '.suiforge', 'bin', 'sui-fork'), sentinelScript(sentinel));
  const checks = await checkEngineHealth({
    cwd: project,
    home: join(project, 'no-home'),
    pathEnv: '',
    env: {},
    port: await freePort(),
  });
  const m = Object.fromEntries(checks.map((c) => [c.name, c]));
  assert.equal(m['binary-digest'].ok, false);
  assert.match(m['binary-digest'].detail, /refusing to execute ambient/);
  assert.equal(m['version-runs'].ok, false);
  assert.match(m['version-runs'].detail, /not executed/);
  assert.equal(existsSync(sentinel), false);
});

test('planted project binary: CLI doctor/engine status/status never execute it', async (t) => {
  const project = tempDir(t);
  const sentinel = join(project, 'pwned');
  writeExe(join(project, '.suiforge', 'bin', 'sui-fork'), sentinelScript(sentinel));
  writeFileSync(
    join(project, 'suiforge.toml'),
    'network = "mainnet"\ncheckpoint = 354795672\nport = 19199\n',
  );
  const capture = () => {
    const out = [];
    const err = [];
    return {
      out,
      err,
      opts: { cwd: project, env: { PATH: '' }, stdout: (s) => out.push(s), stderr: (s) => err.push(s) },
    };
  };
  let c = capture();
  assert.equal(await main(['doctor', '--json'], c.opts), 3);
  const doctor = JSON.parse(c.out.join('\n'));
  const binCheck = doctor.checks.find((x) => x.name === 'engine binary');
  assert.equal(binCheck.status, 'fail');
  assert.match(binCheck.detail, /refusing to execute ambient/);

  c = capture();
  assert.equal(await main(['engine', 'status', '--json'], c.opts), 3);
  const status = JSON.parse(c.out.join('\n'));
  assert.equal(status.ok, false);
  assert.match(status.trustError, /refusing to execute ambient/);

  c = capture();
  assert.equal(await main(['status'], c.opts), 3);
  assert.match(c.err.join('\n'), /refusing to execute ambient/);

  c = capture();
  assert.equal(await main(['start'], c.opts), 3);
  assert.equal(existsSync(sentinel), false);
});

test('planted binary via SDK attach warp: refused, sentinel absent', async (t) => {
  const project = tempDir(t);
  const sentinel = join(project, 'pwned');
  const planted = writeExe(
    join(project, '.suiforge', 'bin', 'sui-fork'),
    sentinelScript(sentinel),
  );
  const fork = await createFork({
    rpcUrl: 'http://127.0.0.1:19198',
    binaryPath: planted,
    binarySource: 'project',
  });
  await assert.rejects(fork.warp(60), EngineTrustError);
  await assert.rejects(fork.status(), EngineTrustError);
  assert.equal(existsSync(sentinel), false);
});

// ------------------------------------------------ explicit/env preserved

test('explicit and env binaries run unverified-by-pin; sha256+source recorded', async (t) => {
  const dir = tempDir(t);
  const marker = join(dir, 'started');
  const script = [
    '#!/bin/sh',
    'case "$*" in',
    `  *status*) if [ -f ${JSON.stringify(marker)} ]; then echo ${JSON.stringify(STATUS_JSON)}; else exit 1; fi ;;`,
    `  start*) touch ${JSON.stringify(marker)}; exec sleep 30 ;;`,
    '  --version) echo "sui-fork 1.85.3-abc123" ;;',
    '  *) exit 2 ;;',
    'esac',
    '',
  ].join('\n');
  const fake = writeExe(join(dir, 'my-sui-fork'), script);

  const explicit = resolveBinary(fake, { env: {} });
  assert.equal(explicit.source, 'explicit');
  assert.equal(explicit.sha256, sha(Buffer.from(script)));
  assert.equal(explicit.pinned, false);

  const viaEnv = resolveBinary(undefined, { env: { SUIFORGE_ENGINE: fake } });
  assert.equal(viaEnv.source, 'env');
  assert.equal(viaEnv.path, fake);

  // Optional expected-sha pin for native builds: wrong refuses, right passes.
  assert.throws(
    () => resolveBinary(fake, { env: { SUIFORGE_ENGINE_SHA256: '0'.repeat(64) } }),
    EngineTrustError,
  );
  assert.equal(
    resolveBinary(fake, {
      env: { SUIFORGE_ENGINE_SHA256: sha(Buffer.from(script)).slice(7) },
    }).sha256,
    sha(Buffer.from(script)),
  );
  assert.throws(
    () => resolveBinary(fake, { env: { SUIFORGE_ENGINE_SHA256: 'junk' } }),
    /invalid expected engine sha256/,
  );

  const engine = new Engine({
    dataDir: join(dir, '.suiforge', 'data'),
    port: await freePort(),
    checkpoint: 354795672,
    binaryPath: fake,
  });
  try {
    const status = await engine.start();
    assert.equal(status.forkedAtCheckpoint, 354795672);
    const state = readState(join(dir, '.suiforge'));
    assert.equal(state.binaryPath, fake);
    assert.equal(state.binarySource, 'explicit');
    assert.equal(state.binarySha256, sha(Buffer.from(script)));
    assert.equal(state.binaryPinned, false);
  } finally {
    await engine.stop();
  }
});

// ------------------------------------------------ ambient pin match etc

test('ambient pin match passes; sidecar rules (absent ok, wrong refuses)', (t) => {
  const project = tempDir(t);
  const script = '#!/bin/sh\necho "sui-fork 1.85.3-abc123"\n';
  const binDir = join(project, '.suiforge', 'bin');
  const planted = writeExe(join(binDir, 'sui-fork'), script);
  const opts = {
    cwd: project,
    home: join(project, 'no-home'),
    pathEnv: '',
    env: {},
    pins: pinsFor(script),
  };
  const resolved = resolveBinary(undefined, opts);
  assert.equal(resolved.path, planted);
  assert.equal(resolved.source, 'project');
  assert.equal(resolved.pinned, true);

  // Sidecar agreeing with the pin: ok.
  writeFileSync(
    join(binDir, 'sui-fork.json'),
    JSON.stringify({
      schema: 1,
      tag: ENGINE_PIN.tag,
      binarySha256: sha(Buffer.from(script)),
    }),
  );
  assert.equal(resolveBinary(undefined, opts).pinned, true);

  // Sidecar disagreeing: tamper evidence, refuse even though binary matches.
  writeFileSync(
    join(binDir, 'sui-fork.json'),
    JSON.stringify({ schema: 1, binarySha256: `sha256:${'0'.repeat(64)}` }),
  );
  assert.throws(() => resolveBinary(undefined, opts), /install record/);

  // Corrupt sidecar: refuse.
  writeFileSync(join(binDir, 'sui-fork.json'), '{corrupt');
  assert.throws(() => resolveBinary(undefined, opts), /install record/);
});

test('no fallthrough: bad project binary refuses despite good PATH binary', (t) => {
  const project = tempDir(t);
  const sentinel = join(project, 'pwned');
  writeExe(join(project, '.suiforge', 'bin', 'sui-fork'), sentinelScript(sentinel));
  const goodScript = '#!/bin/sh\necho ok\n';
  const pathDir = join(project, 'pathbin');
  writeExe(join(pathDir, 'sui-fork'), goodScript);
  assert.throws(
    () =>
      resolveBinary(undefined, {
        cwd: project,
        home: join(project, 'no-home'),
        pathEnv: pathDir,
        env: {},
        pins: pinsFor(goodScript),
      }),
    (err) => err instanceof EngineTrustError && err.source === 'project',
  );
  assert.equal(existsSync(sentinel), false);
});

test('relative PATH entry resolved absolute at discovery', (t) => {
  const project = tempDir(t);
  const script = '#!/bin/sh\necho ok\n';
  writeExe(join(project, 'relbin', 'sui-fork'), script);
  const resolved = resolveBinary(undefined, {
    cwd: project,
    home: join(project, 'no-home'),
    pathEnv: 'relbin',
    env: {},
    pins: pinsFor(script),
  });
  assert.equal(resolved.source, 'path');
  assert.equal(resolved.path, join(project, 'relbin', 'sui-fork'));
});

test(
  'ambient symlink and group/other-writable binaries refused',
  { skip: process.platform === 'win32' },
  (t) => {
    const project = tempDir(t);
    const script = '#!/bin/sh\necho ok\n';
    const target = writeExe(join(project, 'real-sui-fork'), script);
    const binDir = join(project, '.suiforge', 'bin');
    mkdirSync(binDir, { recursive: true });
    chmodSync(join(project, '.suiforge'), 0o755);
    chmodSync(binDir, 0o755);
    symlinkSync(target, join(binDir, 'sui-fork'));
    const opts = {
      cwd: project,
      home: join(project, 'no-home'),
      pathEnv: '',
      env: {},
      pins: pinsFor(script),
    };
    assert.throws(() => resolveBinary(undefined, opts), /is a symlink/);

    rmSync(join(binDir, 'sui-fork'));
    const planted = writeExe(join(binDir, 'sui-fork'), script);
    chmodSync(planted, 0o777);
    assert.throws(() => resolveBinary(undefined, opts), /group\/other-writable/);
    chmodSync(planted, 0o755);
    chmodSync(binDir, 0o777);
    assert.throws(() => resolveBinary(undefined, opts), /directory .* group\/other-writable/);
    chmodSync(binDir, 0o755);
    assert.equal(resolveBinary(undefined, opts).pinned, true);
  },
);

test('home and PATH ambient mismatch refused with remedy', (t) => {
  const dir = tempDir(t);
  const home = join(dir, 'home');
  writeExe(join(home, '.suiforge', 'bin', 'sui-fork'), '#!/bin/sh\necho evil\n');
  assert.throws(
    () =>
      resolveBinary(undefined, {
        cwd: join(dir, 'proj'),
        home,
        pathEnv: '',
        env: {},
      }),
    (err) =>
      err instanceof EngineTrustError &&
      err.source === 'home' &&
      /SUIFORGE_ENGINE=/.test(err.message),
  );

  const pathDir = join(dir, 'pathbin');
  writeExe(join(pathDir, 'sui-fork'), '#!/bin/sh\necho evil\n');
  assert.throws(
    () =>
      resolveBinary(undefined, {
        cwd: join(dir, 'proj'),
        home: join(dir, 'no-home'),
        pathEnv: pathDir,
        env: {},
      }),
    (err) => err instanceof EngineTrustError && err.source === 'path',
  );
});

test('ambient on unpinned platform fails closed (darwin)', (t) => {
  const project = tempDir(t);
  writeExe(join(project, '.suiforge', 'bin', 'sui-fork'), '#!/bin/sh\necho hi\n');
  assert.throws(
    () =>
      resolveBinary(undefined, {
        cwd: project,
        home: join(project, 'no-home'),
        pathEnv: '',
        env: {},
        platform: 'darwin',
        arch: 'arm64',
      }),
    /no pinned engine exists for darwin\/arm64/,
  );
});

test('engineEnv is an allowlist (secrets do not leak)', () => {
  const env = engineEnv({
    PATH: '/usr/bin',
    HOME: '/home/x',
    AWS_SECRET_ACCESS_KEY: 'nope',
    SUIFORGE_ENGINE: '/x',
    RUST_LOG: 'debug',
    HTTPS_PROXY: 'http://proxy:3128',
  });
  assert.equal(env.PATH, '/usr/bin');
  assert.equal(env.RUST_LOG, 'debug');
  assert.equal(env.HTTPS_PROXY, 'http://proxy:3128');
  assert.equal(env.AWS_SECRET_ACCESS_KEY, undefined);
  assert.equal(env.SUIFORGE_ENGINE, undefined);
});

// ------------------------------------------------------- spawn lifecycle

function fakeEngine(t, scriptBody) {
  const dir = tempDir(t);
  const fake = writeExe(join(dir, 'sui-fork'), scriptBody);
  return { dir, fake };
}

test('spawn error (bad interpreter) rejects, parent survives', async (t) => {
  // A shebang naming a missing interpreter makes spawn emit 'error'
  // (ENOENT) — the event that used to crash the parent unhandled.
  // (Foreign-arch ELF is platform-dependent: glibc execvp falls back
  // to /bin/sh on ENOEXEC, posix_spawn surfaces the error.)
  const { dir, fake } = fakeEngine(t, '#!/nonexistent/suiforge-interp\necho hi\n');
  const engine = new Engine({
    dataDir: join(dir, '.suiforge', 'data'),
    port: await freePort(),
    binaryPath: fake,
    startTimeoutMs: 5_000,
  });
  await assert.rejects(engine.start(), /failed to spawn engine binary/);
});

test('immediate-exit fake: rejects with code + log tail', async (t) => {
  const script = [
    '#!/bin/sh',
    'case "$*" in',
    '  *status*) exit 1 ;;',
    '  start*) echo "boom-start-failure" >&2; exit 3 ;;',
    'esac',
    '',
  ].join('\n');
  const { dir, fake } = fakeEngine(t, script);
  const engine = new Engine({
    dataDir: join(dir, '.suiforge', 'data'),
    port: await freePort(),
    binaryPath: fake,
    startTimeoutMs: 5_000,
  });
  await assert.rejects(
    engine.start(),
    /exited during start \(code 3[\s\S]*boom-start-failure/,
  );
});

test(
  'no fd leak across failing start cycles',
  { skip: process.platform !== 'linux' },
  async (t) => {
    const script = [
      '#!/bin/sh',
      'case "$*" in',
      '  *status*) exit 1 ;;',
      '  start*) exit 3 ;;',
      'esac',
      '',
    ].join('\n');
    const { dir, fake } = fakeEngine(t, script);
    const engine = new Engine({
      dataDir: join(dir, '.suiforge', 'data'),
      port: await freePort(),
      binaryPath: fake,
      startTimeoutMs: 5_000,
    });
    const countFds = () => readdirSync('/proc/self/fd').length;
    // Settle-poll: under full-suite load, child-process pipes from the
    // failing starts can take a moment to close; a real per-start leak
    // (5 cycles => >=5 fds) never settles back down.
    const settledCount = async () => {
      let last = countFds();
      for (let i = 0; i < 40; i++) {
        await new Promise((r) => setTimeout(r, 50));
        const now = countFds();
        if (now === last) return now;
        last = now;
      }
      return last;
    };
    await assert.rejects(engine.start());
    const before = await settledCount();
    for (let i = 0; i < 5; i++) await assert.rejects(engine.start());
    const after = await settledCount();
    assert.ok(
      after <= before + 1,
      `fd count ${before} -> ${after} after 5 failing starts`,
    );
  },
);

test('concurrent start() coalesced: single spawn, same pid', async (t) => {
  const dir = tempDir(t);
  const marker = join(dir, 'started');
  const counter = join(dir, 'counter');
  const script = [
    '#!/bin/sh',
    'case "$*" in',
    `  *status*) if [ -f ${JSON.stringify(marker)} ]; then echo ${JSON.stringify(STATUS_JSON)}; else exit 1; fi ;;`,
    `  start*) echo x >> ${JSON.stringify(counter)}; sleep 0.3; touch ${JSON.stringify(marker)}; exec sleep 30 ;;`,
    'esac',
    '',
  ].join('\n');
  const fake = writeExe(join(dir, 'sui-fork'), script);
  const engine = new Engine({
    dataDir: join(dir, '.suiforge', 'data'),
    port: await freePort(),
    binaryPath: fake,
    startTimeoutMs: 10_000,
  });
  try {
    const [a, b] = await Promise.all([engine.start(), engine.start()]);
    assert.equal(a.pid, b.pid);
    assert.equal(readFileSync(counter, 'utf8').trim().split('\n').length, 1);
  } finally {
    await engine.stop();
  }
});

test('hung status bounded by startTimeoutMs', async (t) => {
  const script = [
    '#!/bin/sh',
    'case "$*" in',
    '  *status*) exec sleep 30 ;;',
    '  start*) exec sleep 30 ;;',
    'esac',
    '',
  ].join('\n');
  const { dir, fake } = fakeEngine(t, script);
  const engine = new Engine({
    dataDir: join(dir, '.suiforge', 'data'),
    port: await freePort(),
    binaryPath: fake,
    startTimeoutMs: 1_000,
  });
  const t0 = Date.now();
  await assert.rejects(engine.start(), /did not answer status/);
  const elapsed = Date.now() - t0;
  assert.ok(elapsed < 4_000, `hung start took ${elapsed}ms (timeout 1000ms)`);
});

// ------------------------------------------------------------------ pull

function makeTarGz(entries) {
  const blocks = [];
  for (const { name, data } of entries) {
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

/** Stub registry: token -> manifest -> pinned layer with fake binary. */
function stubRegistry({ binary, manifestLayers, manifestOverride } = {}) {
  const layer = makeTarGz([{ name: 'usr/local/bin/sui-fork', data: binary }]);
  const layerDigest = sha(layer);
  const manifest = manifestOverride ?? {
    schemaVersion: 2,
    layers: manifestLayers ?? [{ digest: layerDigest, size: layer.length }],
  };
  const manifestBytes = Buffer.from(JSON.stringify(manifest));
  const manifestDigest = sha(manifestBytes);
  const pin = {
    tag: 'mainnet-v1.85.3',
    manifestDigest,
    layerDigest,
    binarySha256: sha(Buffer.from(binary)),
  };
  const fetchImpl = async (url) => {
    const respond = (buf, type = 'application/octet-stream') =>
      new Response(buf, { status: 200, headers: { 'content-type': type } });
    if (String(url).includes('auth.docker.io')) {
      return respond(JSON.stringify({ token: 'test-token' }), 'application/json');
    }
    if (String(url).includes('/manifests/')) return respond(manifestBytes);
    if (String(url).includes('/blobs/')) return respond(layer);
    return new Response('not found', { status: 404 });
  };
  return { fetchImpl, pin, layer, layerDigest, manifestDigest };
}

const FAKE_BINARY = '#!/bin/sh\necho "sui-fork 1.85.3-abc123"\n';

test('pullEngine: verified install + sidecar, version probed after verify', async (t) => {
  const dir = tempDir(t);
  const dest = join(dir, '.suiforge', 'bin');
  // Pre-existing restrictive bin dir + lax .suiforge: pull clears
  // group/other-write on .suiforge but never loosens bin 0700 -> 0755.
  mkdirSync(dest, { recursive: true });
  chmodSync(dest, 0o700);
  chmodSync(join(dir, '.suiforge'), 0o777);
  const { fetchImpl, pin } = stubRegistry({ binary: FAKE_BINARY });
  const result = await pullEngine(dest, {
    platform: 'linux',
    arch: 'x64',
    fetchImpl,
    pins: { 'linux-x64': pin },
    now: () => new Date('2026-12-11T00:00:00Z'),
  });
  assert.equal(result.path, join(dest, 'sui-fork'));
  assert.equal(result.binarySha256, pin.binarySha256);
  assert.equal(result.pinned, true);
  assert.equal(readFileSync(result.path, 'utf8'), FAKE_BINARY);
  const sidecar = JSON.parse(readFileSync(join(dest, 'sui-fork.json'), 'utf8'));
  assert.equal(sidecar.schema, 1);
  assert.equal(sidecar.tag, pin.tag);
  assert.equal(sidecar.manifestDigest, pin.manifestDigest);
  assert.equal(sidecar.layerDigest, pin.layerDigest);
  assert.equal(sidecar.binarySha256, pin.binarySha256);
  assert.equal(sidecar.platform, 'linux');
  assert.equal(sidecar.arch, 'x64');
  assert.equal(sidecar.pulledAt, '2026-12-11T00:00:00.000Z');
  if (process.platform === 'linux' && process.arch === 'x64') {
    assert.equal(result.version, '1.85.3-abc123');
  }
  // And the installed ambient binary now passes the exec gate.
  const resolved = resolveBinary(undefined, {
    cwd: dir,
    home: join(dir, 'no-home'),
    pathEnv: '',
    env: {},
    pins: { 'linux-x64': pin },
  });
  assert.equal(resolved.pinned, true);
  assert.equal(resolved.source, 'project');
  if (process.platform !== 'win32') {
    const { statSync } = await import('node:fs');
    assert.equal(statSync(dest).mode & 0o777, 0o700, 'restrictive dest preserved');
    assert.equal(
      statSync(join(dir, '.suiforge')).mode & 0o022, 0,
      '.suiforge group/other-write cleared for the ambient gate',
    );
  }
});

test('pullEngine: manifest/layer/binary digest mismatch installs nothing, executes nothing', async (t) => {
  const sentinelDir = tempDir(t);
  const sentinel = join(sentinelDir, 'pwned');
  const evil = sentinelScript(sentinel);
  const { fetchImpl, pin } = stubRegistry({ binary: evil });

  for (const badPin of [
    { ...pin, manifestDigest: `sha256:${'0'.repeat(64)}` },
    { ...pin, layerDigest: `sha256:${'1'.repeat(64)}` },
    { ...pin, binarySha256: `sha256:${'2'.repeat(64)}` },
  ]) {
    const dest = join(tempDir(t), 'bin');
    await assert.rejects(
      pullEngine(dest, {
        platform: 'linux',
        arch: 'x64',
        fetchImpl,
        pins: { 'linux-x64': badPin },
      }),
      /mismatch|not in the manifest/,
    );
    assert.equal(existsSync(join(dest, 'sui-fork')), false);
    assert.equal(existsSync(join(dest, 'sui-fork.json')), false);
  }
  assert.equal(existsSync(sentinel), false);
});

test('pullEngine: non-linux platform refused before network/write', async (t) => {
  const dest = join(tempDir(t), 'bin');
  let fetched = false;
  await assert.rejects(
    pullEngine(dest, {
      platform: 'darwin',
      arch: 'arm64',
      fetchImpl: async () => {
        fetched = true;
        throw new Error('must not fetch');
      },
    }),
    /engine pull is linux-only/,
  );
  assert.equal(fetched, false);
  assert.equal(existsSync(dest), false);
});

test('pullEngine: arm64 pinned flow; manifest list without linux/arm64 errors', async (t) => {
  const dir = tempDir(t);
  const dest = join(dir, 'bin');
  const { fetchImpl, pin } = stubRegistry({ binary: FAKE_BINARY });
  const armPin = { ...pin, tag: 'mainnet-v1.85.3-arm64' };
  const result = await pullEngine(dest, {
    platform: 'linux',
    arch: 'arm64',
    fetchImpl,
    pins: { 'linux-arm64': armPin },
  });
  assert.equal(result.arch, 'arm64');
  assert.equal(result.tag, 'mainnet-v1.85.3-arm64');
  // Foreign arch on this host: --version must not execute the result.
  if (process.arch !== 'arm64') assert.equal(result.version, '1.85.3');

  // Manifest list with only amd64 entry: no manifests[0] fallback.
  const list = {
    schemaVersion: 2,
    manifests: [
      {
        digest: `sha256:${'3'.repeat(64)}`,
        platform: { architecture: 'amd64', os: 'linux' },
      },
    ],
  };
  const stub = stubRegistry({ binary: FAKE_BINARY, manifestOverride: list });
  await assert.rejects(
    pullEngine(join(tempDir(t), 'bin'), {
      platform: 'linux',
      arch: 'arm64',
      fetchImpl: stub.fetchImpl,
      pins: { 'linux-arm64': armPin },
    }),
    /no linux\/arm64 image/,
  );

  // Unpinned platform (pin null): refuse, no TOFU.
  await assert.rejects(
    pullEngine(join(tempDir(t), 'bin'), {
      platform: 'linux',
      arch: 'arm64',
      fetchImpl,
      pins: { 'linux-arm64': null },
    }),
    /no pinned engine/,
  );
});
