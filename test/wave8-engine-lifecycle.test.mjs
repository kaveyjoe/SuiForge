// Wave 8 track 4: engine lifecycle adversarial regressions.
// Mock engine only (shebang script); every process signalled here is
// one this file spawned.
import assert from 'node:assert/strict';
import { spawn, execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync,
  statSync, symlinkSync, writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';

import {
  Engine, hashBinaryFile, isValidEnginePid, pullEngine, readState, resolveBinary,
} from '../dist/engine/index.js';
import { actualSeedManifest } from '../dist/cli/seed-manifest.js';
import { main } from '../dist/cli/main.js';

const STATUS = {
  epoch: 10, checkpoint: 1005, timestamp_ms: 1700000000000,
  forked_at_checkpoint: 1000,
};

function fixture(t, { name = 'custom-engine', always = false } = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'suiforge-w8-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const stateDir = join(dir, '.suiforge');
  const dataDir = join(stateDir, 'data');
  mkdirSync(dataDir, { recursive: true });
  writeFileSync(join(dir, 'status.json'), JSON.stringify(STATUS));
  if (always) writeFileSync(join(dir, 'always'), '');
  const bin = join(dir, name);
  writeFileSync(bin, `#!/bin/sh
case "$1" in
  start)
    echo $$ >> ${JSON.stringify(join(dir, 'starts'))}
    touch ${JSON.stringify(join(dir, 'running'))}
    trap 'rm -f ${join(dir, 'running')}; exit 0' TERM
    while true; do sleep 1; done
    ;;
  --version) echo "sui-fork 1.85.3-test" ;;
  --json)
    shift
    case "$1" in
      status)
        if [ -f ${JSON.stringify(join(dir, 'running'))} ] || [ -f ${JSON.stringify(join(dir, 'always'))} ]; then
          cat ${JSON.stringify(join(dir, 'status.json'))}
        else echo "not running" >&2; exit 1; fi
        ;;
      advance-clock) echo '{"digest":"11111111111111111111111111111111"}' ;;
      advance-checkpoint) echo '{}' ;;
    esac
    ;;
esac
`);
  chmodSync(bin, 0o755);
  return { dir, stateDir, dataDir, bin };
}

function sleeper(t) {
  const child = spawn('sleep', ['30'], { detached: true, stdio: 'ignore' });
  child.unref();
  t.after(() => { try { process.kill(child.pid, 'SIGKILL'); } catch {} });
  return child;
}
const alive = (pid) => { try { process.kill(pid, 0); return true; } catch { return false; } };
const writeState = (f, state) =>
  writeFileSync(join(f.stateDir, 'state.json'), JSON.stringify(state));

test('adopt: seed mismatch / unverifiable manifest refuse; matching adopt preserves', async (t) => {
  if (process.platform === 'win32') return t.skip('shebang fixture is POSIX');
  const f = fixture(t, { always: true });
  const fork = sleeper(t);
  writeState(f, {
    pid: fork.pid, rpcUrl: 'http://127.0.0.1:19301', dataDir: f.dataDir,
    forkedAtCheckpoint: 1000, network: 'mainnet',
    seedAddresses: ['0xabcd'], seedObjects: ['0x6'],
  });
  const changed = new Engine({
    port: 19301, dataDir: f.dataDir, binaryPath: f.bin, checkpoint: 1000,
    seedAddresses: ['0x1234'],
  });
  await assert.rejects(changed.start(), /different seed manifest/);

  const matching = new Engine({
    port: 19301, dataDir: f.dataDir, binaryPath: f.bin, checkpoint: 1000,
    seedAddresses: ['0xABCD'], seedObjects: ['0x6'],
  });
  await matching.start();
  assert.deepEqual(readState(f.stateDir).seedAddresses, ['0xabcd']);

  // Stale record from a previous fork (different pin) cannot vouch.
  writeState(f, {
    pid: fork.pid, rpcUrl: 'http://127.0.0.1:19301', dataDir: f.dataDir,
    forkedAtCheckpoint: 999, seedAddresses: ['0x1234'], seedObjects: [],
  });
  await assert.rejects(changed.start(), /cannot be verified/);
  // ...and the refused adopt did not overwrite the record with cfg seeds.
  assert.equal(readState(f.stateDir).forkedAtCheckpoint, 999);
});

test('adopt with no state record + requested seeds refuses (not silently unapplied)', async (t) => {
  if (process.platform === 'win32') return t.skip('shebang fixture is POSIX');
  const f = fixture(t, { always: true });
  const e = new Engine({
    port: 19302, dataDir: f.dataDir, binaryPath: f.bin,
    seedAddresses: ['0x1234'],
  });
  await assert.rejects(e.start(), /cannot be verified/);
  assert.equal(existsSync(join(f.stateDir, 'state.json')), false);
  // No seeds requested: adopt as-is, manifest recorded unknown.
  const fork = sleeper(t);
  writeState(f, {
    pid: fork.pid, rpcUrl: 'http://127.0.0.1:19302', dataDir: f.dataDir,
    forkedAtCheckpoint: 1000,
  });
  const plain = new Engine({ port: 19302, dataDir: f.dataDir, binaryPath: f.bin });
  await plain.start();
  assert.equal(readState(f.stateDir).seedAddresses, null);
});

test('fresh spawn: changed config vs existing data refuses; unknown data records unknown manifest', async (t) => {
  if (process.platform === 'win32') return t.skip('shebang fixture is POSIX');
  const f = fixture(t);
  writeFileSync(join(f.dataDir, 'chain-data'), 'x');
  writeState(f, {
    pid: 424242, rpcUrl: 'http://127.0.0.1:19303', dataDir: f.dataDir,
    forkedAtCheckpoint: 1000, network: 'mainnet',
    seedAddresses: ['0xabcd'], seedObjects: [],
  });
  const changed = new Engine({
    port: 19303, dataDir: f.dataDir, binaryPath: f.bin, checkpoint: 1000,
    seedAddresses: ['0x1234'],
  });
  await assert.rejects(changed.start(), /already holds a fork/);
  assert.equal(existsSync(join(f.dir, 'starts')), false, 'nothing spawned');

  // Existing data, no recorded manifest: spawn, but claim unknown.
  rmSync(join(f.stateDir, 'state.json'));
  const e = new Engine({
    port: 19303, dataDir: f.dataDir, binaryPath: f.bin, checkpoint: 1000,
    seedAddresses: ['0x1234'],
  });
  const s = await e.start();
  assert.ok(s.pid > 1);
  assert.equal(readState(f.stateDir).seedAddresses, null);
  await e.stop();
  assert.equal(alive(s.pid), false);
});

test('stop: custom-named explicit binary is recognised and killed (own child + recorded)', async (t) => {
  if (process.platform === 'win32') return t.skip('shebang fixture is POSIX');
  const f = fixture(t, { name: 'my-own-engine' });
  const e = new Engine({ port: 19304, dataDir: f.dataDir, binaryPath: f.bin, checkpoint: 1000 });
  const s = await e.start();
  await e.stop();
  assert.equal(alive(s.pid), false, 'own custom-name child stopped');
  assert.equal(existsSync(join(f.stateDir, 'state.json')), false);

  // Recorded pid path (new instance, as `suiforge stop` does).
  const child = spawn(f.bin, ['start', '--rpc-addr', '127.0.0.1:19304', '--data-dir', f.dataDir],
    { detached: true, stdio: 'ignore' });
  child.unref();
  t.after(() => { try { process.kill(child.pid, 'SIGKILL'); } catch {} });
  writeState(f, {
    pid: child.pid, rpcUrl: 'http://127.0.0.1:19304', rpcAddr: '127.0.0.1:19304',
    dataDir: f.dataDir, binaryPath: f.bin, forkedAtCheckpoint: 1000,
  });
  const stopper = new Engine({ port: 19304, dataDir: f.dataDir, binaryPath: f.bin });
  await stopper.stop();
  assert.equal(alive(child.pid), false, 'recorded custom-name engine stopped');
});

test('stop/status: invalid state pids are never trusted or signalled', async (t) => {
  if (process.platform === 'win32') return t.skip('shebang fixture is POSIX');
  const f = fixture(t, { always: true });
  for (const pid of [-1, 0, 1, process.pid, 1.5, '123', null]) {
    assert.equal(isValidEnginePid(pid), false, String(pid));
    writeState(f, { pid, rpcUrl: 'http://127.0.0.1:19305', dataDir: f.dataDir });
    const e = new Engine({ port: 19305, dataDir: f.dataDir, binaryPath: f.bin });
    assert.equal((await e.status()).pid, undefined, `pid ${pid} not reported`);
  }
  // pid=-1 with nothing answering: stop cleans state, signals nothing.
  rmSync(join(f.dir, 'always'));
  writeState(f, { pid: -1, rpcUrl: 'http://127.0.0.1:19305', dataDir: f.dataDir });
  const e = new Engine({ port: 19305, dataDir: f.dataDir, binaryPath: f.bin });
  await e.stop();
  assert.equal(existsSync(join(f.stateDir, 'state.json')), false);
});

test('stop: reused pid + fork still answering fails loud, kills nothing, keeps state', async (t) => {
  if (process.platform === 'win32') return t.skip('shebang fixture is POSIX');
  const f = fixture(t, { always: true });
  const bystander = sleeper(t);
  writeState(f, {
    pid: bystander.pid, rpcUrl: 'http://127.0.0.1:19306', rpcAddr: '127.0.0.1:19306',
    dataDir: f.dataDir, binaryPath: join(f.dir, 'sui-fork'), forkedAtCheckpoint: 1000,
  });
  const e = new Engine({ port: 19306, dataDir: f.dataDir, binaryPath: f.bin });
  await assert.rejects(e.stop(), /is not the engine process/);
  assert.equal(alive(bystander.pid), true);
  assert.equal(existsSync(join(f.stateDir, 'state.json')), true);
});

test('config/status/warp validation', async (t) => {
  if (process.platform === 'win32') return t.skip('shebang fixture is POSIX');
  const f = fixture(t, { always: true });
  for (const cfg of [
    { startTimeoutMs: NaN }, { startTimeoutMs: -5 }, { startTimeoutMs: Infinity },
    { checkpoint: 1e20 }, { checkpoint: 1.5 }, { network: '--help' },
    { network: 'main net' },
  ]) {
    assert.throws(() => new Engine({ dataDir: f.dataDir, ...cfg }), /invalid/, JSON.stringify(cfg));
  }
  const e = new Engine({ port: 19307, dataDir: f.dataDir, binaryPath: f.bin });
  await assert.rejects(e.warp(1e308), /too large/);
  await assert.rejects(e.warp(0), /positive/);
  for (const bad of [
    { ...STATUS, epoch: -1 },
    { ...STATUS, checkpoint: 999 },
    { ...STATUS, forked_at_checkpoint: 0 },
    { ...STATUS, checkpoint: 1005.5 },
    { ...STATUS, epoch: '0x10' },
  ]) {
    writeFileSync(join(f.dir, 'status.json'), JSON.stringify(bad));
    await assert.rejects(e.status(), /unexpected sui-fork status shape/, JSON.stringify(bad));
  }
});

test('binary resolution: empty named/expected values fail closed, no ambient fallthrough', (t) => {
  const f = fixture(t);
  const binDir = join(f.dir, '.suiforge', 'bin');
  mkdirSync(binDir, { recursive: true });
  writeFileSync(join(binDir, 'sui-fork'), '#!/bin/sh\necho hi\n');
  chmodSync(join(binDir, 'sui-fork'), 0o755);
  assert.equal(resolveBinary(undefined, {
    cwd: f.dir, home: join(f.dir, 'no-home'), pathEnv: '',
    env: { SUIFORGE_ENGINE: '' },
  }), null, 'empty SUIFORGE_ENGINE is broken-named, not unset');
  assert.throws(() => resolveBinary(f.bin, {
    env: { SUIFORGE_ENGINE_SHA256: '0'.repeat(64) }, expectedSha256: '',
  }), /invalid expected engine sha256/);
});

test('hash cache: same-size rewrite with restored mtime re-hashes (ctime key)', (t) => {
  if (process.platform !== 'linux') return t.skip('GNU touch nanosecond mtime');
  const f = fixture(t);
  const path = join(f.dir, 'blob');
  writeFileSync(path, 'A'.repeat(4096));
  const before = hashBinaryFile(path);
  const st = statSync(path, { bigint: true });
  writeFileSync(path, 'B'.repeat(4096));
  const sec = st.mtimeNs / 1000000000n;
  const ns = String(st.mtimeNs % 1000000000n).padStart(9, '0');
  execFileSync('touch', ['-m', '-d', `@${sec}.${ns}`, path]);
  assert.equal(statSync(path, { bigint: true }).mtimeNs, st.mtimeNs);
  assert.notEqual(hashBinaryFile(path), before);
});

test('ambient gate: group/other-writable ancestor dir refuses', (t) => {
  if (process.platform === 'win32') return t.skip('POSIX modes');
  const f = fixture(t);
  const binDir = join(f.dir, '.suiforge', 'bin');
  mkdirSync(binDir, { recursive: true });
  const script = '#!/bin/sh\necho "sui-fork 1.85.3"\n';
  writeFileSync(join(binDir, 'sui-fork'), script);
  chmodSync(join(binDir, 'sui-fork'), 0o755);
  const sha = `sha256:${createHash('sha256').update(script).digest('hex')}`;
  const pins = {
    [`${process.platform}-${process.arch}`]: {
      tag: 'mainnet-v1.85.3', manifestDigest: sha, layerDigest: sha, binarySha256: sha,
    },
  };
  chmodSync(join(f.dir, '.suiforge'), 0o755);
  chmodSync(binDir, 0o755);
  const opts = { cwd: f.dir, home: join(f.dir, 'no-home'), pathEnv: '', env: {}, pins };
  assert.equal(resolveBinary(undefined, opts).pinned, true);
  chmodSync(join(f.dir, '.suiforge'), 0o777);
  t.after(() => { try { chmodSync(join(f.dir, '.suiforge'), 0o755); } catch {} });
  assert.throws(() => resolveBinary(undefined, opts), /group\/other-writable/);
});

test('concurrent starts (two instances, same project) spawn exactly one engine', async (t) => {
  if (process.platform === 'win32') return t.skip('shebang fixture is POSIX');
  const f = fixture(t);
  const a = new Engine({ port: 19308, dataDir: f.dataDir, binaryPath: f.bin, checkpoint: 1000 });
  const b = new Engine({ port: 19308, dataDir: f.dataDir, binaryPath: f.bin, checkpoint: 1000 });
  const [sa, sb] = await Promise.all([a.start(), b.start()]);
  assert.equal(sa.pid, sb.pid);
  const starts = readFileSync(join(f.dir, 'starts'), 'utf8').trim().split('\n');
  assert.equal(starts.length, 1, 'exactly one spawn');
  assert.equal(existsSync(join(f.stateDir, '.lifecycle.lock')), false, 'lock released');
  // Warp + stop racing on one instance serialize; no state resurrection.
  await Promise.allSettled([a.warp(60), a.stop()]);
  assert.equal(existsSync(join(f.stateDir, 'state.json')), false);
  assert.equal(alive(sa.pid), false);
});

test('lifecycle lock: stale dead-owner lock is stolen', async (t) => {
  if (process.platform === 'win32') return t.skip('shebang fixture is POSIX');
  const f = fixture(t);
  writeFileSync(join(f.stateDir, '.lifecycle.lock'),
    JSON.stringify({ pid: 424242, token: 'dead', at: Date.now() - 60000 }));
  const e = new Engine({ port: 19309, dataDir: f.dataDir, binaryPath: f.bin, checkpoint: 1000 });
  const s = await e.start();
  assert.ok(s.pid > 1);
  await e.stop();
});

test('actualSeedManifest: every identity field must match; garbage seeds unknown', () => {
  const state = {
    rpcUrl: 'http://127.0.0.1:19310', dataDir: '/p/.suiforge/data',
    forkedAtCheckpoint: 1000, seedAddresses: ['0xabcd'], seedObjects: [],
  };
  assert.ok(actualSeedManifest(state, {
    rpcUrl: state.rpcUrl, dataDir: state.dataDir, forkedAtCheckpoint: 1000,
  }));
  assert.equal(actualSeedManifest(state, {
    rpcUrl: state.rpcUrl, dataDir: '/other/data', forkedAtCheckpoint: 1000,
  }), null, 'rpc match alone no longer vouches');
  assert.equal(actualSeedManifest(state, {
    rpcUrl: state.rpcUrl, dataDir: state.dataDir, forkedAtCheckpoint: 999,
  }), null, 'stale pin cannot vouch');
  assert.equal(actualSeedManifest(
    { ...state, seedAddresses: ['not-hex'] },
    { rpcUrl: state.rpcUrl, dataDir: state.dataDir },
  ), null);
  assert.equal(actualSeedManifest(state, {}), null);
});

test('CLI start: already-running fork with wrong pin/seed refuses, not success', async (t) => {
  if (process.platform === 'win32') return t.skip('shebang fixture is POSIX');
  const f = fixture(t, { always: true });
  writeFileSync(join(f.dir, 'suiforge.toml'),
    'network = "mainnet"\nport = 19311\ncheckpoint = 2000\n');
  const out = []; const err = [];
  const code = await main(['start'], {
    cwd: f.dir, stdout: (s) => out.push(s), stderr: (s) => err.push(s),
    env: { PATH: process.env.PATH, HOME: f.dir, SUIFORGE_ENGINE: f.bin },
  });
  assert.notEqual(code, 0);
  assert.match(err.join('\n'), /checkpoint mismatch: suiforge.toml pins checkpoint 2000 but the running fork was forked at checkpoint 1000/);
});

test('doctor: corrupt state file fails, unpinned binary warns, symlinked state dir fails', async (t) => {
  if (process.platform === 'win32') return t.skip('shebang fixture is POSIX');
  const f = fixture(t, { always: true });
  writeFileSync(join(f.dir, 'suiforge.toml'), 'network = "mainnet"\nport = 19312\n');
  writeFileSync(join(f.stateDir, 'state.json'), '{corrupt');
  const run = async () => {
    const out = [];
    const code = await main(['doctor', '--json'], {
      cwd: f.dir, stdout: (s) => out.push(s), stderr: () => {},
      env: { PATH: '', HOME: f.dir, SUIFORGE_ENGINE: f.bin },
    });
    return { code, checks: Object.fromEntries(
      JSON.parse(out.join('\n')).checks.map((c) => [c.name, c])) };
  };
  let { code, checks } = await run();
  assert.equal(code, 3);
  assert.equal(checks['state file'].status, 'fail');
  assert.match(checks['state file'].detail, /corrupt/);
  assert.equal(checks['engine binary'].status, 'warn', 'unpinned is warn, not ok');

  writeState(f, { pid: -1, rpcUrl: 'http://127.0.0.1:19312', dataDir: f.dataDir });
  ({ checks } = await run());
  assert.equal(checks['state file'].status, 'fail');
  assert.match(checks['state file'].detail, /invalid pid/);

  // Symlinked .suiforge in a fresh project.
  const dir2 = mkdtempSync(join(tmpdir(), 'suiforge-w8-doc-'));
  t.after(() => rmSync(dir2, { recursive: true, force: true }));
  mkdirSync(join(dir2, 'elsewhere'));
  symlinkSync(join(dir2, 'elsewhere'), join(dir2, '.suiforge'));
  const out = [];
  await main(['doctor', '--json'], {
    cwd: dir2, stdout: (s) => out.push(s), stderr: () => {},
    env: { PATH: '', HOME: dir2, SUIFORGE_ENGINE: f.bin },
  });
  const checks2 = Object.fromEntries(
    JSON.parse(out.join('\n')).checks.map((c) => [c.name, c]));
  assert.equal(checks2['state dir'].status, 'fail');
  assert.match(checks2['state dir'].detail, /symlink/);
});

test('pullEngine: oversized chunked body refused by streaming cap, nothing installed', async (t) => {
  const f = fixture(t);
  const dest = join(f.dir, 'bin');
  const fetchImpl = async () =>
    new Response('x'.repeat(2 * 1024 * 1024), { status: 200 });
  await assert.rejects(
    pullEngine(dest, { platform: 'linux', arch: 'x64', fetchImpl }),
    /exceeds the 1048576-byte cap/,
  );
  assert.equal(existsSync(join(dest, 'sui-fork')), false);
});

test('CLI stop: hung fork (pid alive, status silent) reports stopped:true', async (t) => {
  if (process.platform === 'win32') return t.skip('shebang fixture is POSIX');
  const f = fixture(t);
  writeFileSync(join(f.dir, 'suiforge.toml'), 'network = "mainnet"\nport = 19313\n');
  const child = spawn(f.bin, ['start', '--rpc-addr', '127.0.0.1:19313', '--data-dir', f.dataDir],
    { detached: true, stdio: 'ignore' });
  child.unref();
  t.after(() => { try { process.kill(child.pid, 'SIGKILL'); } catch {} });
  // Hung: remove the running flag so status fails while pid lives.
  await new Promise((r) => setTimeout(r, 200));
  rmSync(join(f.dir, 'running'), { force: true });
  writeState(f, {
    pid: child.pid, rpcUrl: 'http://127.0.0.1:19313', rpcAddr: '127.0.0.1:19313',
    dataDir: f.dataDir, binaryPath: f.bin, forkedAtCheckpoint: 1000,
  });
  const out = [];
  const code = await main(['stop', '--json'], {
    cwd: f.dir, stdout: (s) => out.push(s), stderr: () => {},
    env: { PATH: process.env.PATH, HOME: f.dir, SUIFORGE_ENGINE: f.bin },
  });
  assert.equal(code, 0);
  assert.equal(JSON.parse(out.join('\n')).stopped, true);
  assert.equal(alive(child.pid), false);
});
