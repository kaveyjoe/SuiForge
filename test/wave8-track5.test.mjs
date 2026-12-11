// Wave 8 Track 5 (CLI) regressions: attach boot-identity verification on
// every path, state identity spoofing, report-record validation, config
// load/escape strictness, CLI parsing/exit codes. Offline, mock engine.
import assert from 'node:assert/strict';
import {
  chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync,
  readdirSync, rmSync, symlinkSync, writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';

import { main } from '../dist/cli/main.js';
import { loadConfig, parseConfig, renderConfig, ConfigError } from '../dist/cli/config.js';
import {
  actualSeedManifest, attachIdentityMismatch, seedManifestsEqual,
} from '../dist/cli/seed-manifest.js';
import { Engine } from '../dist/engine/index.js';
import { readRunRecord } from '../dist/report/index.js';

function tempDir(t) {
  const dir = mkdtempSync(join(tmpdir(), 'suiforge-w8t5-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}
function capture() {
  const out = [], err = [];
  return { out, err, opts: (cwd, env) => ({ cwd, stdout: (s) => out.push(s), stderr: (s) => err.push(s), env }) };
}

/** Project with a mock running fork (fake sui-fork status binary). */
function mockFork(t, {
  cfgSeeds = ['0xaaaa'], cfgCp = 100, cfgNet = 'mainnet',
  stateSeeds = ['0xbbbb'], stateCp = 200, stateNet = 'testnet',
  stateRpc, stateData,
} = {}) {
  const dir = tempDir(t);
  mkdirSync(join(dir, '.suiforge', 'data'), { recursive: true });
  mkdirSync(join(dir, 'tests'));
  writeFileSync(join(dir, 'tests', 'a.fork.js'), 'export default async () => {};\n');
  writeFileSync(join(dir, 'x.js'), 'export default async () => {};\n');
  writeFileSync(join(dir, 'suiforge.toml'),
    `network = "${cfgNet}"\ncheckpoint = ${cfgCp}\nport = 19141\n` +
    `seed_addresses = ${JSON.stringify(cfgSeeds)}\nseed_objects = []\n`);
  const dataDir = join(dir, '.suiforge', 'data');
  writeFileSync(join(dir, '.suiforge', 'state.json'), JSON.stringify({
    pid: process.pid,
    rpcUrl: stateRpc ?? 'http://127.0.0.1:19141',
    dataDir: stateData ?? dataDir,
    network: stateNet, forkedAtCheckpoint: stateCp,
    pinTimestampMs: Date.now(), seedAddresses: stateSeeds, seedObjects: [],
  }));
  const log = join(dir, 'calls.log');
  const fake = join(dir, 'fake-sui-fork');
  writeFileSync(fake,
    `#!/bin/sh\necho "$@" >> ${log}\n` +
    `case "$*" in *advance-*) echo '{"digest":"abc"}';; ` +
    `*) echo '{"epoch":1,"checkpoint":201,"timestamp_ms":${Date.now()},"forked_at_checkpoint":${stateCp}}';; esac\n`);
  chmodSync(fake, 0o755);
  return { dir, env: { PATH: '', HOME: dir, SUIFORGE_ENGINE: fake }, log };
}
const calls = (p) => (existsSync(p.log) ? readFileSync(p.log, 'utf8') : '');

// ------------------------------------------------------------ unit: manifest

test('seedManifestsEqual: canonical padding/case; actual: conjunctive identity, garbage unknown', () => {
  assert.ok(seedManifestsEqual(
    { seedAddresses: ['0x6'], seedObjects: [] },
    { seedAddresses: ['0x' + '0'.repeat(63) + '6'], seedObjects: [] },
  ));
  const state = {
    rpcUrl: 'http://127.0.0.1:19141', dataDir: '/p/.suiforge/data',
    seedAddresses: ['0xaaaa'], seedObjects: [],
  };
  // Both known: matching only one proves nothing (cloned/foreign state).
  assert.equal(actualSeedManifest(state, { rpcUrl: state.rpcUrl, dataDir: '/other/data' }), null);
  assert.equal(actualSeedManifest(state, { rpcUrl: 'http://127.0.0.1:9999', dataDir: state.dataDir }), null);
  assert.deepEqual(
    actualSeedManifest(state, { rpcUrl: state.rpcUrl, dataDir: state.dataDir }),
    { seedAddresses: ['0xaaaa'], seedObjects: [] },
  );
  // Garbage entries are unknown, never a verified manifest.
  assert.equal(actualSeedManifest(
    { ...state, seedAddresses: ['evil', ''] },
    { rpcUrl: state.rpcUrl, dataDir: state.dataDir },
  ), null);
});

test('attachIdentityMismatch: live checkpoint, network, seed kinds', () => {
  const state = {
    rpcUrl: 'r', dataDir: 'd', network: 'testnet', forkedAtCheckpoint: 200,
    seedAddresses: ['0xbbbb'], seedObjects: [],
  };
  const id = { rpcUrl: 'r', dataDir: 'd', network: 'mainnet', checkpoint: 100, liveForkedAtCheckpoint: 200 };
  const m = attachIdentityMismatch(state, id, { seedAddresses: ['0xaaaa'], seedObjects: [] });
  assert.equal(m.kind, 'seed');
  assert.match(m.message, /checkpoint mismatch/);
  assert.match(m.message, /network mismatch/);
  assert.match(m.message, /seed manifest mismatch/);
  // Live checkpoint alone (foreign fork, no usable state) still refuses.
  const live = attachIdentityMismatch(null, id, { seedAddresses: [], seedObjects: [] });
  assert.equal(live.kind, 'checkpoint');
  // Unpinned + matching seeds/network: no mismatch.
  assert.equal(attachIdentityMismatch(state,
    { rpcUrl: 'r', dataDir: 'd', network: 'testnet' },
    { seedAddresses: ['0xbbbb'], seedObjects: [] }), null);
});

// ------------------------------------------------------------ CLI attach paths

test('start/status/warp/advance/test/run/publish all refuse boot-identity mismatch', async (t) => {
  for (const argv of [['start'], ['test'], ['run', 'x.js'], ['warp', '60'], ['advance']]) {
    const p = mockFork(t);
    const c = capture();
    const code = await main(argv, c.opts(p.dir, p.env));
    assert.equal(code, 4, `${argv[0]} seed mismatch exits 4, got ${code}: ${c.err.join(' ')}`);
    assert.match(c.err.join('\n'), /mismatch/);
    assert.doesNotMatch(calls(p), /advance-clock|advance-checkpoint/, `${argv[0]} must not mutate`);
  }
  const p = mockFork(t);
  mkdirSync(join(p.dir, 'pkg'));
  writeFileSync(join(p.dir, 'pkg', 'Move.toml'), '[package]\nname = "x"\n');
  const c = capture();
  assert.equal(await main(['publish', 'pkg', '--as', '0xaaaa'], c.opts(p.dir, p.env)), 4);
  assert.match(c.err.join('\n'), /mismatch/);
});

test('seeds match but checkpoint/network changed: exit 3, record never claims new config', async (t) => {
  for (const argv of [['start'], ['test'], ['warp', '60']]) {
    const p = mockFork(t, { stateSeeds: ['0xaaaa'] });
    const c = capture();
    assert.equal(await main(argv, c.opts(p.dir, p.env)), 3, argv[0]);
    assert.match(c.err.join('\n'), /checkpoint mismatch/);
    assert.doesNotMatch(calls(p), /advance-clock/);
  }
});

test('status stays a probe (exit 0) but surfaces mismatch in stderr + JSON', async (t) => {
  const p = mockFork(t);
  const c = capture();
  assert.equal(await main(['status', '--json'], c.opts(p.dir, p.env)), 0);
  const parsed = JSON.parse(c.out.join('\n'));
  assert.equal(parsed.running, true);
  assert.match(parsed.configMismatch, /mismatch/);
  assert.equal(parsed.seedManifestVerified, true);
  assert.match(c.err.join('\n'), /does not match the running fork/);
});

test('rpc-only state identity: manifest unknown in record, not verified', async (t) => {
  const p = mockFork(t, {
    stateSeeds: ['0xaaaa'], stateCp: 100, stateNet: 'mainnet',
    stateData: '/foreign/.suiforge/data',
  });
  const c = capture();
  assert.equal(await main(['test'], c.opts(p.dir, p.env)), 0, c.err.join(' '));
  assert.match(c.err.join('\n'), /could not verify/);
  const runs = readdirSync(join(p.dir, '.suiforge', 'runs')).filter((f) => f.endsWith('.json'));
  const record = JSON.parse(readFileSync(join(p.dir, '.suiforge', 'runs', runs[0]), 'utf8'));
  assert.equal(record.seedAddresses, null);
  assert.equal(record.seedManifestVerified, false);
});

test('Engine.writeState: fresh spawn (new pid) does not inherit stale manifest', (t) => {
  const dir = tempDir(t);
  const dataDir = join(dir, '.suiforge', 'data');
  mkdirSync(dataDir, { recursive: true });
  writeFileSync(join(dir, '.suiforge', 'state.json'), JSON.stringify({
    pid: 4242, rpcUrl: 'http://127.0.0.1:19141', dataDir,
    forkedAtCheckpoint: 100, pinTimestampMs: 1000,
    seedAddresses: ['0x01d1'], seedObjects: ['0x6'],
  }));
  const engine = new Engine({ port: 19141, dataDir, seedAddresses: ['0x9e01'], seedObjects: ['0x5'] });
  // Fresh spawn claims cfg only via the explicit 'cfg' manifest mode
  // (Track 4); the default preserve mode records unknown for a new pid
  // rather than inheriting the predecessor's manifest.
  engine['writeState'](
    { epoch: 1, checkpoint: 101, forkedAtCheckpoint: 100, timestampMs: 2000, rpcUrl: 'http://127.0.0.1:19141' },
    9999, // fresh child pid, same checkpoint+dataDir as crashed predecessor
    'cfg',
  );
  const after = JSON.parse(readFileSync(join(dir, '.suiforge', 'state.json'), 'utf8'));
  assert.deepEqual(after.seedAddresses, ['0x9e01']);
  assert.deepEqual(after.seedObjects, ['0x5']);
});

// ------------------------------------------------------------ report regeneration

test('report: invalid/inconsistent latest record exits 3, never renders undefined', async (t) => {
  const bad = [
    'null', '[]', '{}',
    JSON.stringify({ id: 'r', startedAt: '2026-01-01', network: 'mainnet', checkpoint: 'x', seedAddresses: 'evil', seedObjects: [], journal: [], taint: [], tests: [], command: 'x', schemaVersion: 999 }),
    // verified claim with unknown (null) manifest
    JSON.stringify({ id: 'r', startedAt: new Date().toISOString(), network: 'mainnet', checkpoint: 100, seedAddresses: null, seedObjects: null, seedManifestVerified: true, journal: [], taint: [], tests: [], command: 'x' }),
  ];
  for (const rec of bad) {
    const dir = tempDir(t);
    mkdirSync(join(dir, '.suiforge', 'runs'), { recursive: true });
    writeFileSync(join(dir, '.suiforge', 'runs', 'run-1.json'), rec);
    const c = capture();
    assert.equal(await main(['report', '--out', '-'], c.opts(dir, { PATH: '', HOME: dir })), 3, rec.slice(0, 40));
    assert.match(c.err.join('\n'), /latest run record is unreadable/);
  }
  // Dangling latest symlink: infra 3, not classifier usage 2.
  const dir = tempDir(t);
  mkdirSync(join(dir, '.suiforge', 'runs'), { recursive: true });
  symlinkSync(join(dir, 'gone.json'), join(dir, '.suiforge', 'runs', 'run-new.json'));
  const c = capture();
  assert.equal(await main(['report'], c.opts(dir, { PATH: '', HOME: dir })), 3);
});

test('readRunRecord preserves null (unknown) seed manifest', (t) => {
  const dir = tempDir(t);
  const path = join(dir, 'run-1.json');
  writeFileSync(path, JSON.stringify({
    id: 'r', startedAt: new Date().toISOString(), network: 'mainnet', checkpoint: 100,
    seedAddresses: null, seedObjects: null, seedManifestVerified: false,
    journal: [], taint: [], tests: [], command: 'x',
  }));
  const rec = readRunRecord(path);
  assert.equal(rec.seedAddresses, null);
  assert.equal(rec.seedObjects, null);
});

// ------------------------------------------------------------ config

test('loadConfig: dangling symlink / directory is a config error, not defaults/EISDIR', async (t) => {
  const dir = tempDir(t);
  symlinkSync(join(dir, 'nope.toml'), join(dir, 'suiforge.toml'));
  assert.throws(() => loadConfig(dir), ConfigError);
  assert.throws(() => loadConfig(dir), /dangling symlink/);

  const dir2 = tempDir(t);
  mkdirSync(join(dir2, 'suiforge.toml'));
  const c = capture();
  assert.equal(await main(['status'], c.opts(dir2, { PATH: '', HOME: dir2 })), 2);
  assert.match(c.err.join('\n'), /not a regular file/);
});

test('parseConfig: TOML escapes, literal strings, integer underscores', () => {
  assert.equal(parseConfig('network = "\\u006dainnet"').network, 'mainnet');
  assert.equal(parseConfig("network = 'main\\nnet'").network, 'main\\nnet');
  assert.throws(() => parseConfig('network = "main\\xnet"'), /invalid escape/);
  assert.equal(parseConfig('checkpoint = +123').checkpoint, 123);
  assert.equal(parseConfig('port = 9_001').port, 9001);
  for (const bad of ['port = 9__001', 'port = _9001', 'port = 9001_']) {
    assert.throws(() => parseConfig(bad), /must be an integer/, bad);
  }
  // Render cannot inject config lines; round-trips exactly.
  const cfg = { network: 'mainnet"\nport = 1\n#', port: 9000, seedAddresses: [], seedObjects: [] };
  assert.equal(parseConfig(renderConfig(cfg)).network, cfg.network);
  assert.equal(parseConfig(renderConfig(cfg)).port, 9000);
});

// ------------------------------------------------------------ CLI parsing / exits

test('CLI parsing: strict ints, duplicate flags, flag-as-value, help JSON/--, warp bounds', async (t) => {
  const cases = [
    ['init', '--port', '0x10'],
    ['init', '--port', '1e3'],
    ['init', '--port', '9001', '--port', '9002'],
    ['init', '--network', '--force'],
    ['report', '--out', '--force'],
    ['warp', '1e308'],
    ['warp', '0x10'],
    ['test', '--', '--help'], // positional dir named --help: usage, not help
  ];
  for (const argv of cases) {
    const dir = tempDir(t);
    const c = capture();
    assert.equal(await main(argv, c.opts(dir, { PATH: '', HOME: dir })), 2, argv.join(' '));
  }
  const dir = tempDir(t);
  const c = capture();
  assert.equal(await main(['status', '--json', '--help'], c.opts(dir, { PATH: '', HOME: dir })), 0);
  assert.equal(JSON.parse(c.out.join('\n')).ok, true, 'help in JSON mode stays parseable');
});

test('run/test argument kinds and import failures have honest exit codes', async (t) => {
  // Top-level side effects must not run when config validation refuses.
  const dir = tempDir(t);
  writeFileSync(join(dir, 'suiforge.toml'), 'network = "bogus"\n');
  writeFileSync(join(dir, 'x.js'),
    `import { writeFileSync } from 'node:fs'; writeFileSync(${JSON.stringify(join(dir, 'side.txt'))}, 'ran'); export default async () => {};`);
  let c = capture();
  assert.equal(await main(['run', 'x.js'], c.opts(dir, { PATH: '', HOME: dir })), 2);
  assert.equal(existsSync(join(dir, 'side.txt')), false);

  const dir2 = tempDir(t);
  writeFileSync(join(dir2, 'syntax.js'), 'export default async( {');
  c = capture();
  assert.equal(await main(['run', 'syntax.js'], c.opts(dir2, { PATH: '', HOME: dir2 })), 2);
  writeFileSync(join(dir2, 'throw.js'), 'throw new Error("top boom")');
  c = capture();
  assert.equal(await main(['run', 'throw.js'], c.opts(dir2, { PATH: '', HOME: dir2 })), 1);
  mkdirSync(join(dir2, 'adir.js'));
  c = capture();
  assert.equal(await main(['run', 'adir.js'], c.opts(dir2, { PATH: '', HOME: dir2 })), 2);
  writeFileSync(join(dir2, 'afile'), 'hi');
  c = capture();
  assert.equal(await main(['test', 'afile'], c.opts(dir2, { PATH: '', HOME: dir2 })), 2);
});
