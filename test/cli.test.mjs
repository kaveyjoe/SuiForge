// CLI tests — offline. Imports the built dist/ output (npm test builds first).
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

import { parseConfig, renderConfig, ConfigError } from '../dist/cli/config.js';
import { main, FIDELITY_BANNER } from '../dist/cli/main.js';

const execFileAsync = promisify(execFile);
const productRoot = join(dirname(fileURLToPath(import.meta.url)), '..');

function tempDir(t) {
  const dir = mkdtempSync(join(tmpdir(), 'forksui-cli-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function capture() {
  const out = [];
  const err = [];
  return {
    out,
    err,
    opts: (cwd) => ({
      cwd,
      stdout: (s) => out.push(s),
      stderr: (s) => err.push(s),
    }),
  };
}

// ------------------------------------------------------------------ parser

test('parseConfig: full config', () => {
  const cfg = parseConfig(`
    # comment
    network = "mainnet"
    checkpoint = 354_795_672
    port = 9123
    seed_addresses = ["0xABC", '0xdef']
    seed_objects = [
      "0x123",
      "0x456",
    ]
    whale = "0xABC"
  `);
  assert.equal(cfg.network, 'mainnet');
  assert.equal(cfg.checkpoint, 354795672);
  assert.equal(cfg.port, 9123);
  assert.deepEqual(cfg.seedAddresses, ['0xabc', '0xdef']);
  assert.deepEqual(cfg.seedObjects, ['0x123', '0x456']);
  assert.equal(cfg.whale, '0xabc');
});

test('parseConfig: empty file gets defaults', () => {
  const cfg = parseConfig('');
  assert.equal(cfg.network, 'mainnet');
  assert.equal(cfg.port, 9000);
  assert.equal(cfg.checkpoint, undefined);
  assert.deepEqual(cfg.seedAddresses, []);
  assert.deepEqual(cfg.seedObjects, []);
  assert.equal(cfg.whale, undefined);
});

test('parseConfig: # inside a string is not a comment', () => {
  assert.equal(parseConfig('network = "main#net" # trailing').network, 'main#net');
});

test('parseConfig: rejects unknown keys, duplicates, sections', () => {
  assert.throws(() => parseConfig('bogus = 1'), ConfigError);
  assert.throws(() => parseConfig('port = 1\nport = 2'), /duplicate/);
  assert.throws(() => parseConfig('[fork]\nport = 1'), /sections are not supported/);
});

test('parseConfig: rejects bad values with line numbers', () => {
  assert.throws(() => parseConfig('port = 70000'), /forksui\.toml:1: port/);
  assert.throws(() => parseConfig('port = "9000"'), /must be an integer/);
  assert.throws(() => parseConfig('checkpoint = -1'), /checkpoint must be >= 0/);
  assert.throws(() => parseConfig('whale = "not-an-address"'), /not a Sui address/);
  assert.throws(() => parseConfig('seed_addresses = ["0xzz"]'), /not a Sui address/);
  assert.throws(() => parseConfig('seed_addresses = [0xabc]'), /quoted strings/);
  assert.throws(() => parseConfig('seed_addresses = ["0xabc"'), /unterminated array/);
  assert.throws(() => parseConfig('network = mainnet'), /quoted string/);
  assert.throws(() => parseConfig('just some words'), /expected key = value/);
});

test('renderConfig round-trips through parseConfig', () => {
  const cfg = {
    network: 'mainnet',
    checkpoint: 123,
    port: 9001,
    seedAddresses: ['0xabc'],
    seedObjects: [],
    whale: '0xabc',
  };
  assert.deepEqual(parseConfig(renderConfig(cfg)), cfg);
  const bare = parseConfig(renderConfig({ ...cfg, checkpoint: undefined, whale: undefined }));
  assert.equal(bare.checkpoint, undefined);
  assert.equal(bare.whale, undefined);
});

// ------------------------------------------------------------------ usage

test('help exits 0 and lists commands; no args / unknown exits 2', async (t) => {
  const dir = tempDir(t);
  let c = capture();
  assert.equal(await main(['--help'], c.opts(dir)), 0);
  assert.match(c.out.join('\n'), /warp <seconds>/);
  assert.match(c.out.join('\n'), /engine pull/);
  assert.ok(c.out.join('\n').includes(FIDELITY_BANNER));

  c = capture();
  assert.equal(await main([], c.opts(dir)), 2);

  c = capture();
  assert.equal(await main(['frobnicate'], c.opts(dir)), 2);
  assert.match(c.err.join('\n'), /unknown command/);

  c = capture();
  assert.equal(await main(['--version'], c.opts(dir)), 0);
  assert.match(c.out.join('\n'), /forksui 0\.1\.0/);
});

test('usage errors exit 2', async (t) => {
  const dir = tempDir(t);
  for (const argv of [
    ['warp'],
    ['warp', 'abc'],
    ['warp', '0'],
    ['warp', '-5'],
    ['start', '--bogus'],
    ['init', '--port', 'nope'],
    ['init', '--port', '70000'],
    ['test', 'no-such-dir'],
    ['run'],
    ['run', 'no-such-file.js'],
    ['engine'],
    ['engine', 'bogus'],
    ['status', 'extra'],
  ]) {
    const c = capture();
    assert.equal(await main(argv, c.opts(dir)), 2, argv.join(' '));
  }
});

test('--json errors are parseable JSON on stdout', async (t) => {
  const dir = tempDir(t);
  const c = capture();
  assert.equal(await main(['--json', 'frobnicate'], c.opts(dir)), 2);
  const parsed = JSON.parse(c.out.join('\n'));
  assert.equal(parsed.ok, false);
  assert.equal(parsed.error.exitCode, 2);
});

// ------------------------------------------------------------------ init

test('init creates forksui.toml and .forksui layout', async (t) => {
  const dir = tempDir(t);
  const c = capture();
  assert.equal(await main(['init'], c.opts(dir)), 0);

  const toml = readFileSync(join(dir, 'forksui.toml'), 'utf8');
  const cfg = parseConfig(toml);
  assert.equal(cfg.network, 'mainnet');
  assert.equal(cfg.port, 9000);
  for (const sub of ['data', 'runs', 'bin']) {
    assert.ok(existsSync(join(dir, '.forksui', sub)), `.forksui/${sub}`);
  }
  assert.ok(existsSync(join(dir, 'tests', 'smoke.fork.js')));

  // Second init refuses to overwrite; --force with pins works.
  const c2 = capture();
  assert.equal(await main(['init'], c2.opts(dir)), 3);
  const c3 = capture();
  assert.equal(
    await main(['init', '--force', '--checkpoint', '354795672', '--port', '9123'], c3.opts(dir)),
    0,
  );
  const pinned = parseConfig(readFileSync(join(dir, 'forksui.toml'), 'utf8'));
  assert.equal(pinned.checkpoint, 354795672);
  assert.equal(pinned.port, 9123);
});

test('init --json is parseable', async (t) => {
  const dir = tempDir(t);
  const c = capture();
  assert.equal(await main(['init', '--json'], c.opts(dir)), 0);
  const parsed = JSON.parse(c.out.join('\n'));
  assert.equal(parsed.ok, true);
  assert.equal(parsed.config.network, 'mainnet');
  assert.ok(existsSync(parsed.configPath));
});

// ------------------------------------------------------------------ misc

test('report with no run records exits 3', async (t) => {
  const dir = tempDir(t);
  const c = capture();
  assert.equal(await main(['init'], c.opts(dir)), 0);
  const c2 = capture();
  assert.equal(await main(['report'], c2.opts(dir)), 3);
  assert.match(c2.err.join('\n'), /no run records/);
});

test('doctor --json reports structured checks', async (t) => {
  const dir = tempDir(t);
  const c = capture();
  await main(['init'], c.opts(dir));
  const c2 = capture();
  const code = await main(['doctor', '--json'], c2.opts(dir));
  // 0 when an engine binary is discoverable, 3 when it is not — both are
  // valid offline; the structure is what this test pins.
  assert.ok(code === 0 || code === 3, `doctor exit ${code}`);
  const parsed = JSON.parse(c2.out.join('\n'));
  const names = parsed.checks.map((x) => x.name);
  for (const name of ['node', 'config', 'engine binary', 'port']) {
    assert.ok(names.includes(name), `check ${name}`);
  }
  assert.equal(parsed.checks.find((x) => x.name === 'node').status, 'ok');
  assert.equal(parsed.checks.find((x) => x.name === 'config').status, 'ok');
});

test('bin/forksui shim self-executes', async (t) => {
  const dir = tempDir(t);
  const { stdout } = await execFileAsync(
    process.execPath,
    [join(productRoot, 'bin', 'forksui'), '--help'],
    { cwd: dir },
  );
  assert.match(stdout, /forksui 0\.1\.0/);
});
