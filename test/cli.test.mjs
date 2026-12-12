// CLI tests — offline. Imports the built dist/ output (npm test builds first).
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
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
import { promisify } from 'node:util';

import { parseConfig, renderConfig, ConfigError } from '../dist/cli/config.js';
import { main, FIDELITY_BANNER } from '../dist/cli/main.js';

const execFileAsync = promisify(execFile);
const productRoot = join(dirname(fileURLToPath(import.meta.url)), '..');

function tempDir(t) {
  const dir = mkdtempSync(join(tmpdir(), 'suiforge-cli-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function capture() {
  const out = [];
  const err = [];
  return {
    out,
    err,
    opts: (cwd, env) => ({
      cwd,
      stdout: (s) => out.push(s),
      stderr: (s) => err.push(s),
      env,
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
  assert.throws(() => parseConfig('port = 70000'), /suiforge\.toml:1: port/);
  assert.throws(() => parseConfig('port = "9000"'), /must be an integer/);
  assert.throws(() => parseConfig('checkpoint = -1'), /checkpoint must be positive \(> 0\)/);
  assert.throws(() => parseConfig('checkpoint = 0'), /checkpoint must be positive \(> 0\)/);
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
  assert.match(c.out.join('\n'), /suiforge 0\.1\.3/);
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

test('init creates suiforge.toml and .suiforge layout', async (t) => {
  const dir = tempDir(t);
  const c = capture();
  assert.equal(await main(['init'], c.opts(dir)), 0);

  const toml = readFileSync(join(dir, 'suiforge.toml'), 'utf8');
  const cfg = parseConfig(toml);
  assert.equal(cfg.network, 'mainnet');
  assert.equal(cfg.port, 9000);
  for (const sub of ['data', 'runs', 'bin']) {
    assert.ok(existsSync(join(dir, '.suiforge', sub)), `.suiforge/${sub}`);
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
  const pinned = parseConfig(readFileSync(join(dir, 'suiforge.toml'), 'utf8'));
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
  for (const name of ['node', 'config', 'engine binary', 'engine port']) {
    assert.ok(names.includes(name), `check ${name}`);
  }
  assert.equal(parsed.checks.find((x) => x.name === 'node').status, Number(process.versions.node.split('.')[0]) >= 24 ? 'ok' : 'warn');
  assert.equal(parsed.checks.find((x) => x.name === 'config').status, 'ok');
});

test('bin/suiforge shim self-executes', async (t) => {
  const dir = tempDir(t);
  const { stdout } = await execFileAsync(
    process.execPath,
    [join(productRoot, 'bin', 'suiforge'), '--help'],
    { cwd: dir },
  );
  assert.match(stdout, /SuiForge 0\.1\.3/);
});

test('test with engine dying during start exits 3 loud, never silent 0', async (t) => {
  const dir = tempDir(t);
  mkdirSync(join(dir, 'tests'), { recursive: true });
  writeFileSync(join(dir, 'suiforge.toml'), 'network = "mainnet"\ncheckpoint = 354861165\nport = 19098\n');
  writeFileSync(join(dir, 'tests', 'smoke.fork.js'), 'export default async () => {};\n');
  const fake = join(dir, 'fake-sui-fork');
  writeFileSync(fake, '#!/bin/sh\necho dying >&2\nexit 7\n');
  chmodSync(fake, 0o755);
  const c = capture();
  const code = await main(['test'], c.opts(dir, scrubEnv(dir, { SUIFORGE_ENGINE: fake })));
  assert.equal(code, 3);
  assert.match(c.err.join('\n'), /exited during start \(code 7/);
});

test('renamed bin symlink does not exit 0 silently (silent-0 regression)', async (t) => {
  // Old entry guard sniffed argv[1] basename ('suiforge'/'main.js');
  // any other name imported the module, ran nothing, exited 0.
  const dir = tempDir(t);
  const { symlinkSync } = await import('node:fs');
  const renamed = join(dir, 'renamed-cli');
  symlinkSync(join(productRoot, 'bin', 'suiforge'), renamed);
  const { stdout } = await execFileAsync(process.execPath, [renamed, '--version'], {
    cwd: dir,
  });
  assert.match(stdout, /suiforge 0\.1\.3/);
  // And `test` with no engine reachable fails loud (exit 3), not 0.
  mkdirSync(join(dir, 'tests'), { recursive: true });
  writeFileSync(join(dir, 'suiforge.toml'), 'network = "mainnet"\nport = 19099\n');
  writeFileSync(join(dir, 'tests', 'smoke.fork.js'), 'export default async () => {};\n');
  await assert.rejects(
    execFileAsync(process.execPath, [renamed, 'test'], {
      cwd: dir,
      env: { PATH: process.env.PATH, HOME: dir },
    }),
    (err) => {
      assert.equal(err.code, 3);
      assert.match(String(err.stderr), /engine binary not found/);
      return true;
    },
  );
});

// ---------------------------------------------------------- Wave 3 (GAP 8/4/10)

const scrubEnv = (dir, extra = {}) => ({ PATH: '', HOME: dir, ...extra });

test('GAP 8: init --checkpoint 0 / --network bogus exit 2, nothing written', async (t) => {
  for (const argv of [
    ['init', '--checkpoint', '0'],
    ['init', '--network', 'bogus'],
    ['init', '--network', 'Mainnet'],
  ]) {
    const dir = tempDir(t);
    const c = capture();
    assert.equal(await main(argv, c.opts(dir, scrubEnv(dir))), 2, argv.join(' '));
    assert.equal(existsSync(join(dir, 'suiforge.toml')), false, 'no config written');
    assert.equal(existsSync(join(dir, '.suiforge')), false, 'no layout written');
  }
});

test('GAP 8: start/test/run enforce semantics (exit 2); stop/status/report do not', async (t) => {
  const cases = [
    ['network = "bogus"\n', /network must be one of/],
    ['whale = "0xabc123"\n', /not in seed_addresses/],
    ['checkpoint = 0\n', /checkpoint must be positive/],
  ];
  for (const [toml, pattern] of cases) {
    const dir = tempDir(t);
    writeFileSync(join(dir, 'suiforge.toml'), toml);
    for (const argv of [['start'], ['test'], ['run', 'x.js']]) {
      // run needs an existing file to reach acquireFork.
      if (argv[0] === 'run') writeFileSync(join(dir, 'x.js'), 'export default async () => {};\n');
      const c = capture();
      assert.equal(await main(argv, c.opts(dir, scrubEnv(dir))), 2, `${toml.trim()} ${argv[0]}`);
      assert.match(c.err.join('\n'), pattern);
    }
    // Stop-trap guard: stop must still work with an invalid config.
    const cStop = capture();
    assert.equal(await main(['stop'], cStop.opts(dir, scrubEnv(dir))), 0, `stop ${toml.trim()}`);
    // Read-only / attach-only commands are not semantically gated:
    // infra 3 (not running / no records), not usage 2. checkpoint = 0
    // is now a *parse* error, which still blocks them (exit 2) — only
    // stop is parse-resilient, via recorded state.
    const ungated = toml.includes('checkpoint = 0') ? 2 : 3;
    const cStatus = capture();
    assert.equal(await main(['status'], cStatus.opts(dir, scrubEnv(dir))), ungated);
    const cReport = capture();
    assert.equal(await main(['report'], cReport.opts(dir, scrubEnv(dir))), ungated);
    const cWarp = capture();
    assert.equal(await main(['warp', '60'], cWarp.opts(dir, scrubEnv(dir))), ungated);
  }
});

test('GAP 8: doctor config semantics — fail on bogus network, warn on default init', async (t) => {
  const dir = tempDir(t);
  writeFileSync(join(dir, 'suiforge.toml'), 'network = "bogus"\nport = 19123\n');
  let c = capture();
  assert.equal(await main(['doctor', '--json'], c.opts(dir, scrubEnv(dir))), 3);
  let checks = Object.fromEntries(JSON.parse(c.out.join('\n')).checks.map((x) => [x.name, x]));
  assert.equal(checks.config.status, 'ok', 'parse check untouched');
  assert.equal(checks['config semantics'].status, 'fail');
  assert.match(checks['config semantics'].detail, /network must be one of/);

  const dir2 = tempDir(t);
  c = capture();
  await main(['init'], c.opts(dir2, scrubEnv(dir2)));
  const c2 = capture();
  await main(['doctor', '--json'], c2.opts(dir2, scrubEnv(dir2)));
  checks = Object.fromEntries(JSON.parse(c2.out.join('\n')).checks.map((x) => [x.name, x]));
  assert.equal(checks.config.status, 'ok');
  assert.equal(checks['config semantics'].status, 'warn', 'unpinned + no seeds warns, not fails');
});

function mockExe(t, name, body) {
  const dir = mkdtempSync(join(tmpdir(), 'suiforge-cli-mock-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const path = join(dir, name);
  writeFileSync(path, `#!/bin/sh\n${body}\n`);
  chmodSync(path, 0o755);
  return path;
}

test('GAP 10: doctor sui compiler check is warn-only (match ok, mismatch/absent warn)', async (t) => {
  const dir = tempDir(t);
  await main(['init'], capture().opts(dir, scrubEnv(dir)));

  const good = mockExe(t, 'sui', 'echo "sui 1.85.3-abc123"');
  let c = capture();
  await main(['doctor', '--json'], c.opts(dir, scrubEnv(dir, { SUIFORGE_SUI: good })));
  let checks = Object.fromEntries(JSON.parse(c.out.join('\n')).checks.map((x) => [x.name, x]));
  assert.equal(checks['sui compiler'].status, 'ok');
  assert.match(checks['sui compiler'].detail, /matches pin 1\.85\.3/);

  const old = mockExe(t, 'sui', 'echo "sui 1.80.0-abc123"');
  c = capture();
  const codeOld = await main(['doctor', '--json'], c.opts(dir, scrubEnv(dir, { SUIFORGE_SUI: old })));
  checks = Object.fromEntries(JSON.parse(c.out.join('\n')).checks.map((x) => [x.name, x]));
  assert.equal(checks['sui compiler'].status, 'warn');
  assert.match(checks['sui compiler'].detail, /pinned compiler is 1\.85\.3/);

  const broken = join(dir, 'no-such-sui');
  c = capture();
  const codeBroken = await main(['doctor', '--json'], c.opts(dir, scrubEnv(dir, { SUIFORGE_SUI: broken })));
  checks = Object.fromEntries(JSON.parse(c.out.join('\n')).checks.map((x) => [x.name, x]));
  assert.equal(checks['sui compiler'].status, 'warn', 'broken named compiler warns, never fails doctor');
  assert.match(checks['sui compiler'].detail, /could not be probed/);
  // Compiler state alone never flips doctor's exit (engine absence here
  // already makes it 3 in all three runs; the point is warn != fail).
  assert.equal(codeOld, codeBroken);
});

test('GAP 13/10: doctor wires engine health board — fake ELF fails platform/version', async (t) => {
  if (process.platform === 'win32') return t.skip('ELF sniffing is POSIX');
  const dir = tempDir(t);
  await main(['init'], capture().opts(dir, scrubEnv(dir)));
  // Minimal ELF header, e_machine=183 (aarch64), little-endian.
  const elf = Buffer.alloc(64);
  elf[0] = 0x7f; elf.write('ELF', 1, 'latin1'); elf[4] = 2; elf[5] = 1;
  elf.writeUInt16LE(183, 18);
  const bin = join(dir, 'sui-fork');
  writeFileSync(bin, elf);
  chmodSync(bin, 0o755);
  const c = capture();
  const code = await main(['doctor', '--json'], c.opts(dir, scrubEnv(dir, { SUIFORGE_ENGINE: bin })));
  assert.equal(code, 3);
  const checks = Object.fromEntries(JSON.parse(c.out.join('\n')).checks.map((x) => [x.name, x]));
  for (const name of ['engine binary-exists', 'engine binary-digest', 'engine version-runs', 'engine version-matches-pin', 'engine port', 'engine platform']) {
    assert.ok(checks[name], `health check ${name} present`);
  }
  assert.match(checks['engine platform'].detail, /linux\/aarch64 ELF/);
  assert.equal(checks['engine version-runs'].status, 'fail');
  if (process.platform !== 'linux' || process.arch !== 'arm64') {
    assert.equal(checks['engine platform'].status, 'fail', 'ELF/host mismatch must fail doctor');
  }
});

test('GAP 5/13: doctor never probe-executes an unverified ambient binary', async (t) => {
  if (process.platform === 'win32') return t.skip('shebang fixture is POSIX');
  const dir = tempDir(t);
  await main(['init'], capture().opts(dir, scrubEnv(dir)));
  const sentinel = join(dir, 'executed.txt');
  const planted = join(dir, '.suiforge', 'bin', 'sui-fork');
  mkdirSync(join(dir, '.suiforge', 'bin'), { recursive: true });
  writeFileSync(planted, `#!/bin/sh\necho ran >> ${JSON.stringify(sentinel)}\necho "sui-fork 1.85.3-fake"\n`);
  chmodSync(planted, 0o755);
  const c = capture();
  const code = await main(['doctor', '--json'], c.opts(dir, scrubEnv(dir)));
  assert.equal(code, 3);
  assert.equal(existsSync(sentinel), false, 'planted ambient binary was not executed');
  const checks = Object.fromEntries(JSON.parse(c.out.join('\n')).checks.map((x) => [x.name, x]));
  assert.equal(checks['engine binary-digest'].status, 'fail');
  assert.match(checks['engine version-runs'].detail, /skipped/);
});
