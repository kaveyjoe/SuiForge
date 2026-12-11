// Engine health checks — fully offline: a fake sui-fork shell script stands
// in for the real binary (handles --version and --json status), and port
// occupancy is simulated with a plain net server on loopback.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  checkEngineHealth,
  pinnedEngineVersion,
  sniffBinaryFormat,
} from '../dist/engine/health.js';
import { ENGINE_PIN } from '../dist/engine/index.js';

const EXPECTED_NAMES = [
  'binary-exists',
  'binary-executable',
  'binary-digest',
  'version-runs',
  'version-matches-pin',
  'port',
  'platform',
];

function byName(checks) {
  return Object.fromEntries(checks.map((c) => [c.name, c]));
}

function freePort() {
  return new Promise((resolvePromise, reject) => {
    const srv = createServer();
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const { port } = srv.address();
      srv.close(() => resolvePromise(port));
    });
  });
}

function occupyPort() {
  return new Promise((resolvePromise, reject) => {
    const srv = createServer();
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () =>
      resolvePromise({ srv, port: srv.address().port }),
    );
  });
}

/**
 * Fake sui-fork. `version` is echoed for --version (or exits 3 when
 * versionExit != 0); `statusJson` is echoed for `--json status ...`
 * (or exits 1 when null, like a fork that isn't answering).
 */
function fakeBinary(t, { version, versionExit = 0, statusJson = null } = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'suiforge-health-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const path = join(dir, 'sui-fork');
  const v = version ?? `sui-fork ${pinnedEngineVersion()}-f396059cfb6f`;
  const script = [
    '#!/bin/sh',
    'case "$*" in',
    `  --version) echo ${JSON.stringify(v)}; exit ${versionExit} ;;`,
    statusJson
      ? `  *status*) echo ${JSON.stringify(statusJson)}; exit 0 ;;`
      : '  *status*) echo "connection refused" >&2; exit 1 ;;',
    '  *) echo "unknown args: $*" >&2; exit 2 ;;',
    'esac',
    '',
  ].join('\n');
  writeFileSync(path, script);
  chmodSync(path, 0o755);
  return path;
}

test('pinnedEngineVersion derives from ENGINE_PIN.tag', () => {
  assert.equal(ENGINE_PIN.tag, 'mainnet-v1.85.3');
  assert.equal(pinnedEngineVersion(), '1.85.3');
});

test('healthy fake binary + free port: every check ok, stable names/order', async (t) => {
  const binaryPath = fakeBinary(t);
  const port = await freePort();
  const checks = await checkEngineHealth({ binaryPath, port });
  assert.deepEqual(
    checks.map((c) => c.name),
    EXPECTED_NAMES,
  );
  for (const c of checks) {
    assert.equal(typeof c.ok, 'boolean', c.name);
    assert.equal(typeof c.detail, 'string', c.name);
    assert.ok(c.detail.length > 0, c.name);
    assert.equal(c.ok, true, `${c.name}: ${c.detail}`);
  }
  const m = byName(checks);
  // Explicit fake binary: digest check passes as user-named, source named.
  assert.equal(m['binary-digest'].ok, true);
  assert.match(m['binary-digest'].detail, /source=explicit/);
  assert.match(m['binary-digest'].detail, /sha256:[0-9a-f]{64}/);
  assert.match(m['version-matches-pin'].detail, /1\.85\.3/);
  assert.match(m['version-matches-pin'].detail, /mainnet-v1\.85\.3/);
  assert.match(m.port.detail, new RegExp(`${port} is free`));
  assert.match(
    m.platform.detail,
    new RegExp(`${process.platform}/${process.arch}`),
  );
});

test('missing binary: exists/executable/version/pin fail, no throw', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'suiforge-health-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const checks = await checkEngineHealth({
    binaryPath: join(dir, 'no-such-sui-fork'),
    port: await freePort(),
  });
  const m = byName(checks);
  assert.equal(m['binary-exists'].ok, false);
  assert.match(m['binary-exists'].detail, /does not exist/);
  assert.equal(m['binary-executable'].ok, false);
  assert.equal(m['version-runs'].ok, false);
  assert.match(m['version-runs'].detail, /skipped/);
  assert.equal(m['version-matches-pin'].ok, false);
  assert.equal(m.port.ok, true);
});

test('directory as binaryPath is reported, not crashed on', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'suiforge-health-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const m = byName(
    await checkEngineHealth({ binaryPath: dir, port: await freePort() }),
  );
  assert.equal(m['binary-exists'].ok, false);
  assert.match(m['binary-exists'].detail, /not a regular file/);
  assert.equal(m['binary-executable'].ok, false);
});

test(
  'non-executable binary: exists ok, executable/version fail',
  { skip: process.platform === 'win32' },
  async (t) => {
    const binaryPath = fakeBinary(t);
    chmodSync(binaryPath, 0o644);
    const m = byName(
      await checkEngineHealth({ binaryPath, port: await freePort() }),
    );
    assert.equal(m['binary-exists'].ok, true);
    assert.equal(m['binary-executable'].ok, false);
    assert.match(m['binary-executable'].detail, /not executable/);
    assert.equal(m['version-runs'].ok, false);
    assert.equal(m['version-matches-pin'].ok, false);
  },
);

test('wrong version: --version runs but pin check fails with both versions', async (t) => {
  const binaryPath = fakeBinary(t, { version: 'sui-fork 1.84.0-abcdef' });
  const m = byName(
    await checkEngineHealth({ binaryPath, port: await freePort() }),
  );
  assert.equal(m['version-runs'].ok, true);
  assert.equal(m['version-matches-pin'].ok, false);
  assert.match(m['version-matches-pin'].detail, /1\.84\.0/);
  assert.match(m['version-matches-pin'].detail, /expected 1\.85\.3/);
});

test('--version exiting non-zero: version-runs and pin fail', async (t) => {
  const binaryPath = fakeBinary(t, { version: 'boom', versionExit: 3 });
  const m = byName(
    await checkEngineHealth({ binaryPath, port: await freePort() }),
  );
  assert.equal(m['version-runs'].ok, false);
  assert.match(m['version-runs'].detail, /code 3/);
  assert.equal(m['version-matches-pin'].ok, false);
});

test('unparseable --version output fails the pin check', async (t) => {
  const binaryPath = fakeBinary(t, { version: 'hello there' });
  const m = byName(
    await checkEngineHealth({ binaryPath, port: await freePort() }),
  );
  assert.equal(m['version-runs'].ok, true);
  assert.equal(m['version-matches-pin'].ok, false);
  assert.match(m['version-matches-pin'].detail, /could not parse/);
});

test('port held by a non-fork process fails the port check', async (t) => {
  const binaryPath = fakeBinary(t); // status exits 1: not a fork answering
  const { srv, port } = await occupyPort();
  t.after(() => srv.close());
  const m = byName(await checkEngineHealth({ binaryPath, port }));
  assert.equal(m.port.ok, false);
  assert.match(m.port.detail, /non-fork process/);
  // The rest of the board is unaffected.
  assert.equal(m['version-matches-pin'].ok, true);
});

test('port held by a responding fork is ok (fork-owned)', async (t) => {
  const binaryPath = fakeBinary(t, {
    statusJson: JSON.stringify({
      epoch: 812,
      checkpoint_sequence_number: 354795672,
      forked_at_checkpoint: 354795000,
    }),
  });
  const { srv, port } = await occupyPort();
  t.after(() => srv.close());
  const m = byName(await checkEngineHealth({ binaryPath, port }));
  assert.equal(m.port.ok, true, m.port.detail);
  assert.match(m.port.detail, /running fork/);
  assert.match(m.port.detail, /epoch 812/);
  assert.match(m.port.detail, /checkpoint 354795672/);
});

test('invalid ports fail the port check without throwing', async (t) => {
  const binaryPath = fakeBinary(t);
  for (const port of [0, -1, 65536, 1.5, NaN]) {
    const m = byName(await checkEngineHealth({ binaryPath, port }));
    assert.equal(m.port.ok, false, `port ${port}`);
    assert.match(m.port.detail, /invalid port/);
  }
});

test('SUIFORGE_ENGINE is honoured when binaryPath is omitted', async (t) => {
  const binaryPath = fakeBinary(t);
  const prev = process.env.SUIFORGE_ENGINE;
  process.env.SUIFORGE_ENGINE = binaryPath;
  t.after(() => {
    if (prev === undefined) delete process.env.SUIFORGE_ENGINE;
    else process.env.SUIFORGE_ENGINE = prev;
  });
  const m = byName(await checkEngineHealth({ port: await freePort() }));
  assert.equal(m['binary-exists'].ok, true);
  assert.match(m['binary-exists'].detail, /sui-fork/);
  assert.equal(m['version-matches-pin'].ok, true);
});

test('sniffBinaryFormat recognises ELF arch, scripts, and junk', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'suiforge-health-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));

  const elf = (machine) => {
    const buf = Buffer.alloc(64);
    buf[0] = 0x7f;
    buf.write('ELF', 1, 'latin1');
    buf[4] = 2; // 64-bit
    buf[5] = 1; // little-endian
    buf.writeUInt16LE(machine, 18);
    return buf;
  };
  const amd64 = join(dir, 'amd64');
  writeFileSync(amd64, elf(62));
  assert.equal(sniffBinaryFormat(amd64), 'linux/x86-64 ELF');

  const arm64 = join(dir, 'arm64');
  writeFileSync(arm64, elf(183));
  assert.equal(sniffBinaryFormat(arm64), 'linux/aarch64 ELF');

  const script = join(dir, 'script');
  writeFileSync(script, '#!/bin/sh\necho hi\n');
  assert.equal(sniffBinaryFormat(script), 'script (shebang)');

  const junk = join(dir, 'junk');
  writeFileSync(junk, 'not a binary at all');
  assert.equal(sniffBinaryFormat(junk), null);
  assert.equal(sniffBinaryFormat(join(dir, 'missing')), null);
});

test(
  'wrong-arch ELF fails the platform check with the arm64 caveat',
  {
    skip:
      process.platform !== 'linux' ||
      (process.arch !== 'x64' && process.arch !== 'arm64'),
  },
  async (t) => {
    const dir = mkdtempSync(join(tmpdir(), 'suiforge-health-'));
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    const path = join(dir, 'sui-fork');
    const buf = Buffer.alloc(64);
    buf[0] = 0x7f;
    buf.write('ELF', 1, 'latin1');
    buf[4] = 2;
    buf[5] = 1;
    // Opposite arch to the host.
    buf.writeUInt16LE(process.arch === 'x64' ? 183 : 62, 18);
    writeFileSync(path, buf);
    chmodSync(path, 0o755);
    const m = byName(
      await checkEngineHealth({ binaryPath: path, port: await freePort() }),
    );
    assert.equal(m.platform.ok, false, m.platform.detail);
    assert.match(m.platform.detail, /exec format error/);
    if (process.arch === 'arm64') {
      assert.match(m.platform.detail, /mainnet-v1\.85\.3-arm64/);
    }
    // And it indeed cannot run here.
    assert.equal(m['version-runs'].ok, false);
  },
);

test('platform check always present and names host platform/arch', async (t) => {
  const binaryPath = fakeBinary(t);
  const m = byName(
    await checkEngineHealth({ binaryPath, port: await freePort() }),
  );
  assert.ok(m.platform);
  assert.match(
    m.platform.detail,
    new RegExp(`${process.platform}/${process.arch}`),
  );
  if (process.platform === 'linux') {
    // Fake script on linux: platform itself is fine.
    assert.equal(m.platform.ok, true, m.platform.detail);
  }
});
