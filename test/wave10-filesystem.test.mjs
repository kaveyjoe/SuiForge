// Wave 10 Engineer 8: filesystem adversarial suite (SFR-08/09).
// Verify-first regressions for the confirmed vectors; refuted vectors
// are pinned as passing behaviour where cheap. Offline, tmp fixtures.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import {
  chmodSync,
  existsSync,
  linkSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  utimesSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';

import {
  assertNotPublishedToml,
  ensureSafeDir,
  safeAppendFile,
  safeAppendFileSync,
  safeWriteFileSync,
} from '../dist/fs/safe-write.js';
import {
  guardGitDependencies,
  scanMoveDependencies,
} from '../dist/move/git-deps.js';
import { Engine } from '../dist/engine/index.js';
import { Fork } from '../dist/sdk/index.js';

function tempDir(t, prefix = 'suiforge-w10fs-') {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function link(t, target, path) {
  try {
    symlinkSync(target, path);
    return true;
  } catch (err) {
    if (err?.code === 'EPERM' || err?.code === 'EACCES') {
      t.skip('symlink creation not permitted on this platform');
      return false;
    }
    throw err;
  }
}

function fifo(t, path) {
  if (process.platform === 'win32') {
    t.skip('no mkfifo on Windows');
    return false;
  }
  execFileSync('mkfifo', [path]);
  return true;
}

// ------------------------------------------------------------ hardlinks

test('hardlink alias of ANOTHER package Published.toml refused (append/replace/atomic-rail)', async (t) => {
  const dir = tempDir(t);
  const pkgA = join(dir, 'pkgA');
  const pkgB = join(dir, 'pkgB');
  mkdirSync(pkgA);
  mkdirSync(pkgB);
  writeFileSync(join(pkgA, 'Published.toml'), 'A\n');
  writeFileSync(join(pkgB, 'Published.toml'), 'B\n');
  const alias = join(dir, 'alias.toml');
  linkSync(join(pkgB, 'Published.toml'), alias);

  // Pre-fix this passed the rail (only pkgA's Published.toml inode
  // was compared) and the append corrupted pkgB's deployment record.
  assert.throws(() => assertNotPublishedToml(alias, pkgA), /hard links/);
  assert.throws(
    () => safeAppendFileSync(alias, 'PWNED\n', { forbidPublishedToml: pkgA }),
    /REFUSING/,
  );
  await assert.rejects(
    safeAppendFile(alias, 'PWNED\n', { forbidPublishedToml: pkgA }),
    /REFUSING/,
  );
  assert.throws(
    () =>
      safeWriteFileSync(alias, 'PWNED\n', {
        mode: 'replace',
        forbidPublishedToml: pkgA,
      }),
    /REFUSING/,
  );
  assert.equal(
    readFileSync(join(pkgB, 'Published.toml'), 'utf8'),
    'B\n',
    'other package Published.toml untouched (no append, no truncate)',
  );
});

test('multi-linked managed append target refused; single-linked still appends', (t) => {
  const dir = tempDir(t);
  const managed = join(dir, '.suiforge');
  mkdirSync(managed);
  const victim = join(dir, 'victim.log');
  writeFileSync(victim, 'victim\n');
  // engine.log-style anchored append through a planted hardlink.
  linkSync(victim, join(managed, 'engine.log'));
  assert.throws(
    () =>
      safeAppendFileSync(join(managed, 'engine.log'), 'pwned\n', {
        anchor: managed,
      }),
    /hard links/,
  );
  assert.equal(readFileSync(victim, 'utf8'), 'victim\n');

  const ok = join(managed, 'Pub.fork.toml');
  safeAppendFileSync(ok, 'x = 1\n', { anchor: managed });
  safeAppendFileSync(ok, 'y = 2\n', { anchor: managed });
  assert.equal(readFileSync(ok, 'utf8'), 'x = 1\ny = 2\n');
});

test('explicit unanchored hardlink append keeps plain file semantics', (t) => {
  const dir = tempDir(t);
  const victim = join(dir, 'a.txt');
  writeFileSync(victim, 'a\n');
  const alias = join(dir, 'b.txt');
  linkSync(victim, alias);
  // No anchor, no Published.toml rail: the caller named this file;
  // hardlink aliasing is ordinary filesystem semantics, not a plant.
  safeAppendFileSync(alias, 'b\n');
  assert.equal(readFileSync(victim, 'utf8'), 'a\nb\n');
});

// ------------------------------------------------------------ git deps

test('BOM before first [dependencies] table does not hide git deps from offline guard', async (t) => {
  const dir = tempDir(t);
  writeFileSync(
    join(dir, 'Move.toml'),
    '\uFEFF[dependencies]\nFoo = { git = "https://example.invalid/x.git" }\n[package]\nname = "x"\n',
  );
  const scan = await scanMoveDependencies(dir);
  assert.equal(scan.gitDependencies.length, 1);
  await assert.rejects(
    guardGitDependencies(dir, { offline: true, onWarn: () => {} }),
    /REFUSING/,
  );
});

test('FIFO Move.toml is unscanned, never a hang', async (t) => {
  const dir = tempDir(t);
  if (!fifo(t, join(dir, 'Move.toml'))) return;
  const scan = await scanMoveDependencies(dir);
  assert.equal(scan.gitDependencies.length, 0);
  assert.equal(scan.unscanned.length, 1);
  assert.match(scan.unscanned[0].reason, /not a regular file/);
  await assert.rejects(
    guardGitDependencies(dir, { offline: true, onWarn: () => {} }),
    /REFUSING/,
  );
});

test('local-dependency flood is capped and reported unscanned', async (t) => {
  const dir = tempDir(t);
  let text = '[dependencies]\n';
  for (let i = 0; i < 5000; i++) text += `D${i} = { local = "../missing${i}" }\n`;
  writeFileSync(join(dir, 'Move.toml'), text);
  const scan = await scanMoveDependencies(dir);
  assert.ok(
    scan.localDependencies.length <= 1024,
    `local deps capped, got ${scan.localDependencies.length}`,
  );
  assert.ok(
    scan.unscanned.some((u) => /scan cap/.test(u.reason)),
    'cap reported as unscanned (fail-closed offline)',
  );
  assert.ok(scan.unscanned.length < 1100, 'unscanned list bounded');
});

test('CRLF / quoted / unicode-escaped git dep forms still detected (refuted bypasses)', async (t) => {
  const forms = [
    '[dependencies]\r\nFoo = { git = "https://example.invalid/x.git" }\r\n',
    '[dependencies]\nFoo = { "git" = "https://example.invalid/x.git" }\n',
    '[dependencies]\nFoo = { "\\u0067it" = "https://example.invalid/x.git" }\n',
    '[dependencies.Foo]\r\ngit = "https://example.invalid/x.git"\r\n',
  ];
  for (const text of forms) {
    const dir = tempDir(t);
    writeFileSync(join(dir, 'Move.toml'), text);
    const scan = await scanMoveDependencies(dir);
    assert.equal(scan.gitDependencies.length, 1, JSON.stringify(text));
  }
});

// ------------------------------------------------------------ lock file

function engineFixture(t) {
  const root = tempDir(t, 'suiforge-w10lock-');
  const stateDir = join(root, '.suiforge');
  const dataDir = join(stateDir, 'data');
  mkdirSync(dataDir, { recursive: true });
  return { root, stateDir, dataDir, lockPath: join(stateDir, '.lifecycle.lock') };
}

test('FIFO lifecycle lock does not hang stop(); it is stolen', async (t) => {
  const f = engineFixture(t);
  if (!fifo(t, f.lockPath)) return;
  const engine = new Engine({ dataDir: f.dataDir, port: 19101 });
  await engine.stop(); // pre-fix: readFileSync(FIFO) blocked forever
  assert.equal(existsSync(f.lockPath), false, 'lock released after stop');
});

test('symlinked lifecycle lock is stolen, target untouched', async (t) => {
  const f = engineFixture(t);
  const victim = join(f.root, 'victim.txt');
  writeFileSync(victim, 'victim\n');
  if (!link(t, victim, f.lockPath)) return;
  const engine = new Engine({ dataDir: f.dataDir, port: 19102 });
  await engine.stop();
  assert.equal(readFileSync(victim, 'utf8'), 'victim\n');
  assert.equal(existsSync(f.lockPath), false);
});

test('oversized corrupt lifecycle lock: stale is stolen, not buffered whole', async (t) => {
  const f = engineFixture(t);
  writeFileSync(f.lockPath, 'x'.repeat(1024 * 1024));
  const past = new Date(Date.now() - 60_000);
  utimesSync(f.lockPath, past, past);
  const engine = new Engine({ dataDir: f.dataDir, port: 19103 });
  await engine.stop();
  assert.equal(existsSync(f.lockPath), false);
});

test('directory lifecycle lock is a loud error, never recursively deleted', async (t) => {
  const f = engineFixture(t);
  mkdirSync(f.lockPath);
  writeFileSync(join(f.lockPath, 'keep.txt'), 'keep\n');
  const engine = new Engine({ dataDir: f.dataDir, port: 19104 });
  await assert.rejects(engine.stop(), /is a directory/);
  assert.equal(readFileSync(join(f.lockPath, 'keep.txt'), 'utf8'), 'keep\n');
});

test('runExclusive serializes a second engine on the same dataDir and reenters', async (t) => {
  const f = engineFixture(t);
  const a = new Engine({ dataDir: f.dataDir, port: 19105 });
  const b = new Engine({ dataDir: f.dataDir, port: 19105 });
  let bSettled = false;
  let bStop;
  await a.runExclusive(async () => {
    // Inner lifecycle op on the same engine reenters the hold
    // instead of deadlocking on our own pid.
    await a.stop();
    bStop = b.stop().then(() => {
      bSettled = true;
    });
    await new Promise((r) => setTimeout(r, 250));
    assert.equal(bSettled, false, 'second engine waits for the hold');
  });
  await bStop;
  assert.equal(bSettled, true, 'second engine proceeds after release');
  assert.equal(existsSync(f.lockPath), false, 'lock released');
});

// ------------------------------------------------------------ dataDir tree

test('engine start refuses a planted symlink inside dataDir before spawning', async (t) => {
  const root = tempDir(t, 'suiforge-w10tree-');
  const stateDir = join(root, '.suiforge');
  const dataDir = join(stateDir, 'data');
  mkdirSync(dataDir, { recursive: true });
  const published = join(root, 'Published.toml');
  writeFileSync(published, '[published.mainnet]\n');
  if (!link(t, published, join(dataDir, 'seed_manifest.json'))) return;
  const marker = join(root, 'spawned');
  const bin = join(root, 'sui-fork');
  writeFileSync(bin, `#!/bin/sh\ntouch ${JSON.stringify(marker)}\nexit 1\n`);
  chmodSync(bin, 0o755);
  const engine = new Engine({
    dataDir,
    binaryPath: bin,
    port: 19106,
    startTimeoutMs: 3000,
  });
  await assert.rejects(engine.start(), /contains symlink/);
  assert.equal(existsSync(marker), false, 'engine binary never spawned');
  assert.equal(readFileSync(published, 'utf8'), '[published.mainnet]\n');
});

// ------------------------------------------------------------ traversal pins

test('anchor escape and sibling-prefix paths refused (refuted traversal)', (t) => {
  const dir = tempDir(t);
  assert.throws(
    () => ensureSafeDir(join(dir, 'a', '..', 'b'), { anchor: join(dir, 'a') }),
    /not under its anchor/,
  );
  assert.throws(
    () => ensureSafeDir(join(dir, 'abc'), { anchor: join(dir, 'a') }),
    /not under its anchor/,
  );
});

test('snapshot holds the lifecycle lock across stop -> copy -> restart', async (t) => {
  const f = engineFixture(t);
  writeFileSync(join(f.dataDir, 'state.txt'), 'before');
  const engine = new Engine({ dataDir: f.dataDir, port: 19107 });
  const lockSeen = [];
  engine.stop = async () => {
    lockSeen.push(['stop', existsSync(f.lockPath)]);
  };
  engine.start = async () => {
    lockSeen.push(['start', existsSync(f.lockPath)]);
    return {
      epoch: 1,
      checkpoint: 10,
      timestampMs: 1,
      forkedAtCheckpoint: 10,
      rpcUrl: engine.rpcUrl,
    };
  };
  const fork = new Fork({
    rpcUrl: engine.rpcUrl,
    client: { core: {} },
    engine,
  });
  const id = await fork.snapshot();
  assert.ok(id.startsWith('snap-'));
  assert.deepEqual(lockSeen, [
    ['stop', true],
    ['start', true],
  ]);
  assert.equal(existsSync(f.lockPath), false, 'lock released after snapshot');
});
