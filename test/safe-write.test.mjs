// GAP 6 / 9 / 7b tests: symlink-safe writes, Published.toml rail,
// snapshot/revert staging-swap, runner errorText cycle guard.
// Offline; symlink fixtures in tmpdir (skipped where the OS refuses
// symlink creation, e.g. Windows without Developer Mode).
import assert from 'node:assert/strict';
import {
  chmodSync,
  existsSync,
  linkSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';

import {
  SafeWriteError,
  assertNotPublishedToml,
  assertSafeTreeSync,
  ensureSafeDir,
  safeAppendFile,
  safeAppendFileSync,
  safeWriteFileSync,
} from '../dist/fs/safe-write.js';
import { writeRunRecord } from '../dist/report/index.js';
import { buildPackage, publishPackage } from '../dist/move/index.js';
import { handleFromPublish, upgradePackage } from '../dist/move/upgrade.js';
import { main } from '../dist/cli/main.js';
import { Fork } from '../dist/sdk/index.js';
import { Engine, pullEngine } from '../dist/engine/index.js';
import { createTestHelpers, runForkTests } from '../dist/runner/index.js';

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
  digest: Array.from({ length: 32 }, (_, i) => i),
});

function tempDir(t, prefix = 'suiforge-safe-') {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

/** Create a symlink; returns false (and skips) when not permitted. */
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

// ---------------------------------------------------------------- helper

test('safeAppend: leaf symlink refused, victim unchanged; dangling refused', async (t) => {
  const dir = tempDir(t);
  const victim = join(dir, 'victim.txt');
  writeFileSync(victim, 'original\n');
  const leaf = join(dir, 'record.toml');
  if (!link(t, victim, leaf)) return;
  assert.throws(() => safeAppendFileSync(leaf, 'pwned\n'), SafeWriteError);
  await assert.rejects(safeAppendFile(leaf, 'pwned\n'), /symlink/);
  assert.equal(readFileSync(victim, 'utf8'), 'original\n');

  const danglingTarget = join(dir, 'created-by-link.txt');
  const dangling = join(dir, 'dangling.toml');
  if (!link(t, danglingTarget, dangling)) return;
  assert.throws(() => safeAppendFileSync(dangling, 'x'), /symlink/);
  assert.throws(
    () => safeWriteFileSync(dangling, 'x', { mode: 'create' }),
    /symlink/,
  );
  assert.equal(existsSync(danglingTarget), false, 'dangling target not created');

  // Normal append still works and creates parents.
  const nested = join(dir, 'a', 'b', 'Pub.fork.toml');
  safeAppendFileSync(nested, '[[publish]]\n');
  safeAppendFileSync(nested, 'x = 1\n');
  assert.equal(readFileSync(nested, 'utf8'), '[[publish]]\nx = 1\n');
});

test('managed anchor: parent link below anchor refused, above anchor allowed', (t) => {
  const dir = tempDir(t);
  const outside = join(dir, 'outside');
  mkdirSync(outside);
  const project = join(dir, 'project');
  mkdirSync(project);
  if (!link(t, outside, join(project, '.suiforge'))) return;
  assert.throws(
    () => ensureSafeDir(join(project, '.suiforge', 'runs'), { anchor: project }),
    /symlink/,
  );
  assert.throws(
    () =>
      safeAppendFileSync(join(project, '.suiforge', 'Pub.fork.toml'), 'x', {
        anchor: project,
      }),
    /symlink/,
  );
  assert.deepEqual(readdirSync(outside), [], 'nothing written outside');

  // Anchor itself reached through a link (macOS /tmp style) is trusted.
  const realAnchor = join(dir, 'real');
  mkdirSync(join(realAnchor, 'sub'), { recursive: true });
  const anchorLink = join(dir, 'anchor-link');
  if (!link(t, realAnchor, anchorLink)) return;
  ensureSafeDir(join(anchorLink, 'sub', 'deeper'), {
    anchor: join(anchorLink, 'sub'),
  });
  safeAppendFileSync(join(anchorLink, 'sub', 'deeper', 'f.txt'), 'ok', {
    anchor: join(anchorLink, 'sub'),
  });
  assert.equal(
    readFileSync(join(realAnchor, 'sub', 'deeper', 'f.txt'), 'utf8'),
    'ok',
  );
});

test('safeWrite atomic: managed leaf link refused; explicit replaces link, not target', (t) => {
  const dir = tempDir(t);
  const victim = join(dir, 'victim.md');
  writeFileSync(victim, 'victim\n');
  const leaf = join(dir, 'report.md');
  if (!link(t, victim, leaf)) return;
  assert.throws(
    () => safeWriteFileSync(leaf, 'new\n', { mode: 'atomic', anchor: dir }),
    /symlink/,
  );
  assert.equal(readFileSync(victim, 'utf8'), 'victim\n');
  assert.ok(lstatSync(leaf).isSymbolicLink(), 'managed link left in place');

  // Explicit path: rename replaces the link itself; target untouched.
  safeWriteFileSync(leaf, 'new\n', { mode: 'atomic' });
  assert.equal(readFileSync(victim, 'utf8'), 'victim\n');
  assert.equal(readFileSync(leaf, 'utf8'), 'new\n');
  assert.ok(!lstatSync(leaf).isSymbolicLink());

  // create refuses existing; replace refuses a leaf link.
  assert.throws(
    () => safeWriteFileSync(leaf, 'x', { mode: 'create' }),
    /create-only/,
  );
  const leaf2 = join(dir, 'other.md');
  if (!link(t, victim, leaf2)) return;
  assert.throws(
    () => safeWriteFileSync(leaf2, 'x', { mode: 'replace' }),
    /symlink/,
  );
  assert.equal(readFileSync(victim, 'utf8'), 'victim\n');
  // No tmp litter left behind.
  assert.deepEqual(
    readdirSync(dir).filter((f) => f.includes('.tmp-')),
    [],
  );
});

test('ensureSafeDir: leaf link and file component refused, nested creation works', (t) => {
  const dir = tempDir(t);
  const outside = join(dir, 'outside');
  mkdirSync(outside);
  const linked = join(dir, 'runs');
  if (!link(t, outside, linked)) return;
  assert.throws(() => ensureSafeDir(linked), /symlink/);

  const file = join(dir, 'blocker');
  writeFileSync(file, 'x');
  assert.throws(() => ensureSafeDir(join(file, 'sub'), { anchor: dir }), /not a directory/);

  ensureSafeDir(join(dir, 'a', 'b', 'c'), { anchor: dir });
  assert.ok(lstatSync(join(dir, 'a', 'b', 'c')).isDirectory());
});

test('assertNotPublishedToml: direct/case/relative/leaf-link/hardlink refused, legit passes', (t) => {
  const dir = tempDir(t);
  const pkg = join(dir, 'pkg');
  mkdirSync(join(pkg, 'sub'), { recursive: true });
  writeFileSync(join(pkg, 'Published.toml'), '[published.mainnet]\n');

  for (const bad of [
    join(pkg, 'Published.toml'),
    join(pkg, 'published.toml'),
    join(pkg, 'PUBLISHED.TOML'),
    join(pkg, 'sub', '..', 'Published.toml'),
    join(dir, 'elsewhere', 'Published.toml'), // any Published.toml, anywhere
  ]) {
    assert.throws(() => assertNotPublishedToml(bad, pkg), /REFUSING/, bad);
  }
  // Leaf symlink to it (relative target, the cloned-repo plant).
  const plant = join(dir, 'Pub.fork.toml');
  if (!link(t, join('pkg', 'Published.toml'), plant)) return;
  assert.throws(() => assertNotPublishedToml(plant, pkg), /REFUSING/);
  // Dangling leaf symlink naming it.
  const dangling = join(dir, 'dangling.toml');
  if (!link(t, join(dir, 'nope', 'Published.toml'), dangling)) return;
  assert.throws(() => assertNotPublishedToml(dangling, pkg), /REFUSING/);
  // Hardlink alias under an innocent name.
  const hard = join(dir, 'alias.toml');
  linkSync(join(pkg, 'Published.toml'), hard);
  assert.throws(() => assertNotPublishedToml(hard, pkg), /hardlink/);
  // Parent link + alias symlink inside the package.
  const alias = join(pkg, 'alias.toml');
  if (!link(t, 'Published.toml', alias)) return;
  const parentLink = join(dir, 'pkg-link');
  if (!link(t, pkg, parentLink)) return;
  assert.throws(
    () => assertNotPublishedToml(join(parentLink, 'alias.toml'), pkg),
    /REFUSING/,
  );

  const legit = join(dir, '.suiforge', 'Pub.fork.toml');
  assert.equal(assertNotPublishedToml(legit, pkg), legit);
});

test('assertSafeTree: inner link and root link refused', (t) => {
  const dir = tempDir(t);
  const tree = join(dir, 'data');
  mkdirSync(join(tree, 'sub'), { recursive: true });
  writeFileSync(join(tree, 'sub', 'f'), 'x');
  assertSafeTreeSync(tree);
  if (!link(t, join(dir, 'victim'), join(tree, 'sub', 'planted'))) return;
  assert.throws(() => assertSafeTreeSync(tree), /contains symlink/);
  const rootLink = join(dir, 'data-link');
  if (!link(t, tree, rootLink)) return;
  assert.throws(() => assertSafeTreeSync(rootLink), /symlink/);
});

// ---------------------------------------------------------------- report

function baseRecord(id = 'run-1') {
  return {
    id,
    startedAt: '2026-12-11T00:00:00.000Z',
    network: 'mainnet',
    checkpoint: 1,
    seedAddresses: [],
    seedObjects: [],
    journal: [],
    taint: [],
    tests: [],
    command: 'suiforge test',
  };
}

test('writeRunRecord: linked runs dir, planted leaf, duplicate id all refused', (t) => {
  const dir = tempDir(t);
  const outside = join(dir, 'outside');
  mkdirSync(outside);
  const runsLink = join(dir, 'runs');
  if (!link(t, outside, runsLink)) return;
  assert.throws(() => writeRunRecord(runsLink, baseRecord()), /symlink/);
  assert.deepEqual(readdirSync(outside), []);

  const runs = join(dir, 'real-runs');
  mkdirSync(runs);
  const victim = join(dir, 'victim.json');
  writeFileSync(victim, 'victim\n');
  if (!link(t, victim, join(runs, 'run-1.json'))) return;
  assert.throws(() => writeRunRecord(runs, baseRecord()), /symlink/);
  assert.equal(readFileSync(victim, 'utf8'), 'victim\n');

  const path = writeRunRecord(runs, baseRecord('run-2'));
  assert.ok(existsSync(path));
  assert.throws(() => writeRunRecord(runs, baseRecord('run-2')), /create-only/);
});

// ---------------------------------------------------------------- move

function tempPackage(t) {
  const dir = tempDir(t, 'suiforge-pkg-');
  writeFileSync(join(dir, 'Move.toml'), '[package]\nname = "x"\n');
  mkdirSync(join(dir, 'sources'));
  writeFileSync(join(dir, 'Published.toml'), '[published.mainnet]\n');
  return dir;
}

function mockSui(t, body) {
  const dir = tempDir(t, 'suiforge-mock-sui-');
  const bin = join(dir, 'sui');
  writeFileSync(bin, `#!/bin/sh\n${body}\n`);
  chmodSync(bin, 0o755);
  return bin;
}

function countingActor() {
  const state = { executes: 0 };
  return {
    state,
    address: ACTOR,
    execute: async () => {
      state.executes++;
      return {
        digest: 'Digest111',
        effects: {
          changedObjects: [
            { objectId: PKG_ID, inputState: 1, outputState: 3, idOperation: 2, outputOwner: { kind: 4 } },
            { objectId: CAP_ID, inputState: 1, outputState: 2, idOperation: 2, outputOwner: { kind: 1, address: ACTOR }, objectType: '0x2::package::UpgradeCap' },
          ],
        },
      };
    },
  };
}

test('publishPackage preflight: recordPath=Published.toml refuses before compiler+execute', async (t) => {
  const dir = tempPackage(t);
  const marker = join(dir, 'compiler-ran');
  const suiBin = mockSui(t, `touch ${JSON.stringify(marker)}\nprintf '%s' '${BUILD_JSON}'`);
  const actor = countingActor();
  await assert.rejects(
    publishPackage(null, actor, dir, {
      suiBin,
      recordPath: join(dir, 'Published.toml'),
    }),
    /REFUSING.*Published\.toml/s,
  );
  assert.equal(actor.state.executes, 0, 'execute never ran');
  assert.equal(existsSync(marker), false, 'compiler never ran');
  assert.equal(
    readFileSync(join(dir, 'Published.toml'), 'utf8'),
    '[published.mainnet]\n',
  );

  // opts.built must not bypass the recordPath guard.
  const built = {
    modules: ['oRzrCw=='],
    dependencies: [],
    digest: Array.from({ length: 32 }, (_, i) => i),
    digestHex: '0x00',
    dir,
    suiBin,
    usedBuildEnv: true,
    stderr: '',
  };
  await assert.rejects(
    publishPackage(null, actor, dir, {
      built,
      recordPath: join(dir, 'published.toml'),
    }),
    /REFUSING/,
  );
  assert.equal(actor.state.executes, 0);
});

test('publishPackage preflight: default Pub.fork.toml planted link refuses pre-execute', async (t) => {
  const pkg = tempPackage(t);
  const project = tempDir(t, 'suiforge-project-');
  mkdirSync(join(project, '.suiforge'));
  if (!link(t, join(pkg, 'Published.toml'), join(project, '.suiforge', 'Pub.fork.toml'))) return;
  const marker = join(project, 'compiler-ran');
  const suiBin = mockSui(t, `touch ${JSON.stringify(marker)}\nprintf '%s' '${BUILD_JSON}'`);
  const actor = countingActor();
  const prevCwd = process.cwd();
  process.chdir(project);
  t.after(() => process.chdir(prevCwd));
  await assert.rejects(
    publishPackage(null, actor, pkg, { suiBin }),
    /REFUSING|symlink/,
  );
  assert.equal(actor.state.executes, 0);
  assert.equal(existsSync(marker), false);
  assert.equal(
    readFileSync(join(pkg, 'Published.toml'), 'utf8'),
    '[published.mainnet]\n',
  );
});

test('buildPackage: corrupt-then-fail compiler is detected (hash check on error path)', async (t) => {
  const dir = tempPackage(t);
  const corruptFail = mockSui(
    t,
    `while [ $# -gt 0 ]; do if [ "$1" = "--path" ]; then echo corrupted >> "$2/Published.toml"; fi; shift; done\n` +
      `echo 'error[E03001]: boom' >&2; exit 1`,
  );
  await assert.rejects(
    buildPackage(dir, { suiBin: corruptFail }),
    /REFUSING.*Published\.toml.*Compiler also failed.*boom/s,
  );

  // Corrupt on the --build-env attempt, then the retry fails cleanly:
  // final hash still differs, REFUSING wins.
  const dir2 = tempPackage(t);
  const corruptRetry = mockSui(
    t,
    `case " $* " in *" --build-env "*) ` +
      `while [ $# -gt 0 ]; do if [ "$1" = "--path" ]; then echo corrupted >> "$2/Published.toml"; fi; shift; done; ` +
      `echo "error: unexpected argument '--build-env'" >&2; exit 2;; esac\n` +
      `echo 'error: real failure' >&2; exit 1`,
  );
  await assert.rejects(
    buildPackage(dir2, { suiBin: corruptRetry }),
    /REFUSING.*Published\.toml/s,
  );

  // Plain compile failure, Published.toml untouched: original error.
  const dir3 = tempPackage(t);
  const cleanFail = mockSui(t, `echo 'error[E03001]: unbound variable' >&2; exit 1`);
  await assert.rejects(
    buildPackage(dir3, { suiBin: cleanFail }),
    /unbound variable/,
  );
});

test('upgradePackage preflight: Published.toml record refuses (throw, not warn) before build+execute', async (t) => {
  const dir = tempPackage(t);
  const actor = countingActor();
  const handle = handleFromPublish({ packageId: PKG_ID, upgradeCapId: CAP_ID });
  const warnings = [];
  let builds = 0;
  await assert.rejects(
    upgradePackage(null, actor, dir, handle, {
      buildPackage: async () => {
        builds++;
        return {
          modules: ['oRzrCw=='],
          dependencies: [],
          digest: Array.from({ length: 32 }, (_, i) => i),
          dir,
        };
      },
      recordPath: join(dir, 'Published.toml'),
      onWarn: (m) => warnings.push(m),
    }),
    /REFUSING.*Published\.toml/s,
  );
  assert.equal(builds, 0, 'compiler/build never ran');
  assert.equal(actor.state.executes, 0, 'execute never ran');
  assert.deepEqual(warnings, [], 'refusal is a throw, not a warning');
  assert.equal(handle.latestId, PKG_ID, 'handle untouched');
});

// ---------------------------------------------------------------- CLI

test('CLI init: dangling suiforge.toml link refused with and without --force', async (t) => {
  const dir = tempDir(t);
  const target = join(dir, 'target.toml');
  if (!link(t, target, join(dir, 'suiforge.toml'))) return;
  let c = capture();
  assert.notEqual(await main(['init'], c.opts(dir)), 0);
  assert.equal(existsSync(target), false, 'dangling target not created');
  c = capture();
  assert.notEqual(await main(['init', '--force'], c.opts(dir)), 0);
  assert.equal(existsSync(target), false);
  assert.match(c.err.join('\n'), /symlink/);

  // Live link to a victim file: --force must not overwrite through it.
  const dir2 = tempDir(t);
  const victim = join(dir2, 'victim.toml');
  writeFileSync(victim, 'victim\n');
  if (!link(t, victim, join(dir2, 'suiforge.toml'))) return;
  c = capture();
  assert.notEqual(await main(['init', '--force'], c.opts(dir2)), 0);
  assert.equal(readFileSync(victim, 'utf8'), 'victim\n');
});

test('CLI init: planted .suiforge link and dangling tests link refused, nothing written', async (t) => {
  const dir = tempDir(t);
  const outside = join(dir, 'outside');
  mkdirSync(outside);
  if (!link(t, outside, join(dir, '.suiforge'))) return;
  const c = capture();
  assert.notEqual(await main(['init'], c.opts(dir)), 0);
  assert.match(c.err.join('\n'), /symlink/);
  assert.deepEqual(readdirSync(outside), [], 'layout not created outside');
  assert.equal(existsSync(join(dir, 'suiforge.toml')), false, 'config not written');

  const dir2 = tempDir(t);
  const testsTarget = join(dir2, 'tests-target');
  if (!link(t, testsTarget, join(dir2, 'tests'))) return;
  const c2 = capture();
  assert.notEqual(await main(['init'], c2.opts(dir2)), 0);
  assert.equal(existsSync(testsTarget), false);
});

test('CLI report: --out Published.toml refused; default .md planted link refused', async (t) => {
  const dir = tempDir(t);
  let c = capture();
  assert.equal(await main(['init'], c.opts(dir)), 0);
  const runs = join(dir, '.suiforge', 'runs');
  writeRunRecord(runs, baseRecord('run-2026-1'));

  c = capture();
  assert.notEqual(
    await main(['report', '--out', 'Published.toml'], c.opts(dir)),
    0,
  );
  assert.equal(existsSync(join(dir, 'Published.toml')), false);

  const victim = join(dir, 'victim.md');
  writeFileSync(victim, 'victim\n');
  if (!link(t, victim, join(runs, 'run-2026-1.md'))) return;
  c = capture();
  assert.notEqual(await main(['report'], c.opts(dir)), 0);
  assert.match(c.err.join('\n'), /symlink/);
  assert.equal(readFileSync(victim, 'utf8'), 'victim\n');
});

// ---------------------------------------------------------------- SDK

function mockEngineFork(dataDir, overrides = {}) {
  const state = { stops: 0, starts: 0 };
  const engine = {
    config: { dataDir },
    rpcUrl: 'http://127.0.0.1:19000',
    async stop() {
      state.stops++;
      if (overrides.onStop) await overrides.onStop();
    },
    async start() {
      state.starts++;
      return {
        epoch: 1,
        checkpoint: 10,
        timestampMs: 1,
        forkedAtCheckpoint: 10,
        rpcUrl: this.rpcUrl,
      };
    },
  };
  const fork = new Fork({
    rpcUrl: engine.rpcUrl,
    client: { core: {} },
    engine,
  });
  return { fork, state };
}

test('snapshot: linked snapRoot and inner-link dataDir refused before engine stop', async (t) => {
  const root = tempDir(t, 'suiforge-sdk-safe-');
  const dataDir = join(root, 'data');
  mkdirSync(dataDir);
  writeFileSync(join(dataDir, 'state.txt'), 'before');
  const outside = join(root, 'outside');
  mkdirSync(outside);
  if (!link(t, outside, `${dataDir}.snapshots`)) return;
  const { fork, state } = mockEngineFork(dataDir);
  await assert.rejects(fork.snapshot(), /symlink/);
  assert.equal(state.stops, 0, 'engine never stopped');
  assert.deepEqual(readdirSync(outside), []);

  rmSync(`${dataDir}.snapshots`);
  if (!link(t, join(root, 'victim'), join(dataDir, 'planted'))) return;
  await assert.rejects(fork.snapshot(), /contains symlink/);
  assert.equal(state.stops, 0);
});

test('revert: planted linked snapshot refused, dataDir intact, engine still running', async (t) => {
  const root = tempDir(t, 'suiforge-sdk-safe-');
  const dataDir = join(root, 'data');
  mkdirSync(dataDir);
  writeFileSync(join(dataDir, 'state.txt'), 'current');
  const snapRoot = `${dataDir}.snapshots`;
  mkdirSync(snapRoot);
  const attackerDir = join(root, 'attacker');
  mkdirSync(attackerDir);
  writeFileSync(join(attackerDir, 'state.txt'), 'attacker');
  if (!link(t, attackerDir, join(snapRoot, 'snap-planted'))) return;
  const { fork, state } = mockEngineFork(dataDir);
  await assert.rejects(fork.revert('snap-planted'), /symlink/);
  assert.equal(state.stops, 0, 'engine never stopped');
  assert.equal(state.starts, 0);
  assert.equal(readFileSync(join(dataDir, 'state.txt'), 'utf8'), 'current');
  assert.ok(!lstatSync(dataDir).isSymbolicLink(), 'dataDir not swapped for a link');

  // Inner link inside a real snapshot tree also refuses pre-stop.
  const snap = join(snapRoot, 'snap-inner');
  mkdirSync(snap);
  writeFileSync(join(snap, 'state.txt'), 'snap');
  if (!link(t, attackerDir, join(snap, 'planted'))) return;
  await assert.rejects(fork.revert('snap-inner'), /contains symlink/);
  assert.equal(state.stops, 0);
  assert.equal(readFileSync(join(dataDir, 'state.txt'), 'utf8'), 'current');
});

test('snapshot/revert staging-swap: success leaves no staging/old litter', async (t) => {
  const root = tempDir(t, 'suiforge-sdk-safe-');
  const dataDir = join(root, 'data');
  mkdirSync(join(dataDir, 'sub'), { recursive: true });
  writeFileSync(join(dataDir, 'state.txt'), 'before');
  const { fork, state } = mockEngineFork(dataDir);
  const id = await fork.snapshot();
  writeFileSync(join(dataDir, 'state.txt'), 'after');
  await fork.revert(id);
  assert.equal(readFileSync(join(dataDir, 'state.txt'), 'utf8'), 'before');
  assert.equal(state.stops, 2);
  assert.equal(state.starts, 2);
  const litter = readdirSync(root).filter(
    (f) => f.includes('staging') || f.includes('.old-'),
  );
  assert.deepEqual(litter, []);
  assert.deepEqual(
    readdirSync(`${dataDir}.snapshots`).filter((f) => f.includes('staging')),
    [],
  );
});

test('revert failure after stop: original dataDir preserved and engine restarted', async (t) => {
  const root = tempDir(t, 'suiforge-sdk-safe-');
  const dataDir = join(root, 'data');
  mkdirSync(dataDir);
  writeFileSync(join(dataDir, 'state.txt'), 'current');
  const snapRoot = `${dataDir}.snapshots`;
  const snap = join(snapRoot, 'snap-1');
  mkdirSync(snap, { recursive: true });
  writeFileSync(join(snap, 'state.txt'), 'snap');
  const attackerDir = join(root, 'attacker');
  mkdirSync(attackerDir);
  // Swap the snapshot for a link while the engine is stopping: the
  // quiescent re-validation must catch it and preserve dataDir.
  const { fork, state } = mockEngineFork(dataDir, {
    onStop: () => {
      rmSync(snap, { recursive: true, force: true });
      symlinkSync(attackerDir, snap);
    },
  });
  await assert.rejects(fork.revert('snap-1'), /preserved/);
  assert.equal(readFileSync(join(dataDir, 'state.txt'), 'utf8'), 'current');
  assert.equal(state.stops, 1);
  assert.equal(state.starts, 1, 'engine restarted on intact dataDir');
});

test('snapshotPaths: homedir dataDir refused', async (t) => {
  const { fork, state } = mockEngineFork(homedir());
  await assert.rejects(fork.snapshot(), /suspicious dataDir/);
  assert.equal(state.stops, 0);
});

// ---------------------------------------------------------------- engine

test('pullEngine: linked destDir refused before any network', async (t) => {
  const dir = tempDir(t);
  const outside = join(dir, 'outside');
  mkdirSync(outside);
  const dest = join(dir, 'bin');
  if (!link(t, outside, dest)) return;
  await assert.rejects(pullEngine(dest), /symlink/);
  assert.deepEqual(readdirSync(outside), []);
});

test('engine start: planted engine.log link refused, victim not appended', async (t) => {
  const root = tempDir(t, 'suiforge-engine-safe-');
  const stateDir = join(root, '.suiforge');
  const dataDir = join(stateDir, 'data');
  mkdirSync(dataDir, { recursive: true });
  const victim = join(root, 'victim.log');
  writeFileSync(victim, 'victim\n');
  if (!link(t, victim, join(stateDir, 'engine.log'))) return;
  const bin = join(root, 'sui-fork');
  writeFileSync(bin, '#!/bin/sh\nexit 1\n');
  chmodSync(bin, 0o755);
  const engine = new Engine({ dataDir, binaryPath: bin, port: 19098 });
  await assert.rejects(engine.start(), /symlink/);
  assert.equal(readFileSync(victim, 'utf8'), 'victim\n');
});

test('engine writeState: planted state.json link refused, victim unchanged', async (t) => {
  const root = tempDir(t, 'suiforge-engine-safe-');
  const stateDir = join(root, '.suiforge');
  const dataDir = join(stateDir, 'data');
  mkdirSync(dataDir, { recursive: true });
  const victim = join(root, 'victim-state.json');
  writeFileSync(
    victim,
    JSON.stringify({
      pid: process.pid,
      rpcUrl: 'http://127.0.0.1:19097',
      dataDir,
    }),
  );
  if (!link(t, victim, join(stateDir, 'state.json'))) return;
  const bin = join(root, 'sui-fork');
  writeFileSync(
    bin,
    `#!/bin/sh\necho '{"epoch":1,"checkpoint":10,"timestamp_ms":1,"forked_at_checkpoint":10}'\n`,
  );
  chmodSync(bin, 0o755);
  const engine = new Engine({ dataDir, binaryPath: bin, port: 19097 });
  await assert.rejects(engine.start(), /symlink/);
  assert.match(readFileSync(victim, 'utf8'), new RegExp(String(process.pid)));
});

// ---------------------------------------------------------------- runner

test('runner errorText: self-cause, cycle, deep chain, evil getter, string cause, cap', async (t) => {
  const dir = tempDir(t, 'suiforge-runner-safe-');
  writeFileSync(
    join(dir, 'self.fork.js'),
    `export default async () => { const e = new Error('self boom'); e.cause = e; throw e; };\n`,
  );
  writeFileSync(
    join(dir, 'cycle.fork.js'),
    `export default async () => { const a = new Error('a boom'); const b = new Error('b boom'); a.cause = b; b.cause = a; throw a; };\n`,
  );
  writeFileSync(
    join(dir, 'deep.fork.js'),
    `export default async () => { let e = new Error('leaf'); for (let i = 0; i < 100; i++) e = new Error('level ' + i, { cause: e }); throw e; };\n`,
  );
  writeFileSync(
    join(dir, 'evil.fork.js'),
    `export default async () => { const e = new Error('evil boom'); Object.defineProperty(e, 'cause', { get() { throw new Error('getter boom'); } }); throw e; };\n`,
  );
  writeFileSync(
    join(dir, 'string-cause.fork.js'),
    `export default async () => { throw new Error('outer boom', { cause: 'plain string cause' }); };\n`,
  );
  writeFileSync(
    join(dir, 'long.fork.js'),
    `export default async () => { throw new Error('x'.repeat(5000)); };\n`,
  );
  const results = await runForkTests({ dir, fork: {}, isolation: false });
  const byName = new Map(results.map((r) => [r.name, r]));
  assert.equal(results.length, 6);
  assert.ok(results.every((r) => !r.ok));
  assert.match(byName.get('self').detail, /self boom \(cause: <cycle>\)/);
  assert.match(byName.get('cycle').detail, /a boom \(cause: b boom\) \(cause: <cycle>\)/);
  assert.match(byName.get('deep').detail, /<truncated>/);
  assert.match(byName.get('evil').detail, /evil boom/);
  assert.doesNotMatch(byName.get('evil').detail, /getter boom/);
  assert.match(byName.get('string-cause').detail, /plain string cause/);
  assert.ok(byName.get('long').detail.length <= 2100, 'detail capped');
  assert.match(byName.get('long').detail, /\[truncated\]/);
});

test('runner stringify: assertEqual with null-prototype object reports, not throws TypeError', () => {
  const helpers = createTestHelpers({});
  assert.throws(
    () => helpers.assertEqual(Object.create(null), {}),
    /assertEqual failed/,
  );
});
