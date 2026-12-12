// Wave 9 cluster 6: Move.toml git-dependency network fetch.
// Pre-build detection (direct + transitive local path deps), prominent
// warning + fork journal, SUIFORGE_OFFLINE=1 refusal. Offline: mock
// compiler only, no network, no sui CLI.
import assert from 'node:assert/strict';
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
import { join } from 'node:path';
import { test } from 'node:test';

import {
  buildPackage,
  GitDependencyError,
  guardGitDependencies,
  isOfflineEnv,
  publishPackage,
  scanMoveDependencies,
  upgradePackage,
  createPackageHandle,
} from '../dist/move/index.js';

const BUILD_JSON = JSON.stringify({
  modules: ['oRzrCw=='],
  dependencies: ['0x2'],
  digest: Array.from({ length: 32 }, (_, i) => i + 1),
});
const ACTOR = `0x${'11'.repeat(32)}`;
const PKG = `0x${'aa'.repeat(32)}`;
const CAP = `0x${'bb'.repeat(32)}`;

function pkg(t, moveToml, name = 'pkg') {
  const root = mkdtempSync(join(tmpdir(), 'suiforge-gitdeps-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const dir = join(root, name);
  mkdirSync(join(dir, 'sources'), { recursive: true });
  writeFileSync(join(dir, 'Move.toml'), moveToml);
  return { root, dir };
}

function mockSui(t) {
  const root = mkdtempSync(join(tmpdir(), 'suiforge-gitdeps-sui-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const bin = join(root, 'sui');
  const marker = join(root, 'invoked');
  writeFileSync(
    bin,
    `#!/bin/sh\ntouch ${JSON.stringify(marker)}\n` +
      `if [ "$1" = "--version" ]; then echo 'sui 1.85.3'; exit 0; fi\n` +
      `printf '%s' '${BUILD_JSON}'\n`,
  );
  chmodSync(bin, 0o755);
  return { bin, marker };
}

const GIT_TOML = `[package]
name = "x"
edition = "2024"

[dependencies]
Sui = { git = "https://github.com/MystenLabs/sui.git", subdir = "crates/sui-framework/packages/sui-framework", rev = "framework/mainnet" }
`;

test('scan: direct git dep (inline table) with rev/subdir', async (t) => {
  const { dir } = pkg(t, GIT_TOML);
  const scan = await scanMoveDependencies(dir);
  assert.equal(scan.gitDependencies.length, 1);
  const [dep] = scan.gitDependencies;
  assert.equal(dep.name, 'Sui');
  assert.equal(dep.git, 'https://github.com/MystenLabs/sui.git');
  assert.equal(dep.rev, 'framework/mainnet');
  assert.match(dep.subdir, /sui-framework/);
  assert.equal(dep.section, 'dependencies');
  assert.equal(dep.chain.length, 1);
  assert.deepEqual(scan.unscanned, []);
});

test('scan: sub-table, dotted, dev-dependencies and dep-replacements forms', async (t) => {
  const { dir } = pkg(
    t,
    `[package]\nname = "x"\n\n` +
      `[dependencies.Foo]\ngit = "https://example.com/foo.git"\nrev = "abc"\n\n` +
      `[dev-dependencies]\nBar.git = 'https://example.com/bar.git'\n\n` +
      `[dep-replacements.mainnet]\nBaz = { git = "https://example.com/baz.git" }\n`,
  );
  const scan = await scanMoveDependencies(dir);
  assert.deepEqual(
    scan.gitDependencies.map((d) => [d.name, d.section]),
    [
      ['Foo', 'dependencies'],
      ['Bar', 'dev-dependencies'],
      ['Baz', 'dep-replacements.mainnet'],
    ],
  );
});

test('scan: no deps / empty dependencies is clean and silent', async (t) => {
  const { dir } = pkg(
    t,
    '[package]\nname = "x"\nedition = "2024"\n\n[dependencies]\n\n[addresses]\nx = "0x0"\n',
  );
  const scan = await scanMoveDependencies(dir);
  assert.deepEqual(scan.gitDependencies, []);
  assert.deepEqual(scan.unscanned, []);
  const warnings = [];
  await guardGitDependencies(dir, {
    env: { SUIFORGE_OFFLINE: '1' },
    onWarn: (m) => warnings.push(m),
  });
  assert.deepEqual(warnings, [], 'clean package passes even offline');
});

test('scan: comments, strings and a dep named "git" do not false-positive', async (t) => {
  const { root, dir } = pkg(
    t,
    `[package]\nname = "x"\n# Sui = { git = "https://example.com/commented.git" }\n\n` +
      `[dependencies]\n# git = "https://example.com/also-commented.git"\n` +
      `git = { local = "../sibling" }\n` +
      `Note = { local = "../sibling" } # trailing git = "https://example.com/nope.git"\n`,
  );
  mkdirSync(join(root, 'sibling'), { recursive: true });
  writeFileSync(
    join(root, 'sibling', 'Move.toml'),
    '[package]\nname = "sibling"\n# description = "git = not a dep"\n[dependencies]\n',
  );
  const scan = await scanMoveDependencies(dir);
  assert.deepEqual(scan.gitDependencies, []);
  assert.deepEqual(scan.unscanned, []);
  assert.equal(scan.localDependencies.length, 2);
  assert.equal(scan.manifestsScanned.length, 2, 'sibling scanned once (cycle/visited)');
});

test('scan: transitive git dep through local path deps, cycle-safe', async (t) => {
  const { root, dir } = pkg(
    t,
    '[package]\nname = "x"\n[dependencies]\nMid = { local = "../mid" }\n',
  );
  mkdirSync(join(root, 'mid'), { recursive: true });
  writeFileSync(
    join(root, 'mid', 'Move.toml'),
    '[package]\nname = "mid"\n[dependencies]\n' +
      'Leaf = { git = "https://example.com/leaf.git", rev = "v1" }\n' +
      'Back = { local = "../pkg" }\n',
  );
  const scan = await scanMoveDependencies(dir);
  assert.equal(scan.gitDependencies.length, 1);
  assert.equal(scan.gitDependencies[0].name, 'Leaf');
  assert.equal(scan.gitDependencies[0].chain.length, 2);
  assert.match(scan.gitDependencies[0].manifest, /mid[/\\]Move\.toml$/);
});

test('scan: missing local dep and unknown dep form are unscanned (fail-closed)', async (t) => {
  const { dir } = pkg(
    t,
    '[package]\nname = "x"\n[dependencies]\n' +
      'Gone = { local = "../gone" }\nWeird = { version = "1.0" }\n',
  );
  const scan = await scanMoveDependencies(dir);
  assert.deepEqual(scan.gitDependencies, []);
  assert.equal(scan.unscanned.length, 2);
  await assert.rejects(
    guardGitDependencies(dir, { env: { SUIFORGE_OFFLINE: '1' } }),
    (err) => err instanceof GitDependencyError && /REFUSING/.test(err.message),
  );
  const warnings = [];
  await guardGitDependencies(dir, { env: {}, onWarn: (m) => warnings.push(m) });
  assert.equal(warnings.length, 1);
  assert.match(warnings[0], /UNSCANNED/);
});

test('isOfflineEnv: SUIFORGE_OFFLINE=1 convention', () => {
  assert.equal(isOfflineEnv({}), false);
  assert.equal(isOfflineEnv({ SUIFORGE_OFFLINE: '1' }), true);
  assert.equal(isOfflineEnv({ SUIFORGE_OFFLINE: 'true' }), true);
  assert.equal(isOfflineEnv({ SUIFORGE_OFFLINE: '0' }), false);
  assert.equal(isOfflineEnv({ SUIFORGE_OFFLINE: '' }), false);
});

test('buildPackage: git dep warns prominently, still builds, records deps', async (t) => {
  const { dir } = pkg(t, GIT_TOML);
  const { bin } = mockSui(t);
  const warnings = [];
  const built = await buildPackage(dir, {
    suiBin: bin,
    env: {},
    onWarn: (m) => warnings.push(m),
  });
  assert.equal(warnings.length, 1);
  assert.match(warnings[0], /WARNING.*git dependenc/);
  assert.match(warnings[0], /FETCH CODE FROM THE NETWORK/);
  assert.match(warnings[0], /NOT\s+network-free/);
  assert.match(warnings[0], /SUIFORGE_OFFLINE=1/);
  assert.match(warnings[0], /MystenLabs\/sui\.git/);
  assert.equal(built.gitDependencies.length, 1);
  assert.equal(built.gitDependencies[0].name, 'Sui');
});

test('buildPackage: SUIFORGE_OFFLINE=1 refuses before compiler runs', async (t) => {
  const { dir } = pkg(t, GIT_TOML);
  const { bin, marker } = mockSui(t);
  await assert.rejects(
    buildPackage(dir, { suiBin: bin, env: { SUIFORGE_OFFLINE: '1' } }),
    (err) =>
      err instanceof GitDependencyError &&
      err.code === 'SUIFORGE_GIT_DEPENDENCIES' &&
      /REFUSING/.test(err.message) &&
      err.scan.gitDependencies.length === 1,
  );
  assert.equal(existsSync(marker), false, 'compiler never invoked');
  // opts.offline overrides env both ways.
  const warnings = [];
  await buildPackage(dir, {
    suiBin: bin,
    offline: false,
    env: { SUIFORGE_OFFLINE: '1' },
    onWarn: (m) => warnings.push(m),
  });
  assert.equal(warnings.length, 1);
});

test('buildPackage: path-only and no-dep packages build without warning', async (t) => {
  const { root, dir } = pkg(
    t,
    '[package]\nname = "x"\n[dependencies]\nSibling = { local = "../sibling" }\n',
  );
  mkdirSync(join(root, 'sibling'), { recursive: true });
  writeFileSync(join(root, 'sibling', 'Move.toml'), '[package]\nname = "s"\n[dependencies]\n');
  const { bin } = mockSui(t);
  const warnings = [];
  const built = await buildPackage(dir, {
    suiBin: bin,
    env: { SUIFORGE_OFFLINE: '1' },
    onWarn: (m) => warnings.push(m),
  });
  assert.deepEqual(warnings, []);
  assert.deepEqual(built.gitDependencies, []);
});

function fakeFork() {
  const journal = [];
  return {
    journal,
    currentPhase: 'setup',
    logJournal(kind, detail, digest, gas, extra) {
      journal.push({ kind, detail, digest, phase: extra?.phase });
    },
  };
}
function fakeActor() {
  return {
    address: ACTOR,
    impersonated: true,
    async execute() {
      return {
        digest: 'Digest111',
        effects: {
          status: { success: true },
          changedObjects: [
            { objectId: PKG, outputState: 3, idOperation: 2 },
            {
              objectId: CAP,
              idOperation: 2,
              objectType: '0x2::package::UpgradeCap',
              outputOwner: { address: ACTOR },
            },
          ],
        },
      };
    },
  };
}

test('publishPackage: warns once (stderr sink + journal), publishes', async (t) => {
  const { dir } = pkg(t, GIT_TOML);
  const { bin } = mockSui(t);
  const fork = fakeFork();
  const warnings = [];
  const res = await publishPackage(fork, fakeActor(), dir, {
    suiBin: bin,
    env: {},
    recordPath: null,
    onWarn: (m) => warnings.push(m),
  });
  assert.equal(res.packageId, PKG);
  assert.equal(warnings.length, 1, 'exactly one warning, no double from buildPackage');
  const journaled = fork.journal.filter((e) => /FETCH CODE/.test(e.detail));
  assert.equal(journaled.length, 1);
  assert.equal(journaled[0].kind, 'move-build');
  assert.equal(res.built.gitDependencies.length, 1);
});

test('publishPackage: offline refuses pre-compile, journals refusal, no execute', async (t) => {
  const { dir } = pkg(t, GIT_TOML);
  const { bin, marker } = mockSui(t);
  const fork = fakeFork();
  let executed = false;
  const actor = fakeActor();
  actor.execute = async () => {
    executed = true;
    throw new Error('must not execute');
  };
  await assert.rejects(
    publishPackage(fork, actor, dir, {
      suiBin: bin,
      env: { SUIFORGE_OFFLINE: '1' },
      recordPath: null,
    }),
    /REFUSING.*SUIFORGE_OFFLINE/s,
  );
  assert.equal(executed, false);
  assert.equal(existsSync(marker), false, 'compiler never invoked');
  assert.ok(fork.journal.some((e) => /REFUSING/.test(e.detail)));
});

test('publishPackage: opts.built skips scan (no compilation, no fetch)', async (t) => {
  const { dir } = pkg(t, GIT_TOML);
  const warnings = [];
  const res = await publishPackage(fakeFork(), fakeActor(), dir, {
    env: { SUIFORGE_OFFLINE: '1' },
    recordPath: null,
    onWarn: (m) => warnings.push(m),
    built: {
      modules: ['oRzrCw=='],
      dependencies: ['0x2'],
      digest: Array.from({ length: 32 }, (_, i) => i + 1),
      digestHex: '0x00',
      dir,
      suiBin: '/bin/true',
      suiVersion: null,
      usedBuildEnv: true,
      stderr: '',
      gitDependencies: [],
    },
  });
  assert.equal(res.packageId, PKG);
  assert.deepEqual(warnings, []);
});

test('upgradePackage: warns + journals + warnings[], offline refuses, handle untouched', async (t) => {
  const { dir } = pkg(t, GIT_TOML);
  const { bin, marker } = mockSui(t);
  const handle = createPackageHandle(PKG, CAP);
  const fork = fakeFork();
  const actor = {
    address: ACTOR,
    impersonated: true,
    async execute() {
      return {
        digest: 'UpgradeDigest111',
        effects: {
          status: { success: true },
          changedObjects: [
            { objectId: `0x${'cc'.repeat(32)}`, outputState: 3, idOperation: 2 },
          ],
        },
      };
    },
  };
  const res = await upgradePackage(fork, actor, dir, handle, {
    suiBin: bin,
    env: {},
    recordPath: null,
    preflight: false,
    onWarn: () => {},
  });
  assert.equal(res.warnings.length, 1);
  assert.match(res.warnings[0], /FETCH CODE FROM THE NETWORK/);
  assert.ok(
    fork.journal.some((e) => e.kind === 'move-build' && /FETCH CODE/.test(e.detail)),
  );
  assert.equal(res.built.gitDependencies.length, 1);

  // Offline: refuse before compile/execute, handle untouched.
  const handle2 = createPackageHandle(PKG, CAP);
  const before = existsSync(marker);
  rmSync(marker, { force: true });
  await assert.rejects(
    upgradePackage(fakeFork(), actor, dir, handle2, {
      suiBin: bin,
      env: { SUIFORGE_OFFLINE: '1' },
      recordPath: null,
      preflight: false,
      onWarn: () => {},
    }),
    /REFUSING.*SUIFORGE_OFFLINE/s,
  );
  assert.equal(handle2.latestId, PKG);
  assert.equal(existsSync(marker), false, 'compiler never invoked offline');
  assert.equal(before, true);
});

test('upgradePackage: injected builder still guarded pre-build', async (t) => {
  const { dir } = pkg(t, GIT_TOML);
  const handle = createPackageHandle(PKG, CAP);
  let builderRan = false;
  await assert.rejects(
    upgradePackage(null, fakeActor(), dir, handle, {
      env: { SUIFORGE_OFFLINE: '1' },
      recordPath: null,
      buildPackage: async () => {
        builderRan = true;
        throw new Error('must not run');
      },
    }),
    /REFUSING/,
  );
  assert.equal(builderRan, false);
  assert.equal(handle.latestId, PKG);
});

test('scan: multi-line inline table and quoted section names', async (t) => {
  const { dir } = pkg(
    t,
    '[package]\nname = "x"\n\n[dependencies]\n' +
      'Foo = {\n  git = "https://example.com/foo.git",\n  rev = "v2",\n}\n' +
      'Bar = { local = "../bar", override = true }\n',
  );
  const scan = await scanMoveDependencies(dir);
  assert.equal(scan.gitDependencies.length, 1);
  assert.equal(scan.gitDependencies[0].rev, 'v2');
  // ../bar missing -> unscanned, not silently clean.
  assert.equal(scan.unscanned.length, 1);
});

test('guard: SUIFORGE_OFFLINE from process.env refuses', async (t) => {
  const { dir } = pkg(t, GIT_TOML);
  const prev = process.env.SUIFORGE_OFFLINE;
  process.env.SUIFORGE_OFFLINE = '1';
  try {
    await assert.rejects(guardGitDependencies(dir), /REFUSING/);
  } finally {
    if (prev === undefined) delete process.env.SUIFORGE_OFFLINE;
    else process.env.SUIFORGE_OFFLINE = prev;
  }
});

test('stamp: move-build journal entry is neutral (no downgrade)', async () => {
  const { computeStamp } = await import('../dist/stamp/index.js');
  const stamp = computeStamp(
    [{ kind: 'execute', phase: 'exploit', detail: 'drain', at: '2026-12-11T00:00:00.000Z', seq: 2 }],
    {
      pinnedAt: Date.parse('2026-12-11T11:00:00.000Z'),
      now: Date.parse('2026-12-11T12:00:00.000Z'),
      forkedAtCheckpoint: 354846261,
      journal: [
        { kind: 'phase', phase: 'exploit', detail: 'phase setup->exploit', phaseFrom: 'setup', phaseTo: 'exploit', at: '2026-12-11T00:00:00.000Z', seq: 0 },
        {
          kind: 'move-build',
          phase: 'exploit',
          detail: 'WARNING git dependency deal=1 warp: fetch https://example.com/x.git',
          at: '2026-12-11T00:00:00.000Z', seq: 1,
        },
      ],
    },
  );
  assert.equal(stamp.color, 'GREEN', JSON.stringify(stamp.reasons));
});

test('cli publish: offline refusal exits 2, gitDependencies in JSON', async (t) => {
  const { runPublishCommand } = await import('../dist/cli/publish-cmd.js');
  const { root, dir } = pkg(t, GIT_TOML);
  const actor = { address: '0xabc123', execute: async () => ({}) };
  const fork = { rpcUrl: 'http://127.0.0.1:9000', as: () => actor, close: async () => {} };
  const baseDeps = {
    createFork: async () => fork,
    loadConfig: () => ({
      config: { port: 9000, network: 'mainnet', checkpoint: 1, seedAddresses: [], seedObjects: [], whale: undefined },
      configPath: null,
      stateDir: root,
      dataDir: root,
    }),
  };
  // Refusal (as publishPackage would throw under SUIFORGE_OFFLINE=1).
  const out1 = []; const err1 = [];
  const code1 = await runPublishCommand(['publish', dir, '--as', '0xabc123'], {
    cwd: root,
    stdout: (s) => out1.push(s),
    stderr: (s) => err1.push(s),
    deps: {
      ...baseDeps,
      publishPackage: async () => {
        throw new GitDependencyError('SuiForge publishPackage: REFUSING … SUIFORGE_OFFLINE', { dir, manifestsScanned: [], gitDependencies: [], localDependencies: [], unscanned: [] });
      },
    },
  });
  assert.equal(code1, 2);
  assert.match(err1.join('\n'), /REFUSING/);
  // Success surfaces gitDependencies in JSON.
  const out2 = [];
  const code2 = await runPublishCommand(['publish', dir, '--as', '0xabc123', '--json'], {
    cwd: root,
    stdout: (s) => out2.push(s),
    stderr: () => {},
    deps: {
      ...baseDeps,
      publishPackage: async (f, a, d, opts) => ({
        packageId: PKG,
        upgradeCapId: CAP,
        recordPath: opts.recordPath,
        warnings: [],
        built: { suiVersion: '1.85.3', gitDependencies: [{ name: 'Sui', git: 'https://example.com/sui.git' }] },
      }),
    },
  });
  assert.equal(code2, 0);
  const parsed = JSON.parse(out2.join('\n'));
  assert.equal(parsed.gitDependencies.length, 1);
  assert.equal(parsed.gitDependencies[0].name, 'Sui');
});
