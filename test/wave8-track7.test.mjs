// Wave 8 Track 7 regressions: Move publish/upgrade/templates.
// Offline/mock only; no sui CLI, no fork, no network.
import assert from 'node:assert/strict';
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync, mkdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';

import { buildPackage, parsePublishEffects, publishPackage } from '../dist/move/index.js';
import { createPackageHandle, inspectUpgradeCap, upgradePackage } from '../dist/move/upgrade.js';
import { actualSeedManifest } from '../dist/cli/seed-manifest.js';
import { parsePublishArgs, runPublishCommand } from '../dist/cli/publish-cmd.js';

const ACTOR = '0x' + '11'.repeat(32);
const PKG = '0x' + 'aa'.repeat(32);
const CAP = '0x' + 'bb'.repeat(32);
const META = '0x' + 'cc'.repeat(32);
const BUILT = {
  modules: ['oRzrCw=='], dependencies: ['0x1', '0x2'],
  digest: Array(32).fill(1), digestHex: '0x' + '01'.repeat(32),
  dir: '/tmp/pkg', suiBin: 'sui', suiVersion: '1.85.3', usedBuildEnv: true, stderr: '',
};
const publishEffects = (extra = []) => ({
  digest: 'D',
  effects: { changedObjects: [
    { objectId: PKG, inputState: 1, outputState: 3, idOperation: 2, outputOwner: { kind: 4 } },
    { objectId: CAP, inputState: 1, outputState: 2, idOperation: 2,
      outputOwner: { kind: 1, address: ACTOR }, objectType: '0x2::package::UpgradeCap' },
    ...extra,
  ] },
});

test('wave8: frozen init object (CoinMetadata) is not the package', async () => {
  const parsed = await parsePublishEffects({ effects: { changedObjects: [
    { objectId: META, inputState: 1, outputState: 2, idOperation: 2,
      outputOwner: { kind: 4 }, objectType: `${PKG}::coin::CoinMetadata` },
    ...publishEffects().effects.changedObjects,
  ] } }, { actorAddress: ACTOR });
  assert.equal(parsed.packageId, PKG);
  assert.equal(parsed.upgradeCapId, CAP);
});

test('wave8: fake ::package::UpgradeCap from published code is not the cap', async () => {
  const fake = '0x' + 'dd'.repeat(32);
  const parsed = await parsePublishEffects({ effects: { changedObjects: [
    publishEffects().effects.changedObjects[0],
    { objectId: fake, inputState: 1, outputState: 2, idOperation: 2,
      outputOwner: { kind: 1, address: ACTOR }, objectType: `${PKG}::package::UpgradeCap` },
    publishEffects().effects.changedObjects[1],
  ] } }, { actorAddress: ACTOR });
  assert.equal(parsed.upgradeCapId, CAP);
  // Ambiguous strong packages: no guess.
  const amb = await parsePublishEffects({ effects: { changedObjects: [
    publishEffects().effects.changedObjects[0],
    { objectId: META, inputState: 1, outputState: 3, idOperation: 2, outputOwner: { kind: 4 } },
  ] } });
  assert.equal(amb.packageId, undefined);
  assert.equal(amb.candidates.length, 2);
});

test('wave8: publish failed effects throw; malformed built/gas never execute', async () => {
  let exec = 0;
  const actor = { address: ACTOR, execute: async () => { exec++;
    return { digest: 'D', effects: { status: { success: false, error: 'MoveAbort' },
      changedObjects: publishEffects().effects.changedObjects } }; } };
  await assert.rejects(publishPackage(null, actor, '/tmp/pkg', { built: BUILT, recordPath: null }),
    /FAILED on the fork/);
  for (const opts of [
    { built: { ...BUILT, modules: [] } },
    { built: { ...BUILT, modules: ['!!!'] } },
    { built: { ...BUILT, dependencies: ['0x0'] } },
    { built: { ...BUILT, digest: [1, 2] } },
    { built: BUILT, gasBudget: -5 },
    { built: BUILT, gasBudget: 1.5 },
  ]) {
    exec = 0;
    await assert.rejects(publishPackage(null, actor, '/tmp/pkg', { recordPath: null, ...opts }));
    assert.equal(exec, 0, 'nothing executed');
  }
  // Duplicate deps deduped + forged digestHex recomputed in record.
  const dir = mkdtempSync(join(tmpdir(), 'suiforge-w8-'));
  try {
    const ok = { address: ACTOR, execute: async () => publishEffects() };
    const res = await publishPackage(null, ok, '/tmp/pkg', {
      built: { ...BUILT, dependencies: ['0x2', '0x02', '0x1'], digestHex: 'forged' },
      recordPath: join(dir, 'Pub.fork.toml'),
    });
    assert.deepEqual(res.built.dependencies.map((d) => d.slice(-1)), ['2', '1']);
    const record = readFileSync(join(dir, 'Pub.fork.toml'), 'utf8');
    assert.ok(record.includes(`build_digest = "0x${'01'.repeat(32)}"`), record);
    assert.ok(!record.includes('forged'));
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('wave8: phase flip exploit->setup during preparation cannot downgrade stamp', async () => {
  for (const kind of ['publish', 'upgrade']) {
    const journal = [], taint = [];
    const fork = {
      currentPhase: 'exploit', rpcUrl: 'http://127.0.0.1:1',
      logJournal: (k, d, dig, g, extra) => journal.push({ k, phase: extra?.phase ?? fork.currentPhase }),
      logTaint: (k, d, o) => taint.push({ k, phase: o?.phase ?? fork.currentPhase }),
      client: { core: {
        getObjects: async () => { fork.currentPhase = 'setup'; return { objects: [{
          id: CAP, type: '0x2::package::UpgradeCap', owner: { kind: 1, address: ACTOR },
          content: { fields: { package: PKG, version: 1, policy: 0 } } }] }; },
        getOwnedObjects: async () => { fork.currentPhase = 'setup';
          return { objects: [], hasNextPage: false }; },
        getAllBalances: async () => ({ balances: [] }),
      } },
    };
    const actor = { address: ACTOR, execute: async () => kind === 'publish'
      ? publishEffects()
      : { digest: 'D2', effects: { changedObjects: [
          { objectId: '0x' + 'ff'.repeat(32), inputState: 1, outputState: 3, idOperation: 2, outputOwner: { kind: 4 } }] } } };
    if (kind === 'publish') await publishPackage(fork, actor, '/tmp/pkg', { built: BUILT, recordPath: null });
    else await upgradePackage(fork, actor, '/tmp/pkg', createPackageHandle(PKG, CAP), { built: BUILT, recordPath: null });
    assert.ok(taint.some((e) => e.phase === 'exploit'), `${kind} taint: ${JSON.stringify(taint)}`);
    assert.ok(journal.every((e) => e.phase === 'exploit'), `${kind} journal: ${JSON.stringify(journal)}`);
  }
});

test('wave8: upgrade preflight rejects fake cap type; unreadable cap is null', async () => {
  assert.equal(await inspectUpgradeCap(
    { client: { core: { getObjects: async () => ({ objects: [{ error: { message: 'nf' } }] }) } } }, CAP), null);
  assert.equal(await inspectUpgradeCap(
    { client: { core: { getObjects: async () => ({ objects: [{}] }) } } }, CAP), null);
  const fork = { client: { core: { getObjects: async () => ({ objects: [{
    id: CAP, type: `${PKG}::package::UpgradeCap`, owner: { kind: 1, address: ACTOR },
    content: { fields: { package: PKG, version: 1, policy: 0 } } }] }) } } };
  const actor = { address: ACTOR, execute: async () => { throw new Error('must not execute'); } };
  await assert.rejects(
    upgradePackage(fork, actor, '/tmp/pkg', createPackageHandle(PKG, CAP), { built: BUILT, recordPath: null }),
    (e) => e.code === 'not-upgrade-cap');
});

test('wave8: buildPackage fallback drops only the named flag; strict output', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'suiforge-w8-pkg-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  writeFileSync(join(dir, 'Move.toml'), '[package]\nname="x"\nedition="2024"\n');
  mkdirSync(join(dir, 'sources'));
  const calls = join(dir, 'calls.txt');
  const bin = join(dir, 'sui');
  const json = JSON.stringify({ modules: ['oRzrCw=='], dependencies: ['0x2', '0x2'], digest: Array(32).fill(1) });
  // Reject --build-env only; --client.config must survive the retry.
  writeFileSync(bin, `#!/bin/sh\necho "$@" >> ${calls}\ncase " $* " in *" --build-env "*) echo "error: unexpected argument '--build-env' found" >&2; exit 2;; esac\nprintf '%s' '${json}'\n`);
  chmodSync(bin, 0o755);
  const built = await buildPackage(dir, { suiBin: bin });
  assert.equal(built.usedBuildEnv, false);
  assert.deepEqual(built.dependencies, ['0x2'], 'deps deduped');
  const lines = readFileSync(calls, 'utf8').trim().split('\n').filter((l) => l.includes('build'));
  assert.equal(lines.length, 2);
  assert.ok(lines[1].includes('--client.config'), `isolation kept: ${lines[1]}`);
  // Compile error merely mentioning the phrase: no retry at all.
  writeFileSync(calls, '');
  writeFileSync(bin, `#!/bin/sh\necho "$@" >> ${calls}\necho "error: unexpected argument in source snippet" >&2; exit 1\n`);
  await assert.rejects(buildPackage(dir, { suiBin: bin }), /unexpected argument in source/);
  assert.equal(readFileSync(calls, 'utf8').trim().split('\n').filter((l) => l.includes('build')).length, 1);
  // Malformed module base64 / odd-length digest hex from compiler.
  writeFileSync(bin, `#!/bin/sh\nprintf '%s' '{"modules":["!!!"],"dependencies":["0x2"],"digest":[${Array(32).fill(1).join(',')}]}'\n`);
  await assert.rejects(buildPackage(dir, { suiBin: bin }), /no modules/);
  writeFileSync(bin, `#!/bin/sh\nprintf '%s' '{"modules":["oRzrCw=="],"dependencies":["0x2"],"digest":"${'ab'.repeat(32)}c"}'\n`);
  await assert.rejects(buildPackage(dir, { suiBin: bin }), /malformed digest/);
  await assert.rejects(buildPackage(dir, { suiBin: bin, timeoutMs: 0 }), /timeoutMs/);
});

test('wave8: seed-manifest identity requires every supplied field to match', () => {
  const state = { rpcUrl: 'http://127.0.0.1:1111', dataDir: '/d', seedAddresses: ['0x1'], seedObjects: [] };
  assert.equal(actualSeedManifest(state, { rpcUrl: 'http://127.0.0.1:2222', dataDir: '/d' }), null);
  assert.equal(actualSeedManifest(state, { rpcUrl: state.rpcUrl, dataDir: '/other' }), null);
  assert.ok(actualSeedManifest(state, { rpcUrl: state.rpcUrl, dataDir: '/d' }));
});

test('wave8: publish CLI surfaces post-execute warnings; zero --as refused', async (t) => {
  assert.throws(() => parsePublishArgs(['pkg', '--as', '0x0']), /not a Sui address/);
  const dir = mkdtempSync(join(tmpdir(), 'suiforge-w8-cli-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  mkdirSync(join(dir, 'pkg'));
  writeFileSync(join(dir, 'pkg', 'Move.toml'), '[package]\nname="x"\n');
  const out = [], err = [];
  const code = await runPublishCommand(['pkg', '--as', ACTOR, '--json'], {
    cwd: dir, stdout: (s) => out.push(s), stderr: (s) => err.push(s),
    deps: {
      loadConfig: () => ({ config: { port: 19000, network: 'mainnet', seedAddresses: [], seedObjects: [] },
        configPath: null, stateDir: join(dir, '.suiforge'), dataDir: join(dir, '.suiforge', 'data') }),
      createFork: async () => ({ rpcUrl: 'http://127.0.0.1:19000', as: () => ({ address: ACTOR }), close: async () => {} }),
      publishPackage: async () => ({ packageId: PKG, warnings: ['record write failed; do not retry'] }),
    },
  });
  assert.equal(code, 0);
  assert.ok(err.some((s) => s.includes('record write failed')), err.join('\n'));
  assert.ok(JSON.parse(out.join('\n')).warnings.length === 1);
});

test('wave8: moveCall validates package id and Move identifiers', async () => {
  const { buildMoveCallTx } = await import('../dist/move/index.js');
  assert.throws(() => buildMoveCallTx({ packageId: PKG, module: 'm::x', function: 'f' }), /invalid Move module/);
  assert.throws(() => buildMoveCallTx({ packageId: PKG, module: 'm', function: 'f::g' }), /invalid Move function/);
  assert.throws(() => buildMoveCallTx({ packageId: '0x0', module: 'm', function: 'f' }), /packageId/);
  assert.ok(buildMoveCallTx({ packageId: '0x2', module: 'coin', function: 'mint' }));
});
