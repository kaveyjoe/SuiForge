// Upgrade-on-fork tests (engineer #16). Offline, fakes only: fake actor
// captures the PTB and returns canned effects; fake buildPackage /
// pre-built packages stand in for the compiler. No network, no sui CLI.
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';

import {
  SupersededPackageError,
  UPGRADE_POLICY,
  assertLatest,
  buildUpgradeTx,
  createPackageHandle,
  handleFromPublish,
  isLatest,
  normalizePackageId,
  parseUpgradeEffects,
  typeId,
  upgradePackage,
} from '../dist/move/upgrade.js';

const ACTOR = '0xc69be1643c03894535d653664282da5ef18ecce0c996c634d2cf012f0c66eb6f';
const ORIG = `0x${'aa'.repeat(32)}`;
const V2 = `0x${'cc'.repeat(32)}`;
const V3 = `0x${'dd'.repeat(32)}`;
const CAP = `0x${'bb'.repeat(32)}`;

const BUILT = {
  modules: ['oRzrCw=='],
  dependencies: [
    '0x0000000000000000000000000000000000000000000000000000000000000001',
    '0x0000000000000000000000000000000000000000000000000000000000000002',
  ],
  digest: Array.from({ length: 32 }, (_, i) => i),
  digestHex: `0x${Buffer.from(Array.from({ length: 32 }, (_, i) => i)).toString('hex')}`,
  dir: '/tmp/counter',
};

function upgradeEffects(newPkgId) {
  return {
    digest: 'UpgradeDigest111',
    effects: {
      changedObjects: [
        // mutated UpgradeCap
        { objectId: CAP, inputState: 2, outputState: 2, idOperation: 1 },
        // new package
        { objectId: newPkgId, inputState: 1, outputState: 3, idOperation: 2, outputOwner: { kind: 4 } },
      ],
    },
  };
}

function fakeActor(newPkgId) {
  const seen = {};
  return {
    seen,
    address: ACTOR,
    execute: async (tx, opts) => {
      seen.tx = tx;
      seen.opts = opts;
      return upgradeEffects(newPkgId);
    },
  };
}

test('handleFromPublish / createPackageHandle normalize and validate', () => {
  const h = handleFromPublish({ packageId: ORIG, upgradeCapId: CAP });
  assert.deepEqual(
    { o: h.originalId, l: h.latestId, c: h.upgradeCapId, v: h.version },
    { o: ORIG, l: ORIG, c: CAP, v: 1 },
  );
  assert.equal(createPackageHandle('0x2', CAP).originalId, normalizePackageId('0x2'));
  assert.throws(() => handleFromPublish({ packageId: ORIG }), /no upgradeCapId/);
  assert.throws(() => createPackageHandle('not-hex', CAP), /invalid package\/object id/);
  assert.throws(() => createPackageHandle(ORIG, ''), /upgradeCapId is required/);
});

test('buildUpgradeTx: authorize -> tx.upgrade(latest) -> commit, policy+digest pure args', () => {
  const handle = createPackageHandle(ORIG, CAP, V2, 2); // already at v2
  const tx = buildUpgradeTx(handle, BUILT, { policy: 'additive' });
  const data = tx.getData();
  assert.equal(data.commands.length, 3);
  const [auth, upgrade, commit] = data.commands;
  assert.equal(auth.$kind, 'MoveCall');
  assert.equal(auth.MoveCall.module, 'package');
  assert.equal(auth.MoveCall.function, 'authorize_upgrade');
  assert.equal(upgrade.$kind, 'Upgrade');
  assert.equal(upgrade.Upgrade.package, V2, 'Upgrade command targets latestId, not originalId');
  assert.deepEqual(upgrade.Upgrade.modules, BUILT.modules);
  assert.equal(upgrade.Upgrade.dependencies.length, 2);
  assert.deepEqual(upgrade.Upgrade.ticket, { Result: 0, $kind: 'Result' });
  assert.equal(commit.MoveCall.function, 'commit_upgrade');
  assert.deepEqual(commit.MoveCall.arguments[1], { Result: 1, $kind: 'Result' });
  // cap object input shared by authorize+commit; policy byte 128; digest vector<u8>
  const inputs = JSON.stringify(data.inputs);
  assert.ok(inputs.includes(CAP.slice(2)), 'cap object input present');
  const pureBytes = data.inputs.filter((i) => i.$kind === 'Pure').map((i) => i.Pure.bytes);
  assert.ok(pureBytes.includes(Buffer.from([UPGRADE_POLICY.ADDITIVE]).toString('base64')));
  const digestBcs = Buffer.concat([Buffer.from([32]), Buffer.from(BUILT.digest)]);
  assert.ok(pureBytes.includes(digestBcs.toString('base64')), 'digest as vector<u8>');
});

test('buildUpgradeTx rejects bad policy / missing digest / missing cap', () => {
  const handle = createPackageHandle(ORIG, CAP);
  assert.throws(() => buildUpgradeTx(handle, BUILT, { policy: 'yolo' }), /unknown policy/);
  assert.throws(() => buildUpgradeTx(handle, { ...BUILT, digest: [] }), /no valid digest/);
  assert.throws(
    () => buildUpgradeTx({ originalId: ORIG, latestId: ORIG }, BUILT),
    /upgradeCapId is required/,
  );
  // hex-string digest accepted
  const tx = buildUpgradeTx(handle, { ...BUILT, digest: BUILT.digestHex });
  assert.equal(tx.getData().commands[1].$kind, 'Upgrade');
});

test('upgradePackage with injected buildPackage: handle moves in place, journal + record', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'forksui-upgrade-test-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const recordPath = join(dir, '.forksui', 'Pub.fork.toml');
  const journalEntries = [];
  const fork = {
    rpcUrl: 'http://127.0.0.1:19000',
    logJournal: (kind, detail, digest) => journalEntries.push({ kind, detail, digest }),
    status: async () => ({ forkedAtCheckpoint: 354795672 }),
  };
  const handle = handleFromPublish({ packageId: ORIG, upgradeCapId: CAP });
  const actor = fakeActor(V2);
  let buildArgs;
  const res = await upgradePackage(fork, actor, '/tmp/counter', handle, {
    buildPackage: async (d, o) => {
      buildArgs = { d, o };
      return BUILT;
    },
    recordPath,
  });
  assert.equal(buildArgs.d, '/tmp/counter');
  assert.equal(res.packageId, V2);
  assert.equal(res.previousLatestId, ORIG);
  assert.equal(res.originalId, ORIG);
  assert.equal(res.digest, 'UpgradeDigest111');
  assert.equal(res.handle, handle, 'same handle object, updated in place');
  assert.equal(handle.latestId, V2);
  assert.equal(handle.originalId, ORIG, 'originalId never moves');
  assert.equal(handle.version, 2);
  assert.deepEqual(handle.history, [], 'original not duplicated into history');
  assert.ok(actor.seen.opts.gasBudget > 0n);
  assert.match(JSON.stringify(actor.seen.tx.getData().commands), /"Upgrade"/);
  assert.ok(journalEntries.some((e) => e.kind === 'move-upgrade' && e.digest === 'UpgradeDigest111'));
  const record = readFileSync(recordPath, 'utf8');
  assert.match(record, /\[\[upgrade\]\]/);
  assert.ok(record.includes(`original_id = "${ORIG}"`));
  assert.ok(record.includes(`previous_package_id = "${ORIG}"`));
  assert.ok(record.includes(`package_id = "${V2}"`));
  assert.ok(record.includes('forked_at_checkpoint = "354795672"'));

  // Second upgrade: v2 -> v3, history records v2, Upgrade targets v2.
  const actor2 = fakeActor(V3);
  const res2 = await upgradePackage(fork, actor2, '/tmp/counter', handle, {
    built: BUILT,
    recordPath: null,
  });
  assert.equal(res2.packageId, V3);
  assert.equal(handle.latestId, V3);
  assert.equal(handle.version, 3);
  assert.deepEqual(handle.history, [V2]);
  assert.equal(actor2.seen.tx.getData().commands[1].Upgrade.package, V2);
});

test('upgradePackage default path dynamically imports buildPackage from ./index.js', async () => {
  // No built/buildPackage injected and a dir with no Move.toml: the real
  // buildPackage from dist/move/index.js must be reached and complain
  // about Move.toml (proves the dynamic import resolved, offline).
  const handle = handleFromPublish({ packageId: ORIG, upgradeCapId: CAP });
  await assert.rejects(
    upgradePackage(null, fakeActor(V2), '/tmp/definitely-no-move-toml-here', handle, {
      recordPath: null,
    }),
    /no Move\.toml/,
  );
  assert.equal(handle.latestId, ORIG, 'handle untouched on build failure');
});

test('upgradePackage: execute failure / unparseable effects leave handle untouched', async () => {
  const handle = handleFromPublish({ packageId: ORIG, upgradeCapId: CAP });
  const aborting = {
    address: ACTOR,
    execute: async () => {
      throw new Error('MoveAbort package::ETooPermissive');
    },
  };
  await assert.rejects(
    upgradePackage(null, aborting, '/tmp/counter', handle, { built: BUILT, recordPath: null }),
    /ETooPermissive/,
  );
  assert.equal(handle.latestId, ORIG);

  const noPkg = {
    address: ACTOR,
    execute: async () => ({ digest: 'D1', effects: { changedObjects: [] } }),
  };
  await assert.rejects(
    upgradePackage(null, noPkg, '/tmp/counter', handle, { built: BUILT, recordPath: null }),
    /no new package object.*re-derive latestId from the cap/s,
  );
  assert.equal(handle.latestId, ORIG);
  await assert.rejects(
    upgradePackage(null, {}, '/tmp/counter', handle, { built: BUILT }),
    /actor must be an SDK Actor/,
  );
});

test('parseUpgradeEffects: gRPC + JSON-RPC shapes, excludes old ids and cap', () => {
  const handle = createPackageHandle(ORIG, CAP, V2, 2);
  assert.equal(parseUpgradeEffects(upgradeEffects(V3), handle).packageId, V3);
  const jsonRpc = {
    objectChanges: [
      { type: 'mutated', objectId: CAP, objectType: '0x2::package::UpgradeCap' },
      { type: 'published', packageId: undefined, objectId: V3 },
    ],
  };
  assert.equal(parseUpgradeEffects(jsonRpc, handle).packageId, V3);
  // Old package reappearing in effects must not be mistaken for the new one.
  const staleOnly = {
    effects: {
      changedObjects: [
        { objectId: V2, inputState: 1, outputState: 3, idOperation: 2, outputOwner: { kind: 4 } },
      ],
    },
  };
  assert.equal(parseUpgradeEffects(staleOnly, handle).packageId, undefined);
});

test('assertLatest: call context guards superseded ids, warnOnly warns', () => {
  const handle = createPackageHandle(ORIG, CAP, V3, 3);
  handle.history = [V2];
  assert.equal(assertLatest(handle, V3), true);
  assert.equal(isLatest(handle, V3), true);
  assert.equal(isLatest(handle, ORIG), false);
  for (const stale of [ORIG, V2]) {
    assert.throws(
      () => assertLatest(handle, stale),
      (err) =>
        err instanceof SupersededPackageError &&
        err.superseded === true &&
        /SUPERSEDED/.test(err.message) &&
        err.message.includes(V3),
    );
  }
  const warnings = [];
  assert.equal(
    assertLatest(handle, ORIG, { warnOnly: true, onWarn: (m) => warnings.push(m) }),
    false,
  );
  assert.equal(warnings.length, 1);
  assert.match(warnings[0], /SUPERSEDED/);
  // Unknown id: distinct, non-superseded error.
  assert.throws(
    () => assertLatest(handle, `0x${'ee'.repeat(32)}`),
    (err) => err instanceof SupersededPackageError && err.superseded === false,
  );
  // Pre-upgrade handle: original == latest, no false alarm.
  const fresh = handleFromPublish({ packageId: ORIG, upgradeCapId: CAP });
  assert.equal(assertLatest(fresh, ORIG), true);
});

test('assertLatest type context + typeId: type identity stays at originalId', () => {
  const handle = createPackageHandle(ORIG, CAP, V2, 2);
  assert.equal(typeId(handle, 'counter', 'Counter'), `${ORIG}::counter::Counter`);
  assert.equal(assertLatest(handle, `${ORIG}::counter::Counter`, { context: 'type' }), true);
  assert.equal(assertLatest(handle, ORIG, { context: 'type' }), true);
  assert.throws(
    () => assertLatest(handle, `${V2}::counter::Counter`, { context: 'type' }),
    /type identity stays at originalId/,
  );
  // ...while that same original-based string is wrong as a call target.
  assert.throws(() => assertLatest(handle, ORIG), /SUPERSEDED/);
});
