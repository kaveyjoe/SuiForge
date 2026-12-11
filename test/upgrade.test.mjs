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
  UpgradeError,
  assertLatest,
  buildUpgradeTx,
  callTarget,
  checkPackageId,
  classifyUpgradeError,
  createPackageHandle,
  handleFromPublish,
  inspectUpgradeCap,
  isLatest,
  normalizePackageId,
  parseUpgradeCapObject,
  parseUpgradeEffects,
  policyName,
  syncHandleFromCap,
  typeId,
  upgradeEffectsFailure,
  upgradePackage,
  warnIfSuperseded,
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
  const dir = mkdtempSync(join(tmpdir(), 'suiforge-upgrade-test-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const recordPath = join(dir, '.suiforge', 'Pub.fork.toml');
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

// --- Engineer 25/30 hardening ------------------------------------------------

const OTHER = `0x${'11'.repeat(32)}`;

function capBcs(packageId, version, policy) {
  const buf = Buffer.alloc(73);
  Buffer.from(CAP.slice(2), 'hex').copy(buf, 0);
  Buffer.from(packageId.slice(2), 'hex').copy(buf, 32);
  buf.writeBigUInt64LE(BigInt(version), 64);
  buf[72] = policy;
  return new Uint8Array(buf);
}

function forkWithCap(capObj) {
  return {
    rpcUrl: 'http://127.0.0.1:19000',
    client: { core: { getObjects: async () => ({ objects: [capObj] }) } },
    logJournal: () => {},
    status: async () => ({ forkedAtCheckpoint: 1 }),
  };
}
const goodCap = (over = {}) => ({
  id: CAP,
  type: '0x2::package::UpgradeCap',
  owner: { address: ACTOR },
  content: Promise.resolve(capBcs(ORIG, 1, 0)),
  ...over,
});

test('hardening: handle/typeId/callTarget validation', () => {
  assert.throws(() => createPackageHandle(ORIG, ORIG), /equals a package id/);
  assert.throws(() => createPackageHandle(`0x${'0'.repeat(64)}`, CAP), /zero id/);
  assert.throws(() => createPackageHandle(ORIG, CAP, ORIG, 0), /version must be/);
  const h = handleFromPublish({ packageId: ORIG, upgradeCapId: CAP });
  h.history = ['not-hex'];
  assert.throws(() => assertLatest(h, ORIG), /invalid package\/object id/);
  h.history = [];
  assert.throws(() => typeId(h, 'counter::evil', 'Counter'), /invalid Move module/);
  assert.throws(() => typeId(h, 'counter', 'Counter<T>'), /invalid Move struct/);
  const h2 = createPackageHandle(ORIG, CAP, V2, 2);
  assert.equal(callTarget(h2, 'counter', 'increment'), `${V2}::counter::increment`);
  assert.throws(() => assertLatest(h2, V2, { context: 'yolo' }), /context must be/);
});

test('hardening: checkPackageId / warnIfSuperseded statuses', () => {
  const h = createPackageHandle(ORIG, CAP, V3, 3);
  h.history = [V2];
  assert.equal(checkPackageId(h, V3).status, 'latest');
  assert.equal(checkPackageId(h, ORIG).status, 'original');
  assert.match(checkPackageId(h, ORIG).message, /SUPERSEDED as a Move-call target/);
  assert.equal(checkPackageId(h, V2).status, 'superseded');
  assert.equal(checkPackageId(h, OTHER).status, 'unknown');
  assert.equal(checkPackageId(h, `${V2}::counter::increment`).status, 'superseded');
  const w = [];
  assert.equal(warnIfSuperseded(h, V2, (m) => w.push(m)), false);
  assert.match(w[0], /SUPERSEDED/);
  assert.equal(warnIfSuperseded(h, V3, (m) => w.push(m)), true);
  // History entry stays superseded even in a hand-built rolled-back handle.
  const rolled = createPackageHandle(ORIG, CAP, ORIG, 1);
  rolled.history = [V2];
  assert.throws(
    () => assertLatest(rolled, V2),
    (e) => e instanceof SupersededPackageError && e.superseded === true,
  );
});

test('hardening: strict policy/digest/modules/dependencies', () => {
  const h = handleFromPublish({ packageId: ORIG, upgradeCapId: CAP });
  assert.throws(() => buildUpgradeTx(h, BUILT, { policy: 1 }), /policy byte must be 0/);
  assert.throws(() => buildUpgradeTx(h, BUILT, { policy: 255 }), /policy byte must be 0/);
  assert.equal(policyName(128), 'additive');
  assert.throws(() => buildUpgradeTx(h, { ...BUILT, digest: [1, 2, 3] }), /32-byte/);
  assert.throws(
    () => buildUpgradeTx(h, { ...BUILT, digest: `${'ab'.repeat(16)}zz` }),
    /malformed/,
  );
  assert.throws(() => buildUpgradeTx(h, { ...BUILT, modules: ['!!!'] }), /base64/);
  assert.throws(() => buildUpgradeTx(h, { ...BUILT, modules: [''] }), /base64/);
  assert.throws(
    () => buildUpgradeTx(h, { ...BUILT, dependencies: ['nope'] }),
    /invalid package\/object id/,
  );
  assert.throws(
    () => buildUpgradeTx(h, { ...BUILT, dependencies: [ORIG] }),
    /contains this package itself/,
  );
  // Dependencies normalized + deduped in the PTB.
  const tx = buildUpgradeTx(h, { ...BUILT, dependencies: ['0x1', '0x01', '0x2'] });
  assert.deepEqual(tx.getData().commands[1].Upgrade.dependencies, [
    normalizePackageId('0x1'),
    normalizePackageId('0x2'),
  ]);
});

test('hardening: classifyUpgradeError codes, original preserved', () => {
  const h = handleFromPublish({ packageId: ORIG, upgradeCapId: CAP });
  const cases = [
    ['MoveAbort 0x2::package ETooPermissive', 'too-permissive'],
    ['Package upgrade incompatible: struct layout changed', 'incompatible'],
    ['upgrade ticket digest mismatch', 'digest-mismatch'],
    ['object not owned by sender', 'cap-not-owned'],
    ['ObjectNotFound: object does not exist', 'cap-not-found'],
    ['linkage error: dependency package not found', 'linkage'],
    ['InsufficientGas', 'gas'],
    ['something entirely novel', 'execution'],
  ];
  for (const [raw, code] of cases) {
    const e = classifyUpgradeError(new Error(raw), { handle: h, capPolicy: 128 });
    assert.ok(e instanceof UpgradeError, raw);
    assert.equal(e.code, code, raw);
    assert.ok(e.message.includes(raw), 'original preserved');
    assert.ok(e.hint.length > 20);
    assert.equal(e.cause.message, raw);
  }
  assert.match(
    classifyUpgradeError(new Error('ETooPermissive'), { capPolicy: 128 }).hint,
    /policy: 'additive'/,
  );
  const already = new UpgradeError('gas', 'x', 'y');
  assert.equal(classifyUpgradeError(already), already);
});

test('hardening: parseUpgradeCapObject BCS + JSON shapes, inspect, sync', async () => {
  const bcs = await parseUpgradeCapObject(goodCap(), CAP);
  // Wave 7 live shape: gRPC content = type/owner metadata prefix + fields.
  const prefix = Buffer.from('0x2::package::UpgradeCap\x00\x01metadata', 'latin1');
  const prefixed = await parseUpgradeCapObject(
    goodCap({ content: Promise.resolve(Buffer.concat([prefix, capBcs(ORIG, 1, 0)])) }),
    CAP,
  );
  assert.equal(prefixed.packageId, ORIG, 'anchored on UID, not offset 0');
  assert.equal(prefixed.version, 1);
  assert.equal(prefixed.policy, 0);
  assert.deepEqual(
    { pkg: bcs.packageId, v: bcs.version, pol: bcs.policy, owner: bcs.owner },
    { pkg: ORIG, v: 1, pol: 0, owner: ACTOR },
  );
  const json = await parseUpgradeCapObject(
    {
      data: {
        type: '0x2::package::UpgradeCap',
        owner: { AddressOwner: ACTOR },
        content: { fields: { package: V2, version: '2', policy: 128 } },
      },
    },
    CAP,
  );
  assert.deepEqual([json.packageId, json.version, json.policy], [V2, 2, 128]);
  assert.equal(await inspectUpgradeCap(null, CAP), null);
  assert.equal(
    await inspectUpgradeCap({ client: { core: { getObjects: async () => ({ objects: [new Error('x')] }) } } }, CAP),
    null,
  );
  const h = handleFromPublish({ packageId: ORIG, upgradeCapId: CAP });
  assert.equal(syncHandleFromCap(h, { capId: CAP, packageId: V2, version: 2 }), true);
  assert.equal(h.latestId, V2);
  assert.deepEqual(h.history, [], 'original not duplicated');
  assert.equal(syncHandleFromCap(h, { capId: CAP, packageId: V3, version: 3 }), true);
  assert.deepEqual(h.history, [V2]);
  assert.equal(checkPackageId(h, V2).status, 'superseded');
});

test('hardening: preflight blocks wrong owner / stale handle / loose policy / non-cap', async () => {
  const mk = () => handleFromPublish({ packageId: ORIG, upgradeCapId: CAP });
  let executed = false;
  const actor = {
    address: ACTOR,
    execute: async () => {
      executed = true;
      return upgradeEffects(V2);
    },
  };
  const opts = { built: BUILT, recordPath: null, onWarn: () => {} };
  await assert.rejects(
    upgradePackage(forkWithCap(goodCap({ owner: { address: OTHER } })), actor, '/tmp/counter', mk(), opts),
    (e) => e instanceof UpgradeError && e.code === 'cap-not-owned',
  );
  await assert.rejects(
    upgradePackage(
      forkWithCap(goodCap({ content: Promise.resolve(capBcs(V2, 2, 0)) })),
      actor, '/tmp/counter', mk(), opts,
    ),
    (e) => e.code === 'cap-mismatch' && /stale handle/.test(e.message),
  );
  await assert.rejects(
    upgradePackage(
      forkWithCap(goodCap({ content: Promise.resolve(capBcs(ORIG, 1, 128)) })),
      actor, '/tmp/counter', mk(), opts,
    ),
    (e) => e.code === 'too-permissive' && /additive/.test(e.hint),
  );
  await assert.rejects(
    upgradePackage(forkWithCap(goodCap({ type: '0x2::coin::Coin<0x2::sui::SUI>' })), actor, '/tmp/counter', mk(), opts),
    (e) => e.code === 'not-upgrade-cap',
  );
  assert.equal(executed, false, 'no gas spent on preflight failures');

  // Happy preflight: cap returned, version from cap+1, no warnings.
  const h = mk();
  const res = await upgradePackage(forkWithCap(goodCap()), actor, '/tmp/counter', h, opts);
  assert.equal(res.packageId, V2);
  assert.equal(res.cap.policy, 0);
  assert.deepEqual(res.warnings, []);
  assert.equal(h.version, 2);
});

test('hardening: unreadable cap warns (strict throws); preflight:false skips', async () => {
  const fork = {
    client: { core: { getObjects: async () => ({ objects: [] }) } },
    logJournal: () => {},
  };
  const h = handleFromPublish({ packageId: ORIG, upgradeCapId: CAP });
  const warnings = [];
  const res = await upgradePackage(fork, fakeActor(V2), '/tmp/counter', h, {
    built: BUILT, recordPath: null, onWarn: (m) => warnings.push(m),
  });
  assert.equal(res.packageId, V2);
  assert.equal(warnings.length, 1);
  assert.match(warnings[0], /could not be read/);
  assert.deepEqual(res.warnings, warnings);
  await assert.rejects(
    upgradePackage(fork, fakeActor(V2), '/tmp/counter',
      handleFromPublish({ packageId: ORIG, upgradeCapId: CAP }),
      { built: BUILT, recordPath: null, preflight: 'strict', onWarn: () => {} }),
    (e) => e.code === 'cap-not-found',
  );
});

test('hardening: failed effects + execute throw classified, handle untouched', async () => {
  assert.match(
    upgradeEffectsFailure({ effects: { status: { success: false, error: 'incompatible upgrade' } } }),
    /incompatible/,
  );
  assert.equal(upgradeEffectsFailure({ effects: { status: { success: true } } }), undefined);
  const h = handleFromPublish({ packageId: ORIG, upgradeCapId: CAP });
  const failing = {
    address: ACTOR,
    execute: async () => ({
      digest: 'Dfail',
      effects: {
        status: { status: 'failure', error: 'Package upgrade incompatible: function signature changed' },
        changedObjects: [{ objectId: V2, outputState: 3, outputOwner: { kind: 4 } }],
      },
    }),
  };
  await assert.rejects(
    upgradePackage(null, failing, '/tmp/counter', h, { built: BUILT, recordPath: null }),
    (e) => e instanceof UpgradeError && e.code === 'incompatible',
  );
  assert.equal(h.latestId, ORIG, 'failed tx package-looking object not adopted');
  await assert.rejects(
    upgradePackage(null, { address: ACTOR, execute: async () => { throw new Error('ETooPermissive'); } },
      '/tmp/counter', h, { built: BUILT, recordPath: null }),
    (e) => e.code === 'too-permissive' && /ETooPermissive/.test(e.message),
  );
  await assert.rejects(
    upgradePackage(null, fakeActor(V2), '/tmp/counter', h,
      { built: BUILT, recordPath: null, gasBudget: 0 }),
    /gasBudget must be a positive integer/,
  );
});

test('hardening: parseUpgradeEffects published-packageId, ambiguity, weak signal', () => {
  const h = createPackageHandle(ORIG, CAP, V2, 2);
  // Real JSON-RPC shape: packageId field, no objectId.
  assert.equal(
    parseUpgradeEffects({ objectChanges: [{ type: 'published', packageId: V3, version: '3' }] }, h).packageId,
    V3,
  );
  // changedObjects present but package only in objectChanges: merged.
  assert.equal(
    parseUpgradeEffects({
      effects: { changedObjects: [{ objectId: CAP, outputState: 2 }] },
      objectChanges: [{ type: 'published', packageId: V3 }],
    }, h).packageId,
    V3,
  );
  // Two strong candidates: refuse to guess.
  const amb = parseUpgradeEffects({
    effects: { changedObjects: [
      { objectId: V3, outputState: 3 },
      { objectId: OTHER, outputState: 3 },
    ] },
  }, h);
  assert.equal(amb.packageId, undefined);
  assert.deepEqual(amb.candidates.sort(), [OTHER, V3].sort());
  // Frozen (immutable-owner) object alone is weak; strong beats weak.
  assert.equal(
    parseUpgradeEffects({ effects: { changedObjects: [
      { objectId: OTHER, outputOwner: { kind: 4 } },
      { objectId: V3, outputState: 3 },
    ] } }, h).packageId,
    V3,
  );
});

test('hardening: record-write failure after success is a warning, not a throw', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'suiforge-upgrade-rec-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  // recordPath whose parent is a file: mkdir/append must fail.
  const blocker = join(dir, 'blocker');
  await import('node:fs').then((fs) => fs.writeFileSync(blocker, 'x'));
  const h = handleFromPublish({ packageId: ORIG, upgradeCapId: CAP });
  const warnings = [];
  const res = await upgradePackage(null, fakeActor(V2), '/tmp/counter', h, {
    built: BUILT,
    recordPath: join(blocker, 'Pub.fork.toml'),
    onWarn: (m) => warnings.push(m),
  });
  assert.equal(res.packageId, V2);
  assert.equal(h.latestId, V2, 'handle moved despite record failure');
  assert.equal(res.recordPath, undefined);
  assert.match(warnings.join(' '), /writing the record/);
});

// ---------------------------------------------------------- Wave 3 (GAP 10)

test('GAP 10: upgrade record/journal carry compiler version; expected version forwarded', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'suiforge-upgrade-test-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const recordPath = join(dir, '.suiforge', 'Pub.fork.toml');
  const journalEntries = [];
  const fork = {
    rpcUrl: 'http://127.0.0.1:19000',
    logJournal: (kind, detail, digest) => journalEntries.push({ kind, detail, digest }),
    status: async () => ({ forkedAtCheckpoint: 354795672 }),
  };
  const handle = handleFromPublish({ packageId: ORIG, upgradeCapId: CAP });
  let buildOpts;
  const res = await upgradePackage(fork, fakeActor(V2), '/tmp/counter', handle, {
    buildPackage: async (d, o) => {
      buildOpts = o;
      return { ...BUILT, suiVersion: '1.85.3-abc123', usedBuildEnv: true };
    },
    expectedSuiVersion: '1.85.3',
    recordPath,
  });
  assert.equal(res.packageId, V2);
  assert.equal(buildOpts.expectedSuiVersion, '1.85.3');
  const record = readFileSync(recordPath, 'utf8');
  assert.ok(record.includes('compiler_version = "1.85.3-abc123"'), record);
  assert.ok(record.includes('compiler_build_env = "mainnet"'), record);
  assert.ok(journalEntries.some((e) => /compiler sui 1\.85\.3-abc123/.test(e.detail)));
});
