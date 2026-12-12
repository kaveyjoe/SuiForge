// Wave 11 Track K: ownership checks toolkit (src/exploit/ownership.ts).
// Locally-forked-state discipline: unauthorized success = RED finding;
// no result here ever claims GREEN.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  classifyOwnership, describeOwnership, isCapabilityType, ownershipEquals,
  snapshotOwnership, snapshotOwnershipFromFork, diffOwnership,
  checkOwnershipTransition, assertOwnershipTransition, checkOwner, assertOwner,
  attemptUnauthorizedMutation, assertUnauthorizedMutationAborts,
  attemptUnauthorizedMutations, checkCapabilityLeaks, assertNoCapabilityLeaks,
  OwnershipAssertionError,
} from '../dist/exploit/ownership.js';

const OWNER = '0x' + 'a'.repeat(64);
const ATTACKER = '0x' + 'b'.repeat(64);
const OTHER = '0x' + 'c'.repeat(64);
const OBJ = '0x' + '1'.repeat(64);
const CAP = '0x' + '2'.repeat(64);
const PARENT = '0x' + '3'.repeat(64);
const SHARED = '0x' + '4'.repeat(64);
const CAP_TYPE = '0x' + '9'.repeat(64) + '::vault::AdminCap';

// --- classification: all kinds -------------------------------------------

test('classify: address-owned (all owner spellings)', () => {
  for (const owner of [
    { $kind: 'AddressOwner', AddressOwner: OWNER },
    { AddressOwner: OWNER },
    { kind: 1, address: OWNER },
    OWNER,
  ]) {
    const c = classifyOwnership({ objectId: OBJ, type: '0x2::coin::Coin<0x2::sui::SUI>', owner });
    assert.equal(c.kind, 'address-owned');
    assert.equal(c.ownerAddress, OWNER);
    assert.equal(c.mutableBy, 'owner-only');
    assert.equal(c.isCapability, false);
  }
});

test('classify: object-owned, shared, immutable, consensus, unknown', () => {
  const obj = classifyOwnership({ objectId: OBJ, owner: { $kind: 'ObjectOwner', ObjectOwner: PARENT } });
  assert.equal(obj.kind, 'object-owned');
  assert.equal(obj.parentObjectId, PARENT);
  assert.equal(obj.mutableBy, 'parent-object');

  const shared = classifyOwnership({ objectId: SHARED, owner: { $kind: 'Shared', Shared: { initialSharedVersion: '7' } } });
  assert.equal(shared.kind, 'shared');
  assert.equal(shared.initialSharedVersion, '7');
  assert.equal(shared.mutableBy, 'anyone-shared');

  const imm = classifyOwnership({ objectId: OBJ, owner: { $kind: 'Immutable', Immutable: true } });
  assert.equal(imm.kind, 'immutable');
  assert.equal(imm.mutableBy, 'none-immutable');

  const cons = classifyOwnership({
    objectId: OBJ,
    owner: { $kind: 'ConsensusAddressOwner', ConsensusAddressOwner: { owner: OWNER, startVersion: '5' } },
  });
  assert.equal(cons.kind, 'consensus-address-owned');
  assert.equal(cons.ownerAddress, OWNER);
  assert.equal(cons.startVersion, '5');

  // Contradictory spelling: unknown, never a precedence guess.
  const bad = classifyOwnership({ objectId: OBJ, owner: { $kind: 'AddressOwner', AddressOwner: OWNER, Shared: { initialSharedVersion: '1' } } });
  assert.equal(bad.kind, 'unknown');
  assert.equal(bad.mutableBy, 'unknown');
  assert.match(describeOwnership(shared), /shared \(initial v7\)/);
});

test('classify: capability objects by type pattern and explicit override', () => {
  assert.equal(isCapabilityType('0x2::coin::TreasuryCap<0x2::sui::SUI>'), true);
  assert.equal(isCapabilityType('0x2::package::UpgradeCap'), true);
  assert.equal(isCapabilityType(CAP_TYPE), true);
  assert.equal(isCapabilityType('0x2::coin::Coin<0x2::sui::SUI>'), false);
  assert.equal(isCapabilityType('0x1::m::Capital'), false);
  assert.equal(isCapabilityType(undefined), false);

  const cap = classifyOwnership({ objectId: CAP, type: CAP_TYPE, owner: { AddressOwner: OWNER } });
  assert.equal(cap.isCapability, true);
  assert.equal(cap.capabilityBasis, 'type-pattern');

  // Explicit verdict beats the label, both ways.
  const notCap = classifyOwnership(
    { objectId: CAP, type: CAP_TYPE, owner: { AddressOwner: OWNER } },
    { isCapability: false },
  );
  assert.equal(notCap.isCapability, false);
  assert.equal(notCap.capabilityBasis, 'explicit');
  const renamed = classifyOwnership(
    { objectId: CAP, type: '0x1::vault::Key', owner: { AddressOwner: OWNER } },
    { capabilityTypes: ['0x1::vault::Key'] },
  );
  assert.equal(renamed.isCapability, true);
});

test('ownershipEquals distinguishes kind, owner, parent, shared version', () => {
  const a = classifyOwnership({ objectId: OBJ, owner: { AddressOwner: OWNER } });
  assert.equal(ownershipEquals(a, classifyOwnership({ objectId: OBJ, owner: OWNER })), true);
  assert.equal(ownershipEquals(a, classifyOwnership({ objectId: OBJ, owner: { AddressOwner: OTHER } })), false);
  assert.equal(ownershipEquals(a, classifyOwnership({ objectId: OBJ, owner: { ObjectOwner: OWNER } })), false);
});

// --- snapshots + transitions ----------------------------------------------

const snapOf = (owner, extra = {}) =>
  snapshotOwnership([{ objectId: OBJ, type: '0x1::m::Thing', owner, ...extra }]);

test('snapshot: duplicate contradictory owners throw; missing id throws', () => {
  assert.throws(() => snapshotOwnership([
    { objectId: OBJ, owner: { AddressOwner: OWNER } },
    { objectId: OBJ, owner: { AddressOwner: OTHER } },
  ]), /contradictory owners/);
  assert.throws(() => snapshotOwnership([{ owner: { AddressOwner: OWNER } }]), /no usable objectId/);
});

test('snapshotOwnershipFromFork: missing ids reported, not dropped', async () => {
  const client = { core: { getObjects: async ({ objectIds }) => ({
    objects: objectIds.map((id) => id === OBJ
      ? { id, version: '3', digest: '11111111111111111111111111111111', type: CAP_TYPE, owner: { AddressOwner: OWNER } }
      : { error: 'not found' }),
  }) } };
  const snap = await snapshotOwnershipFromFork(client, [OBJ, CAP]);
  assert.equal(snap.entries[OBJ].kind, 'address-owned');
  assert.equal(snap.entries[OBJ].isCapability, true);
  assert.deepEqual(snap.missing.map((m) => m.objectId), [CAP]);
});

test('transition pass: expected owner before/after, no findings, never GREEN', () => {
  const before = snapOf({ AddressOwner: OWNER });
  const after = snapOf({ AddressOwner: OTHER });
  const r = assertOwnershipTransition(before, after, {
    [OBJ]: { before: OWNER, after: OTHER },
  });
  assert.equal(r.ok, true);
  assert.equal(r.verdict, 'no-findings');
  assert.equal(r.transitions[0].change, 'changed');

  const same = checkOwnershipTransition(before, before, { [OBJ]: { before: 'address-owned', after: OWNER } });
  assert.equal(same.ok, true);
  assert.equal(same.transitions[0].change, 'unchanged');
});

test('transition fail: wrong expected after-owner is a RED finding', () => {
  const r = checkOwnershipTransition(snapOf({ AddressOwner: OWNER }), snapOf({ AddressOwner: ATTACKER }), {
    [OBJ]: { before: OWNER, after: OTHER },
  });
  assert.equal(r.ok, false);
  assert.equal(r.findings.length, 1);
  assert.equal(r.findings[0].kind, 'unexpected-owner-after');
  assert.equal(r.findings[0].severity, 'RED');
  assert.throws(
    () => assertOwnershipTransition(snapOf({ AddressOwner: OWNER }), snapOf({ AddressOwner: ATTACKER }), {
      [OBJ]: { after: OTHER },
    }),
    (e) => e instanceof OwnershipAssertionError && e.findings.length === 1,
  );
});

test('transition fail: unexpected transition without expectation is a finding', () => {
  const r = checkOwnershipTransition(snapOf({ AddressOwner: OWNER }), snapOf({ Shared: { initial_shared_version: '9' } }));
  assert.equal(r.ok, false);
  assert.equal(r.findings[0].kind, 'unexpected-ownership-transition');
  assert.equal(r.findings[0].severity, 'YELLOW');

  // Same move for a capability object escalates to RED.
  const capBefore = snapshotOwnership([{ objectId: CAP, type: CAP_TYPE, owner: { AddressOwner: OWNER } }]);
  const capAfter = snapshotOwnership([{ objectId: CAP, type: CAP_TYPE, owner: { Shared: { initial_shared_version: '9' } } }]);
  const rc = checkOwnershipTransition(capBefore, capAfter);
  assert.equal(rc.findings[0].severity, 'RED');

  // allowTransition permits it explicitly.
  const allowed = checkOwnershipTransition(
    snapOf({ AddressOwner: OWNER }), snapOf({ AddressOwner: OTHER }),
    { [OBJ]: { allowTransition: true } },
  );
  assert.equal(allowed.ok, true);
});

test('transition: disappeared/appeared/empty snapshots are honest', () => {
  const before = snapOf({ AddressOwner: OWNER });
  const empty = snapshotOwnership([]);
  const gone = checkOwnershipTransition(before, empty);
  assert.equal(gone.findings[0].kind, 'object-disappeared');
  const appeared = checkOwnershipTransition(empty, before);
  assert.equal(appeared.findings[0].kind, 'object-appeared');
  const nothing = checkOwnershipTransition(empty, empty);
  assert.equal(nothing.ok, true);
  assert.match(nothing.warnings[0], /examined no objects/);
  assert.deepEqual(diffOwnership(before, empty).map((t) => t.change), ['disappeared']);
});

test('assertOwner / checkOwner', () => {
  const obj = { objectId: CAP, type: CAP_TYPE, owner: { AddressOwner: OWNER } };
  assert.equal(assertOwner(obj, OWNER).kind, 'address-owned');
  assert.equal(checkOwner(obj, { kind: 'address-owned', isCapability: true }).length, 0);
  const bad = checkOwner(obj, ATTACKER);
  assert.equal(bad[0].severity, 'RED');
  assert.throws(() => assertOwner(obj, 'shared'), OwnershipAssertionError);
});

// --- unauthorized mutation harness -----------------------------------------

const ownedObj = { objectId: OBJ, type: '0x1::m::Thing', owner: { AddressOwner: OWNER } };

test('unauthorized attempt that aborts (throw) passes with no finding', async () => {
  let seen;
  const r = await assertUnauthorizedMutationAborts({
    object: ownedObj, attackerAddress: ATTACKER, description: 'drain vault',
    executor: async (ctx) => { seen = ctx; throw new Error('MoveAbort: not owner'); },
  });
  assert.equal(r.outcome, 'aborted');
  assert.equal(r.ok, true);
  assert.equal(r.verdict, 'no-findings');
  assert.match(r.abortError, /not owner/);
  assert.equal(seen.attackerAddress, ATTACKER);
  assert.equal(seen.objectId, OBJ);
});

test('unauthorized attempt reporting failure status counts as abort', async () => {
  const r = await attemptUnauthorizedMutation({
    object: ownedObj, attackerAddress: ATTACKER,
    executor: async () => ({ effects: { status: { status: 'failure', error: 'abort 7' } } }),
  });
  assert.equal(r.outcome, 'aborted');
  assert.equal(r.ok, true);
});

test('unauthorized attempt that SUCCEEDS is a RED finding', async () => {
  const r = await attemptUnauthorizedMutation({
    object: { objectId: CAP, type: CAP_TYPE, owner: { AddressOwner: OWNER } },
    attackerAddress: ATTACKER, description: 'mint as non-owner',
    executor: async () => ({ effects: { status: { status: 'success' } } }),
  });
  assert.equal(r.outcome, 'succeeded');
  assert.equal(r.ok, false);
  assert.equal(r.findings[0].kind, 'unauthorized-mutation-succeeded');
  assert.equal(r.findings[0].severity, 'RED');
  assert.match(r.findings[0].message, /capability object/);

  // Void return = completed without abort = success (fail-closed).
  const voidRun = await attemptUnauthorizedMutation({
    object: ownedObj, attackerAddress: ATTACKER, executor: async () => {},
  });
  assert.equal(voidRun.outcome, 'succeeded');
  assert.equal(voidRun.findings[0].severity, 'RED');

  await assert.rejects(
    assertUnauthorizedMutationAborts({
      object: ownedObj, attackerAddress: ATTACKER, executor: async () => ({ ok: true }),
    }),
    (e) => e instanceof OwnershipAssertionError && e.findings[0].severity === 'RED',
  );
});

test('harness refuses mislabelled attempts: owner-as-attacker, unknown owner', async () => {
  await assert.rejects(
    attemptUnauthorizedMutation({ object: ownedObj, attackerAddress: OWNER, executor: async () => {} }),
    /IS the owner/,
  );
  await assert.rejects(
    attemptUnauthorizedMutation({
      object: { objectId: OBJ, owner: { $kind: 'AddressOwner', AddressOwner: OWNER, Shared: { initialSharedVersion: '1' } } },
      attackerAddress: ATTACKER, executor: async () => {},
    }),
    /owner is unknown/,
  );
  await assert.rejects(
    attemptUnauthorizedMutation({ object: ownedObj, attackerAddress: 'nope', executor: async () => {} }),
    /invalid attacker/,
  );
});

test('shared/immutable objects are attemptable; success still RED', async () => {
  const sharedObj = { objectId: SHARED, owner: { Shared: { initial_shared_version: '2' } } };
  const aborted = await attemptUnauthorizedMutation({
    object: sharedObj, attackerAddress: ATTACKER,
    executor: async () => { throw new Error('abort: unauthorized'); },
  });
  assert.equal(aborted.ok, true);
  const imm = await attemptUnauthorizedMutation({
    object: { objectId: OBJ, owner: 'Immutable' }, attackerAddress: ATTACKER,
    executor: async () => ({ status: 'success' }),
  });
  assert.equal(imm.findings[0].severity, 'RED');
});

test('readAfter catches owner movement even when executor claims abort', async () => {
  const r = await attemptUnauthorizedMutation({
    object: ownedObj, attackerAddress: ATTACKER,
    executor: async () => { throw new Error('abort'); },
    readAfter: async () => ({ objectId: OBJ, owner: { AddressOwner: ATTACKER } }),
  });
  assert.equal(r.outcome, 'aborted');
  assert.equal(r.ok, false);
  assert.equal(r.findings[0].kind, 'owner-changed-by-unauthorized-attempt');
  assert.equal(r.findings[0].severity, 'RED');
});

test('batch attempts run sequentially and aggregate; empty batch warns', async () => {
  const order = [];
  const r = await attemptUnauthorizedMutations([
    { object: ownedObj, attackerAddress: ATTACKER, executor: async () => { order.push(1); throw new Error('a'); } },
    { object: ownedObj, attackerAddress: OTHER, executor: async () => { order.push(2); return { ok: true }; } },
  ]);
  assert.deepEqual(order, [1, 2]);
  assert.equal(r.ok, false);
  assert.equal(r.findings.length, 1);
  const empty = await attemptUnauthorizedMutations([]);
  assert.match(empty.warnings[0], /proves nothing/);
});

// --- capability-leak PTB check ----------------------------------------------

const pureAddr = (addr) => ({
  $kind: 'Pure',
  Pure: { bytes: Buffer.from(addr.slice(2), 'hex').toString('base64') },
});
const capInput = {
  $kind: 'Object',
  Object: { $kind: 'ImmOrOwnedObject', ImmOrOwnedObject: { objectId: CAP, version: '1', digest: 'x' } },
  type: CAP_TYPE,
  owner: { AddressOwner: OWNER },
};

test('cap-leak: TransferObjects of cap to non-owner is RED', () => {
  const ptb = {
    sender: OWNER,
    inputs: [capInput, pureAddr(ATTACKER)],
    commands: [{ $kind: 'TransferObjects', TransferObjects: {
      objects: [{ $kind: 'Input', Input: 0 }],
      address: { $kind: 'Input', Input: 1 },
    } }],
  };
  const r = checkCapabilityLeaks(ptb);
  assert.equal(r.ok, false);
  assert.deepEqual(r.capabilities, [CAP]);
  assert.equal(r.findings[0].kind, 'capability-transferred-to-non-owner');
  assert.equal(r.findings[0].severity, 'RED');
  assert.throws(() => assertNoCapabilityLeaks(ptb), OwnershipAssertionError);
});

test('cap-leak: transfer back to owner / allowed recipient is clean', () => {
  const toSelf = {
    sender: OWNER,
    inputs: [capInput, pureAddr(OWNER)],
    commands: [{ $kind: 'TransferObjects', TransferObjects: {
      objects: [{ Input: 0 }], address: { Input: 1 },
    } }],
  };
  assert.equal(checkCapabilityLeaks(toSelf).ok, true);
  const toAllowed = {
    sender: OWNER,
    inputs: [capInput, pureAddr(OTHER)],
    commands: [{ kind: 'TransferObjects', objects: [{ Input: 0 }], address: { Input: 1 } }],
  };
  assert.equal(checkCapabilityLeaks(toAllowed, { allowedRecipients: [OTHER] }).ok, true);
  assert.equal(checkCapabilityLeaks(toAllowed).ok, false);
});

test('cap-leak: unresolvable recipient is YELLOW, never assumed safe', () => {
  const ptb = {
    sender: OWNER,
    inputs: [capInput],
    commands: [
      { $kind: 'MoveCall', MoveCall: { package: '0x1', module: 'm', function: 'pick_recipient', arguments: [] } },
      { $kind: 'TransferObjects', TransferObjects: {
        objects: [{ Input: 0 }], address: { $kind: 'Result', Result: 0 },
      } },
    ],
  };
  const r = checkCapabilityLeaks(ptb);
  assert.equal(r.findings[0].kind, 'capability-recipient-unresolvable');
  assert.equal(r.findings[0].severity, 'YELLOW');
});

test('cap-leak: MakeMoveVec-wrapped cap transfer is tracked', () => {
  const ptb = {
    sender: OWNER,
    inputs: [capInput, pureAddr(ATTACKER)],
    commands: [
      { $kind: 'MakeMoveVec', MakeMoveVec: { type: CAP_TYPE, elements: [{ Input: 0 }] } },
      { $kind: 'TransferObjects', TransferObjects: {
        objects: [{ $kind: 'Result', Result: 0 }], address: { Input: 1 },
      } },
    ],
  };
  const r = checkCapabilityLeaks(ptb);
  assert.equal(r.findings[0].kind, 'capability-transferred-to-non-owner');
});

test('cap-leak: share/freeze/transfer MoveCalls flagged; ordinary use is not', () => {
  const call = (fn, args) => ({
    sender: OWNER,
    inputs: [capInput, pureAddr(ATTACKER)],
    commands: [{ $kind: 'MoveCall', MoveCall: {
      package: '0x2', module: 'transfer', function: fn, arguments: args,
    } }],
  });
  const shared = checkCapabilityLeaks(call('public_share_object', [{ Input: 0 }]));
  assert.equal(shared.findings[0].kind, 'capability-shared');
  assert.equal(shared.findings[0].severity, 'RED');

  const frozen = checkCapabilityLeaks(call('freeze_object', [{ Input: 0 }]));
  assert.equal(frozen.findings[0].kind, 'capability-made-immutable');
  assert.equal(frozen.findings[0].severity, 'YELLOW');

  const moved = checkCapabilityLeaks(call('public_transfer', [{ Input: 0 }, { Input: 1 }]));
  assert.equal(moved.findings[0].kind, 'capability-transferred-to-non-owner');

  // Using the cap in an ordinary call is the point of having it.
  const used = checkCapabilityLeaks({
    sender: OWNER,
    inputs: [capInput],
    commands: [{ $kind: 'MoveCall', MoveCall: {
      package: '0x9', module: 'vault', function: 'admin_withdraw', arguments: [{ Input: 0 }],
    } }],
  });
  assert.equal(used.ok, true);
  assert.equal(used.verdict, 'no-findings');
});

test('cap-leak: shared-object cap input is RED; explicit cap list works', () => {
  const ptb = {
    sender: OWNER,
    inputs: [{
      $kind: 'Object',
      Object: { $kind: 'SharedObject', SharedObject: { objectId: CAP, initialSharedVersion: '1', mutable: true } },
    }],
    commands: [],
  };
  // No type on the input: only the explicit list identifies it.
  assert.equal(checkCapabilityLeaks(ptb).capabilities.length, 0);
  const r = checkCapabilityLeaks(ptb, { capabilities: [{ objectId: CAP, ownerAddress: OWNER }] });
  assert.equal(r.findings[0].kind, 'capability-already-shared');
  assert.equal(r.findings[0].severity, 'RED');
});

test('cap-leak: no capability identified warns / can be required', () => {
  const ptb = { sender: OWNER, inputs: [pureAddr(OTHER)], commands: [] };
  const r = checkCapabilityLeaks(ptb);
  assert.equal(r.ok, true);
  assert.match(r.warnings[0], /examined nothing/);
  const required = checkCapabilityLeaks(ptb, { requireCapability: true });
  assert.equal(required.ok, false);
  assert.equal(required.findings[0].kind, 'no-capability-identified');
});

test('cap-leak: sender-result recipient resolves to sender (self-transfer)', () => {
  const ptb = {
    sender: OWNER,
    inputs: [capInput],
    commands: [
      { $kind: 'MoveCall', MoveCall: { package: '0x2', module: 'tx_context', function: 'sender', arguments: [] } },
      { $kind: 'TransferObjects', TransferObjects: {
        objects: [{ Input: 0 }], address: { Result: 0 },
      } },
    ],
  };
  assert.equal(checkCapabilityLeaks(ptb).ok, true);
});
