// PTB call helpers tests (engineer #17). Fully offline: argument
// encoding is asserted from tx.getData() BCS bytes, and fully-resolved
// transactions are built to bytes with no client/network.
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { Transaction } from '@mysten/sui/transactions';

import {
  CLOCK_ID,
  CLOCK_OBJECT_ID_PADDED,
  InvalidMoveTargetError,
  InvalidPtbArgumentError,
  RANDOM_ID,
  SYSTEM_ID,
  SYSTEM_STATE_ID,
  addMoveCall,
  address,
  bool,
  clock,
  encodeArg,
  formatMoveTarget,
  id,
  isValidAddress,
  moveCallTx,
  normalizeAddress,
  objectId,
  option,
  parseMoveTarget,
  ptbArgs,
  random,
  string,
  system,
  systemState,
  u64,
  u8,
  validateMoveTarget,
  validateTypeArgument,
  vector,
} from '../dist/move/ptb-helpers.js';

const PKG = `0x${'aa'.repeat(32)}`;
const SENDER = `0x${'11'.repeat(32)}`;
const COUNTER = `0x${'cc'.repeat(32)}`;
const DIGEST = '11111111111111111111111111111111'; // base58 32 zero bytes

const pad = (short) => `0x${short.slice(2).padStart(64, '0')}`;
const pureBytes = (tx, i) =>
  Buffer.from(tx.getData().inputs[i].Pure.bytes, 'base64');
const commands = (tx) => tx.getData().commands;

function offlineTx() {
  const tx = new Transaction();
  tx.setSender(SENDER);
  tx.setGasPrice(100);
  tx.setGasBudget(50_000_000);
  tx.setGasPayment([
    { objectId: `0x${'22'.repeat(32)}`, version: '1', digest: DIGEST },
  ]);
  return tx;
}

test('well-known shared object constants are 0x6 / 0x5 / 0x8', () => {
  assert.equal(CLOCK_ID, '0x6');
  assert.equal(SYSTEM_STATE_ID, '0x5');
  assert.equal(SYSTEM_ID, '0x5');
  assert.equal(RANDOM_ID, '0x8');
  assert.equal(CLOCK_OBJECT_ID_PADDED, pad('0x6'));
  assert.equal(clock().objectId, pad('0x6'));
  assert.equal(systemState().objectId, pad('0x5'));
  assert.equal(system().objectId, pad('0x5'));
  assert.equal(random().objectId, pad('0x8'));
  // Mutability defaults match the usual Move signatures.
  assert.equal(clock().ref.mutable, false);
  assert.equal(random().ref.mutable, false);
  assert.equal(systemState().ref.mutable, true);
  assert.equal(clock(true).ref.mutable, true);
});

test('moveCallTx builds one MoveCall with encoded args + type arguments', () => {
  const tx = moveCallTx({
    packageId: PKG,
    module: 'counter',
    function: 'increment_by',
    typeArguments: ['0x2::sui::SUI'],
    args: [
      objectId(COUNTER),
      u64(41n),
      address(SENDER),
      bool(true),
      string('hi'),
      clock(),
    ],
  });
  assert.ok(tx instanceof Transaction);
  const [cmd] = commands(tx);
  assert.equal(cmd.$kind, 'MoveCall');
  assert.equal(cmd.MoveCall.package, PKG);
  assert.equal(cmd.MoveCall.module, 'counter');
  assert.equal(cmd.MoveCall.function, 'increment_by');
  // Type argument package canonicalized to padded form.
  assert.deepEqual(cmd.MoveCall.typeArguments, [`${pad('0x2')}::sui::SUI`]);
  assert.equal(cmd.MoveCall.arguments.length, 6);

  const inputs = tx.getData().inputs;
  // Object inputs stay unresolved (fork resolves version at build).
  assert.equal(inputs[0].$kind, 'UnresolvedObject');
  assert.equal(inputs[0].UnresolvedObject.objectId, COUNTER);
  // Wave 7: clock() encodes a resolved shared ref (ISV 1, immutable) so
  // explicit mutability is never silently dropped.
  assert.equal(inputs[5].Object.SharedObject.objectId, pad('0x6'));
  assert.equal(inputs[5].Object.SharedObject.mutable, false);
  // Pure BCS: u64 LE, address raw bytes, bool byte, string len+utf8.
  assert.equal(pureBytes(tx, 1).readBigUInt64LE(), 41n);
  assert.equal(`0x${pureBytes(tx, 2).toString('hex')}`, SENDER);
  assert.deepEqual([...pureBytes(tx, 3)], [1]);
  assert.deepEqual([...pureBytes(tx, 4)], [2, 0x68, 0x69]);
});

test('target validation: pkg::module::fn, short package padded', () => {
  assert.deepEqual(parseMoveTarget('0x2::coin::value'), {
    packageId: pad('0x2'),
    module: 'coin',
    function: 'value',
    target: `${pad('0x2')}::coin::value`,
  });
  assert.equal(validateMoveTarget(`${PKG}::counter::inc`), `${PKG}::counter::inc`);
  assert.equal(
    formatMoveTarget({ packageId: '0x2', module: 'sui', function: 'id' }).target,
    `${pad('0x2')}::sui::id`,
  );
  const bad = [
    'counter::inc', // missing package
    `${PKG}::counter`, // missing function
    `${PKG}::counter::inc::extra`, // too many parts
    `${PKG}::counter::inc<u64>`, // type args don't belong in target
    'nothex::counter::inc',
    '0x::counter::inc',
    '0x0::counter::inc', // zero package
    `${PKG}::9counter::inc`, // identifier can't start with digit
    `${PKG}::counter::increment-by`, // hyphen
    `${PKG}::::inc`, // empty module
    '',
    42,
    null,
  ];
  for (const target of bad) {
    assert.throws(() => parseMoveTarget(target), InvalidMoveTargetError, String(target));
  }
  // Same validation through moveCallTx / formatMoveTarget.
  assert.throws(
    () => moveCallTx({ packageId: 'nope', module: 'm', function: 'f' }),
    InvalidMoveTargetError,
  );
  assert.throws(
    () => moveCallTx({ packageId: PKG, module: 'm', function: '' }),
    InvalidMoveTargetError,
  );
  assert.throws(() => moveCallTx(null), InvalidMoveTargetError);
});

test('type arguments validated and canonicalized, incl. nesting', () => {
  assert.equal(validateTypeArgument('u64'), 'u64');
  assert.equal(validateTypeArgument('vector<u8>'), 'vector<u8>');
  assert.equal(
    validateTypeArgument('0x2::coin::Coin<0x2::sui::SUI>'),
    `${pad('0x2')}::coin::Coin<${pad('0x2')}::sui::SUI>`,
  );
  for (const bad of ['', 'Coin', '0x2::coin', 'vector<>', 'vector<u64', 'u64>', '0xZZ::m::T', 'a b::m::T']) {
    assert.throws(() => validateTypeArgument(bad), InvalidMoveTargetError, bad);
  }
  assert.throws(
    () =>
      moveCallTx({
        packageId: PKG, module: 'm', function: 'f',
        typeArguments: ['not-a-type'],
      }),
    InvalidMoveTargetError,
  );
});

test('integer helpers enforce Move ranges and input shapes', () => {
  assert.equal(u64(0).value, 0n);
  assert.equal(u64('18446744073709551615').value, (1n << 64n) - 1n);
  assert.equal(u64('0x2a').value, 42n);
  assert.equal(u8(255).value, 255n);
  for (const make of [
    () => u64(-1n),
    () => u64(1n << 64n),
    () => u8(256),
    () => u64(1.5),
    () => u64(Number.MAX_SAFE_INTEGER + 1),
    () => u64('12.3'),
    () => u64(''),
    () => u64(null),
  ]) {
    assert.throws(make, InvalidPtbArgumentError);
  }
});

test('address / bool / string / id / objectId validation', () => {
  assert.equal(normalizeAddress('0x2'), pad('0x2'));
  assert.equal(normalizeAddress(`0x${'AB'.repeat(32)}`), `0x${'ab'.repeat(32)}`);
  assert.ok(isValidAddress('0x6'));
  assert.ok(!isValidAddress('6'));
  assert.ok(!isValidAddress(`0x${'a'.repeat(65)}`));
  assert.equal(address('0x0').value, pad('0x0')); // zero is a legal address value
  assert.throws(() => address('xyz'), InvalidPtbArgumentError);
  assert.throws(() => bool('true'), InvalidPtbArgumentError);
  assert.throws(() => string(42), InvalidPtbArgumentError);
  assert.throws(() => id('0x0'), InvalidPtbArgumentError);
  assert.throws(() => objectId('0x0'), InvalidPtbArgumentError);
  // Ref options: version+digest together, never mixed with shared.
  assert.throws(() => objectId(COUNTER, { version: '1' }), InvalidPtbArgumentError);
  assert.throws(
    () => objectId(COUNTER, { version: '1', digest: DIGEST, initialSharedVersion: '1' }),
    InvalidPtbArgumentError,
  );
  assert.throws(() => clock({ version: '1', digest: DIGEST }), InvalidPtbArgumentError);
});

test('bare primitives in args are rejected; raw tx args pass through', () => {
  assert.throws(
    () => moveCallTx({ packageId: PKG, module: 'm', function: 'f', args: [41] }),
    /ambiguous/,
  );
  assert.throws(
    () => moveCallTx({ packageId: PKG, module: 'm', function: 'f', args: ['0x6'] }),
    InvalidPtbArgumentError,
  );
  // Callback form: splitCoins + descriptors + helpers namespace.
  const tx = moveCallTx({
    packageId: PKG,
    module: 'vault',
    function: 'deposit',
    args: (t, h) => {
      const [coin] = t.splitCoins(t.gas, [1_000_000]);
      return [coin, h.u64(7), t.pure.bool(false), h.clock()];
    },
  });
  assert.deepEqual(commands(tx).map((c) => c.$kind), ['SplitCoins', 'MoveCall']);
  assert.equal(commands(tx)[1].MoveCall.arguments.length, 4);
  assert.equal(ptbArgs.u64, u64);
});

test('vector / option / pure id encode as pure inputs', () => {
  const tx = moveCallTx({
    packageId: PKG,
    module: 'm',
    function: 'f',
    args: [vector('u64', [1, 2]), option('u64', null), id(COUNTER)],
  });
  // vector<u64>[1,2]: len 2 + two LE u64s. Option none: 0x00. ID: raw bytes.
  assert.deepEqual(
    [...pureBytes(tx, 0)],
    [2, 1, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0],
  );
  assert.deepEqual([...pureBytes(tx, 1)], [0]);
  assert.equal(`0x${pureBytes(tx, 2).toString('hex')}`, COUNTER);
});

test('appending to an existing tx composes a multi-call PTB', () => {
  const tx = new Transaction();
  const first = addMoveCall(tx, {
    packageId: PKG, module: 'counter', function: 'create', args: [clock()],
  });
  assert.equal(first.$kind, 'Result');
  const returned = moveCallTx({
    packageId: PKG, module: 'counter', function: 'increment',
    args: [objectId(COUNTER)], tx, sender: SENDER,
  });
  assert.equal(returned, tx);
  assert.equal(commands(tx).length, 2);
  assert.equal(tx.getData().sender, SENDER);
  assert.throws(
    () => moveCallTx({ packageId: PKG, module: 'm', function: 'f', sender: 'bad' }),
    InvalidPtbArgumentError,
  );
});

test('encodeArg encodes a single descriptor against a tx', () => {
  const tx = new Transaction();
  const arg = encodeArg(tx, u64(9));
  assert.equal(arg.$kind, 'Input');
  assert.equal(pureBytes(tx, 0).readBigUInt64LE(), 9n);
});

test('offline build: pure-only call builds to deterministic bytes', async () => {
  const build = () =>
    moveCallTx({
      packageId: PKG, module: 'counter', function: 'increment_by',
      args: [u64(41), bool(true), string('fork')],
      tx: offlineTx(),
    }).build();
  const [a, b] = [await build(), await build()];
  assert.ok(a instanceof Uint8Array && a.length > 0);
  assert.deepEqual(Buffer.from(a), Buffer.from(b));
});

test('offline build: resolved object + shared clock/system/random refs', async () => {
  const tx = moveCallTx({
    packageId: PKG,
    module: 'vault',
    function: 'poke',
    args: [
      objectId(COUNTER, { version: '7', digest: DIGEST }),
      clock({ initialSharedVersion: '1' }),
      systemState({ initialSharedVersion: '1' }),
      random({ initialSharedVersion: '1' }),
    ],
    tx: offlineTx(),
  });
  const inputs = tx.getData().inputs;
  assert.equal(inputs[0].Object.ImmOrOwnedObject.objectId, COUNTER);
  assert.equal(inputs[1].Object.SharedObject.objectId, pad('0x6'));
  assert.equal(inputs[1].Object.SharedObject.mutable, false);
  assert.equal(inputs[2].Object.SharedObject.objectId, pad('0x5'));
  assert.equal(inputs[2].Object.SharedObject.mutable, true);
  assert.equal(inputs[3].Object.SharedObject.objectId, pad('0x8'));
  const bytes = await tx.build(); // no client: fully resolved
  assert.ok(bytes.length > 0);
  assert.equal(tx.isFullyResolved(), true);
});

test('unresolved object args do not pretend to build offline', async () => {
  const tx = moveCallTx({
    packageId: PKG, module: 'counter', function: 'increment',
    args: [objectId(COUNTER), clock()],
    tx: offlineTx(),
  });
  // Needs fork state to resolve versions — build without a client fails
  // loudly instead of fabricating refs. Actor.execute supplies the client.
  await assert.rejects(() => tx.build(), /not sufficient to build offline|No sui client/);
});
