// counter.fork.js — SuiForge worked example: Move testing on a mainnet fork.
//
// Publishes examples/move-counter (a brand-new package that exists only on
// the fork), then drives it against REAL mainnet state: the Clock object
// 0x6 (warp moves it) and SUI split from the impersonated actor's actual
// mainnet coin objects (deposited into the counter's vault).
//
// Run it (from the suiforge product root):
//   suiforge engine pull
//   suiforge init --checkpoint 354795672
//   # seed the actor in suiforge.toml:  seed_addresses = ["0xc69b…eb6f"]
//   suiforge start
//   suiforge test examples/move-counter
//
// Requirements: a `sui` CLI on PATH (or SUIFORGE_SUI=/path/to/sui) — used as
// compiler only, never `sui client publish` — and a seeded, funded actor.
// Override the actor with SUIFORGE_ACTOR=0x… (must be seeded at fork start
// and hold SUI coin objects; enumeration is seed-bounded on the fork).
//
// Exact state, exact execution — not exact network, time, randomness, or
// economics. The published package ID is a fork-local artifact.

import { dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  SUI_COIN_TYPE,
  expectAbort,
  expectEvent,
  fetchBalance,
  selectGasCoins,
} from '../../dist/sdk/index.js';
import {
  clockArg,
  moveCall,
  publishPackage,
} from '../../dist/move/index.js';

const PACKAGE_DIR = dirname(fileURLToPath(import.meta.url));
// Gate0 seeded actor (checkpoint 354795672). Override with SUIFORGE_ACTOR.
const ACTOR =
  process.env.SUIFORGE_ACTOR ??
  '0xc69be1643c03894535d653664282da5ef18ecce0c996c634d2cf012f0c66eb6f';
const DEPOSIT_MIST = 1_000_000n; // 0.001 SUI of real forked-mainnet SUI

/** Created object IDs from effects.changedObjects (gRPC shape). */
function createdIds(result) {
  const changed = result?.effects?.changedObjects ?? result?.effects?.created ?? [];
  return changed
    .filter((c) => c.idOperation === 2 || c.inputState === 1) // CREATED / DOES_NOT_EXIST
    .map((c) => c.objectId ?? c.id)
    .filter((id) => typeof id === 'string');
}

async function getObject(fork, id) {
  // Instrumented read (fork.client is private/write-only since SFR-01);
  // FetchedObject.raw is the client-shaped object (content bytes etc.).
  const fetched = await fork.getObject(id);
  return {
    ...fetched.raw,
    id: fetched.raw?.id ?? fetched.objectId,
    type: fetched.type ?? fetched.raw?.type,
    version: fetched.version,
  };
}

/** Find a created object whose type includes `typeIncludes`. */
async function findCreated(fork, result, typeIncludes) {
  for (const id of createdIds(result)) {
    const obj = await getObject(fork, id);
    const type = obj.type ?? obj.objectType ?? '';
    if (type.includes(typeIncludes)) return { id, type, obj };
  }
  throw new Error(
    `no created object with type including ${JSON.stringify(typeIncludes)} ` +
      `in effects (created: ${createdIds(result).join(', ') || 'none'})`,
  );
}

/**
 * Decode Counter fields from BCS content:
 * UID(32) || value u64 || vault Balance<SUI> u64 || deposits u64 ||
 * last_timestamp_ms u64. (Layout of sources/counter.move — keep in sync.)
 */
async function decodeCounter(obj) {
  const raw = await obj.content; // PromiseLike<Uint8Array> in @mysten/sui core
  const content = raw?.value ?? raw;
  const bytes =
    content instanceof Uint8Array ? content : new Uint8Array(content ?? []);
  // core.getObjects content is the full serialized object, not bare struct
  // BCS: type/owner metadata precedes the fields. Locate the Counter's
  // UID (its object ID bytes); the u64 fields follow it in declaration
  // order. (Verified against the fork: bare-offset decoding reads type
  // metadata as garbage.)
  const idBytes = Buffer.from(String(obj.id).replace(/^0x/, ''), 'hex');
  const uidAt = Buffer.from(bytes).indexOf(idBytes);
  if (uidAt < 0 || bytes.length < uidAt + 64) {
    throw new Error(
      `Counter BCS content (${bytes.length} bytes) does not contain UID ` +
        `${obj.id} followed by 4 u64 fields: ` +
        Buffer.from(bytes).toString('hex'),
    );
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const f = uidAt + 32;
  return {
    value: view.getBigUint64(f, true),
    vaultBalance: view.getBigUint64(f + 8, true),
    deposits: view.getBigUint64(f + 16, true),
    lastTimestampMs: view.getBigUint64(f + 24, true),
  };
}

export default async (fork, t) => {
  fork.phase('setup'); // impersonated actor: every step is taint-logged setup
  const actor = fork.as(ACTOR);

  // Preflight: the actor must be seeded and hold SUI coin objects, or gas
  // selection fails later with a less obvious error.
  const coins = await selectGasCoins(fork, ACTOR);
  const coinTotal = coins.reduce((sum, c) => sum + c.balance, 0n);
  t.assert(
    coins.length > 0 && coinTotal > DEPOSIT_MIST,
    `actor ${ACTOR} must be seeded with SUI coin objects ` +
      `(found ${coins.length} coin(s), ${coinTotal} MIST). Seed it at fork ` +
      'start (seed_addresses in suiforge.toml) or set SUIFORGE_ACTOR to a ' +
      'seeded, funded address.',
  );
  // Publish computation alone measured 1,030,100,000 MIST at gas price
  // 100 for this package on the fork — most of it charged against the
  // actor's address balance (the Gate0 actor holds only ~0.033 SUI in
  // coin objects but 109 SUI total). Require ~1.2 SUI total balance.
  const totalBalance = await fetchBalance(fork, ACTOR, SUI_COIN_TYPE);
  t.assert(
    totalBalance >= 1_200_000_000n,
    `actor ${ACTOR} total SUI balance ${totalBalance} MIST is below the ` +
      '~1.2 SUI publish needs (coin objects + address balance). ' +
      'Set SUIFORGE_ACTOR to a seeded address holding more SUI.',
  );

  // 1. Publish the new package onto forked mainnet state. Compiler only
  //    (`sui move build`); the Publish PTB is submitted by SuiForge and
  //    recorded in .suiforge/Pub.fork.toml — Published.toml is untouched.
  const { packageId, upgradeCapId, digest } = await publishPackage(
    fork,
    actor,
    PACKAGE_DIR,
  );
  t.assert(/^0x[0-9a-f]{64}$/.test(packageId), `packageId looks like an ID: ${packageId}`);
  t.assert(
    upgradeCapId && /^0x[0-9a-f]{64}$/.test(upgradeCapId),
    `UpgradeCap transferred to actor: ${upgradeCapId}`,
  );
  console.log(`[move-counter] published packageId=${packageId} digest=${digest}`);

  const call = (fn, args) =>
    moveCall(actor, { packageId, module: 'counter', function: fn, args });

  // 2. Create the shared Counter.
  const createResult = await call('create', () => []);
  expectEvent(createResult, '::counter::CounterCreated');
  const counter = await findCreated(fork, createResult, '::counter::Counter');
  const counterId = counter.id;
  // PTBs are built offline (no client resolution), so shared-object
  // arguments must be fully-resolved refs, not bare tx.object(id).
  // Cache a per-transaction arg builder from the created object's owner
  // (resolveObjectArg(fork, tx, id) does the same lookup generically).
  // Clock 0x6 uses clockArg(tx).
  const initialSharedVersion =
    counter.obj.owner?.Shared?.initialSharedVersion ??
    counter.obj.owner?.shared?.initialSharedVersion;
  t.assert(
    initialSharedVersion !== undefined,
    `Counter is shared with initialSharedVersion (owner=${JSON.stringify(counter.obj.owner)})`,
  );
  const counterArg = (tx) =>
    tx.sharedObjectRef({
      objectId: counterId,
      initialSharedVersion: String(initialSharedVersion),
      mutable: true,
    });
  let state = await decodeCounter(await getObject(fork, counterId));
  t.assertEqual(state.value, 0n, 'fresh counter value is 0');
  t.assertEqual(state.vaultBalance, 0n, 'fresh counter vault is empty');

  // 3. Increment: +1, then +41, with events.
  const inc1 = await call('increment', (tx) => [counterArg(tx)]);
  expectEvent(inc1, '::counter::Incremented');
  const inc41 = await call('increment_by', (tx) => [
    counterArg(tx),
    tx.pure.u64(41),
  ]);
  expectEvent(inc41, '::counter::Incremented');
  state = await decodeCounter(await getObject(fork, counterId));
  t.assertEqual(state.value, 42n, 'counter value after +1 +41');

  // 4. Zero increment aborts with EZeroAmount (code 0).
  await expectAbort(
    call('increment_by', (tx) => [counterArg(tx), tx.pure.u64(0)]),
    0,
  );
  state = await decodeCounter(await getObject(fork, counterId));
  t.assertEqual(state.value, 42n, 'aborted increment did not change value');

  // 5. Read the real mainnet Clock (0x6), warp 1h, read again. Warp moves
  //    the Clock only — epoch/validators/rewards do not move.
  const ts1Result = await call('record_timestamp', (tx) => [
    counterArg(tx),
    clockArg(tx),
  ]);
  expectEvent(ts1Result, '::counter::TimestampRecorded');
  const ts1 = (await decodeCounter(await getObject(fork, counterId))).lastTimestampMs;
  t.assert(ts1 > 0n, `Clock 0x6 timestamp recorded (${ts1} ms)`);

  await fork.warp(3600);

  const ts2Result = await call('record_timestamp', (tx) => [
    counterArg(tx),
    clockArg(tx),
  ]);
  expectEvent(ts2Result, '::counter::TimestampRecorded');
  const ts2 = (await decodeCounter(await getObject(fork, counterId))).lastTimestampMs;
  const deltaMs = ts2 - ts1;
  t.assert(
    deltaMs >= 3_599_000n && deltaMs <= 3_605_000n,
    `warp(3600) advanced Clock by ~3600s (delta ${deltaMs} ms)`,
  );

  // 6. Deposit real SUI: split 0.001 SUI from the actor's actual mainnet
  //    coin objects (the gas coin) into the new package's vault.
  const depositResult = await call('deposit', (tx) => {
    const [coin] = tx.splitCoins(tx.gas, [DEPOSIT_MIST]);
    return [counterArg(tx), coin];
  });
  expectEvent(depositResult, '::counter::Deposited');
  state = await decodeCounter(await getObject(fork, counterId));
  t.assertEqual(state.vaultBalance, DEPOSIT_MIST, 'vault holds deposited SUI');
  t.assertEqual(state.deposits, 1n, 'one deposit recorded');
  t.assertEqual(state.value, 42n, 'value untouched by deposit');

  // 7. Zero-value coin deposit aborts EZeroAmount too.
  await expectAbort(
    call('deposit', (tx) => {
      const [coin] = tx.splitCoins(tx.gas, [0]);
      return [counterArg(tx), coin];
    }),
    0,
  );

  console.log(
    `[move-counter] OK package=${packageId} counter=${counterId} ` +
      `value=${state.value} vault=${state.vaultBalance} MIST ` +
      `clockDeltaMs=${deltaMs}`,
  );
};
