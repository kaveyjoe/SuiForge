// impersonate-warp.fork.js — impersonation, deal, and warp.
//
// Run it against a running fork:
//   suiforge engine pull
//   suiforge init --checkpoint <N>
//   suiforge start
//   suiforge test examples/impersonate-warp.fork.js
//
// To exercise the impersonation leg you must seed a funded address first:
// put it in suiforge.toml as `whale = "0x…"` AND list it in
// `seed_addresses` (or seed its coin objects via `seed_objects`), restart
// the fork, and export it here:
//
//   SUIFORGE_EXAMPLE_WHALE=0x… suiforge test examples/impersonate-warp.fork.js
//
// Seeding warning: enumeration and balances are seed-bounded. An unseeded
// address enumerates silently empty on the fork — empty means "not
// seeded", not "holds nothing". Seed what you read.
//
// Without SUIFORGE_EXAMPLE_WHALE this example verifies the fork is live and
// skips the impersonation leg instead of failing on a placeholder address.

import { expectBalance } from 'suiforge';
import { Transaction } from '@mysten/sui/transactions';

const SUI = '0x2::sui::SUI';
const ONE_SUI = 1_000_000_000n;

export default async (fork, t) => {
  const status = await fork.status();
  t.assert(status.forkedAtCheckpoint > 0, 'fork is pinned to a mainnet checkpoint');

  const whaleAddress = process.env.SUIFORGE_EXAMPLE_WHALE;
  if (!whaleAddress) {
    console.log(
      'impersonate-warp: SUIFORGE_EXAMPLE_WHALE not set — ' +
        'seed a whale in suiforge.toml and re-run to exercise impersonation.',
    );
    return;
  }

  // --- Privileged setup (taint-logged as setup) ---------------------------
  // deal() is NOT magic minting: it impersonates the seeded whale and
  // transfers real fork SUI. No whale seeded => clear error, never a
  // silent fake balance.
  fork.phase('setup');
  const attacker = await fork.ephemeral(); // fresh address, funded via deal
  await fork.deal(attacker.address, ONE_SUI, { from: whaleAddress });

  // --- Exploit phase -------------------------------------------------------
  // From here the sequence must need nobody's permission. Impersonating an
  // address in this phase is watermarked in the report's taint split —
  // that is the point: the report shows exactly where the fork differs
  // from mainnet.
  fork.phase('exploit');

  // Impersonate the whale directly: signature verification is skipped,
  // Move input checks / ownership / capability semantics are not.
  const whale = fork.as(whaleAddress);
  const transfer = await whale.transferSui(attacker.address, ONE_SUI);
  t.assert(Boolean(transfer?.digest), 'impersonated transfer executed with a digest');

  // A PTB against a real mainnet package looks like this (fill in a real
  // target + shared object ID from the pinned checkpoint):
  //
  //   const tx = new Transaction();
  //   tx.moveCall({
  //     target: '0xPACKAGE::module::function',
  //     arguments: [tx.object('0xSHARED_OBJECT')],
  //   });
  //   const result = await attacker.execute(tx);
  //   t.assert(Boolean(result?.digest), 'exploit tx executed');
  void Transaction; // imported for the PTB skeleton above

  // Warp moves the Clock (0x6) only. Epoch, validators, JWKs, deny-list,
  // reference gas price, and reward distribution do NOT move — a PoC that
  // needs an epoch boundary cannot be proven by warp alone.
  const beforeWarp = await fork.status();
  await fork.warp(3600); // +1 hour of Clock time
  const afterWarp = await fork.status();
  t.assert(
    afterWarp.timestampMs >= beforeWarp.timestampMs + 3_600_000,
    `warp advanced Clock by >= 1h (${beforeWarp.timestampMs} -> ${afterWarp.timestampMs})`,
  );
  t.assert(
    afterWarp.epoch === beforeWarp.epoch,
    'warp does not advance epoch (known non-guarantee)',
  );

  // Balance reads go through the SDK helper: stock getBalance/getCoins are
  // broken against the fork, and every balance read is seed-bounded.
  // ephemeral() pre-funds a documented EPHEMERAL_DEFAULT_MIST (0.01 SUI),
  // so after dealing ONE_SUI on top the exact balance is known — assert
  // it exactly, never swallow the assertion.
  const EPHEMERAL_DEFAULT_MIST = 10_000_000n;
  const fresh = await fork.ephemeral();
  await fork.deal(fresh.address, ONE_SUI, { from: whaleAddress });
  await expectBalance(
    fork,
    fresh.address,
    SUI,
    ONE_SUI + EPHEMERAL_DEFAULT_MIST,
  );
};
