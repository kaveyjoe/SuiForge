// Wave 7 Track 1: Cetus CLMM protocol-fidelity e2e (gated like other e2e).
//   SUIFORGE_E2E=1 SUIFORGE_ENGINE=/path/to/sui-fork \
//     node --test test/wave7-cetus.test.mjs
// Pin: SUIFORGE_CETUS_PIN or a recent checkpoint fetched from GraphQL.
// Independent verification: pool + Clock version/digest on the fork must
// equal GraphQL object(atCheckpoint: pin) — object-level state proof.
import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { createFork, fetchObjects } from '../dist/sdk/index.js';
import cetusSwap, { CETUS, readPool } from '../examples/cetus-swap.fork.js';

const enabled = process.env.SUIFORGE_E2E === '1';
const WHALE = '0xc69be1643c03894535d653664282da5ef18ecce0c996c634d2cf012f0c66eb6f';

async function graphql(query) {
  const res = await fetch('https://graphql.mainnet.sui.io/graphql', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ query }),
  });
  const body = await res.json();
  assert.ok(body.data, `GraphQL error: ${JSON.stringify(body.errors)}`);
  return body.data;
}

test('cetus: real CLMM swap on forked mainnet state', {
  skip: enabled ? false : 'set SUIFORGE_E2E=1 (and SUIFORGE_ENGINE) to run',
  timeout: 300_000,
}, async () => {
  assert.ok(process.env.SUIFORGE_ENGINE, 'SUIFORGE_E2E=1 requires SUIFORGE_ENGINE');
  let pin = Number(process.env.SUIFORGE_CETUS_PIN || 0);
  if (!pin) {
    const data = await graphql('query { checkpoint { sequenceNumber } }');
    pin = data.checkpoint.sequenceNumber - 30;
  }
  const fork = await createFork({
    checkpoint: pin,
    port: Number(process.env.SUIFORGE_E2E_PORT || 19151),
    dataDir: mkdtempSync(join(tmpdir(), 'suiforge-cetus-')),
    binaryPath: process.env.SUIFORGE_ENGINE,
    whale: WHALE,
    seedAddresses: [WHALE],
    seedObjects: [CETUS.pool, CETUS.config, CETUS.partner,
      '0x0000000000000000000000000000000000000000000000000000000000000006'],
  });
  try {
    const status = await fork.status();
    assert.equal(status.forkedAtCheckpoint, pin);
    // Independent object-level verification at the pin.
    const data = await graphql(
      `query { pool: object(address: "${CETUS.pool}", atCheckpoint: ${pin}) { version digest } ` +
      `clock: object(address: "0x6", atCheckpoint: ${pin}) { version digest } }`,
    );
    const pool = await readPool(fork);
    assert.equal(String(pool.version), String(data.pool.version), 'pool version matches GraphQL at pin');
    assert.equal(pool.digest, data.pool.digest, 'pool digest matches GraphQL at pin');
    const { objects } = await fetchObjects(fork, [
      '0x0000000000000000000000000000000000000000000000000000000000000006',
    ]);
    const clock = [...objects.values()][0];
    assert.equal(String(clock.version), String(data.clock.version), 'Clock version matches GraphQL at pin');
    assert.equal(clock.digest, data.clock.digest, 'Clock digest matches GraphQL at pin');
    console.log(`[cetus] pin=${pin} pool v${pool.version} digest=${pool.digest} verified vs GraphQL`);

    const t = { assert: (cond, msg) => assert.ok(cond, msg) };
    await cetusSwap(fork, t);

    const { computeStamp } = await import('../dist/stamp/index.js');
    const stamp = computeStamp(fork.taint, {
      pinnedAt: status.timestampMs, now: status.timestampMs + 60_000,
      forkedAtCheckpoint: pin, journal: fork.journal,
    });
    console.log(`[cetus] stamp=${stamp.color} counts=${JSON.stringify(stamp.counts)}`);
    assert.equal(stamp.color, 'YELLOW'); // setup deal only
    assert.ok(stamp.counts.exploitSteps >= 2, 'exploit swaps counted');
    assert.ok(!stamp.reasons.some((r) => /nothing is proven/.test(r)));
  } finally {
    await fork.close();
  }
});
