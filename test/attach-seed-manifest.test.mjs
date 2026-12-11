// Attach seed-manifest integrity (post-0.1.1 verified issue):
// attaching must never silently use/report the wrong seed manifest.
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';

import { createFork } from '../dist/sdk/index.js';
import { Engine } from '../dist/engine/index.js';
import {
  actualSeedManifest,
  seedManifestsEqual,
} from '../dist/cli/seed-manifest.js';
import { generateReport, readRunRecord } from '../dist/report/index.js';

test('createFork attach refuses requested seeds instead of ignoring them', async () => {
  await assert.rejects(
    createFork({ rpcUrl: 'http://127.0.0.1:19141', seedAddresses: ['0xabc'] }),
    /cannot be applied when attaching/,
  );
  await assert.rejects(
    createFork({ rpcUrl: 'http://127.0.0.1:19141', seedObjects: ['0x6'] }),
    /cannot be applied when attaching/,
  );
  // Empty lists are fine: attach with the running fork's manifest.
  const fork = await createFork({
    rpcUrl: 'http://127.0.0.1:19141', seedAddresses: [], seedObjects: [],
  });
  assert.ok(fork);
});

test('actualSeedManifest: identity-gated, unknown stays unknown', () => {
  const state = {
    rpcUrl: 'http://127.0.0.1:19141', dataDir: '/p/.suiforge/data',
    seedAddresses: ['0xABC'], seedObjects: ['0x6'],
  };
  assert.deepEqual(
    actualSeedManifest(state, { rpcUrl: 'http://127.0.0.1:19141' }),
    { seedAddresses: ['0xABC'], seedObjects: ['0x6'] },
  );
  // Another fork's state.json proves nothing about this fork.
  assert.equal(actualSeedManifest(state, { rpcUrl: 'http://127.0.0.1:9999' }), null);
  assert.equal(actualSeedManifest(null, { rpcUrl: 'http://127.0.0.1:19141' }), null);
  assert.equal(
    actualSeedManifest({ rpcUrl: state.rpcUrl }, { rpcUrl: state.rpcUrl }),
    null,
  );
  assert.ok(seedManifestsEqual(
    { seedAddresses: ['0xABC'], seedObjects: [] },
    { seedAddresses: ['0xabc'], seedObjects: [] },
  ));
  assert.ok(!seedManifestsEqual(
    { seedAddresses: ['0xabc'], seedObjects: [] },
    { seedAddresses: [], seedObjects: [] },
  ));
});

test('Engine.writeState never overwrites the actual manifest on adopt/rewrite', () => {
  const root = mkdtempSync(join(tmpdir(), 'suiforge-seed-'));
  const dataDir = join(root, '.suiforge', 'data');
  mkdirSync(dataDir, { recursive: true });
  const statePath = join(root, '.suiforge', 'state.json');
  writeFileSync(statePath, JSON.stringify({
    pid: 4242, rpcUrl: 'http://127.0.0.1:19141', dataDir,
    forkedAtCheckpoint: 100, pinTimestampMs: 1000,
    seedAddresses: ['0xabcd'], seedObjects: ['0x6'],
    startedAt: '2026-12-11T00:00:00.000Z',
  }));
  // New Engine instance with a CHANGED config adopting the same fork.
  const engine = new Engine({
    port: 19141, dataDir,
    seedAddresses: ['0x1234'], seedObjects: ['0x5'],
  });
  engine['writeState'](
    { epoch: 1, checkpoint: 101, forkedAtCheckpoint: 100, timestampMs: 2000, rpcUrl: 'http://127.0.0.1:19141' },
    4242,
  );
  const after = JSON.parse(readFileSync(statePath, 'utf8'));
  assert.deepEqual(after.seedAddresses, ['0xabcd']);
  assert.deepEqual(after.seedObjects, ['0x6']);
});

test('run record: unknown manifest renders unknown, never none', () => {
  const md = generateReport({
    id: 'run-x', startedAt: '2026-12-11T00:00:00.000Z', network: 'mainnet',
    checkpoint: 100, seedAddresses: null, seedObjects: null,
    seedManifestVerified: false, journal: [], taint: [], tests: [],
    command: 'suiforge test',
  });
  assert.match(md, /Seed addresses \(actual\) \| _unknown/);
  assert.match(md, /Seed manifest verified \| NO/);
});
