// Wave 9 (cluster 8): CI must install the pinned sui CLI so the three
// real-compiler tests in test/move.test.mjs (examples/move-counter
// build, templates compile, Move publish e2e) run in CI instead of
// skipping for a missing compiler. This test pins the CI wiring to
// SUI_COMPILER_PIN: bumping the compiler pin without updating the CI
// asset/digests (or vice versa) fails here, offline, in the unit suite.
//
// Verified against the real release (Wave 9): MystenLabs/sui tag
// mainnet-v1.85.3, asset sui-mainnet-v1.85.3-ubuntu-x86_64.tgz
// (1,147,063,281 bytes), tarball sha256 below matches the digest
// GitHub publishes for the asset, extracted ./sui reports
// `sui 1.85.3-f396059cfb6f` (same commit as the pinned sui-fork
// engine) and hashes to the binary sha256 below. With that binary,
// test/move.test.mjs passes 23/23 with SUIFORGE_E2E=1 (0 skipped).
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

import { SUI_COMPILER_PIN } from '../dist/move/index.js';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const read = (rel) => readFileSync(join(ROOT, rel), 'utf8');

const ASSET_SHA256 =
  'fd1d717f642cf8f5f1b19a5493d17546cc0d2efc911aff8584b1f5ce1353858d';
const BINARY_SHA256 =
  '63f1148158507332cc6e955bd2ef81afed97e7719ad2d79031a8f69fcf843795';

test('wave9: CI sui CLI pin matches SUI_COMPILER_PIN, asset and digests', () => {
  const ci = read('.github/workflows/ci.yml');
  assert.ok(
    ci.includes(`SUI_CLI_VERSION: "${SUI_COMPILER_PIN}"`),
    'CI SUI_CLI_VERSION must equal SUI_COMPILER_PIN',
  );
  assert.ok(
    ci.includes(
      `SUI_CLI_ASSET: sui-mainnet-v${SUI_COMPILER_PIN}-ubuntu-x86_64.tgz`,
    ),
    'CI asset must be the ubuntu-x86_64 asset of the pinned release',
  );
  assert.ok(ci.includes(`SUI_CLI_SHA256: ${ASSET_SHA256}`), 'asset sha256');
  assert.ok(
    ci.includes(`SUI_CLI_BINARY_SHA256: ${BINARY_SHA256}`),
    'extracted ./sui sha256',
  );
});

test('wave9: install-sui-cli action verifies digests, exports SUIFORGE_SUI, compiler only', () => {
  const action = read('.github/actions/install-sui-cli/action.yml');
  assert.ok(
    action.includes(
      'https://github.com/MystenLabs/sui/releases/download/mainnet-v$SUI_CLI_VERSION/$SUI_CLI_ASSET',
    ),
    'downloads from the pinned MystenLabs release tag',
  );
  assert.match(action, /sha256sum -c -/, 'tarball/binary digest check');
  assert.ok(
    action.includes('--no-same-owner') && action.includes('./sui'),
    'extracts only ./sui, tolerating the tarball uid/gid',
  );
  assert.ok(
    action.includes('echo "SUIFORGE_SUI=$sui" >> "$GITHUB_ENV"'),
    'exports SUIFORGE_SUI so compiler tests cannot silently skip',
  );
  assert.ok(
    !/sui client (publish|upgrade)/.test(
      action.replace(/never `sui client publish`\/`upgrade`/g, ''),
    ),
    'action must never invoke sui client publish/upgrade',
  );
});

test('wave9: move-compiler job runs both compiler tests; e2e job installs the CLI', () => {
  const ci = read('.github/workflows/ci.yml');
  const installs = ci.match(/uses: \.\/\.github\/actions\/install-sui-cli/g);
  assert.equal(
    installs?.length,
    2,
    'install-sui-cli used by move-compiler and e2e jobs',
  );
  assert.match(ci, /^ {2}move-compiler:/m, 'move-compiler job exists');
  assert.ok(
    ci.includes(
      "--test-name-pattern='real compiler builds|templates compile'",
    ),
    'move-compiler job runs the two real-compiler tests',
  );
  assert.ok(
    !ci.includes('Move compiler tests still skip'),
    'e2e job no longer documents compiler tests as skipped',
  );
  // Existing jobs stay intact.
  for (const job of ['build-test', 'pack-smoke', 'e2e']) {
    assert.match(ci, new RegExp(`^ {2}${job}:`, 'm'), `${job} job intact`);
  }
});

test('wave9: docs name the pinned compiler asset and digest', () => {
  const docs = read('docs/configuration.md');
  assert.ok(
    docs.includes(`sui-mainnet-v${SUI_COMPILER_PIN}-ubuntu-x86_64.tgz`),
    'configuration docs name the pinned asset',
  );
  assert.ok(docs.includes(ASSET_SHA256), 'configuration docs give its sha256');
});
