// Wave 8 Track 10 (coordinator-absorbed): docs/package contract consistency.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
const sdkRef = readFileSync(new URL('../docs/sdk-reference.md', import.meta.url), 'utf8');

test('sdk-reference exports table matches package.json exports', () => {
  for (const key of Object.keys(pkg.exports)) {
    if (key === './package.json') continue;
    const name = key === '.' ? 'suiforge' : `suiforge${key.slice(1)}`;
    assert.ok(sdkRef.includes(`\`${name}\``), `docs missing export ${name}`);
  }
  assert.doesNotMatch(sdkRef, /report generator[\s\S]{0,80}not\*\* a package export/);
});

test('sdk-reference documents attach seed refusal + verifyObject pin check', () => {
  assert.match(sdkRef, /cannot be applied on attach/);
  assert.doesNotMatch(sdkRef, /seed\*` are ignored/);
  assert.match(sdkRef, /verifyObjectAtCheckpoint/);
  assert.match(sdkRef, /allowArbitraryCheckpoint/);
  assert.match(sdkRef, /selectCoinObjects/);
  assert.match(sdkRef, /never returns a partial/);
});
