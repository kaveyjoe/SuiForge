import { test } from 'node:test';
import assert from 'node:assert/strict';

import { validateConfig, CONFIG_SCHEMA, NETWORKS } from '../dist/cli/config-schema.js';
import { parseConfig, DEFAULT_CONFIG } from '../dist/cli/config.js';

const addr = (hex) => '0x' + hex.padStart(64, '0');
const WHALE = addr('abc');
const VICTIM = addr('def');
const POOL = addr('123');

/** A fully-specified, warning-free config; override per test. */
const good = (over = {}) => ({
  network: 'mainnet',
  checkpoint: 354795672,
  port: 9000,
  seedAddresses: [WHALE, VICTIM],
  seedObjects: [POOL, '0x6'],
  whale: WHALE,
  ...over,
});

test('a complete pinned mainnet config is ok with no errors or warnings', () => {
  assert.deepEqual(validateConfig(good()), { ok: true, errors: [], warnings: [] });
});

test('snake_case (raw TOML) spelling is accepted identically', () => {
  const { seedAddresses, seedObjects, ...rest } = good();
  const r = validateConfig({ ...rest, seed_addresses: seedAddresses, seed_objects: seedObjects });
  assert.deepEqual(r, { ok: true, errors: [], warnings: [] });
});

test('parseConfig output validates; defaults-only config warns but is ok', () => {
  const parsed = parseConfig(
    `network = "mainnet"\ncheckpoint = 354_795_672\nport = 9000\n` +
      `seed_addresses = ["${WHALE}"]\nseed_objects = ["${POOL}"]\nwhale = "${WHALE}"\n`,
  );
  assert.deepEqual(validateConfig(parsed), { ok: true, errors: [], warnings: [] });

  const r = validateConfig({ ...DEFAULT_CONFIG });
  assert.equal(r.ok, true);
  assert.match(r.warnings.join('\n'), /checkpoint not pinned/);
  assert.match(r.warnings.join('\n'), /no seeds/);
});

test('non-object configs are a single error, never a throw', () => {
  for (const bad of [null, undefined, 42, 'mainnet', [good()]]) {
    const r = validateConfig(bad);
    assert.equal(r.ok, false);
    assert.equal(r.errors.length, 1);
    assert.match(r.errors[0], /config must be an object/);
  }
});

test('unknown keys and double-spelled seed keys are errors', () => {
  const typo = validateConfig(good({ seed_adresses: [WHALE] }));
  assert.equal(typo.ok, false);
  assert.match(typo.errors.join('\n'), /unknown key "seed_adresses"/);

  const both = validateConfig(good({ seed_addresses: [WHALE] }));
  assert.equal(both.ok, false);
  assert.match(both.errors.join('\n'), /given twice/);
});

test('network is an exact lowercase enum; non-mainnet warns', () => {
  for (const network of ['Mainnet', 'main-net', 'https://fullnode.mainnet.sui.io:443', '', 1]) {
    const r = validateConfig(good({ network }));
    assert.equal(r.ok, false, String(network));
    assert.match(r.errors.join('\n'), /network must be/);
  }
  for (const network of NETWORKS) {
    assert.equal(validateConfig(good({ network })).ok, true, network);
  }
  const testnet = validateConfig(good({ network: 'testnet' }));
  assert.match(testnet.warnings.join('\n'), /not "mainnet"/);
  assert.match(testnet.warnings.join('\n'), /network-specific/);
  assert.match(validateConfig(good({ network: undefined })).warnings.join('\n'), /defaulting to "mainnet"/);
});

test('checkpoint must be a positive integer when present', () => {
  for (const checkpoint of [0, -1, 1.5, NaN, Infinity, '354795672', 2 ** 60]) {
    const r = validateConfig(good({ checkpoint }));
    assert.equal(r.ok, false, String(checkpoint));
    assert.match(r.errors.join('\n'), /checkpoint must be/);
  }
  assert.equal(validateConfig(good({ checkpoint: 1 })).ok, true);
  const unpinned = validateConfig(good({ checkpoint: undefined }));
  assert.equal(unpinned.ok, true);
  assert.match(unpinned.warnings.join('\n'), /not pinned/);
});

test('port must be an integer in 1-65535; privileged ports warn', () => {
  for (const port of [0, -1, 65536, 9000.5, '9000', NaN]) {
    const r = validateConfig(good({ port }));
    assert.equal(r.ok, false, String(port));
    assert.match(r.errors.join('\n'), /port must be/);
  }
  assert.equal(validateConfig(good({ port: 1 })).ok, true);
  assert.equal(validateConfig(good({ port: 65535 })).ok, true);
  assert.match(validateConfig(good({ port: 80 })).warnings.join('\n'), /privileged/);
  assert.match(validateConfig(good({ port: undefined })).warnings.join('\n'), /defaulting to 9000/);
});

test('seed entries must be 0x + 1-64 hex chars', () => {
  const badEntries = ['abc', '0x', '0xzz', '0x' + 'a'.repeat(65), '', 123, null];
  for (const entry of badEntries) {
    for (const key of ['seedAddresses', 'seedObjects']) {
      const r = validateConfig(good({ [key]: [entry] }));
      assert.equal(r.ok, false, `${key}: ${String(entry)}`);
      assert.match(r.errors.join('\n'), new RegExp(`${key === 'seedAddresses' ? 'seed_addresses' : 'seed_objects'}\\[0\\]`));
    }
  }
  const notArray = validateConfig(good({ seedAddresses: WHALE }));
  assert.match(notArray.errors.join('\n'), /seed_addresses must be an array/);
  // Short system object ids are legitimate seeds.
  assert.equal(validateConfig(good({ seedObjects: ['0x6', '0x5'] })).ok, true);
});

test('seed hygiene warnings: duplicates, cross-listed, case, short, huge, empty', () => {
  const dup = validateConfig(good({ seedAddresses: [WHALE, WHALE.toUpperCase().replace('0X', '0x')] }));
  assert.equal(dup.ok, true);
  assert.match(dup.warnings.join('\n'), /duplicates an earlier entry/);

  const cross = validateConfig(good({ seedObjects: [VICTIM] }));
  assert.match(cross.warnings.join('\n'), /both seed_addresses and seed_objects/);

  const upper = validateConfig(good({ seedObjects: ['0x' + 'AB'.repeat(32)] }));
  assert.match(upper.warnings.join('\n'), /not lowercase/);

  const short = validateConfig(good({ seedAddresses: [WHALE, '0xabc'] }));
  assert.match(short.warnings.join('\n'), /shorter than a canonical/);

  const huge = validateConfig(good({
    seedObjects: Array.from({ length: 101 }, (_, i) => addr(i.toString(16))),
  }));
  assert.match(huge.warnings.join('\n'), /101 entries/);

  const empty = validateConfig(good({ seedAddresses: [], seedObjects: [], whale: undefined }));
  assert.equal(empty.ok, true);
  assert.match(empty.warnings.join('\n'), /no seeds/);
});

test('whale must be a valid address present in seed_addresses', () => {
  for (const whale of ['whale', '0x', '0x' + 'g'.repeat(64), 7]) {
    const r = validateConfig(good({ whale }));
    assert.equal(r.ok, false, String(whale));
    assert.match(r.errors.join('\n'), /whale is not a Sui address/);
  }
  const unseeded = validateConfig(good({ whale: addr('999') }));
  assert.equal(unseeded.ok, false);
  assert.match(unseeded.errors.join('\n'), /not in seed_addresses/);

  const noSeeds = validateConfig(good({ seedAddresses: [] }));
  assert.equal(noSeeds.ok, false);
  assert.match(noSeeds.errors.join('\n'), /not in seed_addresses/);

  // Padding/case differences still count as the same seeded whale.
  const padded = validateConfig(good({ seedAddresses: ['0xabc', VICTIM] }));
  assert.equal(padded.ok, true);
  assert.doesNotMatch(padded.errors.join('\n'), /seed_addresses/);

  // No whale at all is fine (impersonation-only PoCs).
  assert.equal(validateConfig(good({ whale: undefined })).ok, true);
});

test('all problems are collected in one pass', () => {
  const r = validateConfig({
    network: 'bogus',
    checkpoint: 0,
    port: 70000,
    seedAddresses: ['nope'],
    whale: 'also-nope',
    surprise: true,
  });
  assert.equal(r.ok, false);
  assert.equal(r.errors.length, 6);
});

test('CONFIG_SCHEMA describes every key and is JSON-serializable', () => {
  assert.equal(CONFIG_SCHEMA.file, 'suiforge.toml');
  assert.equal(CONFIG_SCHEMA.sections, false);
  assert.equal(CONFIG_SCHEMA.additionalProperties, false);
  assert.deepEqual(
    CONFIG_SCHEMA.fields.map((f) => f.tomlKey),
    ['network', 'checkpoint', 'port', 'seed_addresses', 'seed_objects', 'whale'],
  );
  assert.deepEqual(
    CONFIG_SCHEMA.fields.map((f) => f.configKey),
    ['network', 'checkpoint', 'port', 'seedAddresses', 'seedObjects', 'whale'],
  );
  const byKey = Object.fromEntries(CONFIG_SCHEMA.fields.map((f) => [f.tomlKey, f]));
  assert.deepEqual([...byKey.network.enum], ['mainnet', 'testnet', 'devnet']);
  assert.equal(byKey.network.default, 'mainnet');
  assert.equal(byKey.checkpoint.min, 1);
  assert.equal(byKey.port.default, 9000);
  assert.deepEqual([byKey.port.min, byKey.port.max], [1, 65535]);
  for (const f of CONFIG_SCHEMA.fields) {
    assert.equal(f.required, false, f.tomlKey);
    assert.ok(f.description.length > 20, f.tomlKey);
    assert.match(f.example, new RegExp(`^${f.tomlKey} = `));
    if (f.pattern) assert.ok(new RegExp(f.pattern).test(WHALE), f.tomlKey);
  }
  assert.deepEqual(JSON.parse(JSON.stringify(CONFIG_SCHEMA)).fields.length, 6);
});
