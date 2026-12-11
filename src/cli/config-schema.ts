/**
 * suiforge.toml — schema descriptor + semantic validation.
 *
 * `config.ts` answers "does this file parse?"; this module answers "is the
 * parsed (or hand-built) config sane to boot a fork from?". The split is
 * deliberate: the parser is strict about syntax and reports line numbers,
 * while `validateConfig` is a pure, total function over an unknown value —
 * it never throws, collects *every* problem in one pass, and separates
 * hard errors (the fork would not boot, or would boot wrong) from warnings
 * (the fork boots, but the result may not mean what you think it means:
 * unpinned checkpoint, empty seed manifest, non-mainnet network, …).
 *
 * Both spellings of the seed keys are accepted — TOML `seed_addresses` /
 * `seed_objects` and the in-memory `SuiForgeConfig` camelCase
 * `seedAddresses` / `seedObjects` — so the same validator serves the CLI
 * (post-parse), `suiforge doctor`, and programmatic callers. Supplying both
 * spellings of one field is an error: silently picking one is how a fork
 * ends up seeded from a stale list.
 *
 * Exact state, exact execution — not exact network, time, randomness, or
 * economics. Several warnings below exist precisely to keep that line
 * honest (an unpinned or non-mainnet fork must not read as a pinned
 * mainnet proof).
 */
import type { SuiForgeConfig } from './config.js';
import { NETWORKS, type Network } from '../network.js';

/** Networks the engine can fork. SuiForge's proof surface is `mainnet`.
 *  Single source of truth: src/network.ts (re-exported here). */
export { NETWORKS };
export type ForkNetwork = Network;

export interface ValidationResult {
  /** True iff `errors` is empty. Warnings never flip `ok`. */
  ok: boolean;
  /** Hard problems: do not boot a fork from this config. */
  errors: string[];
  /** Boots, but check the result means what you think it means. */
  warnings: string[];
}

export interface ConfigFieldSchema {
  /** Key as written in suiforge.toml. */
  tomlKey: string;
  /** Key on the in-memory SuiForgeConfig object. */
  configKey: keyof SuiForgeConfig;
  type: 'string' | 'integer' | 'string[]';
  required: boolean;
  /** Applied by parseConfig/loadConfig when the key is absent. */
  default?: string | number | string[];
  /** Allowed values, for enum fields. */
  enum?: readonly string[];
  /** Inclusive bounds, for integer fields. */
  min?: number;
  max?: number;
  /** Regex source every string value / array entry must match. */
  pattern?: string;
  description: string;
  example: string;
}

/**
 * Machine-readable descriptor of suiforge.toml. JSON-serializable (the
 * `enum` tuples serialize as arrays) so `suiforge doctor --json`, editor
 * tooling, and docs generators can consume it without importing the
 * validator. `docs/configuration.md` is the human rendering of this descriptor;
 * keep the two in sync.
 */
export const CONFIG_SCHEMA = Object.freeze({
  file: 'suiforge.toml',
  format: 'toml-subset',
  /** Flat file: `[section]` headers are rejected by the parser. */
  sections: false,
  /** Unknown keys are an error, never silently ignored. */
  additionalProperties: false,
  fields: Object.freeze([
    Object.freeze({
      tomlKey: 'network',
      configKey: 'network',
      type: 'string',
      required: false,
      default: 'mainnet',
      enum: NETWORKS,
      description:
        'Network whose state is forked. Only "mainnet" carries the ' +
        'mainnet-equivalence stamp; testnet/devnet forks boot but prove ' +
        'nothing about mainnet.',
      example: 'network = "mainnet"',
    }),
    Object.freeze({
      tomlKey: 'checkpoint',
      configKey: 'checkpoint',
      type: 'integer',
      required: false,
      min: 1,
      description:
        'Pinned fork checkpoint (positive integer). Omit and the engine ' +
        'forks the latest checkpoint: fine for exploring, useless for a ' +
        'reproducible report — always pin before filing.',
      example: 'checkpoint = 354795672',
    }),
    Object.freeze({
      tomlKey: 'port',
      configKey: 'port',
      type: 'integer',
      required: false,
      default: 9000,
      min: 1,
      max: 65535,
      description:
        'Loopback TCP port the fork RPC binds (127.0.0.1:<port>). The ' +
        'fork never binds a non-loopback interface; there is no host key.',
      example: 'port = 9000',
    }),
    Object.freeze({
      tomlKey: 'seed_addresses',
      configKey: 'seedAddresses',
      type: 'string[]',
      required: false,
      default: [],
      pattern: '^0x[0-9a-fA-F]{1,64}$',
      description:
        'Addresses whose owned objects are loaded into the fork at boot, ' +
        'so enumeration and balance reads for them are exact. An unseeded ' +
        'address enumerates silently empty — empty means "not seeded", ' +
        'not "holds nothing".',
      example: 'seed_addresses = ["0xabc..."]',
    }),
    Object.freeze({
      tomlKey: 'seed_objects',
      configKey: 'seedObjects',
      type: 'string[]',
      required: false,
      default: [],
      pattern: '^0x[0-9a-fA-F]{1,64}$',
      description:
        'Individual object IDs loaded at boot. Preferred over seeding a ' +
        'whole address when you only need specific coins/objects (a busy ' +
        'address can mean thousands of objects).',
      example: 'seed_objects = ["0x123..."]',
    }),
    Object.freeze({
      tomlKey: 'whale',
      configKey: 'whale',
      type: 'string',
      required: false,
      pattern: '^0x[0-9a-fA-F]{1,64}$',
      description:
        'Funded address deal()/ephemeral() impersonate to transfer SUI ' +
        'from. Not magic minting: the SUI really moves out of this ' +
        'account, so the whale must also appear in seed_addresses or its ' +
        'coin objects cannot be enumerated on the fork.',
      example: 'whale = "0xabc..."',
    }),
  ] satisfies readonly ConfigFieldSchema[]),
});

const ADDRESS_RE = /^0x[0-9a-fA-F]{1,64}$/;
/** Canonical Sui address/object id: 0x + 32 bytes of hex. */
const CANONICAL_HEX_LEN = 64;
/** Above this many seeds, boot cost deserves a second look. */
const SEED_COUNT_WARN = 100;

/** tomlKey -> configKey, for alias resolution and unknown-key checks. */
const ALIASES: Record<string, keyof SuiForgeConfig> = {
  network: 'network',
  checkpoint: 'checkpoint',
  port: 'port',
  seed_addresses: 'seedAddresses',
  seedAddresses: 'seedAddresses',
  seed_objects: 'seedObjects',
  seedObjects: 'seedObjects',
  whale: 'whale',
};

/** Display name for messages: always the TOML spelling users edit. */
const TOML_NAME: Record<keyof SuiForgeConfig, string> = {
  network: 'network',
  checkpoint: 'checkpoint',
  port: 'port',
  seedAddresses: 'seed_addresses',
  seedObjects: 'seed_objects',
  whale: 'whale',
};

function describe(value: unknown): string {
  if (value === null) return 'null';
  if (Array.isArray(value)) return 'an array';
  return `a ${typeof value}`;
}

/** 0x-prefixed, lowercased, left-padded to 32 bytes — for comparison only. */
function normalizeHex(value: string): string {
  return '0x' + value.slice(2).toLowerCase().padStart(CANONICAL_HEX_LEN, '0');
}

/**
 * Validate a config value (parsed suiforge.toml, a SuiForgeConfig, or any
 * hand-built object) without throwing. Returns every error and warning
 * found in one pass; `ok` is true iff there are no errors.
 *
 * Errors: non-object config, unknown keys, both spellings of a seed key,
 * network outside the enum, non-positive / non-integer checkpoint, port
 * outside 1–65535, seed entries or whale that are not `0x` + 1–64 hex
 * chars, and a whale missing from seed_addresses (deal/ephemeral could
 * not enumerate its coins).
 *
 * Warnings: defaults relied upon (network/port), unpinned checkpoint,
 * non-mainnet network, privileged port (<1024), no seeds at all,
 * duplicate or cross-listed seeds, non-canonical (short or uppercase)
 * hex, and very large seed lists.
 */
export function validateConfig(cfg: unknown): ValidationResult {
  const errors: string[] = [];
  const warnings: string[] = [];
  const done = (): ValidationResult => ({ ok: errors.length === 0, errors, warnings });

  if (cfg === null || typeof cfg !== 'object' || Array.isArray(cfg)) {
    errors.push(
      `config must be an object (parsed suiforge.toml), got ${describe(cfg)}`,
    );
    return done();
  }

  // Resolve aliases; flag unknown keys and double-spelled fields.
  const raw = cfg as Record<string, unknown>;
  const fields = new Map<keyof SuiForgeConfig, unknown>();
  for (const key of Object.keys(raw)) {
    const configKey = ALIASES[key];
    if (configKey === undefined) {
      errors.push(
        `unknown key "${key}" (known: network, checkpoint, port, ` +
          `seed_addresses, seed_objects, whale) — a typo here silently ` +
          `unseeds the fork, so it is an error, not ignored`,
      );
    } else if (fields.has(configKey)) {
      errors.push(
        `"${TOML_NAME[configKey]}" given twice (as both ` +
          `"${TOML_NAME[configKey]}" and "${configKey}"); keep one spelling`,
      );
    } else {
      fields.set(configKey, raw[key]);
    }
  }
  const get = (k: keyof SuiForgeConfig): unknown => fields.get(k);
  const present = (k: keyof SuiForgeConfig): boolean =>
    fields.has(k) && fields.get(k) !== undefined;

  // --- network ---------------------------------------------------------
  if (!present('network')) {
    warnings.push('network not set; defaulting to "mainnet"');
  } else if (typeof get('network') !== 'string') {
    errors.push(
      `network must be a string, one of ${NETWORKS.join(' | ')}, ` +
        `got ${describe(get('network'))}`,
    );
  } else if (!(NETWORKS as readonly string[]).includes(get('network') as string)) {
    errors.push(
      `network must be one of ${NETWORKS.join(' | ')} (lowercase), ` +
        `got ${JSON.stringify(get('network'))}`,
    );
  } else if (get('network') !== 'mainnet') {
    warnings.push(
      `network is "${get('network')}", not "mainnet": this fork proves ` +
        `nothing about mainnet state and cannot carry a GREEN stamp`,
    );
  }

  // --- checkpoint ------------------------------------------------------
  if (!present('checkpoint')) {
    warnings.push(
      'checkpoint not pinned: the engine will fork the latest checkpoint, ' +
        'so runs are not reproducible — pin checkpoint before writing a report',
    );
  } else {
    const cp = get('checkpoint');
    if (typeof cp !== 'number' || !Number.isSafeInteger(cp)) {
      errors.push(
        `checkpoint must be a positive integer, got ` +
          (typeof cp === 'number' ? String(cp) : describe(cp)),
      );
    } else if (cp <= 0) {
      errors.push(`checkpoint must be positive (> 0), got ${cp}`);
    } else if (present('network') && get('network') !== 'mainnet') {
      warnings.push(
        `checkpoint ${cp} is pinned against network ` +
          `${JSON.stringify(get('network'))}: checkpoint numbers are ` +
          `network-specific — make sure this one belongs to that network`,
      );
    }
  }

  // --- port ------------------------------------------------------------
  if (!present('port')) {
    warnings.push('port not set; defaulting to 9000');
  } else {
    const port = get('port');
    if (typeof port !== 'number' || !Number.isSafeInteger(port)) {
      errors.push(
        `port must be an integer 1-65535, got ` +
          (typeof port === 'number' ? String(port) : describe(port)),
      );
    } else if (port < 1 || port > 65535) {
      errors.push(`port must be 1-65535, got ${port}`);
    } else if (port < 1024) {
      warnings.push(
        `port ${port} is privileged (<1024): binding may fail without ` +
          `elevated permissions; prefer a high port such as 9000`,
      );
    }
  }

  // --- seed lists --------------------------------------------------------
  const seedSets = new Map<keyof SuiForgeConfig, Set<string>>();
  for (const key of ['seedAddresses', 'seedObjects'] as const) {
    const name = TOML_NAME[key];
    const set = new Set<string>();
    seedSets.set(key, set);
    if (!present(key)) continue;
    const list = get(key);
    if (!Array.isArray(list)) {
      errors.push(`${name} must be an array of "0x..." strings, got ${describe(list)}`);
      continue;
    }
    list.forEach((entry, i) => {
      if (typeof entry !== 'string' || !ADDRESS_RE.test(entry)) {
        errors.push(
          `${name}[${i}] is not a Sui address/object id ` +
            `(0x + 1-64 hex chars): ${JSON.stringify(entry) ?? describe(entry)}`,
        );
        return;
      }
      const normalized = normalizeHex(entry);
      if (set.has(normalized)) {
        warnings.push(`${name}[${i}] duplicates an earlier entry (${entry}); seeding it twice is harmless but pointless`);
      }
      set.add(normalized);
      if (entry !== entry.toLowerCase()) {
        warnings.push(`${name}[${i}] (${entry}) is not lowercase; canonical form is ${normalized}`);
      } else if (key === 'seedAddresses' && entry.length - 2 < CANONICAL_HEX_LEN) {
        // Short object ids are legitimate (0x6 Clock, 0x5 system state);
        // a short *address* is almost always a truncated paste.
        warnings.push(
          `${name}[${i}] (${entry}) is shorter than a canonical 32-byte ` +
            `address — truncated paste? (system addresses are the exception)`,
        );
      }
    });
    if (list.length > SEED_COUNT_WARN) {
      warnings.push(
        `${name} lists ${list.length} entries: boot loads every one; ` +
          `seed only what the PoC enumerates or reads`,
      );
    }
  }

  const seedAddresses = seedSets.get('seedAddresses')!;
  const seedObjects = seedSets.get('seedObjects')!;
  for (const id of seedObjects) {
    if (seedAddresses.has(id)) {
      warnings.push(
        `${id} is in both seed_addresses and seed_objects; one listing is enough`,
      );
    }
  }
  if (seedAddresses.size === 0 && seedObjects.size === 0) {
    warnings.push(
      'no seeds (seed_addresses and seed_objects are both empty): ' +
        'enumeration and balance reads will silently return empty for ' +
        'every address — seed what the PoC reads before trusting a result',
    );
  }

  // --- whale -------------------------------------------------------------
  if (present('whale')) {
    const whale = get('whale');
    if (typeof whale !== 'string' || !ADDRESS_RE.test(whale)) {
      errors.push(
        `whale is not a Sui address (0x + 1-64 hex chars): ` +
          `${JSON.stringify(whale) ?? describe(whale)}`,
      );
    } else {
      if (whale.length - 2 < CANONICAL_HEX_LEN) {
        warnings.push(
          `whale (${whale}) is shorter than a canonical 32-byte address — truncated paste?`,
        );
      } else if (whale !== whale.toLowerCase()) {
        warnings.push(`whale (${whale}) is not lowercase; canonical form is ${normalizeHex(whale)}`);
      }
      if (!seedAddresses.has(normalizeHex(whale))) {
        errors.push(
          `whale ${whale} is not in seed_addresses: deal()/ephemeral() ` +
            `impersonate the whale and enumerate its coin objects, which ` +
            `are only loaded if the whale is seeded — add it to seed_addresses`,
        );
      }
    }
  }

  return done();
}
