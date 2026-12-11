/**
 * Auto-seed helpers (engineer #9): suggest a seed manifest, preflight it,
 * and classify missing-seed failures. Pure/offline — no engine, no network.
 *
 * Why this exists: enumeration and balance reads on the fork are bounded by
 * the boot-time seed manifest (DECISION N8). An unseeded address enumerates
 * silently empty, which reads as "holds nothing" instead of "not seeded".
 * These helpers make the seed set explicit before boot and turn the silent
 * failure into a paste-ready `forksui.toml` fix after it.
 *
 * Canonical form: ids are lowercased and leading zeros stripped
 * (`0x000…006` -> `0x6`), so equivalent spellings dedupe to one entry.
 * Both forms are accepted by the engine and by `forksui.toml`.
 */

export type SeedKind = 'address' | 'object';

/** One seed list: a single id, or any iterable of ids (array, Set, …). */
export type SeedListInput = string | Iterable<string> | null | undefined;

export interface SeedInput {
  /** Addresses whose owned objects / balances will be enumerated. */
  addresses?: SeedListInput;
  /** Individual object ids to seed (preferred — see warning below). */
  objects?: SeedListInput;
  /** Object ids referenced by a PTB; merged into `seedObjects`. */
  ptbObjectIds?: SeedListInput;
}

/**
 * A seed manifest as found in the wild: ForkConfig / run-record spelling
 * (`seedAddresses`), forksui.toml spelling (`seed_addresses`), or the
 * SeedInput spelling (`addresses`). All optional; null/undefined = empty.
 */
export interface SeedManifestInput {
  seedAddresses?: SeedListInput;
  seedObjects?: SeedListInput;
  seed_addresses?: SeedListInput;
  seed_objects?: SeedListInput;
  addresses?: SeedListInput;
  objects?: SeedListInput;
}

/** Required seeds for preflight: SeedInput plus manifest spellings. */
export interface RequiredSeedsInput extends SeedInput {
  seedAddresses?: SeedListInput;
  seedObjects?: SeedListInput;
}

export interface InvalidSeedEntry {
  kind: SeedKind;
  /** Which input field the bad entry came from, e.g. `ptbObjectIds`. */
  field: string;
  value: unknown;
  reason: string;
}

export interface SeedSuggestion {
  /** True when every supplied entry was a valid id. */
  ok: boolean;
  seedAddresses: string[];
  /** `objects` + `ptbObjectIds`, deduped. */
  seedObjects: string[];
  invalid: InvalidSeedEntry[];
  warnings: string[];
  /** Entries dropped because an equivalent id was already present. */
  duplicatesRemoved: number;
}

export interface MissingSeed {
  kind: SeedKind;
  id: string;
}

export interface SeedPreflight {
  ok: boolean;
  missing: MissingSeed[];
  missingAddresses: string[];
  missingObjects: string[];
  /**
   * forksui.toml lines adding exactly the missing seeds ('' when ok).
   * Merge into any existing seed_addresses/seed_objects arrays — the
   * config parser rejects duplicate keys, so do not paste a second key.
   */
  fixSnippet: string;
  warnings: string[];
}

export interface MissingSeedClassification {
  kind: 'missing-seed' | 'seed-manifest-mismatch';
  /** 'high' = message names seeding; 'medium' = fork-context symptom. */
  confidence: 'high' | 'medium';
  seedKind: SeedKind | 'unknown';
  /** First 0x id found in the message, canonicalised, when present. */
  id?: string;
  message: string;
  hint: string;
  /** Paste-ready forksui.toml fix when an id was identified, else ''. */
  fixSnippet: string;
}

export class InvalidSeedError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'InvalidSeedError';
  }
}

/**
 * The standing seeding guidance (README "Seeding warning"), exported so
 * CLI/doctor/report surfaces quote one wording.
 */
export const SEED_OBJECTS_OVER_ADDRESSES_WARNING =
  'Prefer seeding object IDs over addresses: seeding an address enumerates ' +
  'every object it owns (a whale can mean thousands of objects and a slow ' +
  'boot), while referencing an object by ID lazy-fetches it exactly. Seed ' +
  'an address only when the test enumerates its owned objects or reads its ' +
  'balances; otherwise seed the specific coin/object IDs it needs.';

const SEED_ID_RE = /^0x[0-9a-fA-F]{1,64}$/;

/** True when `value` is a syntactically valid Sui address/object id. */
export function isValidSeedId(value: unknown): value is string {
  return typeof value === 'string' && SEED_ID_RE.test(value.trim());
}

/**
 * Canonicalise one id (trim, lowercase, strip leading zeros).
 * Throws InvalidSeedError on anything that is not 0x + 1–64 hex digits.
 */
export function normalizeSeedId(value: unknown, label = 'seed id'): string {
  if (typeof value !== 'string') {
    throw new InvalidSeedError(
      `ForkSUI: invalid ${label} ${JSON.stringify(value) ?? String(value)} ` +
        '(expected a 0x-prefixed hex string, <= 32 bytes)',
    );
  }
  const v = value.trim();
  if (!SEED_ID_RE.test(v)) {
    throw new InvalidSeedError(
      `ForkSUI: invalid ${label} ${JSON.stringify(value)} ` +
        '(expected 0x-prefixed hex, 1-64 digits / <= 32 bytes)',
    );
  }
  const digits = v.slice(2).toLowerCase().replace(/^0+(?=.)/, '');
  return `0x${digits}`;
}

function toEntries(input: SeedListInput): unknown[] {
  if (input === null || input === undefined) return [];
  if (typeof input === 'string') return [input];
  return [...input];
}

interface Collected {
  ids: string[];
  invalid: InvalidSeedEntry[];
  duplicatesRemoved: number;
}

function collect(
  fields: { field: string; kind: SeedKind; input: SeedListInput }[],
  seen: Set<string>,
): Collected {
  const ids: string[] = [];
  const invalid: InvalidSeedEntry[] = [];
  let duplicatesRemoved = 0;
  for (const { field, kind, input } of fields) {
    for (const entry of toEntries(input)) {
      let id: string;
      try {
        id = normalizeSeedId(entry, `${field} entry`);
      } catch (err) {
        invalid.push({
          kind,
          field,
          value: entry,
          reason: err instanceof Error ? err.message : String(err),
        });
        continue;
      }
      if (seen.has(id)) {
        duplicatesRemoved++;
        continue;
      }
      seen.add(id);
      ids.push(id);
    }
  }
  return { ids, invalid, duplicatesRemoved };
}

/** Strict variant for preflight: invalid entries are a hard error. */
function collectStrict(
  fields: { field: string; kind: SeedKind; input: SeedListInput }[],
): string[] {
  const { ids, invalid } = collect(fields, new Set());
  if (invalid.length > 0) {
    throw new InvalidSeedError(
      `ForkSUI: ${invalid.length} invalid seed ` +
        `${invalid.length === 1 ? 'entry' : 'entries'}: ` +
        invalid.map((i) => i.reason).join('; '),
    );
  }
  return ids;
}

/**
 * Suggest a seed manifest from what a test touches. Never throws on bad
 * entries — they are collected in `invalid` with `ok: false` so a caller
 * can show every problem at once; valid entries are still suggested.
 * Order is first-seen. PTB object ids merge into `seedObjects`.
 */
export function suggestSeeds(input: SeedInput = {}): SeedSuggestion {
  const addresses = collect(
    [{ field: 'addresses', kind: 'address', input: input.addresses }],
    new Set(),
  );
  const objects = collect(
    [
      { field: 'objects', kind: 'object', input: input.objects },
      { field: 'ptbObjectIds', kind: 'object', input: input.ptbObjectIds },
    ],
    new Set(),
  );

  const invalid = [...addresses.invalid, ...objects.invalid];
  const warnings: string[] = [];

  if (addresses.ids.length > 0) {
    warnings.push(SEED_OBJECTS_OVER_ADDRESSES_WARNING);
  }
  const objectSet = new Set(objects.ids);
  const overlap = addresses.ids.filter((id) => objectSet.has(id));
  if (overlap.length > 0) {
    warnings.push(
      `${overlap.join(', ')} seeded as both address and object. Seeding ` +
        'the object does not make the address enumerate, and seeding the ' +
        'address does not pin the object — keep both only if the test ' +
        'really needs address enumeration and that object.',
    );
  }
  if (toEntries(input.ptbObjectIds).length > 0) {
    warnings.push(
      'PTB object IDs merged into seed_objects. Referencing an object by ' +
        'ID lazy-fetches it without seeding; seeding it pins it in the ' +
        'boot manifest for deterministic replay and enumeration.',
    );
  }
  if (invalid.length > 0) {
    warnings.push(
      `${invalid.length} invalid seed ` +
        `${invalid.length === 1 ? 'entry was' : 'entries were'} dropped; ` +
        'see `invalid` for the offending values.',
    );
  }

  return {
    ok: invalid.length === 0,
    seedAddresses: addresses.ids,
    seedObjects: objects.ids,
    invalid,
    warnings,
    duplicatesRemoved: addresses.duplicatesRemoved + objects.duplicatesRemoved,
  };
}

/**
 * Render forksui.toml lines for a seed set. Only non-empty kinds are
 * emitted. The header comments carry the two operational gotchas: merge
 * (duplicate keys are a config error) and restart on a fresh data-dir
 * (an existing seed_manifest.json pins the old seed scope).
 */
export function formatSeedTomlSnippet(seeds: {
  seedAddresses?: string[];
  seedObjects?: string[];
}): string {
  const lines: string[] = [];
  const arr = (xs: string[]) => `[${xs.map((x) => `"${x}"`).join(', ')}]`;
  if (seeds.seedAddresses?.length) {
    lines.push(`seed_addresses = ${arr(seeds.seedAddresses)}`);
  }
  if (seeds.seedObjects?.length) {
    lines.push(`seed_objects = ${arr(seeds.seedObjects)}`);
  }
  if (lines.length === 0) return '';
  return [
    '# Add to forksui.toml (merge into existing seed_addresses/seed_objects',
    '# arrays if present — duplicate keys are a config error), then restart',
    '# the fork. Seeds are a boot-time manifest: if the data dir already has',
    '# a seed_manifest.json, use a fresh data dir for the new seed scope.',
    ...lines,
  ].join('\n');
}

/**
 * Check a boot seed manifest against what a test requires, before boot.
 * Unlike suggestSeeds this throws InvalidSeedError on malformed ids in
 * either argument — a preflight gate must not wave garbage through as
 * merely "missing". A null/undefined manifest is an empty manifest.
 */
export function preflightSeedCheck(
  manifest: SeedManifestInput | null | undefined,
  required: RequiredSeedsInput = {},
): SeedPreflight {
  const manifestAddresses = new Set(
    collectStrict([
      { field: 'manifest.seedAddresses', kind: 'address', input: manifest?.seedAddresses },
      { field: 'manifest.seed_addresses', kind: 'address', input: manifest?.seed_addresses },
      { field: 'manifest.addresses', kind: 'address', input: manifest?.addresses },
    ]),
  );
  const manifestObjects = new Set(
    collectStrict([
      { field: 'manifest.seedObjects', kind: 'object', input: manifest?.seedObjects },
      { field: 'manifest.seed_objects', kind: 'object', input: manifest?.seed_objects },
      { field: 'manifest.objects', kind: 'object', input: manifest?.objects },
    ]),
  );
  const requiredAddresses = collectStrict([
    { field: 'required.addresses', kind: 'address', input: required.addresses },
    { field: 'required.seedAddresses', kind: 'address', input: required.seedAddresses },
  ]);
  const requiredObjects = collectStrict([
    { field: 'required.objects', kind: 'object', input: required.objects },
    { field: 'required.ptbObjectIds', kind: 'object', input: required.ptbObjectIds },
    { field: 'required.seedObjects', kind: 'object', input: required.seedObjects },
  ]);

  const missingAddresses = requiredAddresses.filter(
    (id) => !manifestAddresses.has(id),
  );
  const missingObjects = requiredObjects.filter(
    (id) => !manifestObjects.has(id),
  );
  const missing: MissingSeed[] = [
    ...missingAddresses.map((id) => ({ kind: 'address' as const, id })),
    ...missingObjects.map((id) => ({ kind: 'object' as const, id })),
  ];

  const warnings: string[] = [];
  if (manifest === null || manifest === undefined) {
    if (missing.length > 0) {
      warnings.push(
        'No seed manifest supplied: treated as an empty manifest, so every ' +
          'required seed is missing. Enumeration/balances on an unseeded ' +
          'fork read silently empty — not seeded, not "holds nothing".',
      );
    }
  }
  if (missingAddresses.length > 0) {
    warnings.push(SEED_OBJECTS_OVER_ADDRESSES_WARNING);
  }

  return {
    ok: missing.length === 0,
    missing,
    missingAddresses,
    missingObjects,
    fixSnippet: formatSeedTomlSnippet({
      seedAddresses: missingAddresses,
      seedObjects: missingObjects,
    }),
    warnings,
  };
}

const MANIFEST_MISMATCH_RE =
  /seed_manifest|different seeds|different --data-dir|seed manifest already/i;
const EXPLICIT_SEED_RE =
  /not seeded|unseeded|seed[- ]bounded|missing seed|seed(s|ing)? (is |are )?required|must be seeded|seed (it|the|this|that)\b|no seed manifest/i;
const SYMPTOM_RE =
  /object not found|unable to find object|object .*does not exist|no sui coin objects|enumerat\w* (returned |is )?empty|owned objects.*empty/i;
const ADDRESS_CONTEXT_RE =
  /address|enumerat|owned objects|balance|coin objects|whale|gas/i;
const OBJECT_CONTEXT_RE = /object/i;
const ID_IN_MESSAGE_RE = /0x[0-9a-fA-F]{1,64}\b/;

function errorText(err: unknown): string {
  if (typeof err === 'string') return err;
  if (err instanceof Error) return `${err.name}: ${err.message}`;
  if (err !== null && typeof err === 'object') {
    const e = err as { name?: unknown; code?: unknown; message?: unknown };
    const parts = [e.name, e.code, e.message].filter(
      (p): p is string => typeof p === 'string' && p !== '',
    );
    if (parts.length > 0) return parts.join(': ');
  }
  return '';
}

/**
 * Classify an error as a missing-seed failure, or return null when it is
 * not one. Explicit seeding language is high confidence; fork symptoms
 * (object-not-found, empty enumeration, no gas coin objects) are medium —
 * they can have other causes, so the hint says "suspect seeding first".
 * When the message carries an id, `fixSnippet` is the forksui.toml fix;
 * address-context failures seed the address, everything else seeds the
 * object id (the preferred, cheaper seed).
 */
export function classifyMissingSeedError(
  err: unknown,
): MissingSeedClassification | null {
  const message = errorText(err);
  if (message === '') return null;

  const idMatch = ID_IN_MESSAGE_RE.exec(message);
  const id = idMatch ? normalizeSeedId(idMatch[0]) : undefined;

  if (MANIFEST_MISMATCH_RE.test(message)) {
    return {
      kind: 'seed-manifest-mismatch',
      confidence: 'high',
      seedKind: 'unknown',
      id,
      message,
      hint:
        'The data dir already carries a seed_manifest.json pinning the old ' +
        'seed scope; the engine refuses new seed args against it. Restart ' +
        'with a fresh data dir (or resume seedless to keep the old scope).',
      fixSnippet: '',
    };
  }

  const explicit = EXPLICIT_SEED_RE.test(message);
  if (!explicit && !SYMPTOM_RE.test(message)) return null;

  const seedKind: SeedKind = ADDRESS_CONTEXT_RE.test(message)
    ? 'address'
    : 'object';
  const fixSnippet = id
    ? formatSeedTomlSnippet(
        seedKind === 'address'
          ? { seedAddresses: [id] }
          : { seedObjects: [id] },
      )
    : '';

  return {
    kind: 'missing-seed',
    confidence: explicit ? 'high' : 'medium',
    seedKind: id ? seedKind : 'unknown',
    id,
    message,
    hint:
      (explicit
        ? 'This read is seed-bounded and its seed is missing from the boot manifest. '
        : 'Suspect seeding first: on the fork this symptom usually means the ' +
          'address/object was not in the boot seed manifest (unseeded reads ' +
          'come back empty, not as errors). ') +
      (id
        ? seedKind === 'address'
          ? `Seed ${id} in seed_addresses (enumeration/balance reads need the address seeded), then restart on a fresh data dir.`
          : `Seed ${id} in seed_objects — prefer object IDs over addresses — then restart on a fresh data dir.`
        : 'Seed what the test enumerates or reads balances for in forksui.toml, then restart on a fresh data dir.') +
      (OBJECT_CONTEXT_RE.test(message) && seedKind === 'object'
        ? ' Note: referencing an object by ID lazy-fetches it, so if this ' +
          'came from a by-ID read the object may genuinely not exist at ' +
          'the pinned checkpoint.'
        : ''),
    fixSnippet,
  };
}
