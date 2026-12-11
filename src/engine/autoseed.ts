/**
 * Auto-seed helpers (engineer #9): suggest a seed manifest, preflight it,
 * and classify missing-seed failures. Pure/offline — no engine, no network.
 *
 * Why this exists: enumeration and balance reads on the fork are bounded by
 * the boot-time seed manifest (DECISION N8). An unseeded address enumerates
 * silently empty, which reads as "holds nothing" instead of "not seeded".
 * These helpers make the seed set explicit before boot and turn the silent
 * failure into a paste-ready `suiforge.toml` fix after it.
 *
 * Canonical form: ids are lowercased and leading zeros stripped
 * (`0x000…006` -> `0x6`), so equivalent spellings dedupe to one entry.
 * Both forms are accepted by the engine and by `suiforge.toml`.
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
 * (`seedAddresses`), suiforge.toml spelling (`seed_addresses`), or the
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
   * suiforge.toml lines adding exactly the missing seeds ('' when ok).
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
  /** Primary 0x id named by the message, canonicalised, when present. */
  id?: string;
  /**
   * Every distinct id the fix should seed (canonicalised, first-seen).
   * Ids listed after a "Seeded addresses:" marker are excluded — those
   * are already seeded, not missing.
   */
  ids: string[];
  message: string;
  hint: string;
  /** Paste-ready suiforge.toml fix when an id was identified, else ''. */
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
      `SuiForge: invalid ${label} ${JSON.stringify(value) ?? String(value)} ` +
        '(expected a 0x-prefixed hex string, <= 32 bytes)',
    );
  }
  const v = value.trim();
  if (!SEED_ID_RE.test(v)) {
    throw new InvalidSeedError(
      `SuiForge: invalid ${label} ${JSON.stringify(value)} ` +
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
      `SuiForge: ${invalid.length} invalid seed ` +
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
  // Materialise once: a generator input consumed by collect() would
  // read empty on the warning check below.
  const ptbEntries = toEntries(input.ptbObjectIds);
  const addresses = collect(
    [{ field: 'addresses', kind: 'address', input: input.addresses }],
    new Set(),
  );
  const objects = collect(
    [
      { field: 'objects', kind: 'object', input: input.objects },
      { field: 'ptbObjectIds', kind: 'object', input: ptbEntries as string[] },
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
  if (ptbEntries.some((e) => isValidSeedId(e))) {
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
 * Render suiforge.toml lines for a seed set. Only non-empty kinds are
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
  // Validate + canonicalise + dedupe: a snippet carrying a malformed id
  // would only fail later, at config-parse time, with a worse error.
  const clean = (xs: string[] | undefined, label: string): string[] => [
    ...new Set((xs ?? []).map((x) => normalizeSeedId(x, label))),
  ];
  const seedAddresses = clean(seeds.seedAddresses, 'seed_addresses entry');
  const seedObjects = clean(seeds.seedObjects, 'seed_objects entry');
  if (seedAddresses.length) {
    lines.push(`seed_addresses = ${arr(seedAddresses)}`);
  }
  if (seedObjects.length) {
    lines.push(`seed_objects = ${arr(seedObjects)}`);
  }
  if (lines.length === 0) return '';
  return [
    '# Add to suiforge.toml (merge into existing seed_addresses/seed_objects',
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
  // Cross-kind near-misses are the classic silent failure: the id IS in
  // the manifest, just under the wrong kind, so it looks seeded.
  const addressSeededAsObject = missingAddresses.filter((id) =>
    manifestObjects.has(id),
  );
  if (addressSeededAsObject.length > 0) {
    warnings.push(
      `${addressSeededAsObject.join(', ')} seeded as object(s) but required ` +
        'as address(es): seeding an object does not make its owner address ' +
        'enumerate, so owned-object/balance reads still come back empty. ' +
        'Add the id(s) to seed_addresses as well.',
    );
  }
  const objectSeededAsAddress = missingObjects.filter((id) =>
    manifestAddresses.has(id),
  );
  if (objectSeededAsAddress.length > 0) {
    warnings.push(
      `${objectSeededAsAddress.join(', ')} seeded as address(es) but required ` +
        'as object(s): address seeding expands to objects that address ' +
        'owns at boot, which may or may not include this object — it is ' +
        'not counted as seeded. Add the id(s) to seed_objects to pin them.',
    );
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
  /object not found|unable to find object|object .*does not exist|not found on (the )?fork|no sui coin objects|enumerat\w* (returned |is )?empty|owned objects.*empty|UNSEEDED(_ADDRESS|_OBJECT)?\b/i;
const ADDRESS_CONTEXT_RE =
  /address|enumerat|owned objects|balance|coin objects|whale|gas/i;
const OBJECT_CONTEXT_RE = /object/i;
const ID_IN_MESSAGE_RE_G = /0x[0-9a-fA-F]{1,64}\b/g;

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
 * When the message carries an id, `fixSnippet` is the suiforge.toml fix;
 * address-context failures seed the address, everything else seeds the
 * object id (the preferred, cheaper seed).
 */
export function classifyMissingSeedError(
  err: unknown,
): MissingSeedClassification | null {
  const message = errorText(err);
  if (message === '') return null;

  // Collect every id the fix should seed, but stop at a "Seeded
  // addresses:" listing — those ids are already seeded (the balance
  // proxy's loud error names the unseeded address, then lists seeds).
  const seedableText = message.split(/seeded (?:addresses|objects):/i)[0] ?? message;
  const ids = [
    ...new Set(
      [...seedableText.matchAll(ID_IN_MESSAGE_RE_G)].map((m) =>
        normalizeSeedId(m[0]),
      ),
    ),
  ];
  // Primary id: prefer one the message ties to seeding/address/object
  // context ("unseeded address 0x…", "object 0x… does not exist") over
  // an incidental earlier id (e.g. a package or tx id in a prefix).
  const contextual =
    /(?:unseeded|not seeded|seed(?:ed|ing)?|address|object|whale|owner)\D{0,40}?(0x[0-9a-fA-F]{1,64}\b)/i.exec(
      seedableText,
    );
  const id = contextual
    ? normalizeSeedId(contextual[1] as string)
    : ids[0];
  const orderedIds = id
    ? [id, ...ids.filter((x) => x !== id)]
    : ids;

  if (MANIFEST_MISMATCH_RE.test(message)) {
    return {
      kind: 'seed-manifest-mismatch',
      confidence: 'high',
      seedKind: 'unknown',
      id,
      ids: orderedIds,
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
  const fixSnippet = orderedIds.length
    ? formatSeedTomlSnippet(
        seedKind === 'address'
          ? { seedAddresses: orderedIds }
          : { seedObjects: orderedIds },
      )
    : '';

  return {
    kind: 'missing-seed',
    confidence: explicit ? 'high' : 'medium',
    seedKind: id ? seedKind : 'unknown',
    id,
    ids: orderedIds,
    message,
    hint:
      (explicit
        ? 'This read is seed-bounded and its seed is missing from the boot manifest. '
        : 'Suspect seeding first: on the fork this symptom usually means the ' +
          'address/object was not in the boot seed manifest (unseeded reads ' +
          'come back empty, not as errors). ') +
      (id
        ? seedKind === 'address'
          ? `Seed ${orderedIds.join(', ')} in seed_addresses (enumeration/balance reads need the address seeded), then restart on a fresh data dir.`
          : `Seed ${orderedIds.join(', ')} in seed_objects — prefer object IDs over addresses — then restart on a fresh data dir.`
        : 'Seed what the test enumerates or reads balances for in suiforge.toml, then restart on a fresh data dir.') +
      (OBJECT_CONTEXT_RE.test(message) && seedKind === 'object'
        ? ' Note: referencing an object by ID lazy-fetches it, so if this ' +
          'came from a by-ID read the object may genuinely not exist at ' +
          'the pinned checkpoint.'
        : ''),
    fixSnippet,
  };
}

// ---------------------------------------------------------------------------
// Seed closure from PTB object refs
// ---------------------------------------------------------------------------

/**
 * How a PTB references an id. `sender` / `gas-owner` are address seeds
 * (enumeration scope); everything else is an object seed.
 */
export type PtbRefRole =
  | 'object'
  | 'shared-object'
  | 'receiving'
  | 'gas-payment'
  | 'package'
  | 'type-argument-package'
  | 'sender'
  | 'gas-owner';

export interface PtbObjectRef {
  /** Canonical id (see normalizeSeedId). */
  id: string;
  /** Which seed list this ref belongs in. */
  kind: SeedKind;
  roles: PtbRefRole[];
  /** Well-known system id (framework, Clock, SuiSystemState, Random, …). */
  system: boolean;
  /**
   * For input refs: whether any command actually references the input.
   * Undefined for refs that are not PTB inputs (sender, packages, gas).
   * Unused inputs are still suggested — the engine resolves PTB inputs
   * whether or not a command consumes them — but flagged in warnings.
   */
  used?: boolean;
  /** Shared-object mutability, when the PTB declares it. */
  mutable?: boolean;
}

export interface PtbRefExtraction {
  refs: PtbObjectRef[];
  /** Object-shaped entries whose id was malformed (never thrown). */
  invalid: InvalidSeedEntry[];
  /** Pure inputs seen and deliberately not treated as object refs. */
  pureInputsIgnored: number;
  warnings: string[];
}

/**
 * Well-known system ids, canonical form. Seeding them is cheap and
 * harmless, and acceptance tests do seed the Clock explicitly, so the
 * closure keeps them — tagged `system` so callers can drop them.
 */
export const SYSTEM_SEED_IDS: ReadonlySet<string> = new Set([
  '0x1', // Move stdlib
  '0x2', // Sui framework
  '0x3', // Sui system package
  '0x5', // SuiSystemState
  '0x6', // Clock
  '0x8', // Random
  '0x403', // DenyList
]);

type Obj = Record<string, unknown>;

function asObj(value: unknown): Obj | null {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as Obj)
    : null;
}

/** Unwrap a Transaction-like ({getData()}), a JSON string, or plain data. */
function ptbData(ptb: unknown, invalid: InvalidSeedEntry[]): Obj | null {
  if (typeof ptb === 'string') {
    try {
      return asObj(JSON.parse(ptb));
    } catch {
      invalid.push({
        kind: 'object',
        field: 'ptb',
        value: ptb.slice(0, 80),
        reason: 'SuiForge: ptb string is not valid JSON PTB data',
      });
      return null;
    }
  }
  const obj = asObj(ptb);
  if (!obj) {
    if (ptb !== null && ptb !== undefined) {
      invalid.push({
        kind: 'object',
        field: 'ptb',
        value: ptb,
        reason: 'SuiForge: ptb must be a Transaction, PTB data object, or JSON string',
      });
    }
    return null;
  }
  if (typeof obj.getData === 'function') {
    try {
      return asObj((obj.getData as () => unknown).call(ptb));
    } catch (err) {
      invalid.push({
        kind: 'object',
        field: 'ptb',
        value: 'Transaction.getData()',
        reason: `SuiForge: ptb.getData() threw: ${err instanceof Error ? err.message : String(err)}`,
      });
      return null;
    }
  }
  // Some wrappers nest the data: { data: {...} } / { transaction: {...} }.
  for (const key of ['data', 'transaction', 'tx']) {
    const nested = asObj(obj[key]);
    if (nested && (Array.isArray(nested.inputs) || Array.isArray(nested.commands))) {
      return nested;
    }
  }
  return obj;
}

interface RefSink {
  byKey: Map<string, PtbObjectRef>;
  invalid: InvalidSeedEntry[];
  add(kind: SeedKind, role: PtbRefRole, rawId: unknown, field: string, extra?: Partial<PtbObjectRef>): void;
}

function makeSink(invalid: InvalidSeedEntry[]): RefSink {
  const byKey = new Map<string, PtbObjectRef>();
  return {
    byKey,
    invalid,
    add(kind, role, rawId, field, extra) {
      let id: string;
      try {
        id = normalizeSeedId(rawId, `${field} entry`);
      } catch (err) {
        invalid.push({
          kind,
          field,
          value: rawId,
          reason: err instanceof Error ? err.message : String(err),
        });
        return;
      }
      const key = `${kind}:${id}`;
      const existing = byKey.get(key);
      if (existing) {
        if (!existing.roles.includes(role)) existing.roles.push(role);
        if (extra?.used !== undefined) {
          existing.used = existing.used === true || extra.used;
        }
        if (extra?.mutable !== undefined && existing.mutable === undefined) {
          existing.mutable = extra.mutable;
        }
        return;
      }
      byKey.set(key, {
        id,
        kind,
        roles: [role],
        system: SYSTEM_SEED_IDS.has(id),
        ...(extra?.used !== undefined ? { used: extra.used } : {}),
        ...(extra?.mutable !== undefined ? { mutable: extra.mutable } : {}),
      });
    },
  };
}

/** Input indexes referenced anywhere inside commands (cycle-safe). */
function referencedInputs(commands: unknown): Set<number> {
  const used = new Set<number>();
  const seen = new Set<unknown>();
  const walk = (value: unknown, depth: number): void => {
    if (depth > 32 || value === null || typeof value !== 'object') return;
    if (seen.has(value)) return;
    seen.add(value);
    if (Array.isArray(value)) {
      for (const v of value) walk(v, depth + 1);
      return;
    }
    const obj = value as Obj;
    // SDK: {$kind:'Input', Input:n}; legacy: {kind:'Input', index:n}.
    if (typeof obj.Input === 'number') used.add(obj.Input);
    if (obj.kind === 'Input' && typeof obj.index === 'number') {
      used.add(obj.index);
    }
    for (const v of Object.values(obj)) walk(v, depth + 1);
  };
  walk(commands, 0);
  return used;
}

/**
 * Package ids inside a type argument, in every spelling PTBs carry:
 * string form (`0x..::coin::Coin<0x..::sui::SUI>`, nested generics
 * included) and BCS/JSON type-tag form
 * (`{Struct:{address,module,name,typeParams:[...]}}`, `{Vector:...}`).
 * Non-string type args were previously skipped silently, shrinking
 * the closure while ok=true.
 */
function extractTypeArgPackages(
  typeArg: unknown,
  sink: RefSink,
  depth: number,
): void {
  if (depth > 16 || typeArg === null || typeArg === undefined) return;
  if (typeof typeArg === 'string') {
    for (const m of typeArg.matchAll(/(0x[0-9a-fA-F]{1,64})::/g)) {
      sink.add('object', 'type-argument-package', m[1], 'ptb.commands');
    }
    return;
  }
  if (Array.isArray(typeArg)) {
    for (const entry of typeArg) extractTypeArgPackages(entry, sink, depth + 1);
    return;
  }
  const obj = asObj(typeArg);
  if (!obj) return;
  const struct = asObj(obj.Struct) ?? asObj(obj.struct);
  if (struct) {
    if (struct.address !== undefined) {
      sink.add(
        'object',
        'type-argument-package',
        struct.address,
        'ptb.commands',
      );
    }
    extractTypeArgPackages(
      struct.typeParams ?? struct.type_params ?? struct.typeArguments,
      sink,
      depth + 1,
    );
    return;
  }
  // Vector / other wrappers: recurse into values; primitive tags
  // ({U64:null}, {Bool:null}, {TypeParameter:n}) carry no package.
  for (const value of Object.values(obj)) {
    extractTypeArgPackages(value, sink, depth + 1);
  }
}

function extractFromData(data: Obj, sink: RefSink): number {
  let pureInputsIgnored = 0;
  const commands = data.commands ?? data.transactions;
  const usedInputs = referencedInputs(commands);
  const hasCommands = Array.isArray(commands);

  const inputs = Array.isArray(data.inputs) ? data.inputs : [];
  inputs.forEach((rawInput, index) => {
    const input = asObj(rawInput);
    if (!input) {
      // A non-object input entry is not a pure input to ignore: the
      // closure cannot see what it references, so say so (ok=false)
      // instead of silently shrinking the seed set (Wave 9).
      sink.add('object', 'object', undefined, 'ptb.inputs');
      return;
    }
    const used = hasCommands ? usedInputs.has(index) : undefined;
    const extra = used !== undefined ? { used } : undefined;

    // SDK getData() shapes.
    const unresolved =
      asObj(input.UnresolvedObject) ?? asObj(input.unresolvedObject);
    if (unresolved) {
      sink.add('object', 'object', unresolved.objectId, 'ptb.inputs', {
        ...extra,
        ...(typeof unresolved.mutable === 'boolean'
          ? { mutable: unresolved.mutable }
          : {}),
      });
      return;
    }
    const objectArg = asObj(input.Object) ?? asObj(input.object);
    if (objectArg) {
      const variants: [string, PtbRefRole][] = [
        ['ImmOrOwnedObject', 'object'],
        ['immOrOwnedObject', 'object'],
        ['SharedObject', 'shared-object'],
        ['sharedObject', 'shared-object'],
        ['Receiving', 'receiving'],
        ['receiving', 'receiving'],
      ];
      for (const [variant, role] of variants) {
        const ref = asObj(objectArg[variant]);
        if (ref) {
          sink.add('object', role, ref.objectId, 'ptb.inputs', {
            ...extra,
            ...(typeof ref.mutable === 'boolean'
              ? { mutable: ref.mutable }
              : {}),
          });
          return;
        }
      }
      // Unknown Object variant: dropping it would silently shrink the
      // closure — collect it as invalid so ok=false says incomplete.
      sink.add('object', 'object', undefined, 'ptb.inputs');
      return;
    }
    if (
      input.Pure !== undefined ||
      input.UnresolvedPure !== undefined ||
      input.pure !== undefined ||
      input.unresolvedPure !== undefined ||
      input.$kind === 'Pure' ||
      input.$kind === 'UnresolvedPure'
    ) {
      // A pure address/u64/vector argument is data, not a seed: seeding
      // a recipient address would enumerate a stranger's objects.
      pureInputsIgnored++;
      return;
    }
    // Legacy JSON-RPC shape: {type:'object', objectType, objectId}.
    if (input.type === 'object') {
      const role: PtbRefRole =
        input.objectType === 'sharedObject'
          ? 'shared-object'
          : input.objectType === 'receiving'
            ? 'receiving'
            : 'object';
      sink.add('object', role, input.objectId, 'ptb.inputs', {
        ...extra,
        ...(typeof input.mutable === 'boolean'
          ? { mutable: input.mutable }
          : {}),
      });
      return;
    }
    if (input.type === 'pure') {
      pureInputsIgnored++;
      return;
    }
    // ptb-helpers shape: {kind:'object', objectId, ref?}.
    if (input.kind === 'object') {
      const ref = asObj(input.ref);
      const role: PtbRefRole =
        ref?.initialSharedVersion !== undefined ? 'shared-object' : 'object';
      sink.add('object', role, input.objectId, 'ptb.inputs', {
        ...extra,
        ...(typeof ref?.mutable === 'boolean' ? { mutable: ref.mutable } : {}),
      });
      return;
    }
    if (input.kind === 'pure') {
      pureInputsIgnored++;
      return;
    }
    if (
      input.kind === 'sharedObject' ||
      input.kind === 'receiving' ||
      input.kind === 'immOrOwnedObject'
    ) {
      sink.add(
        'object',
        input.kind === 'sharedObject'
          ? 'shared-object'
          : input.kind === 'receiving'
            ? 'receiving'
            : 'object',
        input.objectId,
        'ptb.inputs',
        {
          ...extra,
          ...(typeof input.mutable === 'boolean'
            ? { mutable: input.mutable }
            : {}),
        },
      );
      return;
    }
    // Unrecognised input shape: dropping it would silently shrink the
    // closure while ok=true claimed completeness. Collect as invalid.
    sink.add('object', 'object', undefined, 'ptb.inputs');
  });

  // Commands: MoveCall package + type-argument packages; Publish/Upgrade
  // dependencies are package ids the fork must be able to resolve.
  if (Array.isArray(commands)) {
    for (const rawCommand of commands) {
      const command = asObj(rawCommand);
      if (!command) continue;
      const bodies = [
        asObj(command.MoveCall),
        asObj(command.Publish),
        asObj(command.Upgrade),
        command.kind === 'MoveCall' || command.kind === 'Publish' || command.kind === 'Upgrade'
          ? command
          : null,
      ].filter((b): b is Obj => b !== null);
      // MakeMoveVec carries its element type (and thus package refs)
      // outside MoveCall typeArguments: `Coin<0x..::sui::SUI>` vectors
      // silently dropped those packages before (Wave 9).
      const makeVec = asObj(command.MakeMoveVec) ?? asObj(command.makeMoveVec);
      if (makeVec && makeVec.type !== undefined && makeVec.type !== null) {
        extractTypeArgPackages(makeVec.type, sink, 0);
      }
      for (const body of bodies) {
        if (body.package !== undefined) {
          sink.add('object', 'package', body.package, 'ptb.commands');
        }
        // Legacy JSON-RPC MoveCall: {kind:'MoveCall', target:'0x..::m::f'}
        // carries the package only inside target — missing it silently
        // shrank the closure.
        if (typeof body.target === 'string') {
          const m = /^(0x[0-9a-fA-F]{1,64})::/.exec(body.target.trim());
          if (m) sink.add('object', 'package', m[1], 'ptb.commands');
          else sink.add('object', 'package', body.target, 'ptb.commands');
        }
        if (Array.isArray(body.dependencies)) {
          for (const dep of body.dependencies) {
            sink.add('object', 'package', dep, 'ptb.commands');
          }
        }
        const typeArgs = body.typeArguments ?? body.type_arguments;
        if (Array.isArray(typeArgs)) {
          for (const typeArg of typeArgs) {
            extractTypeArgPackages(typeArg, sink, 0);
          }
        }
      }
    }
  }

  // Sender + gas: sender/gas-owner are address seeds (their gas coins
  // must enumerate); explicit gas payment coins are object seeds.
  if (data.sender !== undefined && data.sender !== null) {
    sink.add('address', 'sender', data.sender, 'ptb.sender');
  }
  const gasData = asObj(data.gasData) ?? asObj(data.gas_data);
  if (gasData) {
    if (gasData.owner !== undefined && gasData.owner !== null) {
      sink.add('address', 'gas-owner', gasData.owner, 'ptb.gasData.owner');
    }
    if (gasData.payment !== undefined && gasData.payment !== null && !Array.isArray(gasData.payment)) {
      sink.add('object', 'gas-payment', gasData.payment, 'ptb.gasData.payment');
    }
    if (Array.isArray(gasData.payment)) {
      for (const payment of gasData.payment) {
        if (typeof payment === 'string') {
          sink.add('object', 'gas-payment', payment, 'ptb.gasData.payment');
          continue;
        }
        const ref = asObj(payment);
        // Missing objectId / non-object entry: invalid, never dropped.
        sink.add(
          'object',
          'gas-payment',
          ref ? ref.objectId : payment,
          'ptb.gasData.payment',
        );
      }
    }
  }
  return pureInputsIgnored;
}

/**
 * Extract every statically referenced object/address ref from one PTB
 * (or an array of PTBs): SDK `Transaction` / `getData()` output, legacy
 * JSON-RPC PTB data, ptb-helpers args, or a JSON string of any of those.
 * Pure arguments are never object refs. Malformed ids are collected in
 * `invalid`, never thrown. This is the static closure only — see
 * suggestSeedClosure for what it cannot see.
 */
export function extractPtbObjectRefs(
  ptb: unknown | unknown[],
): PtbRefExtraction {
  const invalid: InvalidSeedEntry[] = [];
  const sink = makeSink(invalid);
  let pureInputsIgnored = 0;
  const ptbs = Array.isArray(ptb) ? ptb : [ptb];
  for (const one of ptbs) {
    const data = ptbData(one, invalid);
    if (data) pureInputsIgnored += extractFromData(data, sink);
  }
  const refs = [...sink.byKey.values()];
  const warnings: string[] = [];
  const unused = refs.filter((r) => r.used === false);
  if (unused.length > 0) {
    warnings.push(
      `PTB input(s) ${unused.map((r) => r.id).join(', ')} are declared ` +
        'but never referenced by a command. They are still suggested as ' +
        'seeds (inputs resolve whether or not a command consumes them); ' +
        'drop them from the PTB if they are leftovers.',
    );
  }
  return { refs, invalid, pureInputsIgnored, warnings };
}

export interface SeedClosureInput extends SeedInput {
  /** One PTB or several (Transaction, getData() output, JSON string…). */
  ptb?: unknown;
  ptbs?: unknown[];
  /** Existing boot manifest: when given, missing/fixSnippet are deltas. */
  manifest?: SeedManifestInput | null;
  /**
   * Seed the PTB sender (and gas owner) as addresses. Default: auto —
   * seeded only when the PTB carries no explicit gas payment, because
   * without a pinned gas coin the sender's coins must enumerate. Set
   * false when the sender is funded on-fork (deal()/fresh address).
   */
  includeSenderAddress?: boolean;
  /** Seed MoveCall/Publish/Upgrade packages. Default true (pins them). */
  includePackages?: boolean;
  /** Seed explicit gas payment coins as objects. Default true. */
  includeGasPayment?: boolean;
}

export interface SeedClosureSuggestion extends SeedSuggestion {
  refs: PtbObjectRef[];
  pureInputsIgnored: number;
  /** Seeds not in `manifest` (all seeds when no manifest was given). */
  missingAddresses: string[];
  missingObjects: string[];
  missing: MissingSeed[];
  /** suiforge.toml for the full suggested seed set. */
  tomlSnippet: string;
  /** suiforge.toml adding only the missing seeds ('' when none missing). */
  fixSnippet: string;
}

/**
 * Suggest the seed closure for a test: explicit addresses/objects plus
 * every object a PTB statically references (inputs incl. shared and
 * receiving refs, MoveCall packages, type-argument packages, publish /
 * upgrade dependencies, gas payment), with the sender seeded as an
 * address only when gas must enumerate from it.
 *
 * Boundary, stated plainly: this is the *static* closure. It cannot see
 * dynamic-field / table children, objects a Move call loads by id at
 * runtime, or which coin objects sit behind an address — those still
 * need explicit seeds (object ids preferred) or a seeded address.
 */
export function suggestSeedClosure(
  input: SeedClosureInput = {},
): SeedClosureSuggestion {
  const ptbs = [
    ...(input.ptb !== undefined ? [input.ptb] : []),
    ...(input.ptbs ?? []),
  ];
  const extraction = extractPtbObjectRefs(ptbs);
  const includePackages = input.includePackages ?? true;
  const includeGasPayment = input.includeGasPayment ?? true;
  // Wave 8 Track 6: the sender decision is per-PTB. One PTB pinning a
  // gas coin must not unseed another PTB's sender, whose gas coins
  // still have to enumerate.
  const senderAddressesToSeed = new Set<string>();
  let anySenderSkippedForGas = false;
  for (const one of ptbs) {
    const per = extractPtbObjectRefs([one]);
    const perHasGas = per.refs.some((r) => r.roles.includes('gas-payment'));
    const includeThis =
      input.includeSenderAddress ?? !perHasGas;
    for (const ref of per.refs) {
      if (ref.kind !== 'address') continue;
      if (includeThis) senderAddressesToSeed.add(ref.id);
      else if (perHasGas && input.includeSenderAddress === undefined) {
        anySenderSkippedForGas = true;
      }
    }
  }

  const ptbAddresses: string[] = [];
  const ptbObjects: string[] = [];
  for (const ref of extraction.refs) {
    if (ref.kind === 'address') {
      if (senderAddressesToSeed.has(ref.id)) ptbAddresses.push(ref.id);
      continue;
    }
    const isPackage = ref.roles.every(
      (r) => r === 'package' || r === 'type-argument-package',
    );
    if (isPackage && !includePackages) continue;
    const isGasOnly = ref.roles.every((r) => r === 'gas-payment');
    if (isGasOnly && !includeGasPayment) continue;
    ptbObjects.push(ref.id);
  }

  const base = suggestSeeds({
    // toEntries may carry malformed entries; suggestSeeds collects them.
    addresses: [...toEntries(input.addresses), ...ptbAddresses] as string[],
    objects: input.objects,
    ptbObjectIds: [...toEntries(input.ptbObjectIds), ...ptbObjects] as string[],
  });

  const invalid = [...base.invalid, ...extraction.invalid];
  const warnings = [...base.warnings, ...extraction.warnings];
  if (ptbs.length > 0) {
    warnings.push(
      'Seed closure is static only: PTB inputs/packages/gas are covered, ' +
        'but dynamic-field/table children, objects loaded by id inside ' +
        'Move, and coins behind an address are not visible offline — ' +
        'seed those object IDs (preferred) or the owning address too.',
    );
  }
  if (
    extraction.refs.some(
      (r) => r.kind === 'address' && !senderAddressesToSeed.has(r.id),
    )
  ) {
    warnings.push(
      anySenderSkippedForGas && input.includeSenderAddress === undefined
        ? 'Sender not seeded as an address: the PTB pins an explicit gas ' +
            'payment coin, so sender enumeration is not needed for gas. ' +
            'Seed the sender only if the test enumerates its objects.'
        : 'Sender/gas-owner not seeded as addresses (includeSenderAddress ' +
            'is false): correct only if the sender is funded on-fork or ' +
            'its enumeration is never read.',
    );
  }
  const systemRefs = extraction.refs.filter(
    (r) => r.system && ptbObjects.includes(r.id),
  );
  if (systemRefs.length > 0) {
    warnings.push(
      `System id(s) ${systemRefs.map((r) => r.id).join(', ')} included ` +
        'in seed_objects (Clock/framework/etc. — cheap to pin; drop them ' +
        'only if the fork is known to resolve them unseeded).',
    );
  }
  if (extraction.invalid.length > 0) {
    warnings.push(
      `${extraction.invalid.length} malformed PTB ref(s) dropped; see ` +
        '`invalid` — the closure is incomplete until they are fixed.',
    );
  }

  const preflight = preflightSeedCheck(input.manifest ?? null, {
    seedAddresses: base.seedAddresses,
    seedObjects: base.seedObjects,
  });
  const hasManifest = input.manifest !== undefined && input.manifest !== null;

  return {
    ok: invalid.length === 0,
    seedAddresses: base.seedAddresses,
    seedObjects: base.seedObjects,
    invalid,
    warnings,
    duplicatesRemoved: base.duplicatesRemoved,
    refs: extraction.refs,
    pureInputsIgnored: extraction.pureInputsIgnored,
    missingAddresses: preflight.missingAddresses,
    missingObjects: preflight.missingObjects,
    missing: preflight.missing,
    tomlSnippet: formatSeedTomlSnippet({
      seedAddresses: base.seedAddresses,
      seedObjects: base.seedObjects,
    }),
    fixSnippet: hasManifest
      ? preflight.fixSnippet
      : formatSeedTomlSnippet({
          seedAddresses: base.seedAddresses,
          seedObjects: base.seedObjects,
        }),
  };
}

// ---------------------------------------------------------------------------
// Loud unseeded errors
// ---------------------------------------------------------------------------

/**
 * Thrown by assertSeeded / toLoudUnseededError. Carries the structured
 * missing set and the paste-ready fix so callers can render it without
 * re-parsing the message. The message itself is deliberately loud: an
 * unseeded read must never look like an empty-but-valid result.
 */
export class UnseededError extends Error {
  readonly code: 'UNSEEDED' | 'SEED_MANIFEST_MISMATCH';
  readonly missing: MissingSeed[];
  readonly missingAddresses: string[];
  readonly missingObjects: string[];
  readonly fixSnippet: string;

  constructor(
    message: string,
    details: {
      code?: 'UNSEEDED' | 'SEED_MANIFEST_MISMATCH';
      missing?: MissingSeed[];
      fixSnippet?: string;
      cause?: unknown;
    } = {},
  ) {
    super(message, details.cause !== undefined ? { cause: details.cause } : undefined);
    this.name = 'UnseededError';
    this.code = details.code ?? 'UNSEEDED';
    this.missing = details.missing ?? [];
    this.missingAddresses = this.missing
      .filter((m) => m.kind === 'address')
      .map((m) => m.id);
    this.missingObjects = this.missing
      .filter((m) => m.kind === 'object')
      .map((m) => m.id);
    this.fixSnippet = details.fixSnippet ?? '';
  }
}

/**
 * Preflight gate: return the preflight when the manifest covers every
 * required seed, otherwise throw a loud UnseededError naming each
 * missing seed with the suiforge.toml fix. Use before boot / before a
 * seed-bounded read so "not seeded" can never masquerade as "empty".
 */
export function assertSeeded(
  manifest: SeedManifestInput | null | undefined,
  required: RequiredSeedsInput = {},
): SeedPreflight {
  const preflight = preflightSeedCheck(manifest, required);
  if (preflight.ok) return preflight;
  const lines = [
    `SuiForge: NOT SEEDED — ${preflight.missing.length} required seed(s) ` +
      'missing from the boot manifest. Enumeration/balances on the fork ' +
      'are seed-bounded: unseeded state reads silently empty, which is ' +
      '"not seeded", not "holds nothing". Refusing to continue.',
  ];
  if (preflight.missingAddresses.length > 0) {
    lines.push(`Missing seed_addresses: ${preflight.missingAddresses.join(', ')}`);
  }
  if (preflight.missingObjects.length > 0) {
    lines.push(`Missing seed_objects: ${preflight.missingObjects.join(', ')}`);
  }
  for (const warning of preflight.warnings) lines.push(`Warning: ${warning}`);
  if (preflight.fixSnippet) lines.push('', preflight.fixSnippet);
  throw new UnseededError(lines.join('\n'), {
    missing: preflight.missing,
    fixSnippet: preflight.fixSnippet,
  });
}

/** Render a classified missing-seed failure as a loud, fix-carrying text. */
export function explainMissingSeedError(err: unknown): string | null {
  const c = classifyMissingSeedError(err);
  if (!c) return null;
  const header =
    c.kind === 'seed-manifest-mismatch'
      ? 'SuiForge: SEED MANIFEST MISMATCH — the data dir pins a different seed scope.'
      : `SuiForge: NOT SEEDED (${c.confidence} confidence) — this failure ` +
        'is a missing boot seed, not an empty result.';
  const lines = [header, `Original error: ${c.message}`, c.hint];
  if (c.fixSnippet) lines.push('', c.fixSnippet);
  return lines.join('\n');
}

/**
 * Convert a missing-seed failure into a loud UnseededError (original
 * error preserved as `cause`); pass any other error through unchanged
 * so real Move aborts etc. are never relabelled as seeding problems.
 */
export function toLoudUnseededError(err: unknown): Error {
  const c = classifyMissingSeedError(err);
  if (!c) return err instanceof Error ? err : new Error(String(err));
  const explained = explainMissingSeedError(err) as string;
  return new UnseededError(explained, {
    code:
      c.kind === 'seed-manifest-mismatch'
        ? 'SEED_MANIFEST_MISMATCH'
        : 'UNSEEDED',
    missing: c.ids.map((id) => ({
      kind: c.seedKind === 'address' ? ('address' as const) : ('object' as const),
      id,
    })),
    fixSnippet: c.fixSnippet,
    cause: err,
  });
}
