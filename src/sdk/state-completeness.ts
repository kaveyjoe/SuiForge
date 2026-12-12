/**
 * STATE_COMPLETENESS indicator (Wave 10, SFR-05/06).
 *
 * Seed-bounded enumeration (N8) means an unseeded address reads empty:
 * a balance assertion `expectBalance(fork, unseeded, SUI, 0n)` used to
 * pass silently, indistinguishable from a proven drain/empty account.
 * This module is the pure, shared derivation behind:
 *  - `fork.stateCompleteness` (live snapshot, SDK),
 *  - the `stateCompleteness` field materialised into EVERY run record
 *    by writeRunRecord (report layer), and
 *  - the `## STATE_COMPLETENESS` section in every generated report,
 *    including legacy records that predate the field (derived from
 *    seed manifest + seedVerification + journal, never assumed clean).
 *
 * Status vocabulary (deliberately never "complete" unqualified — seed
 * enumeration can never prove protocol completeness, e.g. dynamic-field
 * children of a seeded parent do not enumerate):
 *  - 'seeded-enumerated': manifest known, every seeded address checked
 *    non-empty (or none seeded), seeded objects verified present (or
 *    none seeded), and no unseeded-read / dynamic-field-limit warnings
 *    were recorded during the run.
 *  - 'incomplete': something concrete is missing/unproven — a seeded
 *    address enumerated empty/unverifiable or was never checked, a
 *    seeded object was never verified, an unseeded (or seed-status
 *    unknown) balance assertion/read was recorded, or a dynamic-field
 *    limit truncated a walk.
 *  - 'unknown': the seed manifest itself is unknown (attach without a
 *    verifiable manifest) and no concrete warning was recorded. Reads
 *    may have been seed-bounded; nothing here proves otherwise.
 *
 * Leaf module: no imports, so the report layer can use it without
 * depending on the SDK runtime.
 */

export type StateCompletenessStatus =
  | 'seeded-enumerated'
  | 'incomplete'
  | 'unknown';

export interface SeedVerificationEntry {
  address: string;
  empty: boolean;
  unverifiable: boolean;
  objects?: number | null;
  balances?: number | null;
  error?: string;
}

/** A read/assertion against state not proven seeded. Deduped by
 *  kind+id in snapshots; `count` is how many times it happened. */
export interface UnseededReadWarning {
  kind: 'balance' | 'balance-assertion' | 'object' | 'owned-objects' | 'dynamic-fields' | string;
  address?: string;
  objectId?: string;
  /** 'unseeded' = manifest known and id absent; 'unknown' = manifest
   *  unknown, so seeded-ness could not be proven either way. */
  seedStatus: 'unseeded' | 'unknown';
  detail: string;
  at: string;
  count: number;
}

export interface DynamicFieldLimitHit {
  kind: 'maxDepth' | 'maxObjects' | 'page-cap' | 'limit' | 'truncated' | string;
  parentId?: string;
  detail: string;
  at: string;
  count: number;
}

/** Reads whose seed status was unknown but which made no claim
 *  (plain balance/object reads): counted, not warned, so internal
 *  gas/deal reads do not spam — the status stays 'unknown'. */
export interface UnknownSeedStatusRead {
  kind: string;
  address?: string;
  objectId?: string;
  count: number;
}

export interface StateCompleteness {
  indicator: 'STATE_COMPLETENESS';
  status: StateCompletenessStatus;
  /** True when the boot seed manifest is known (owned boot, verified
   *  attach manifest, or declareSeedManifest). False = unknown. */
  manifestKnown: boolean;
  seedAddresses: string[] | null;
  seedObjects: string[] | null;
  /** True = every seeded address enumerated non-empty (vacuously true
   *  when none seeded and manifest known); false = at least one empty,
   *  unverifiable, or never checked; null = manifest unknown. */
  seededAddressesEnumeratedNonEmpty: boolean | null;
  /** True = every seeded object verified present (vacuously true when
   *  none seeded and manifest known); false = seeded but unverified;
   *  null = manifest unknown. */
  seededObjectsVerified: boolean | null;
  seedVerification: SeedVerificationEntry[] | null;
  unseededReads: UnseededReadWarning[];
  dynamicFieldLimits: DynamicFieldLimitHit[];
  unknownSeedStatusReads: UnknownSeedStatusRead[];
  /** Human-readable reasons the status is not 'seeded-enumerated'. */
  warnings: string[];
}

export interface StateCompletenessInput {
  seedAddresses?: readonly string[] | null;
  seedObjects?: readonly string[] | null;
  /** Defaults to both manifests being non-null arrays. */
  manifestKnown?: boolean;
  seedVerification?: readonly SeedVerificationEntry[] | null;
  seededObjectsVerified?: boolean | null;
  unseededReads?: readonly UnseededReadWarning[];
  dynamicFieldLimits?: readonly DynamicFieldLimitHit[];
  unknownSeedStatusReads?: readonly UnknownSeedStatusRead[];
}

const normId = (v: unknown): string | null =>
  typeof v === 'string' && /^0x[0-9a-fA-F]{1,64}$/.test(v.trim())
    ? `0x${v.trim().slice(2).toLowerCase().padStart(64, '0')}`
    : null;

const idList = (v: unknown): string[] | null =>
  Array.isArray(v)
    ? [...new Set(v.map(normId).filter((x): x is string => x !== null))]
    : null;

function dedupeWarnings(
  list: readonly UnseededReadWarning[] | undefined,
): UnseededReadWarning[] {
  const byKey = new Map<string, UnseededReadWarning>();
  for (const w of list ?? []) {
    if (!w || typeof w !== 'object') continue;
    const address = normId(w.address) ?? undefined;
    const objectId = normId(w.objectId) ?? undefined;
    const entry: UnseededReadWarning = {
      kind: typeof w.kind === 'string' && w.kind ? w.kind : 'read',
      ...(address ? { address } : {}),
      ...(objectId ? { objectId } : {}),
      seedStatus: w.seedStatus === 'unseeded' ? 'unseeded' : 'unknown',
      detail: typeof w.detail === 'string' ? w.detail : '',
      at: typeof w.at === 'string' ? w.at : '',
      count:
        typeof w.count === 'number' && Number.isSafeInteger(w.count) && w.count > 0
          ? w.count
          : 1,
    };
    const key = `${entry.kind}|${address ?? ''}|${objectId ?? ''}|${entry.seedStatus}`;
    const prior = byKey.get(key);
    if (prior) prior.count = Math.max(prior.count, entry.count);
    else byKey.set(key, entry);
  }
  return [...byKey.values()];
}

function dedupeLimits(
  list: readonly DynamicFieldLimitHit[] | undefined,
): DynamicFieldLimitHit[] {
  const byKey = new Map<string, DynamicFieldLimitHit>();
  for (const w of list ?? []) {
    if (!w || typeof w !== 'object') continue;
    const parentId = normId(w.parentId) ?? undefined;
    const entry: DynamicFieldLimitHit = {
      kind: typeof w.kind === 'string' && w.kind ? w.kind : 'truncated',
      ...(parentId ? { parentId } : {}),
      detail: typeof w.detail === 'string' ? w.detail : '',
      at: typeof w.at === 'string' ? w.at : '',
      count:
        typeof w.count === 'number' && Number.isSafeInteger(w.count) && w.count > 0
          ? w.count
          : 1,
    };
    const key = `${entry.kind}|${parentId ?? ''}`;
    const prior = byKey.get(key);
    if (prior) prior.count = Math.max(prior.count, entry.count);
    else byKey.set(key, entry);
  }
  return [...byKey.values()];
}

function dedupeUnknown(
  list: readonly UnknownSeedStatusRead[] | undefined,
): UnknownSeedStatusRead[] {
  const byKey = new Map<string, UnknownSeedStatusRead>();
  for (const w of list ?? []) {
    if (!w || typeof w !== 'object') continue;
    const address = normId(w.address) ?? undefined;
    const objectId = normId(w.objectId) ?? undefined;
    const kind = typeof w.kind === 'string' && w.kind ? w.kind : 'read';
    const count =
      typeof w.count === 'number' && Number.isSafeInteger(w.count) && w.count > 0
        ? w.count
        : 1;
    const key = `${kind}|${address ?? ''}|${objectId ?? ''}`;
    const prior = byKey.get(key);
    if (prior) prior.count = Math.max(prior.count, count);
    else
      byKey.set(key, {
        kind,
        ...(address ? { address } : {}),
        ...(objectId ? { objectId } : {}),
        count,
      });
  }
  return [...byKey.values()];
}

/** Derive the indicator from manifest + verification + tracked reads. */
export function deriveStateCompleteness(
  input: StateCompletenessInput,
): StateCompleteness {
  const seedAddresses = idList(input.seedAddresses);
  const seedObjects = idList(input.seedObjects);
  const manifestKnown =
    input.manifestKnown ?? (seedAddresses !== null && seedObjects !== null);
  const seedVerification: SeedVerificationEntry[] | null = Array.isArray(
    input.seedVerification,
  )
    ? input.seedVerification
        .filter((c) => c && typeof c === 'object' && normId(c.address))
        .map((c) => ({
          address: normId(c.address) as string,
          empty: c.empty === true,
          unverifiable: c.unverifiable === true,
          ...(c.objects !== undefined ? { objects: c.objects } : {}),
          ...(c.balances !== undefined ? { balances: c.balances } : {}),
          ...(typeof c.error === 'string' ? { error: c.error } : {}),
        }))
    : null;
  const unseededReads = dedupeWarnings(input.unseededReads);
  const dynamicFieldLimits = dedupeLimits(input.dynamicFieldLimits);
  const unknownSeedStatusReads = dedupeUnknown(input.unknownSeedStatusReads);
  const warnings: string[] = [];

  let seededAddressesEnumeratedNonEmpty: boolean | null = null;
  if (manifestKnown && seedAddresses !== null) {
    if (seedAddresses.length === 0) {
      seededAddressesEnumeratedNonEmpty = true;
    } else {
      const checked = new Map(
        (seedVerification ?? []).map((c) => [c.address, c]),
      );
      const bad = seedAddresses.filter((a) => {
        const c = checked.get(a);
        return !c || c.empty || c.unverifiable;
      });
      seededAddressesEnumeratedNonEmpty = bad.length === 0;
      for (const a of bad) {
        const c = checked.get(a);
        warnings.push(
          !c
            ? `seeded address ${a} was never enumeration-checked (seedVerification missing)`
            : c.unverifiable
              ? `seeded address ${a} is UNVERIFIABLE${c.error ? ` (${c.error})` : ''}`
              : `seeded address ${a} enumerates EMPTY (no owned objects, no balances)`,
        );
      }
    }
  } else if (seedVerification) {
    // Manifest unknown, but a check ran: bad entries are concrete.
    for (const c of seedVerification) {
      if (c.empty || c.unverifiable) {
        warnings.push(
          `checked address ${c.address} enumerates ${c.unverifiable ? 'UNVERIFIABLE' : 'EMPTY'}`,
        );
      }
    }
  }

  let seededObjectsVerified: boolean | null = null;
  if (manifestKnown && seedObjects !== null) {
    if (seedObjects.length === 0) seededObjectsVerified = true;
    else if (input.seededObjectsVerified === true) seededObjectsVerified = true;
    else {
      seededObjectsVerified = false;
      warnings.push(
        `${seedObjects.length} seeded object(s) were not verified present in fork state (verifySeedObjects not recorded)`,
      );
    }
  } else if (typeof input.seededObjectsVerified === 'boolean') {
    seededObjectsVerified = input.seededObjectsVerified;
  }

  for (const w of unseededReads) {
    warnings.push(
      `${w.kind} read of ${w.seedStatus === 'unseeded' ? 'unseeded' : 'seed-status-unknown'} ` +
        `${w.address ?? w.objectId ?? '(unknown id)'} x${w.count} — seed-bounded: ` +
        'empty/zero here does not prove empty/zero at the pin',
    );
  }
  for (const l of dynamicFieldLimits) {
    warnings.push(
      `dynamic-field limit hit (${l.kind}${l.parentId ? ` parent=${l.parentId}` : ''}) x${l.count} — walk truncated, not complete`,
    );
  }
  if (!manifestKnown) {
    warnings.push(
      'seed manifest unknown (attach without a verifiable manifest, or legacy record): ' +
        'seed-bounded reads cannot be distinguished from true empty/zero',
    );
  }
  if (unknownSeedStatusReads.length > 0) {
    warnings.push(
      `${unknownSeedStatusReads.length} read target(s) had unknown seed status (manifest unknown)`,
    );
  }

  const concreteIncomplete =
    seededAddressesEnumeratedNonEmpty === false ||
    seededObjectsVerified === false ||
    unseededReads.length > 0 ||
    dynamicFieldLimits.length > 0 ||
    (seedVerification?.some((c) => c.empty || c.unverifiable) ?? false);
  const status: StateCompletenessStatus = concreteIncomplete
    ? 'incomplete'
    : !manifestKnown
      ? 'unknown'
      : 'seeded-enumerated';

  return {
    indicator: 'STATE_COMPLETENESS',
    status,
    manifestKnown,
    seedAddresses: manifestKnown ? seedAddresses : seedAddresses,
    seedObjects: manifestKnown ? seedObjects : seedObjects,
    seededAddressesEnumeratedNonEmpty,
    seededObjectsVerified,
    seedVerification,
    unseededReads,
    dynamicFieldLimits,
    unknownSeedStatusReads,
    warnings,
  };
}

/**
 * Derive from a run record, merging any stored snapshot with the
 * record's own manifest/seedVerification and journal evidence
 * ('unseeded-read' / 'dynamic-field-limit' entries). A stored
 * 'seeded-enumerated' claim contradicted by the journal or by bad
 * seed verification is downgraded — the stored status is never trusted.
 */
export function stateCompletenessFromRecord(rec: unknown): StateCompleteness {
  const r = (rec ?? {}) as Record<string, unknown>;
  const stored = (
    r.stateCompleteness && typeof r.stateCompleteness === 'object'
      ? (r.stateCompleteness as Record<string, unknown>)
      : {}
  ) as Partial<StateCompleteness>;
  const journal = Array.isArray(r.journal) ? r.journal : [];
  const journalReads: UnseededReadWarning[] = [];
  const journalLimits: DynamicFieldLimitHit[] = [];
  for (const raw of journal) {
    if (!raw || typeof raw !== 'object') continue;
    const e = raw as Record<string, unknown>;
    const kind = typeof e.kind === 'string' ? e.kind : '';
    const detail = typeof e.detail === 'string' ? e.detail : '';
    const at = typeof e.at === 'string' ? e.at : '';
    if (kind === 'unseeded-read') {
      const get = (k: string) =>
        new RegExp(`(?:^|\\s)${k}=([^\\s]+)`).exec(detail)?.[1];
      journalReads.push({
        kind: get('kind') ?? 'read',
        ...(get('address') ? { address: get('address') } : {}),
        ...(get('objectId') ? { objectId: get('objectId') } : {}),
        seedStatus: get('seedStatus') === 'unseeded' ? 'unseeded' : 'unknown',
        detail,
        at,
        count: 1,
      });
    } else if (kind === 'dynamic-field-limit') {
      const get = (k: string) =>
        new RegExp(`(?:^|\\s)${k}=([^\\s]+)`).exec(detail)?.[1];
      journalLimits.push({
        kind: get('kind') ?? 'truncated',
        ...(get('parent') ? { parentId: get('parent') } : {}),
        detail,
        at,
        count: 1,
      });
    }
  }
  // Record manifest is authoritative; stored manifest only fills gaps
  // (e.g. writeRunRecord called with a fork snapshot but no manifest
  // fields — still never upgrades null/unknown to known silently:
  // manifestKnown requires the record fields or an explicit stored
  // manifestKnown with both lists present).
  const seedAddresses =
    r.seedAddresses !== undefined ? r.seedAddresses : stored.seedAddresses;
  const seedObjects =
    r.seedObjects !== undefined ? r.seedObjects : stored.seedObjects;
  const manifestKnown =
    Array.isArray(seedAddresses) &&
    Array.isArray(seedObjects) &&
    (r.seedAddresses !== undefined || stored.manifestKnown === true);
  return deriveStateCompleteness({
    seedAddresses: seedAddresses as string[] | null | undefined,
    seedObjects: seedObjects as string[] | null | undefined,
    manifestKnown,
    seedVerification: (Array.isArray(r.seedVerification)
      ? r.seedVerification
      : stored.seedVerification) as SeedVerificationEntry[] | null | undefined,
    seededObjectsVerified:
      typeof stored.seededObjectsVerified === 'boolean'
        ? stored.seededObjectsVerified
        : null,
    unseededReads: [
      ...((stored.unseededReads as UnseededReadWarning[]) ?? []),
      ...journalReads,
    ],
    dynamicFieldLimits: [
      ...((stored.dynamicFieldLimits as DynamicFieldLimitHit[]) ?? []),
      ...journalLimits,
    ],
    unknownSeedStatusReads:
      (stored.unknownSeedStatusReads as UnknownSeedStatusRead[]) ?? [],
  });
}

const isObj = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === 'object' && !Array.isArray(v);

/** Shape-validate a stored indicator (read/write path). Throws on
 *  malformed shapes so a forged indicator is refused, not rendered. */
export function validateStateCompleteness(v: unknown, where: string): void {
  if (!isObj(v)) throw new Error(`${where}: "stateCompleteness" must be an object`);
  if (v.indicator !== 'STATE_COMPLETENESS') {
    throw new Error(`${where}: "stateCompleteness.indicator" must be "STATE_COMPLETENESS"`);
  }
  if (!['seeded-enumerated', 'incomplete', 'unknown'].includes(v.status as string)) {
    throw new Error(`${where}: "stateCompleteness.status" is invalid`);
  }
  if (typeof v.manifestKnown !== 'boolean') {
    throw new Error(`${where}: "stateCompleteness.manifestKnown" must be a boolean`);
  }
  for (const f of ['seedAddresses', 'seedObjects'] as const) {
    if (v[f] !== null && (!Array.isArray(v[f]) || (v[f] as unknown[]).some((x) => !normId(x)))) {
      throw new Error(`${where}: "stateCompleteness.${f}" must be null or an array of ids`);
    }
  }
  for (const f of ['seededAddressesEnumeratedNonEmpty', 'seededObjectsVerified'] as const) {
    if (v[f] !== null && typeof v[f] !== 'boolean') {
      throw new Error(`${where}: "stateCompleteness.${f}" must be a boolean or null`);
    }
  }
  for (const f of ['unseededReads', 'dynamicFieldLimits', 'unknownSeedStatusReads', 'warnings'] as const) {
    if (!Array.isArray(v[f])) {
      throw new Error(`${where}: "stateCompleteness.${f}" must be an array`);
    }
  }
  if ((v.warnings as unknown[]).some((x) => typeof x !== 'string')) {
    throw new Error(`${where}: "stateCompleteness.warnings" must be strings`);
  }
  for (const w of v.unseededReads as unknown[]) {
    if (!isObj(w) || typeof w.kind !== 'string' || typeof w.detail !== 'string' ||
        !['unseeded', 'unknown'].includes(w.seedStatus as string) ||
        typeof w.count !== 'number') {
      throw new Error(`${where}: malformed "stateCompleteness.unseededReads" entry`);
    }
  }
  for (const w of v.dynamicFieldLimits as unknown[]) {
    if (!isObj(w) || typeof w.kind !== 'string' || typeof w.detail !== 'string' ||
        typeof w.count !== 'number') {
      throw new Error(`${where}: malformed "stateCompleteness.dynamicFieldLimits" entry`);
    }
  }
  if (v.seedVerification !== null && v.seedVerification !== undefined &&
      !Array.isArray(v.seedVerification)) {
    throw new Error(`${where}: "stateCompleteness.seedVerification" must be an array or null`);
  }
}
