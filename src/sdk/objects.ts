/**
 * Shared typed `core.getObjects` wrapper (Wave 4, gaps 1–3).
 *
 * One place that knows how the gRPC core client shapes objects and
 * owners, so input resolution (Gap 3), TreasuryCap verification
 * (Gap 1), and dynamic-field reads (Gap 2) stop re-parsing owner
 * spellings independently. `src/move`'s `resolveObjectArg` delegates
 * here too. Leaf module: imports only the internal client registry
 * (itself dependency-free apart from node:async_hooks), so
 * `dynamic-fields.ts` can use it without a cycle. A real Fork's RPC
 * client is #private (SFR-01); fetchObjects(fork, …) resolves it
 * through that registry, never a public `fork.client` read.
 *
 * Owner shapes from @mysten/sui 1.45.2 gRPC `mapOwner`
 * (experimental/types.d.ts): `{$kind:'AddressOwner', AddressOwner}`,
 * `{$kind:'ObjectOwner', ObjectOwner}`,
 * `{$kind:'Shared', Shared:{initialSharedVersion}}`,
 * `{$kind:'Immutable', Immutable:true}`,
 * `{$kind:'ConsensusAddressOwner', ConsensusAddressOwner:{owner,
 * startVersion}}`, or null. Legacy spellings (`{AddressOwner: addr}`
 * without `$kind`, `{shared:{…}}`, `{kind:'IMMUTABLE'}`) are also
 * accepted because mocks and older clients produce them.
 */

import { clientOfForkOrClient } from './internal.js';

/** Normalize a Sui address/object id to 0x + 64 lowercase hex. */
export function normalizeObjectId(id: string): string {
  const a = typeof id === 'string' ? id.trim() : '';
  if (!/^0x[0-9a-fA-F]{1,64}$/.test(a)) {
    throw new Error(
      `SuiForge: invalid Sui address ${JSON.stringify(id)} ` +
        '(expected 0x-prefixed hex, <= 32 bytes)',
    );
  }
  return `0x${a.slice(2).toLowerCase().padStart(64, '0')}`;
}

export type ObjectOwnerInfo =
  | { kind: 'address'; address: string }
  | { kind: 'object'; address: string }
  | { kind: 'shared'; initialSharedVersion: string }
  | { kind: 'consensus'; address: string; startVersion: string }
  | { kind: 'immutable' }
  | { kind: 'unknown' };

export interface FetchedObject {
  objectId: string;
  version: string;
  digest: string;
  type?: string;
  owner: ObjectOwnerInfo;
  /** The raw object as the client returned it (content, etc.). */
  raw: any;
}

export interface FetchObjectsResult {
  objects: Map<string, FetchedObject>;
  missing: { objectId: string; error?: string }[];
}

function tryNormalize(value: unknown): string | undefined {
  if (typeof value !== 'string') return undefined;
  try {
    return normalizeObjectId(value);
  } catch {
    return undefined;
  }
}

function versionString(value: unknown): string | undefined {
  if (typeof value === 'bigint') return value >= 0n ? value.toString() : undefined;
  if (typeof value === 'number') {
    return Number.isSafeInteger(value) && value >= 0 ? String(value) : undefined;
  }
  if (typeof value === 'string' && /^\d+$/.test(value.trim())) {
    return value.trim();
  }
  return undefined;
}

type OwnerKindName = 'address' | 'object' | 'shared' | 'consensus' | 'immutable';

function ownerKindName(value: unknown): OwnerKindName | undefined {
  if (typeof value === 'number') {
    // sui.rpc.v2 OwnerKind: 1 address, 2 object, 3 shared,
    // 4 immutable, 5 consensus-address (raw gRPC shape
    // { kind, address, version }). Wave 9 c14: only 4 was handled,
    // so kind:2/kind:5 fell through to `owner.address` and resolved
    // receiving/consensus objects as plain owned, and kind:3
    // resolved shared as unknown -> owned downstream.
    return ({ 1: 'address', 2: 'object', 3: 'shared', 4: 'immutable', 5: 'consensus' } as const)[
      value as 1 | 2 | 3 | 4 | 5
    ];
  }
  if (typeof value !== 'string') return undefined;
  switch (value.trim().toLowerCase().replace(/[\s_-]+/g, '')) {
    case 'address':
    case 'addressowner':
      return 'address';
    case 'object':
    case 'objectowner':
      return 'object';
    case 'shared':
      return 'shared';
    case 'immutable':
      return 'immutable';
    case 'consensus':
    case 'consensusaddress':
    case 'consensusaddressowner':
      return 'consensus';
    default:
      return undefined;
  }
}

/**
 * Parse any owner spelling the fork client / mocks produce.
 *
 * Contradictory spellings are `unknown`, never a precedence guess
 * (Wave 9 c14): `{$kind:'AddressOwner', AddressOwner, Shared:{…}}`
 * previously resolved as shared, and `{$kind:'Shared', Shared:{},
 * AddressOwner}` as owned — either substitution builds a PTB input
 * of the wrong kind. Callers that build inputs refuse `unknown`.
 */
export function parseObjectOwner(owner: any): ObjectOwnerInfo {
  if (owner === null || owner === undefined) return { kind: 'unknown' };
  if (typeof owner === 'string') {
    if (/^immutable$/i.test(owner.trim())) return { kind: 'immutable' };
    const address = tryNormalize(owner);
    return address ? { kind: 'address', address } : { kind: 'unknown' };
  }
  if (typeof owner !== 'object' || Array.isArray(owner)) {
    return { kind: 'unknown' };
  }

  const signals = new Set<OwnerKindName>();
  const declared = ownerKindName(owner.$kind) ?? ownerKindName(owner.kind);
  if (owner.$kind !== undefined && ownerKindName(owner.$kind) === undefined) {
    return { kind: 'unknown' };
  }
  if (owner.kind !== undefined && ownerKindName(owner.kind) === undefined) {
    return { kind: 'unknown' };
  }
  if (
    owner.$kind !== undefined &&
    owner.kind !== undefined &&
    ownerKindName(owner.$kind) !== ownerKindName(owner.kind)
  ) {
    return { kind: 'unknown' };
  }
  if (declared) signals.add(declared);
  if (owner.Shared !== undefined || owner.shared !== undefined ||
      owner.initialSharedVersion !== undefined ||
      owner.initial_shared_version !== undefined) signals.add('shared');
  if (owner.ConsensusAddressOwner !== undefined ||
      owner.consensusAddressOwner !== undefined) signals.add('consensus');
  if (owner.Immutable !== undefined && owner.Immutable !== false) {
    signals.add('immutable');
  }
  if (owner.ObjectOwner !== undefined || owner.objectOwner !== undefined) {
    signals.add('object');
  }
  if (owner.AddressOwner !== undefined || owner.addressOwner !== undefined) {
    signals.add('address');
  }
  // Bare { address } is an address owner only when nothing else
  // claims the object; with a kind it is that kind's payload.
  if (signals.size === 0 && owner.address !== undefined) signals.add('address');
  if (signals.size !== 1) return { kind: 'unknown' };
  const kind = [...signals][0] as OwnerKindName;

  const addrOf = (v: any): string | undefined =>
    tryNormalize(typeof v === 'string' ? v : v?.address ?? v?.owner);
  // Alias fields naming different values are contradictory, not a
  // precedence choice.
  const pickAddr = (...candidates: (string | undefined)[]): string | undefined => {
    const set = new Set(candidates.filter((c) => c !== undefined));
    return set.size === 1 ? [...set][0] : undefined;
  };
  const pickVersion = (...candidates: unknown[]): string | undefined => {
    const set = new Set(
      candidates
        .filter((c) => c !== undefined && c !== null)
        .map((c) => versionString(c)),
    );
    return set.size === 1 ? [...set][0] : undefined;
  };
  switch (kind) {
    case 'shared': {
      const initialSharedVersion = pickVersion(
        owner.Shared?.initialSharedVersion,
        owner.Shared?.initial_shared_version,
        owner.shared?.initialSharedVersion,
        owner.shared?.initial_shared_version,
        owner.initialSharedVersion,
        owner.initial_shared_version,
        // Raw gRPC { kind: 3, version } only: a bare `version` beside
        // a $kind/Shared payload is the object's current version,
        // never its initial shared version.
        owner.kind !== undefined ? owner.version : undefined,
      );
      return initialSharedVersion !== undefined && initialSharedVersion !== '0'
        ? { kind: 'shared', initialSharedVersion }
        : { kind: 'unknown' };
    }
    case 'consensus': {
      const consensus = owner.ConsensusAddressOwner ?? owner.consensusAddressOwner;
      const address = pickAddr(addrOf(consensus), tryNormalize(owner.address));
      const startVersion = pickVersion(
        consensus?.startVersion,
        consensus?.start_version,
        consensus?.initialSharedVersion,
        owner.startVersion,
        owner.kind !== undefined ? owner.version : undefined,
      );
      // No address = not a consensus owner we can name; previously
      // this degraded to plain shared, losing the owner entirely.
      return address && startVersion !== undefined && startVersion !== '0'
        ? { kind: 'consensus', address, startVersion }
        : { kind: 'unknown' };
    }
    case 'immutable':
      return { kind: 'immutable' };
    case 'object': {
      const address = pickAddr(
        addrOf(owner.ObjectOwner),
        addrOf(owner.objectOwner),
        tryNormalize(owner.address),
      );
      return address ? { kind: 'object', address } : { kind: 'unknown' };
    }
    case 'address': {
      const address = pickAddr(
        addrOf(owner.AddressOwner),
        addrOf(owner.addressOwner),
        tryNormalize(owner.address),
      );
      return address ? { kind: 'address', address } : { kind: 'unknown' };
    }
  }
}

function coreOf(forkOrClient: any): any {
  const client = clientOfForkOrClient(forkOrClient);
  return client?.core ?? client;
}

/**
 * Fetch objects by id through `client.core.getObjects`, chunked at 50
 * (the core client's own chunk size; mocks may not chunk). Ids are
 * normalized and deduped. Missing/error entries are reported in
 * `missing`, never silently dropped. Throws only when the client has
 * no `getObjects` at all (or a chunk page is malformed, below).
 *
 * Wave 10: chunks run with bounded concurrency (8 in flight) instead
 * of strictly sequentially — seed verification of 10k objects was 200
 * sequential round-trips. Results are merged in chunk order, so the
 * `objects` map iteration order and `missing` order are exactly as
 * the sequential version produced; on a chunk error no new chunks
 * are launched and the lowest-index chunk error is thrown.
 */
export async function fetchObjects(
  forkOrClient: any,
  objectIds: string[],
): Promise<FetchObjectsResult> {
  const core = coreOf(forkOrClient);
  if (!core || (typeof core.getObjects !== 'function' && typeof core.getObject !== 'function')) {
    throw new Error('SuiForge: client.core.getObjects is unavailable');
  }
  const ids = [...new Set(objectIds.map((id) => normalizeObjectId(id)))];
  const chunks: string[][] = [];
  for (let i = 0; i < ids.length; i += 50) chunks.push(ids.slice(i, i + 50));
  type ChunkResult = {
    objects: [string, FetchedObject][];
    missing: { objectId: string; error?: string }[];
  };
  const fetchChunk = async (chunk: string[]): Promise<ChunkResult> => {
    const objects: [string, FetchedObject][] = [];
    const missing: { objectId: string; error?: string }[] = [];
    const res: any = typeof core.getObjects === 'function'
      ? await core.getObjects({ objectIds: chunk, include: { content: true } })
      : { objects: await Promise.all(chunk.map(async (objectId) => {
          try { const r = await core.getObject({ objectId, include: { content: true } }); return r?.object ?? r; }
          catch (e) { return e instanceof Error ? e : new Error(String(e)); }
        })) };
    // Wave 8 Track 6: a malformed/over-long page is not a partial
    // result to paper over — positional mapping would silently shift
    // objects onto the wrong ids.
    if (!Array.isArray(res?.objects)) {
      throw new Error(
        'SuiForge: client.core.getObjects returned no objects array; ' +
          'refusing to treat a malformed page as all-missing',
      );
    }
    const entries: any[] = res.objects;
    if (entries.length > chunk.length) {
      throw new Error(
        `SuiForge: client.core.getObjects returned ${entries.length} ` +
          `entries for ${chunk.length} requested ids; refusing to guess ` +
          'the positional mapping',
      );
    }
    chunk.forEach((objectId, index) => {
      const obj = entries[index];
      if (!obj || obj instanceof Error || typeof obj !== 'object') {
        missing.push({
          objectId,
          ...(obj?.message ? { error: String(obj.message) } : {}),
        });
        return;
      }
      if (obj.error !== undefined && obj.error !== null) {
        missing.push({
          objectId,
          error: String(obj.error?.message ?? obj.error),
        });
        return;
      }
      // Identity: an entry that names a different object must never be
      // served under the requested id (verify/resolve would then
      // compare/substitute the wrong object).
      // Alias identity fields must agree: id naming the requested
      // object while objectId names another is a mismatched entry,
      // not a precedence choice (Wave 9 c14).
      const declaredIds = [obj.id, obj.objectId].filter(
        (v) => v !== undefined && v !== null,
      );
      if (
        declaredIds.length > 1 &&
        new Set(declaredIds.map((v) => tryNormalize(v) ?? String(v))).size > 1
      ) {
        missing.push({
          objectId,
          error:
            `getObjects entry for ${objectId} carries conflicting ` +
            `id/objectId (${declaredIds.map((v) => JSON.stringify(v)).join(' vs ')}); ` +
            'refusing the mismatched object',
        });
        return;
      }
      const declaredId = declaredIds[0];
      if (declaredId !== undefined && declaredId !== null) {
        const normalized = tryNormalize(declaredId);
        if (!normalized || normalized !== objectId) {
          missing.push({
            objectId,
            error:
              `getObjects returned ${JSON.stringify(declaredId)} in the ` +
              `slot for ${objectId}; refusing the mismatched object`,
          });
          return;
        }
      }
      const version = versionString(obj.version);
      const digest =
        typeof obj.digest === 'string' && obj.digest !== ''
          ? obj.digest
          : undefined;
      // Format is part of identity (Wave 9): a version that is not a
      // decimal integer or a digest outside the base58 alphabet is not
      // a usable ref — accepting it let malformed/wrong state pass as
      // a verified object until a later, cryptic build failure.
      if (
        version === undefined ||
        !/^\d+$/.test(version) ||
        digest === undefined ||
        !/^[1-9A-HJ-NP-Za-km-z]+$/.test(digest)
      ) {
        missing.push({
          objectId,
          error:
            `getObjects entry has no usable version/digest ` +
            `(version=${JSON.stringify(obj.version)}, ` +
            `digest=${JSON.stringify(obj.digest)}); refusing ` +
            'to fabricate "undefined" refs',
        });
        return;
      }
      objects.push([objectId, {
        objectId,
        version,
        digest,
        ...(typeof obj.type === 'string' &&
        typeof obj.objectType === 'string' &&
        obj.type !== obj.objectType
          ? // Conflicting type aliases: serve no type, so exact-type
            // checks (TreasuryCap) refuse instead of picking one.
            {}
          : typeof (obj.type ?? obj.objectType) === 'string'
            ? { type: obj.type ?? obj.objectType }
            : {}),
        owner: parseObjectOwner(obj.owner),
        raw: obj,
      }]);
    });
    return { objects, missing };
  };
  const settled: (ChunkResult | undefined)[] = new Array(chunks.length);
  const errors: (unknown)[] = new Array(chunks.length);
  let nextChunk = 0;
  let failed = false;
  const worker = async (): Promise<void> => {
    while (!failed && nextChunk < chunks.length) {
      const index = nextChunk++;
      try {
        settled[index] = await fetchChunk(chunks[index] as string[]);
      } catch (err) {
        errors[index] = err;
        failed = true;
      }
    }
  };
  await Promise.all(
    Array.from({ length: Math.min(8, chunks.length) }, () => worker()),
  );
  for (let i = 0; i < chunks.length; i++) {
    if (errors[i] !== undefined) throw errors[i];
  }
  const objects = new Map<string, FetchedObject>();
  const missing: { objectId: string; error?: string }[] = [];
  for (const part of settled) {
    if (!part) continue;
    for (const [id, obj] of part.objects) objects.set(id, obj);
    missing.push(...part.missing);
  }
  // STATE_COMPLETENESS: missing reads of unseeded ids are tracked on
  // the fork (present objects are lazy-fetched/authoritative).
  for (const m of missing) {
    try { forkOrClient?.noteObjectReadMissing?.(m.objectId); } catch { /* tracking never breaks a read */ }
  }
  return { objects, missing };
}

/** BCS content bytes of a fetched/raw object, or null when unreadable. */
export async function objectContentBytes(obj: any): Promise<Uint8Array | null> {
  let content: any;
  try {
    content = await (obj?.raw ?? obj)?.content;
  } catch {
    return null;
  }
  if (content instanceof Uint8Array) return content;
  if (ArrayBuffer.isView(content)) {
    return new Uint8Array(content.buffer, content.byteOffset, content.byteLength);
  }
  if (content instanceof ArrayBuffer) return new Uint8Array(content);
  if (Array.isArray(content)) {
    // Uint8Array.from wraps 256 -> 0; a non-byte entry is corruption.
    if (content.some((b) => !Number.isInteger(b) || b < 0 || b > 255)) return null;
    return Uint8Array.from(content);
  }
  if (content?.value instanceof Uint8Array) return content.value;
  return null;
}

/**
 * Offset of an object's UID bytes inside client-returned content.
 * Pure BCS contents start with the UID (offset 0); the gRPC core
 * client's `content` on sui-fork is a full object serialization with
 * a type-tag prefix and owner/digest trailer (proven live, Wave 4
 * probe), so fixed offsets from either end are wrong. Returns -1
 * when the UID is not present (e.g. synthetic mock content).
 */
export function contentUidOffset(
  content: Uint8Array,
  objectId: string,
): number {
  let uid: Buffer;
  try {
    uid = Buffer.from(normalizeObjectId(objectId).slice(2), 'hex');
  } catch {
    return -1;
  }
  return Buffer.from(content).indexOf(uid);
}

// ---------------------------------------------------------------------------
// Seed integrity: manifest vs actual engine state (Wave 9)
// ---------------------------------------------------------------------------

/** Expected boot-time ref for a seeded object (from the pin). */
export interface ExpectedSeedObjectRef {
  version?: string | number | bigint;
  digest?: string;
}

export interface VerifiedSeedObject {
  objectId: string;
  version: string;
  digest: string;
  type?: string;
}

export interface SeedIntegrityProblem {
  objectId: string;
  problem: string;
}

/**
 * Thrown when seeded objects are absent/malformed/wrong-ref in actual
 * fork state. Carries every problem found — a partial protocol state
 * must never read as a successful boot with one object quietly missing.
 */
export class SeedIntegrityError extends Error {
  readonly code = 'SEED_INTEGRITY';
  readonly problems: SeedIntegrityProblem[];
  constructor(problems: SeedIntegrityProblem[]) {
    super(
      `SuiForge: SEED INTEGRITY — ${problems.length} seeded object(s) ` +
        'are not present in fork state as seeded:\n' +
        problems.map((p) => `  - ${p.objectId}: ${p.problem}`).join('\n') +
        '\nThe seed manifest is a claim about boot state, not proof of ' +
        'it: the object may not exist at the pinned checkpoint (deleted ' +
        'or not yet created), the engine may have seeded incomplete ' +
        'protocol state, or the expected version/digest may be from a ' +
        'different checkpoint. Fix the manifest/pin and restart on a ' +
        'fresh data dir; do not run against partial state.',
    );
    this.name = 'SeedIntegrityError';
    this.problems = problems;
  }
}

/**
 * Verify seeded objects against ACTUAL fork state: every id must be
 * present with a well-formed version/digest (decimal version; base58
 * digest of plausible 32-byte length), and must match the expected
 * version/digest when the caller supplies pin refs. Returns the
 * verified refs; throws SeedIntegrityError listing ALL problems.
 *
 * Scope, honestly: this proves the seeded objects themselves landed.
 * It cannot prove protocol completeness (dynamic-field children,
 * owned-object closure, package linkage) — enumeration on the fork is
 * seed-bounded/local-writes-only, so no read can distinguish complete
 * from partial there. Seed those children explicitly (see
 * suggestSeedClosure / dynamicFieldClosure warnings).
 */
export async function verifySeededObjects(
  forkOrClient: any,
  seedObjects: readonly string[],
  expected?: Readonly<Record<string, ExpectedSeedObjectRef>>,
): Promise<VerifiedSeedObject[]> {
  const ids = [...new Set(seedObjects.map((id) => normalizeObjectId(id)))];
  const expectedById = new Map<string, ExpectedSeedObjectRef>();
  for (const [rawId, ref] of Object.entries(expected ?? {})) {
    expectedById.set(normalizeObjectId(rawId), ref);
  }
  const problems: SeedIntegrityProblem[] = [];
  // Set lookup: ids.includes(id) per expected ref was O(n^2) — measured
  // 4-7 s at 10k seeded objects with expected refs (Wave 10).
  const idSet = new Set(ids);
  for (const id of expectedById.keys()) {
    if (!idSet.has(id)) {
      problems.push({
        objectId: id,
        problem: 'expected ref supplied for an object that is not seeded',
      });
    }
  }
  if (ids.length === 0) {
    if (problems.length > 0) throw new SeedIntegrityError(problems);
    return [];
  }
  let objects: Map<string, FetchedObject>;
  let missing: { objectId: string; error?: string }[];
  try {
    ({ objects, missing } = await fetchObjects(forkOrClient, ids));
  } catch (err) {
    // Unverifiable is not verified: an RPC/transport failure at boot
    // must fail the seed check, not wave partial state through.
    throw new SeedIntegrityError([
      ...problems,
      ...ids.map((objectId) => ({
        objectId,
        problem:
          'could not read fork state to verify seeding (' +
          `${err instanceof Error ? err.message : String(err)})`,
      })),
    ]);
  }
  for (const m of missing) {
    problems.push({
      objectId: m.objectId,
      problem: `missing from fork state${m.error ? ` (${m.error})` : ''}`,
    });
  }
  const verified: VerifiedSeedObject[] = [];
  for (const id of ids) {
    const obj = objects.get(id);
    if (!obj) continue;
    // Real Sui object digests are base58(32 bytes): 43-44 chars in
    // practice, shorter only with leading zero bytes. Anything far
    // outside that is a malformed/mock ref, not a seeded object.
    if (!/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(obj.digest)) {
      problems.push({
        objectId: id,
        problem:
          `malformed digest ${JSON.stringify(obj.digest)} ` +
          '(expected base58 of a 32-byte object digest)',
      });
      continue;
    }
    const want = expectedById.get(id);
    if (want?.version !== undefined && String(want.version) !== obj.version) {
      problems.push({
        objectId: id,
        problem:
          `version ${obj.version} does not match expected ` +
          `${String(want.version)} (wrong checkpoint/state seeded)`,
      });
      continue;
    }
    if (want?.digest !== undefined && want.digest !== obj.digest) {
      problems.push({
        objectId: id,
        problem:
          `digest ${obj.digest} does not match expected ${want.digest} ` +
          '(wrong checkpoint/state seeded)',
      });
      continue;
    }
    verified.push({
      objectId: id,
      version: obj.version,
      digest: obj.digest,
      ...(obj.type ? { type: obj.type } : {}),
    });
  }
  if (problems.length > 0) throw new SeedIntegrityError(problems);
  return verified;
}
