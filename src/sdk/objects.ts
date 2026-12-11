/**
 * Shared typed `core.getObjects` wrapper (Wave 4, gaps 1–3).
 *
 * One place that knows how the gRPC core client shapes objects and
 * owners, so input resolution (Gap 3), TreasuryCap verification
 * (Gap 1), and dynamic-field reads (Gap 2) stop re-parsing owner
 * spellings independently. `src/move`'s `resolveObjectArg` delegates
 * here too. Leaf module: imports nothing from the SDK, so
 * `dynamic-fields.ts` can use it without a cycle.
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
  if (typeof value === 'bigint') return value.toString();
  if (typeof value === 'number' && Number.isFinite(value)) return String(value);
  if (typeof value === 'string' && value.trim() !== '') return value.trim();
  return undefined;
}

/** Parse any owner spelling the fork client / mocks produce. */
export function parseObjectOwner(owner: any): ObjectOwnerInfo {
  if (owner === null || owner === undefined) return { kind: 'unknown' };
  if (typeof owner === 'string') {
    if (/immutable/i.test(owner)) return { kind: 'immutable' };
    const address = tryNormalize(owner);
    return address ? { kind: 'address', address } : { kind: 'unknown' };
  }
  if (typeof owner !== 'object') return { kind: 'unknown' };

  const sharedVersion = versionString(
    owner.Shared?.initialSharedVersion ??
      owner.shared?.initialSharedVersion ??
      owner.initialSharedVersion,
  );
  if (owner.$kind === 'Shared' || sharedVersion !== undefined) {
    if (sharedVersion !== undefined) {
      return { kind: 'shared', initialSharedVersion: sharedVersion };
    }
  }

  const consensus = owner.ConsensusAddressOwner ?? owner.consensusAddressOwner;
  if (owner.$kind === 'ConsensusAddressOwner' || consensus !== undefined) {
    const address = tryNormalize(consensus?.owner ?? consensus?.address);
    const startVersion = versionString(
      consensus?.startVersion ?? consensus?.initialSharedVersion,
    );
    if (address && startVersion !== undefined) {
      return { kind: 'consensus', address, startVersion };
    }
    if (startVersion !== undefined) {
      return { kind: 'shared', initialSharedVersion: startVersion };
    }
  }

  if (
    owner.$kind === 'Immutable' ||
    owner.Immutable === true ||
    owner.kind === 'IMMUTABLE' ||
    owner.kind === 'Immutable' ||
    owner.kind === 4
  ) {
    return { kind: 'immutable' };
  }

  const objectOwner = tryNormalize(
    typeof owner.ObjectOwner === 'string'
      ? owner.ObjectOwner
      : owner.ObjectOwner?.address,
  );
  if (owner.$kind === 'ObjectOwner' || objectOwner !== undefined) {
    if (objectOwner) return { kind: 'object', address: objectOwner };
  }

  const addressOwner = tryNormalize(
    typeof owner.AddressOwner === 'string'
      ? owner.AddressOwner
      : (owner.AddressOwner?.address ?? owner.address),
  );
  if (addressOwner) return { kind: 'address', address: addressOwner };

  return { kind: 'unknown' };
}

function coreOf(forkOrClient: any): any {
  const client = forkOrClient?.client ?? forkOrClient;
  return client?.core ?? client;
}

/**
 * Fetch objects by id through `client.core.getObjects`, chunked at 50
 * (the core client's own chunk size; mocks may not chunk). Ids are
 * normalized and deduped. Missing/error entries are reported in
 * `missing`, never silently dropped. Throws only when the client has
 * no `getObjects` at all.
 */
export async function fetchObjects(
  forkOrClient: any,
  objectIds: string[],
): Promise<FetchObjectsResult> {
  const core = coreOf(forkOrClient);
  if (!core || typeof core.getObjects !== 'function') {
    throw new Error('SuiForge: client.core.getObjects is unavailable');
  }
  const ids = [...new Set(objectIds.map((id) => normalizeObjectId(id)))];
  const objects = new Map<string, FetchedObject>();
  const missing: { objectId: string; error?: string }[] = [];
  for (let i = 0; i < ids.length; i += 50) {
    const chunk = ids.slice(i, i + 50);
    const res: any = await core.getObjects({ objectIds: chunk });
    const entries: any[] = Array.isArray(res?.objects) ? res.objects : [];
    chunk.forEach((objectId, index) => {
      const obj = entries[index];
      if (!obj || obj instanceof Error) {
        missing.push({
          objectId,
          ...(obj?.message ? { error: String(obj.message) } : {}),
        });
        return;
      }
      objects.set(objectId, {
        objectId,
        version: String(obj.version),
        digest: String(obj.digest),
        ...(typeof (obj.type ?? obj.objectType) === 'string'
          ? { type: obj.type ?? obj.objectType }
          : {}),
        owner: parseObjectOwner(obj.owner),
        raw: obj,
      });
    });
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
  if (Array.isArray(content)) return Uint8Array.from(content);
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
