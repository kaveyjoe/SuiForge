/**
 * Dynamic-field read/list/closure helpers (Wave 4, Gap 2).
 *
 * Table/Bag-heavy protocol state lives in dynamic fields, and the
 * static seed closure cannot see them. These helpers wrap what the
 * gRPC client already can do, designing around upstream defects in
 * @mysten/sui 1.45.2's core wrapper:
 *  - `core.getDynamicFields` ignores `limit` (no pageSize passed);
 *  - it synthesizes a garbage `type` for plain fields (interpolates
 *    the name BCS bytes instead of the name type) — never surfaced;
 *  - it drops `childId`/`kind`/`valueType`, exactly what a seed
 *    closure needs.
 * So listing prefers the raw `client.stateService.listDynamicFields`
 * with an explicit readMask, and falls back to core for injected /
 * mock clients (kind 'unknown', no childId, type dropped).
 *
 * Fidelity fence (proven live, Wave 4 probe @354826136): enumeration
 * is LOCAL-WRITES-ONLY. sui-fork listDynamicFields returns only fields
 * created by transactions executed on the fork; mainnet children of a
 * seeded parent are silently absent (DenyList 0/1423, SuiSystemState
 * 0/1), even when field+child objects are explicitly seeded, under
 * any readMask. Empty is indistinguishable from unseeded and from
 * genuinely empty. Every list/closure result carries that warning;
 * by-name getDynamicField (derive id + lazy object fetch) is the
 * reliable mainnet path. No mainnet read client is added for
 * discovery: the loopback rail is a safety boundary.
 *
 * Reads only: no taint, no stamp effect.
 */
import { deriveDynamicFieldID } from '@mysten/sui/utils';
import { clientOfFork } from './internal.js';
import {
  contentUidOffset,
  fetchObjects,
  normalizeObjectId,
  objectContentBytes,
} from './objects.js';

export interface DynamicFieldNameInput {
  type: string;
  bcs: Uint8Array;
}

export interface DynamicFieldEntry {
  parentId: string;
  /** The `Field<Name, Value>` object id. */
  fieldId: string;
  kind: 'field' | 'object' | 'unknown';
  name: { type: string; bcs: Uint8Array };
  /** Value type; for kind 'object', the child object's type. */
  valueType?: string;
  valueBcs?: Uint8Array;
  /** Dynamic-object child id (kind 'object' only, when reported). */
  childId?: string;
}

export interface ListDynamicFieldsResult {
  fields: DynamicFieldEntry[];
  cursor: string | null;
  hasNextPage: boolean;
  warnings: string[];
}

export interface GetDynamicFieldResult {
  fieldId: string;
  version: string;
  digest: string;
  type: string;
  name: { type: string; bcs: Uint8Array };
  value: { type: string; bcs: Uint8Array };
  /** Set when the value is a dynamic-object child (`0x2::object::ID`). */
  childId?: string;
}

export interface DynamicFieldClosureResult {
  /** Deduped ids (roots included) ready for createFork({seedObjects}). */
  seedObjects: string[];
  fields: DynamicFieldEntry[];
  /** True when maxDepth/maxObjects/page caps cut the walk short. */
  truncated: boolean;
  warnings: string[];
}

export const DYNAMIC_FIELD_SEED_WARNING =
  'dynamic-field enumeration on sui-fork is local-writes-only (proven ' +
  'live: mainnet children of a seeded parent enumerate empty, even when ' +
  'seeded themselves): an empty or short list does NOT mean the parent ' +
  'holds no fields. Use getDynamicField by name for mainnet fields; ' +
  'treat list/closure results as fork-local fields only, never a ' +
  'completeness proof.';

const READ_MASK_PATHS = [
  'parent',
  'field_id',
  'kind',
  'name',
  'value',
  'value_type',
  'child_id',
];
const MAX_LIST_PAGES = 100;

function clientOf(fork: any): any {
  // Real Fork: #private client via the internal registry (SFR-01).
  // Foreign { client } mocks: their own property. Bare client: itself.
  return clientOfFork(fork) ?? fork;
}

function bcsBytes(value: any): Uint8Array {
  if (value instanceof Uint8Array) return value;
  if (ArrayBuffer.isView(value)) {
    return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  }
  if (Array.isArray(value)) return Uint8Array.from(value);
  return new Uint8Array();
}

function normalizeTypeAddresses(type: string): string {
  return String(type)
    .trim()
    .replace(/0x[0-9a-fA-F]+(?=::)/g, (m) =>
      `0x${m.slice(2).toLowerCase().padStart(64, '0')}`,
    );
}

function kindOf(raw: any): DynamicFieldEntry['kind'] {
  if (raw === 1 || raw === 'FIELD') return 'field';
  if (raw === 2 || raw === 'OBJECT') return 'object';
  return 'unknown';
}

/**
 * List one page (or up to `limit` entries across pages) of a parent's
 * dynamic fields. Cursor is an opaque base64 page token matching the
 * core client's convention.
 */
export async function listDynamicFields(
  fork: any,
  parentId: string,
  opts?: { limit?: number; cursor?: string | null },
): Promise<ListDynamicFieldsResult> {
  const parent = normalizeObjectId(parentId);
  const limit = opts?.limit;
  if (limit !== undefined && (!Number.isInteger(limit) || limit <= 0)) {
    throw new Error(
      `SuiForge: listDynamicFields limit must be a positive integer, got ${JSON.stringify(limit)}`,
    );
  }
  const client = clientOf(fork);
  const warnings = [DYNAMIC_FIELD_SEED_WARNING];
  const fields: DynamicFieldEntry[] = [];
  let cursor: string | null = opts?.cursor ?? null;
  if (cursor !== null && (typeof cursor !== 'string' || cursor === '')) {
    throw new Error(
      `SuiForge: listDynamicFields cursor must be a non-empty string or null, got ${JSON.stringify(cursor)}`,
    );
  }
  const seenCursors = new Set<string>(cursor ? [cursor] : []);
  const seenFieldIds = new Set<string>();
  let hasNextPage = false;

  const rawList = client?.stateService?.listDynamicFields;
  // @mysten/sui 3.x: core.listDynamicFields; 1.x: core.getDynamicFields.
  const coreList =
    client?.core?.listDynamicFields ??
    client?.core?.getDynamicFields ??
    client?.listDynamicFields ??
    client?.getDynamicFields;
  if (typeof rawList !== 'function' && typeof coreList !== 'function') {
    throw new Error(
      'SuiForge: client.stateService.listDynamicFields / ' +
        'client.core.listDynamicFields/getDynamicFields is unavailable',
    );
  }

  for (let page = 0; page < MAX_LIST_PAGES; page++) {
    const remaining = limit === undefined ? undefined : limit - fields.length;
    if (remaining !== undefined && remaining <= 0) break;
    let pageFields: DynamicFieldEntry[];
    let nextCursor: string | null;
    if (typeof rawList === 'function') {
      const res: any = await rawList.call(client.stateService, {
        parent,
        ...(remaining !== undefined
          ? { pageSize: Math.min(remaining, 1000) }
          : {}),
        ...(cursor
          ? { pageToken: Uint8Array.from(Buffer.from(cursor, 'base64')) }
          : {}),
        readMask: { paths: [...READ_MASK_PATHS] },
      });
      const body = res?.response ?? res;
      if (!Array.isArray(body?.dynamicFields)) {
        throw new Error(
          `SuiForge: listDynamicFields page for parent ${parent} has no ` +
            'dynamicFields array; refusing to treat a malformed page as empty',
        );
      }
      const entries: any[] = body.dynamicFields;
      pageFields = entries.map((entry) => ({
        parentId: entry.parent ? normalizeObjectId(entry.parent) : parent,
        fieldId: normalizeObjectId(entry.fieldId ?? entry.field_id),
        kind: kindOf(entry.kind),
        name: {
          type: String(entry.name?.name ?? entry.name?.type ?? ''),
          bcs: bcsBytes(entry.name?.value ?? entry.name?.bcs),
        },
        ...(entry.valueType !== undefined
          ? { valueType: String(entry.valueType) }
          : {}),
        ...(entry.value !== undefined
          ? { valueBcs: bcsBytes(entry.value?.value ?? entry.value?.bcs) }
          : {}),
        ...(entry.childId
          ? { childId: normalizeObjectId(entry.childId) }
          : {}),
      }));
      const token: unknown = body?.nextPageToken;
      if (token === undefined || token === null || token === '') {
        nextCursor = null;
      } else if (typeof token === 'string') {
        // Already a base64 page token (core convention).
        nextCursor = token;
      } else if (
        token instanceof Uint8Array ||
        ArrayBuffer.isView(token) ||
        Array.isArray(token)
      ) {
        const bytes = bcsBytes(token);
        nextCursor = bytes.length > 0 ? Buffer.from(bytes).toString('base64') : null;
      } else {
        throw new Error(
          `SuiForge: listDynamicFields nextPageToken for parent ${parent} ` +
            `is ${typeof token}, not bytes/base64; refusing to guess the cursor`,
        );
      }
    } else {
      const res: any = await coreList.call(client.core ?? client, {
        parentId: parent,
        limit: remaining,
        cursor,
      });
      if (!Array.isArray(res?.dynamicFields)) {
        throw new Error(
          `SuiForge: listDynamicFields page for parent ${parent} has no ` +
            'dynamicFields array; refusing to treat a malformed page as empty',
        );
      }
      const entries: any[] = res.dynamicFields;
      // Core's synthesized `type` for plain fields interpolates name BCS
      // bytes (upstream defect) — deliberately dropped, never surfaced.
      pageFields = entries.map((entry) => ({
        parentId: parent,
        fieldId: normalizeObjectId(entry.id ?? entry.fieldId),
        kind: 'unknown' as const,
        name: {
          type: String(entry.name?.type ?? ''),
          bcs: bcsBytes(entry.name?.bcs),
        },
      }));
      // Wave 8 Track 6: hasNextPage without a usable cursor is a
      // truncated list, never a complete one (core twin of the
      // fetchBalance bug).
      if (
        res?.hasNextPage !== undefined &&
        typeof res.hasNextPage !== 'boolean'
      ) {
        throw new Error(
          `SuiForge: listDynamicFields hasNextPage is ` +
            `${JSON.stringify(res.hasNextPage)}, not a boolean, for parent ` +
            `${parent}; refusing to guess whether the list is truncated`,
        );
      }
      const rawCursor = res?.cursor ?? null;
      const hasNext =
        res?.hasNextPage === true ||
        (res?.hasNextPage === undefined &&
          rawCursor !== null &&
          rawCursor !== '');
      if (hasNext && (typeof rawCursor !== 'string' || rawCursor === '')) {
        throw new Error(
          `SuiForge: listDynamicFields pagination says hasNextPage but ` +
            `gave ${rawCursor === null ? 'no cursor' : `an invalid cursor (${JSON.stringify(rawCursor)})`} ` +
            `for parent ${parent}; refusing to return a partial list`,
        );
      }
      nextCursor = hasNext ? (rawCursor as string) : null;
    }
    for (const field of pageFields) {
      if (!field.name.type) {
        throw new Error(
          `SuiForge: listDynamicFields field ${field.fieldId} of parent ` +
            `${parent} has no name type; refusing a partial entry`,
        );
      }
      if (field.parentId !== parent) {
        throw new Error(
          `SuiForge: listDynamicFields for parent ${parent} returned a ` +
            `field of foreign parent ${field.parentId}; refusing to ` +
            'count it toward this parent',
        );
      }
      if (seenFieldIds.has(field.fieldId)) {
        throw new Error(
          `SuiForge: listDynamicFields pagination returned field ` +
            `${field.fieldId} twice for parent ${parent}; refusing a ` +
            'possibly double-counted/overlapping list',
        );
      }
      seenFieldIds.add(field.fieldId);
    }
    fields.push(...pageFields);
    if (limit !== undefined && fields.length > limit) {
      // The upstream cursor (if any) resumes after the over-returned
      // entries, so slicing to `limit` would silently drop the middle
      // with no way to resume at them. Core ignores `limit` upstream,
      // so this is reachable, not theoretical.
      throw new Error(
        `SuiForge: listDynamicFields upstream returned ${fields.length} ` +
          `fields for limit=${limit} (parent ${parent}); slicing would ` +
          'silently drop entries the cursor cannot resume at. Omit ' +
          'limit or use a client that honours pageSize.',
      );
    }
    hasNextPage = nextCursor !== null;
    if (!hasNextPage) {
      cursor = null;
      break;
    }
    if (seenCursors.has(nextCursor as string)) {
      throw new Error(
        `SuiForge: listDynamicFields pagination loop for parent ${parent} ` +
          '(server returned the same cursor twice); refusing to spin',
      );
    }
    seenCursors.add(nextCursor as string);
    cursor = nextCursor;
    if (limit !== undefined && fields.length >= limit) {
      if (hasNextPage) {
        try { (fork as any)?.noteDynamicFieldLimit?.('limit', parent, `listDynamicFields limit=${limit} reached with more fields available (hasNextPage)`); } catch { /* tracking only */ }
      }
      break;
    }
    if (page === MAX_LIST_PAGES - 1) {
      try { (fork as any)?.noteDynamicFieldLimit?.('page-cap', parent, `listDynamicFields stopped after ${MAX_LIST_PAGES} pages with more available`); } catch { /* tracking only */ }
      warnings.push(
        `listDynamicFields stopped after ${MAX_LIST_PAGES} pages with more ` +
          'available; result is truncated (pass cursor to continue)',
      );
    }
  }
  try { (fork as any)?.noteDynamicFieldRead?.(parent, fields.length); } catch { /* tracking only */ }
  return {
    fields,
    cursor,
    hasNextPage,
    warnings,
  };
}

/**
 * Read one dynamic field by name: derive the field id locally
 * (`deriveDynamicFieldID`) and fetch the field object — the reliable
 * mainnet path (lazy fetch works for unseeded field objects).
 * Deliberately does NOT delegate to `core.getDynamicField`: its
 * value.bcs is garbage-offset on the fork (it slices prefixed object
 * content at 32+nameLen; proven live). Value BCS comes from raw
 * ledgerService contents (pure BCS: UID || name || value) when
 * available, else from core content located by UID with a known
 * fixed value length, else it throws rather than return garbage.
 * Dynamic-object field names must be typed `Wrapper<Name>` — a raw
 * name type derives a nonexistent id. Not-found errors name the
 * derived field id + seed hint.
 */
export async function getDynamicField(
  fork: any,
  parentId: string,
  name: DynamicFieldNameInput,
): Promise<GetDynamicFieldResult> {
  const parent = normalizeObjectId(parentId);
  if (!name || typeof name.type !== 'string' || !(name.bcs instanceof Uint8Array)) {
    throw new Error(
      'SuiForge: getDynamicField name must be { type: string, bcs: Uint8Array }',
    );
  }
  const nameType = normalizeTypeAddresses(name.type);
  const client = clientOf(fork);
  let derivedId: string;
  try {
    derivedId = normalizeObjectId(deriveDynamicFieldID(parent, nameType, name.bcs));
  } catch (err) {
    throw new Error(
      `SuiForge: cannot derive dynamic field id for parent=${parent} ` +
        `nameType=${nameType}: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  const notFound = (detail?: string) =>
    new Error(
      `SuiForge: dynamic field not found on fork: parent=${parent} ` +
        `nameType=${nameType} derivedFieldId=${derivedId}` +
        (detail ? ` (${detail})` : '') +
        '. Check the name type/BCS encoding (a wrong encoding derives a ' +
        'nonexistent id; dynamic-object fields need Wrapper<Name>) and ' +
        'seed the parent/field at fork start.',
    );

  // Preferred: raw ledger contents are pure BCS (UID || name || value).
  const ledgerGet = client?.ledgerService?.getObject;
  if (typeof ledgerGet === 'function') {
    let res: any;
    try {
      res = await ledgerGet.call(client.ledgerService, {
        objectId: derivedId,
        readMask: {
          paths: ['object_id', 'version', 'digest', 'object_type', 'contents', 'owner'],
        },
      });
    } catch (err) {
      throw notFound(err instanceof Error ? err.message : String(err));
    }
    const obj = res?.response?.object ?? res?.object;
    const contents: Uint8Array | undefined = obj?.contents?.value;
    if (!obj || !contents) throw notFound('ledger returned no contents');
    // Identity: never slice value BCS out of a different object, and
    // never report "undefined" version/digest as a read.
    const declaredId = obj.objectId ?? obj.object_id ?? obj.id;
    if (declaredId !== undefined && declaredId !== null) {
      let normalized: string | null = null;
      try { normalized = normalizeObjectId(String(declaredId)); } catch { /* below */ }
      if (normalized !== derivedId) {
        throw new Error(
          `SuiForge: dynamic field ledger read returned ` +
            `${JSON.stringify(declaredId)} for derived field ${derivedId}; ` +
            'refusing to slice another object\'s contents',
        );
      }
    }
    if (
      obj.version === undefined || obj.version === null || obj.version === '' ||
      typeof obj.digest !== 'string' || obj.digest === ''
    ) {
      throw new Error(
        `SuiForge: dynamic field ${derivedId} ledger read has no usable ` +
          'version/digest; refusing to report "undefined"',
      );
    }
    // Pure BCS is UID || name || value: both must match what was asked
    // for, else the slice offset is garbage.
    const uidHex = Buffer.from(contents.slice(0, 32)).toString('hex');
    const nameHex = Buffer.from(
      contents.slice(32, 32 + name.bcs.length),
    ).toString('hex');
    if (
      `0x${uidHex}` !== derivedId ||
      nameHex !== Buffer.from(name.bcs).toString('hex')
    ) {
      throw new Error(
        `SuiForge: dynamic field ${derivedId} contents do not start ` +
          'with its UID + requested name BCS; refusing to slice a ' +
          'value at a guessed offset',
      );
    }
    if (contents.length < 32 + name.bcs.length) {
      throw new Error(
        `SuiForge: dynamic field ${derivedId} contents too short ` +
          `(${contents.length} bytes) to contain name+value`,
      );
    }
    const type = String(obj.contents?.name ?? obj.objectType ?? '');
    const valueType = valueTypeFromFieldType(type);
    const valueBcs = contents.slice(32 + name.bcs.length);
    const fixedLen = FIXED_VALUE_LENGTHS[normalizeTypeAddresses(valueType)];
    if (fixedLen !== undefined && valueBcs.length !== fixedLen) {
      throw new Error(
        `SuiForge: dynamic field ${derivedId} value is ${valueBcs.length} ` +
          `bytes but type ${valueType} is fixed ${fixedLen} bytes; ` +
          'contents are truncated or mis-sliced, refusing them',
      );
    }
    return {
      fieldId: derivedId,
      version: String(obj.version),
      digest: String(obj.digest),
      type,
      name: { type: nameType, bcs: name.bcs },
      value: { type: valueType, bcs: valueBcs },
      ...childIdOf(valueType, valueBcs),
    };
  }

  const { objects, missing } = await fetchObjects(fork, [derivedId]);
  const obj = objects.get(derivedId);
  if (!obj) throw notFound(missing[0]?.error);
  const content = await objectContentBytes(obj);
  if (!content) {
    throw new Error(
      `SuiForge: dynamic field ${derivedId} content unreadable on fork ` +
        '(seed the field object at fork start)',
    );
  }
  const valueType = valueTypeFromFieldType(obj.type ?? '');
  const uidOffset = contentUidOffset(content, derivedId);
  if (uidOffset >= 0) {
    const nameAt = content.slice(
      uidOffset + 32,
      uidOffset + 32 + name.bcs.length,
    );
    if (Buffer.from(nameAt).toString('hex') !== Buffer.from(name.bcs).toString('hex')) {
      throw new Error(
        `SuiForge: dynamic field ${derivedId} content name bytes do not ` +
          'match the requested name BCS; refusing to slice a value at a ' +
          'guessed offset',
      );
    }
  }
  let valueBcs: Uint8Array;
  if (uidOffset === 0) {
    // Pure BCS contents: UID || name || value, value runs to the end.
    valueBcs = content.slice(32 + name.bcs.length);
  } else if (uidOffset > 0) {
    // Prefixed full-object serialization with an owner trailer: only
    // fixed-length value types can be sliced honestly.
    const fixed = FIXED_VALUE_LENGTHS[normalizeTypeAddresses(valueType)];
    if (fixed === undefined) {
      throw new Error(
        `SuiForge: dynamic field ${derivedId} value BCS cannot be sliced ` +
          'from prefixed core-client content for value type ' +
          `${valueType || 'unknown'} (core.getDynamicField value.bcs is ` +
          'garbage-offset on the fork). Use a client with ' +
          'ledgerService.getObject for exact value bytes.',
      );
    }
    const start = uidOffset + 32 + name.bcs.length;
    valueBcs = content.slice(start, start + fixed);
  } else if (content.length >= 32 + name.bcs.length) {
    valueBcs = content.slice(32 + name.bcs.length);
  } else {
    throw new Error(
      `SuiForge: dynamic field ${derivedId} content unreadable on fork`,
    );
  }
  return {
    fieldId: derivedId,
    version: obj.version,
    digest: obj.digest,
    type: obj.type ?? '',
    name: { type: nameType, bcs: name.bcs },
    value: { type: valueType, bcs: valueBcs },
    ...childIdOf(valueType, valueBcs),
  };
}

const FIXED_VALUE_LENGTHS: Record<string, number> = {
  u8: 1,
  bool: 1,
  u16: 2,
  u32: 4,
  u64: 8,
  u128: 16,
  u256: 32,
  address: 32,
  '0x0000000000000000000000000000000000000000000000000000000000000002::object::ID': 32,
};

function childIdOf(
  valueType: string,
  valueBcs: Uint8Array,
): { childId?: string } {
  const normalized = normalizeTypeAddresses(valueType);
  const idType =
    '0x0000000000000000000000000000000000000000000000000000000000000002::object::ID';
  if (normalized === idType && valueBcs.length === 32) {
    return { childId: `0x${Buffer.from(valueBcs).toString('hex')}` };
  }
  return {};
}

/** `Field<Name, Value>` → Value (top-level comma split). */
function valueTypeFromFieldType(fieldType: string): string {
  const lt = fieldType.indexOf('<');
  if (lt === -1 || !fieldType.endsWith('>')) return '';
  const inner = fieldType.slice(lt + 1, -1);
  let depth = 0;
  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i];
    if (ch === '<') depth++;
    else if (ch === '>') depth--;
    else if (ch === ',' && depth === 0) return inner.slice(i + 1).trim();
  }
  return '';
}

/**
 * BFS closure over dynamic fields from `rootIds`: list each parent,
 * collect field ids + dynamic-object child ids, enqueue children and
 * field objects (nested Table/Bag values may list under the field).
 * Caps set `truncated: true` with a warning — never silently partial.
 * Result `seedObjects` is ready to spread into
 * `createFork({ seedObjects })` for a re-boot with the full closure;
 * on a running fork it sees fork-local fields only (mainnet children
 * do not enumerate — see the module fence).
 */
export async function dynamicFieldClosure(
  fork: any,
  rootIds: string[],
  opts?: { maxDepth?: number; maxObjects?: number },
): Promise<DynamicFieldClosureResult> {
  const maxDepth = opts?.maxDepth ?? 8;
  const maxObjects = opts?.maxObjects ?? 5000;
  if (!Number.isInteger(maxDepth) || maxDepth < 0) {
    throw new Error(
      `SuiForge: dynamicFieldClosure maxDepth must be a non-negative integer, got ${JSON.stringify(opts?.maxDepth)}`,
    );
  }
  if (!Number.isInteger(maxObjects) || maxObjects <= 0) {
    throw new Error(
      `SuiForge: dynamicFieldClosure maxObjects must be a positive integer, got ${JSON.stringify(opts?.maxObjects)}`,
    );
  }
  const warnings = [DYNAMIC_FIELD_SEED_WARNING];
  const seed = new Set<string>();
  const fields: DynamicFieldEntry[] = [];
  let truncated = false;
  const queue: { id: string; depth: number }[] = [];
  for (const root of rootIds) {
    const id = normalizeObjectId(root);
    if (!seed.has(id)) {
      if (seed.size >= maxObjects) {
        // Roots alone can exceed the cap: respect it and say so,
        // never return an over-cap set claiming truncated=false.
        truncated = true;
        warnings.push(
          `dynamicFieldClosure root set exceeds maxObjects=${maxObjects}; ` +
            'seed set is truncated, not complete',
        );
        continue;
      }
      seed.add(id);
      queue.push({ id, depth: 0 });
    }
  }
  const seenFields = new Set<string>();
  const visited = new Set<string>();
  // Head index, not queue.shift(): shift() memmoves the whole queue per
  // pop, O(n^2) at the 5,000-object cap (Wave 10). BFS order unchanged.
  let queueHead = 0;
  while (queueHead < queue.length) {
    const { id, depth } = queue[queueHead++] as { id: string; depth: number };
    if (visited.has(id)) continue;
    visited.add(id);
    if (depth >= maxDepth) {
      // Only truncated if this node might actually hold fields; we
      // cannot know without listing, so say so honestly.
      truncated = true;
      warnings.push(
        `dynamicFieldClosure reached maxDepth=${maxDepth} at ${id}; ` +
          'deeper fields were not walked (truncated)',
      );
      continue;
    }
    let cursor: string | null = null;
    do {
      const page = await listDynamicFields(fork, id, { cursor });
      for (const field of page.fields) {
        const fieldKey = `${field.parentId}:${field.fieldId}`;
        if (!seenFields.has(fieldKey)) {
          seenFields.add(fieldKey);
          fields.push(field);
        }
        for (const next of [field.fieldId, field.childId]) {
          if (!next) continue;
          if (!seed.has(next)) {
            if (seed.size >= maxObjects) {
              truncated = true;
              continue;
            }
            seed.add(next);
            queue.push({ id: next, depth: depth + 1 });
          }
        }
      }
      cursor = page.hasNextPage ? page.cursor : null;
      if (seed.size >= maxObjects && cursor) truncated = true;
    } while (cursor && seed.size < maxObjects);
    if (truncated && seed.size >= maxObjects) {
      warnings.push(
        `dynamicFieldClosure reached maxObjects=${maxObjects}; ` +
          'seed set is truncated, not complete',
      );
      break;
    }
  }
  if (truncated) {
    try {
      (fork as any)?.noteDynamicFieldLimit?.(
        warnings.some((w) => w.includes('maxDepth')) ? 'maxDepth' : 'maxObjects',
        rootIds[0],
        warnings.filter((w) => /truncat|maxDepth|maxObjects/.test(w)).join('; ') ||
          'dynamicFieldClosure truncated',
      );
    } catch { /* tracking only */ }
  }
  return {
    seedObjects: [...seed],
    fields,
    truncated,
    warnings: [...new Set(warnings)],
  };
}
