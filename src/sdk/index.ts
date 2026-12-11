/**
 * SuiForge SDK: cheatcodes over a local sui-fork.
 *
 * Exact state, exact execution — not exact network, time, randomness, or
 * economics. Impersonation here is empty-signature execution against a
 * loopback fork (proven Gate0 run2, probe-impersonate.mjs): signature
 * verification is skipped by the fork, Move input checks / ownership /
 * capability semantics are not.
 *
 * Safety: a fork keeps mainnet chain identity and Sui transactions carry
 * no chain-id, so a fork transaction is replayable on mainnet. Every entry
 * point therefore asserts a loopback RPC endpoint before any transaction
 * can be built or sent (see assertLoopbackRpc in ../engine).
 *
 * Taint model: privileged cheatcodes (impersonate / deal / warp / advance /
 * snapshot / revert, and execute() from an impersonated actor) are recorded
 * in fork.taint with the current phase ('setup' | 'exploit'). An ephemeral
 * actor's own execute() is NOT tainted — it spends only funds dealt to a
 * fresh address, which is the permissionless sequence a report must show —
 * unless the PTB detectably touches randomness (0x8), system/validator
 * state (0x5), or epoch-bound state (0x7 / tx_context epoch reads), which
 * execute() auto-journals as fidelity taint in the current phase (GAP 11;
 * see detectFidelitySignals for the detection limits). Every action
 * (tainted or not) is recorded in fork.journal.
 */
import { execFile } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { cp, lstat, rename, rm } from 'node:fs/promises';
import { homedir } from 'node:os';
import { basename, dirname, join, parse, resolve, sep } from 'node:path';
import {
  assertSafeDir,
  assertSafeTree,
  ensureSafeDir,
} from '../fs/safe-write.js';
import { SuiGrpcClient } from '@mysten/sui/grpc';
import { Inputs, Transaction } from '@mysten/sui/transactions';
import {
  DealError,
  isSuiDealCoinType,
  noViableStrategyError,
  planDeal,
  recordStrategy,
  type DealStrategy,
} from './deal-strategies.js';
import {
  dynamicFieldClosure as dynamicFieldClosureImpl,
  getDynamicField as getDynamicFieldImpl,
  listDynamicFields as listDynamicFieldsImpl,
  type DynamicFieldClosureResult,
  type DynamicFieldNameInput,
  type GetDynamicFieldResult,
  type ListDynamicFieldsResult,
} from './dynamic-fields.js';
import {
  fetchObjects,
  normalizeObjectId,
  contentUidOffset,
  objectContentBytes,
  type FetchedObject,
} from './objects.js';
import {
  Engine,
  assertLoopbackRpc,
  engineEnv,
  resolveBinary,
  type BinarySource,
  type ForkStatus,
  type ResolvedBinary,
} from '../engine/index.js';

export { MainnetRefusalError } from '../engine/index.js';
export type { BinarySource, ForkStatus, ResolvedBinary } from '../engine/index.js';
export { EngineTrustError } from '../engine/index.js';

export type Phase = 'setup' | 'exploit';

export interface TaintEntry {
  kind:
    | 'impersonate'
    | 'warp'
    | 'deal'
    | 'advance'
    | 'snapshot'
    | 'revert'
    | 'execute'
    // Fidelity taint (GAP 11): steps whose outcome depends on fork
    // state that is fictional/frozen — epoch (N3), randomness 0x8
    // (N4), validator/system state 0x5 (N2). Same vocabulary as
    // TaintJournal (src/sdk/taint.ts) and the stamp; Actor.execute
    // auto-journals these when a PTB detectably touches them, and
    // authors may logTaint them manually for transitive reads the
    // detector cannot see.
    | 'epoch'
    | 'randomness'
    | 'validator-read';
  phase: Phase;
  detail: string;
  at: string;
  strategy?: 'whale-transfer' | 'treasurycap-mint';
}

export interface JournalObjectRef {
  id: string;
  versionBefore?: string;
  digestBefore?: string;
  versionAfter?: string;
  digestAfter?: string;
  change?: string;
}

export interface JournalBalanceChange {
  address?: string;
  coinType?: string;
  amount?: string;
}

export interface JournalEntry {
  kind: string;
  digest?: string;
  detail: string;
  at: string;
  gasUsed?: string;
  /** Wave 7 structured provenance (cheatcodes stay in taint, executions here). */
  phase?: Phase;
  sender?: string;
  impersonated?: boolean;
  status?: 'success' | 'abort' | 'error';
  targets?: string[];
  objectInputs?: JournalObjectRef[];
  objectChanges?: JournalObjectRef[];
  balanceChanges?: JournalBalanceChange[];
  checkpointBefore?: number;
  checkpointAfter?: number;
  strategy?: 'whale-transfer' | 'treasurycap-mint';
}

export interface GasCoin {
  objectId: string;
  version: string;
  digest: string;
  balance: bigint;
}

export interface CreateForkOptions {
  network?: string;
  checkpoint?: number;
  port?: number;
  dataDir?: string;
  seedAddresses?: string[];
  seedObjects?: string[];
  binaryPath?: string;
  /**
   * Provenance of binaryPath. Ambient sources are digest-checked before
   * execution; default 'explicit' (user-named, trusted, digest recorded).
   */
  binarySource?: BinarySource;
  /** Optional expected sha256 for an explicit/env binary. */
  binarySha256?: string;
  /** Attach to an already-running fork. Must be loopback; refused otherwise. */
  rpcUrl?: string;
  /** Funded (seeded) address deal()/ephemeral() draw SUI coin objects from. */
  whale?: string;
  /**
   * Seeded `TreasuryCap<T>` object id dealCoin() may mint through when
   * no whale transfer is viable. Per-call opts override.
   */
  treasuryCapId?: string;
  /** Owned mode only: set false to construct without starting the engine. */
  start?: boolean;
}

export interface ForkOptions {
  rpcUrl: string;
  /** Inject a client (tests / advanced use). Default: SuiGrpcClient on rpcUrl. */
  client?: any;
  engine?: Engine | null;
  whale?: string;
  treasuryCapId?: string;
  network?: string;
  binaryPath?: string;
  binarySource?: BinarySource;
  binarySha256?: string;
}

export interface ExecuteOptions {
  gasBudget?: bigint | number;
  gasPrice?: bigint | number;
  /**
   * Minimum total balance of selected gas coin objects. Needed when the
   * tx splits a large amount from tx.gas: splitCoins is limited to the
   * gas coin objects' merged balance (address balance tops up gas
   * payment, but cannot be split). transferSui()/deal() set this.
   */
  minGasCoinTotal?: bigint | number;
  /**
   * Resolve bare `tx.object(id)` (UnresolvedObject) inputs against the
   * fork at build time (Gap 3). Default true; set false to restore the
   * offline-build failure for unresolved inputs. Already-resolved PTBs
   * never trigger an RPC either way.
   */
  resolveObjects?: boolean;
  /**
   * Mutability for shared/consensus objects resolved from bare
   * `tx.object(id)`. Default true (matching resolveObjectArg): a
   * mutable shared input satisfies `&T` and `&mut T`; preset mutability
   * on the input (e.g. `tx.object.random()`) always wins.
   */
  mutableObjects?: boolean;
  /** Internal: pre-selected gas coins (deal() already enumerated them). */
  _gasCoins?: GasCoin[];
  /**
   * Internal: suppress the execute taint entry (deal() logs its own).
   * Honored only for SDK-internal callers; passing it from user code
   * does not silence impersonation taint.
   */
  _taintExecute?: boolean;
}

export interface DealCoinOptions {
  /** Whale to transfer real Coin<T> from. Default: fork.whale. */
  from?: string;
  /** Alias for `from`. */
  whale?: string;
  /** Seeded TreasuryCap<T> id. Default: fork.treasuryCapId. */
  treasuryCapId?: string;
  /** Expected cap owner; verified against chain owner when given. */
  treasuryCapOwner?: string;
  /** Force one strategy instead of auto (whale first, mint fallback). */
  strategy?: 'auto' | 'whale-transfer' | 'treasurycap-mint';
  gasBudget?: bigint | number;
}

export interface DealCoinResult {
  digest: string;
  strategy: 'whale-transfer' | 'treasurycap-mint';
  /** Normalized coin type. */
  coinType: string;
  amount: bigint;
  recipient: string;
}

export interface ResolveObjectsOptions {
  /** Shared/consensus mutability default. Default true. */
  mutable?: boolean;
}

/** Canonical padded SUI coin type. */
export const SUI_COIN_TYPE =
  '0x0000000000000000000000000000000000000000000000000000000000000002::sui::SUI';
export const DEFAULT_GAS_PRICE = 100;
export const DEFAULT_GAS_BUDGET = 50_000_000n;
/**
 * Default ephemeral() funding: 0.01 SUI. Deliberately small — deal() spends
 * the whale's SUI *coin objects* (see deal), and a seeded whale may hold
 * most of its SUI as address balance, which splitCoins cannot spend.
 * Pass an explicit amount when the whale's coin objects allow it.
 */
export const EPHEMERAL_DEFAULT_MIST = 10_000_000n;
const MAX_GAS_COINS = 256; // protocol cap on gas payment objects

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

function nowIso(): string {
  return new Date().toISOString();
}

/** Normalize a Sui address to 0x + 64 lowercase hex chars. Throws on garbage. */
export function normalizeAddress(address: string): string {
  const a = typeof address === 'string' ? address.trim() : '';
  if (!/^0x[0-9a-fA-F]{1,64}$/.test(a)) {
    throw new Error(
      `SuiForge: invalid Sui address ${JSON.stringify(address)} ` +
        '(expected 0x-prefixed hex, <= 32 bytes)',
    );
  }
  return `0x${a.slice(2).toLowerCase().padStart(64, '0')}`;
}

/**
 * Normalize a type tag for comparison: every package address (including
 * nested type arguments) is zero-padded and lowercased. Module/type names
 * keep their case — they are case-sensitive in Move. Coin types must never
 * be compared with raw === : '0x2::sui::SUI' and the padded form are the
 * same type.
 */
export function normalizeCoinType(coinType: string): string {
  return String(coinType)
    .trim()
    .replace(/0x[0-9a-fA-F]+(?=::)/g, (m) =>
      `0x${m.slice(2).toLowerCase().padStart(64, '0')}`,
    );
}

function toMist(amount: bigint | number, label: string): bigint {
  let value: bigint;
  if (typeof amount === 'bigint') {
    value = amount;
  } else if (typeof amount === 'number' && Number.isSafeInteger(amount)) {
    value = BigInt(amount);
  } else {
    throw new Error(
      `SuiForge: ${label} must be a bigint or safe-integer number of MIST, ` +
        `got ${JSON.stringify(amount)}`,
    );
  }
  if (value <= 0n) {
    throw new Error(`SuiForge: ${label} must be positive, got ${value} MIST`);
  }
  return value;
}

function minBigInt(a: bigint, b: bigint): bigint {
  return a < b ? a : b;
}

function coreOf(client: any): any {
  return client?.core ?? client;
}

// ---------------------------------------------------------------------------
// Abort inspection / assertions
// ---------------------------------------------------------------------------

export interface AbortInfo {
  abortCode?: bigint;
  description?: string;
  kind?: string;
}

/** Extract abort/failure info from an executed-tx result, or null on success. */
export function extractAbort(result: any): AbortInfo | null {
  const status = result?.effects?.status ?? result?.status;
  if (!status) return null;
  const failed =
    status.success === false ||
    status.status === 'failure' ||
    (status.error !== undefined && status.error !== null);
  if (!failed) return null;
  const error = status.error;
  const description: string | undefined =
    typeof error === 'string'
      ? error
      : (error?.description ?? status.errorMessage ?? undefined);
  let abortCode: bigint | undefined;
  const rawCode =
    error?.errorDetails?.abort?.abortCode ?? error?.abortCode ?? undefined;
  if (rawCode !== undefined && rawCode !== null) {
    try {
      abortCode = BigInt(rawCode);
    } catch {
      abortCode = undefined;
    }
  }
  if (abortCode === undefined && description) {
    const match = /abort(?:ed)?(?:\s+with)?\s+code\s+(\d+)/i.exec(description);
    if (match) abortCode = BigInt(match[1] as string);
  }
  const kind =
    error?.kind !== undefined ? String(error.kind) : undefined;
  return { abortCode, description, kind };
}

/**
 * Thrown by Actor.execute() when the fork executes the tx but Move aborts
 * (effects.status.success === false). The full result is attached so the
 * caller can inspect effects/balanceChanges; expectAbort() catches this.
 */
export class TransactionAbortError extends Error {
  readonly result: any;
  readonly digest?: string;
  readonly abortCode?: bigint;
  readonly description?: string;
  constructor(result: any, info: AbortInfo) {
    super(
      `SuiForge: transaction aborted on fork` +
        (result?.digest ? ` (digest ${result.digest})` : '') +
        (info.abortCode !== undefined ? ` abort code ${info.abortCode}` : '') +
        (info.description ? `: ${info.description}` : ''),
    );
    this.name = 'TransactionAbortError';
    this.result = result;
    this.digest = result?.digest;
    this.abortCode = info.abortCode;
    this.description = info.description;
  }
}

function abortMatches(
  info: AbortInfo | null,
  message: string,
  code: number | string,
): boolean {
  if (typeof code === 'number' || /^\d+$/.test(String(code).trim())) {
    const wanted = BigInt(code);
    if (info?.abortCode !== undefined) return info.abortCode === wanted;
    return new RegExp(`abort(?:ed)?(?:\\s+with)?\\s+code\\s+${wanted}\\b`, 'i').test(
      message,
    );
  }
  const needle = String(code);
  return (
    (info?.description?.includes(needle) ?? false) ||
    (info?.kind?.includes(needle) ?? false) ||
    message.includes(needle)
  );
}

/**
 * Assert that a promise (typically actor.execute(tx)) aborts on the fork.
 * Works whether execute() throws TransactionAbortError or resolves with a
 * failure status. `code` is a Move abort code (number) or a substring of
 * the abort description/kind. Returns the error/result for inspection.
 */
export async function expectAbort(
  p: Promise<any>,
  code?: number | string,
): Promise<any> {
  let result: any;
  try {
    result = await p;
  } catch (err) {
    const info =
      err instanceof TransactionAbortError
        ? { abortCode: err.abortCode, description: err.description }
        : extractAbort((err as any)?.result);
    const message = err instanceof Error ? err.message : String(err);
    const looksAbort = err instanceof TransactionAbortError || info !== null ||
      /MoveAbort|transaction aborted|abort code \d+/i.test(message);
    if (!looksAbort) {
      throw new Error(
        `SuiForge expectAbort: expected a Move abort, got non-abort error: ${message}`,
      );
    }
    if (code === undefined) return err;
    if (abortMatches(info, message, code)) return err;
    throw new Error(
      `SuiForge expectAbort: expected abort ${JSON.stringify(code)}, ` +
        `got error: ${message}`,
    );
  }
  const info = extractAbort(result);
  if (!info) {
    throw new Error(
      `SuiForge expectAbort: expected abort` +
        (code !== undefined ? ` ${JSON.stringify(code)}` : '') +
        ` but transaction succeeded` +
        (result?.digest ? ` (digest ${result.digest})` : ''),
    );
  }
  if (code !== undefined && !abortMatches(info, info.description ?? '', code)) {
    throw new Error(
      `SuiForge expectAbort: expected abort ${JSON.stringify(code)}, got ` +
        `abort code ${info.abortCode ?? 'unknown'}` +
        (info.description ? `: ${info.description}` : ''),
    );
  }
  return result;
}

/**
 * Assert an executed-tx result contains an event whose type includes
 * `typeIncludes`. Returns the matched event. Note: if the fork's execute
 * response carries no events at all, this throws saying so (with the
 * effects eventsDigest when present) rather than claiming no event fired.
 */
export function expectEvent(result: any, typeIncludes: string): any {
  const buckets: any[] = [
    result?.events?.events,
    result?.events,
    result?.effects?.events,
    result?.transaction?.events?.events,
    result?.transaction?.events,
  ];
  const events: any[] = [];
  for (const bucket of buckets) {
    if (Array.isArray(bucket)) events.push(...bucket);
  }
  const typeOf = (e: any): string =>
    String(e?.eventType ?? e?.type ?? e?.event_type ?? '');
  const match = events.find((e) => typeOf(e).includes(typeIncludes));
  if (match) return match;
  if (events.length === 0) {
    const eventsDigest =
      result?.effects?.eventsDigest ?? result?.events?.digest ?? undefined;
    throw new Error(
      `SuiForge expectEvent: no events present in result, so cannot confirm ` +
        `${JSON.stringify(typeIncludes)}` +
        (eventsDigest
          ? ` (effects carry eventsDigest ${eventsDigest}: events fired but ` +
            'were not returned by the fork execute response)'
          : ' (transaction may have emitted none, or the fork did not return them)'),
    );
  }
  throw new Error(
    `SuiForge expectEvent: no event type includes ${JSON.stringify(typeIncludes)}; ` +
      `saw: ${events.map(typeOf).join(', ')}`,
  );
}

// ---------------------------------------------------------------------------
// Gas coins + balances (fork-broken stock paths avoided)
// ---------------------------------------------------------------------------

async function coinObjectBalance(
  obj: any,
  objectId?: string,
): Promise<bigint> {
  const bytes = await objectContentBytes(obj);
  if (!bytes || bytes.length < 40) return 0n;
  // Coin<T> / TreasuryCap<T> BCS: UID (32) || u64 LE (balance /
  // total_supply). Client content on the fork carries a type-tag
  // prefix + owner trailer, so locate the UID instead of trusting
  // either end (last-8-bytes read the trailer, proven live Wave 4).
  const id = objectId ?? obj?.id ?? obj?.objectId;
  const uidOffset = typeof id === 'string' ? contentUidOffset(bytes, id) : -1;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  if (uidOffset >= 0 && uidOffset + 40 <= bytes.length) {
    return view.getBigUint64(uidOffset + 32, true);
  }
  // Synthetic/pure 40-byte content (mocks): balance is the last 8.
  if (bytes.length === 40) return view.getBigUint64(32, true);
  return 0n;
}

/** Exact `Coin<T>` object type for a normalized coin type T. */
function coinObjectType(coinType: string): string {
  return (
    '0x0000000000000000000000000000000000000000000000000000000000000002::coin::Coin<' +
    normalizeCoinType(coinType) +
    '>'
  );
}

/**
 * Enumerate an address's `Coin<T>` objects via getOwnedObjects (stock
 * getCoins/getBalance are broken against the fork — Gate0 evidence),
 * decoding each balance from BCS content. Exact normalized type match
 * only: a same-symbol coin from another package never satisfies a
 * deal. Sorted largest-first. Enumeration is seed-bounded and capped
 * at 20 pages x 50 = 1000 objects: empty/short means "not seeded (or
 * capped)", not "holds nothing".
 */
export async function selectCoinObjects(
  client: any,
  address: string,
  coinType: string,
  opts?: { limit?: number },
): Promise<GasCoin[]> {
  const owner = normalizeAddress(address);
  const wanted = coinObjectType(coinType);
  const core = coreOf(client);
  if (!core || typeof core.getOwnedObjects !== 'function') {
    throw new Error('SuiForge: client.core.getOwnedObjects is unavailable');
  }
  const coins: GasCoin[] = [];
  const seen = new Set<string>();
  const seenCursors = new Set<string>();
  let cursor: string | null = null;
  let truncated = false;
  for (let page = 0; page < 20; page++) {
    const res: any = await core.getOwnedObjects({
      address: owner,
      limit: 50,
      cursor,
    });
    const objects: any[] = Array.isArray(res?.objects) ? res.objects : [];
    for (const obj of objects) {
      const type = obj?.type ?? obj?.objectType;
      if (typeof type !== 'string') continue;
      if (normalizeCoinType(type) !== wanted) continue;
      const objectId = obj.id ?? obj.objectId;
      if (typeof objectId !== 'string' || seen.has(objectId)) continue;
      seen.add(objectId);
      coins.push({
        objectId,
        version: String(obj.version),
        digest: String(obj.digest),
        balance: await coinObjectBalance(obj, objectId),
      });
    }
    cursor = res?.cursor ?? null;
    if (!res?.hasNextPage || !cursor) break;
    if (seenCursors.has(cursor)) {
      throw new Error(
        `SuiForge: owned-object pagination cursor loop for ${owner}; ` +
          'refusing to return a possibly double-counted coin list',
      );
    }
    seenCursors.add(cursor);
    if (page === 19) truncated = true;
  }
  if (truncated) {
    // Wave 7 Track 3: never silently return a partial coin list — deal/
    // gas totals computed from it would be wrong for >1000-object owners.
    throw new Error(
      `SuiForge: ${owner} owns more than 1000 objects; coin enumeration ` +
        'truncated at the 20-page cap and totals would be wrong. Seed ' +
        'specific coin objects via seed_objects or use a less fragmented whale.',
    );
  }
  coins.sort((a, b) =>
    a.balance === b.balance
      ? a.objectId.localeCompare(b.objectId)
      : a.balance > b.balance
        ? -1
        : 1,
  );
  return opts?.limit !== undefined ? coins.slice(0, opts.limit) : coins;
}

/**
 * Enumerate an address's SUI coin objects (see selectCoinObjects).
 * Sorted largest-first; seed-bounded enumeration.
 */
export async function selectGasCoins(
  client: any,
  address: string,
  opts?: { limit?: number },
): Promise<GasCoin[]> {
  return selectCoinObjects(client, address, SUI_COIN_TYPE, opts);
}

/**
 * Balance of one coin type via getAllBalances/listBalances (stock
 * getBalance is broken on the fork). Missing entry means 0 — but reads
 * are seed-bounded: an unseeded address reads empty, not zero-rich.
 */
export async function fetchBalance(
  fork: Fork,
  address: string,
  coinType: string = SUI_COIN_TYPE,
): Promise<bigint> {
  const owner = normalizeAddress(address);
  const wanted = normalizeCoinType(coinType);
  const core = coreOf(fork.client);
  const getAllBalances =
    typeof core?.getAllBalances === 'function'
      ? core.getAllBalances.bind(core)
      : typeof fork.client?.getAllBalances === 'function'
        ? fork.client.getAllBalances.bind(fork.client)
        : null;
  if (!getAllBalances) {
    throw new Error('SuiForge: client.core.getAllBalances is unavailable');
  }
  let total = 0n;
  let cursor: string | null = null;
  const seenCursors = new Set<string>();
  const seenTypes = new Set<string>();
  for (let page = 0; page < 20; page++) {
    const res: any = await getAllBalances({ address: owner, limit: 50, cursor });
    const balances: any[] = Array.isArray(res?.balances) ? res.balances : [];
    for (const entry of balances) {
      const type = normalizeCoinType(String(entry?.coinType ?? ''));
      if (type === wanted) {
        if (seenTypes.has(type)) {
          throw new Error(
            `SuiForge: duplicate balance entry for ${type} (${owner}); ` +
              'refusing to double-count',
          );
        }
        seenTypes.add(type);
        total += BigInt(entry.balance);
      }
    }
    cursor = res?.cursor ?? null;
    if (!res?.hasNextPage || !cursor) break;
    if (seenCursors.has(cursor)) {
      throw new Error(`SuiForge: balance pagination cursor loop for ${owner}`);
    }
    seenCursors.add(cursor);
    if (page === 19) {
      throw new Error(
        `SuiForge: balance enumeration for ${owner} truncated at 20 pages; ` +
          'refusing to return a partial balance',
      );
    }
  }
  return total;
}

/** Assert an exact balance (MIST / smallest unit) for a coin type. */
export async function expectBalance(
  fork: Fork,
  address: string,
  coinType: string,
  expected: bigint,
): Promise<void> {
  const wanted = toMistOrZero(expected);
  const actual = await fetchBalance(fork, address, coinType);
  if (actual !== wanted) {
    throw new Error(
      `SuiForge expectBalance: ${normalizeAddress(address)} ` +
        `${normalizeCoinType(coinType)} expected ${wanted}, got ${actual} ` +
        '(balance reads are seed-bounded on the fork: an unseeded address ' +
        'reads empty, not zero)',
    );
  }
}

function toMistOrZero(amount: bigint | number): bigint {
  if (typeof amount === 'bigint') {
    if (amount < 0n) throw new Error(`SuiForge: expected balance must be >= 0, got ${amount}`);
    return amount;
  }
  if (typeof amount === 'number' && Number.isSafeInteger(amount) && amount >= 0) {
    return BigInt(amount);
  }
  throw new Error(
    `SuiForge: expected balance must be a bigint or safe-integer, got ${JSON.stringify(amount)}`,
  );
}

/**
 * Independent state verification (Wave 7 Track 3): compare an object's
 * version/digest on the fork against Sui GraphQL object(atCheckpoint: pin).
 * Checkpoint/epoch/timestamp agreement alone is not object-level proof.
 */
export async function verifyObjectAtCheckpoint(
  fork: Fork,
  objectId: string,
  checkpoint: number,
  opts?: { graphqlUrl?: string; fetchFn?: typeof fetch },
): Promise<{
  objectId: string;
  checkpoint: number;
  forkVersion: string;
  forkDigest: string;
  mainnetVersion: string;
  mainnetDigest: string;
  matches: boolean;
}> {
  const id = normalizeObjectId(objectId);
  const { objects, missing } = await fetchObjects(fork, [id]);
  if (missing.length > 0) {
    throw new Error(`SuiForge verify: ${id} not found on fork (seed it first)`);
  }
  const obj = objects.get(id) as FetchedObject;
  const fetchFn = opts?.fetchFn ?? fetch;
  const res = await fetchFn(opts?.graphqlUrl ?? 'https://graphql.mainnet.sui.io/graphql', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      query: `query { object(address: "${id}", atCheckpoint: ${checkpoint}) { version digest } }`,
    }),
  });
  const body: any = await res.json();
  const mainnet = body?.data?.object;
  if (!mainnet) {
    throw new Error(
      `SuiForge verify: GraphQL has no object ${id} at checkpoint ${checkpoint}: ` +
        JSON.stringify(body?.errors ?? body).slice(0, 300),
    );
  }
  const forkVersion = String(obj.version);
  const mainnetVersion = String(mainnet.version);
  return {
    objectId: id,
    checkpoint,
    forkVersion,
    forkDigest: obj.digest,
    mainnetVersion,
    mainnetDigest: String(mainnet.digest),
    matches: forkVersion === mainnetVersion && obj.digest === mainnet.digest,
  };
}

// ---------------------------------------------------------------------------
// Bare tx.object(id) resolution (Gap 3)
// ---------------------------------------------------------------------------

const pluggedTransactions = new WeakSet<object>();

function inputObjectIds(data: any): Set<string> {
  const ids = new Set<string>();
  const inputs: any[] = Array.isArray(data?.inputs) ? data.inputs : [];
  for (const input of inputs) {
    const raw =
      input?.UnresolvedObject?.objectId ??
      input?.Object?.ImmOrOwnedObject?.objectId ??
      input?.Object?.SharedObject?.objectId ??
      input?.Object?.Receiving?.objectId;
    if (typeof raw === 'string') {
      try {
        ids.add(normalizeObjectId(raw));
      } catch {
        ids.add(raw.toLowerCase());
      }
    }
  }
  return ids;
}

function resolvedInput(
  index: number,
  preset: any,
  fetched: FetchedObject,
  mutableDefault: boolean,
): any {
  const objectId = fetched.objectId;
  const owner = fetched.owner;
  const presetMutable =
    typeof preset?.mutable === 'boolean' ? preset.mutable : undefined;
  const mutable = presetMutable ?? mutableDefault;
  if (owner.kind === 'shared' || owner.kind === 'consensus') {
    const initialSharedVersion =
      owner.kind === 'shared' ? owner.initialSharedVersion : owner.startVersion;
    if (
      preset?.initialSharedVersion !== undefined &&
      String(preset.initialSharedVersion) !== initialSharedVersion
    ) {
      throw new Error(
        `SuiForge: tx input ${index} (${objectId}) preset ` +
          `initialSharedVersion=${preset.initialSharedVersion} does not match ` +
          `fork state ${initialSharedVersion}; refusing to silently ` +
          'substitute a different shared-object version',
      );
    }
    return Inputs.SharedObjectRef({
      objectId,
      initialSharedVersion,
      mutable,
    });
  }
  if (
    preset?.version !== undefined &&
    String(preset.version) !== fetched.version
  ) {
    throw new Error(
      `SuiForge: tx input ${index} (${objectId}) preset version=` +
        `${preset.version} does not match fork state ${fetched.version}; ` +
        'refusing to silently substitute a different object version',
    );
  }
  if (preset?.digest !== undefined && String(preset.digest) !== fetched.digest) {
    throw new Error(
      `SuiForge: tx input ${index} (${objectId}) preset digest=` +
        `${preset.digest} does not match fork state ${fetched.digest}; ` +
        'refusing to silently substitute a different object version',
    );
  }
  if (preset?.initialSharedVersion !== undefined) {
    throw new Error(
      `SuiForge: tx input ${index} (${objectId}) preset ` +
        `initialSharedVersion=${preset.initialSharedVersion} but the object ` +
        `is not shared on the fork (owner kind ${owner.kind})`,
    );
  }
  const ref = {
    objectId,
    version: fetched.version,
    digest: fetched.digest,
  };
  // Object-owned objects can only enter a PTB as Receiving<T>; if the
  // Move parameter is not Receiving, fork validation rejects loudly.
  return owner.kind === 'object'
    ? Inputs.ReceivingRef(ref)
    : Inputs.ObjectRef(ref);
}

/**
 * Derive per-input mutability from MoveCall parameter reference types
 * (upstream resolver semantics): an input used only as `&T` resolves
 * immutable — the fork rejects a mutable shared input where an
 * immutable parameter is expected (proven e2e with `&Clock`) — while
 * `&mut T`, by-value, and non-MoveCall uses (transfer/split/merge/vec)
 * resolve mutable. When function metadata is unavailable, the caller's
 * default stands.
 */
async function deriveMutableUses(
  fork: { client: any },
  transactionData: any,
  unresolvedIndices: Set<number>,
  mutableDefault: boolean,
): Promise<Map<number, boolean>> {
  const result = new Map<number, boolean>();
  const commands: any[] = Array.isArray(transactionData?.commands)
    ? transactionData.commands
    : [];
  const core = coreOf(fork.client ?? fork);
  const paramsCache = new Map<string, any[] | null>();
  const uses = new Map<number, ('immutable' | 'mutable')[]>();
  const note = (index: number, kind: 'immutable' | 'mutable') => {
    const list = uses.get(index) ?? [];
    list.push(kind);
    uses.set(index, list);
  };
  for (const command of commands) {
    const kind = command?.$kind;
    if (kind === 'MoveCall' && command.MoveCall) {
      const moveCall = command.MoveCall;
      const args: any[] = Array.isArray(moveCall.arguments)
        ? moveCall.arguments
        : [];
      const relevant = args.some(
        (arg) => arg?.$kind === 'Input' && unresolvedIndices.has(arg.Input),
      );
      if (!relevant) continue;
      const fnKey = `${moveCall.package}::${moveCall.module}::${moveCall.function}`;
      if (!paramsCache.has(fnKey)) {
        let params: any[] | null = null;
        if (typeof core?.getMoveFunction === 'function') {
          try {
            const res = await core.getMoveFunction({
              packageId: moveCall.package,
              moduleName: moveCall.module,
              name: moveCall.function,
            });
            const parameters = res?.function?.parameters;
            if (Array.isArray(parameters)) {
              params = [...parameters];
              const last = params[params.length - 1];
              const lastType = String(last?.body?.datatype?.typeName ?? '');
              if (/tx_context::TxContext$/.test(lastType)) params.pop();
            }
          } catch {
            params = null;
          }
        }
        paramsCache.set(fnKey, params);
      }
      const params = paramsCache.get(fnKey);
      args.forEach((arg, argIndex) => {
        if (arg?.$kind !== 'Input' || !unresolvedIndices.has(arg.Input)) return;
        const param = params?.[argIndex];
        if (!param) return; // unknown: caller default stands
        note(arg.Input, param.reference === 'immutable' ? 'immutable' : 'mutable');
      });
    } else if (
      kind === 'TransferObjects' ||
      kind === 'SplitCoins' ||
      kind === 'MergeCoins' ||
      kind === 'MakeMoveVec'
    ) {
      const args: any[] = [
        ...(command[kind]?.objects ?? []),
        ...(command[kind]?.elements ?? []),
        ...(command[kind]?.sources ?? []),
        ...(command[kind]?.coin ? [command[kind].coin] : []),
        ...(command[kind]?.destination ? [command[kind].destination] : []),
      ];
      for (const arg of args) {
        if (arg?.$kind === 'Input' && unresolvedIndices.has(arg.Input)) {
          note(arg.Input, 'mutable');
        }
      }
    }
  }
  for (const index of unresolvedIndices) {
    const list = uses.get(index);
    result.set(
      index,
      list && list.length > 0
        ? list.some((u) => u === 'mutable')
        : mutableDefault,
    );
  }
  return result;
}

/**
 * Register a build plugin on `tx` that resolves bare `tx.object(id)`
 * (UnresolvedObject) inputs against fork state at build time.
 * Actor.execute does this automatically (opt out with
 * `resolveObjects: false`); export is for users building bytes
 * themselves. Idempotent per Transaction. Zero RPC when nothing is
 * unresolved. Resolution is a read: no taint, no stamp effect.
 * UnresolvedPure inputs (raw `tx.pure(value)` without a type) are out
 * of scope and still fail at build as before.
 */
export function resolveUnresolvedObjects(
  fork: { client: any; logJournal?: Fork['logJournal'] },
  tx: any,
  opts?: ResolveObjectsOptions,
): void {
  if (!tx || typeof tx.addBuildPlugin !== 'function') return;
  if (pluggedTransactions.has(tx)) return;
  pluggedTransactions.add(tx);
  const mutableDefault = opts?.mutable ?? true;
  tx.addBuildPlugin(async (transactionData: any, _options: any, next: any) => {
    const inputs: any[] = Array.isArray(transactionData?.inputs)
      ? transactionData.inputs
      : [];
    const unresolved = inputs
      .map((input, index) => ({ input, index }))
      .filter(({ input }) => input?.$kind === 'UnresolvedObject');
    if (unresolved.length === 0) return next();
    const ids = [
      ...new Set(
        unresolved.map(({ input }) =>
          normalizeObjectId(input.UnresolvedObject.objectId),
        ),
      ),
    ];
    let fetched: Awaited<ReturnType<typeof fetchObjects>>;
    try {
      fetched = await fetchObjects(fork, ids);
    } catch (err) {
      throw new Error(
        'SuiForge: cannot resolve tx.object(...) inputs: ' +
          `${err instanceof Error ? err.message : String(err)}`,
      );
    }
    if (fetched.missing.length > 0) {
      throw new Error(
        'SuiForge: cannot resolve tx.object(...) input(s) not found on ' +
          `fork: ${fetched.missing.map((m) => m.objectId).join(', ')} ` +
          '(seed them at fork start if they are mainnet objects). ' +
          'Nothing was executed.',
      );
    }
    const mutableByIndex = await deriveMutableUses(
      fork,
      transactionData,
      new Set(unresolved.map(({ index }) => index)),
      mutableDefault,
    );
    for (const { input, index } of unresolved) {
      const objectId = normalizeObjectId(input.UnresolvedObject.objectId);
      inputs[index] = resolvedInput(
        index,
        input.UnresolvedObject,
        fetched.objects.get(objectId) as FetchedObject,
        mutableByIndex.get(index) ?? mutableDefault,
      );
    }
    fork.logJournal?.(
      'resolve-objects',
      `resolved ${ids.length} tx.object input(s): ${ids.join(', ')}`,
    );
    return next();
  });
}

// ---------------------------------------------------------------------------
// Fidelity auto-taint (GAP 11): randomness / system / epoch detection
// ---------------------------------------------------------------------------
//
// The stamp can only grade the journal, so Actor.execute inspects every
// PTB it sends and journals fidelity taint in the current phase when
// the transaction *detectably* depends on fork state that is
// fictional or frozen: the Random object 0x8 (no DKG, N4), the
// SuiSystemState object 0x5 / validator state (fictional validator
// set, N2), the AuthenticatorState 0x7 (JWKs rotate per epoch, N3),
// framework calls into 0x2::random, 0x3::sui_system / validator
// modules, and 0x2::tx_context epoch reads. In the exploit phase
// randomness/epoch stamp RED and validator-read (0x5, a canonical
// permissionless argument) stamps YELLOW; in setup, all YELLOW.
// Without this, a
// permissionless-looking exploit consuming frozen randomness stamped
// silent GREEN.
//
// Detection limits (honest fence — GREEN still does not exclude
// these, and the GREEN summary says so):
//  - Transitive reads are invisible: a called package that internally
//    reads 0x8/0x5 or ctx.epoch() without taking them as PTB inputs
//    (epoch is never an input) cannot be detected from the PTB. The
//    author must logTaint('randomness'|'validator-read'|'epoch', …)
//    for those; the kinds are first-class for exactly that.
//  - Only exact framework packages (0x2/0x3) and the well-known
//    system object ids are matched. A user package with a module
//    named `random` is not flagged — name-only matching would
//    false-positive honest PoCs.
//  - Object ids are matched in every PTB input form (unresolved,
//    imm-or-owned, shared, receiving). A pure-address argument naming
//    0x8 is not flagged: Move cannot turn an address into &Random.

export type FidelityTaintKind = 'epoch' | 'randomness' | 'validator-read';

export interface FidelitySignal {
  kind: FidelityTaintKind;
  /** Human-readable evidence, e.g. "input object 0x8 (Random)". */
  evidence: string[];
}

/** Well-known system objects whose fork state is fictional/frozen. */
const FIDELITY_OBJECTS: Record<string, { kind: FidelityTaintKind; label: string }> = {
  // 0x5 SuiSystemState: validator set/staking/rewards are fictional (N2).
  '0x0000000000000000000000000000000000000000000000000000000000000005': {
    kind: 'validator-read',
    label: 'input object 0x5 (SuiSystemState)',
  },
  // 0x7 AuthenticatorState: JWK set rotates at epoch boundaries (N3).
  '0x0000000000000000000000000000000000000000000000000000000000000007': {
    kind: 'epoch',
    label: 'input object 0x7 (AuthenticatorState/JWK)',
  },
  // 0x8 Random: no DKG on the fork, frozen/predictable (N4).
  '0x0000000000000000000000000000000000000000000000000000000000000008': {
    kind: 'randomness',
    label: 'input object 0x8 (Random)',
  },
};

/** Short form of a framework package id ('0x000…02' -> '0x2'), else null. */
function shortPackageId(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  try {
    const normalized = normalizeObjectId(raw);
    const short = normalized.replace(/^0x0+/, '0x');
    return short === '0x' ? '0x0' : short;
  } catch {
    return null;
  }
}

/**
 * Inspect PTB data (Transaction.getData() shape, before or after
 * object resolution) for detectable randomness/system/epoch
 * dependence. Pure; returns one signal per kind with evidence.
 * See the detection-limits fence above — absence of a signal is
 * not proof of absence.
 */
export function detectFidelitySignals(data: any): FidelitySignal[] {
  const byKind = new Map<FidelityTaintKind, string[]>();
  const note = (kind: FidelityTaintKind, evidence: string) => {
    const list = byKind.get(kind) ?? [];
    if (!list.includes(evidence)) list.push(evidence);
    byKind.set(kind, list);
  };

  for (const id of inputObjectIds(data)) {
    const hit = FIDELITY_OBJECTS[id];
    if (hit) note(hit.kind, hit.label);
  }

  const commands: any[] = Array.isArray(data?.commands) ? data.commands : [];
  for (const command of commands) {
    const moveCall = command?.$kind === 'MoveCall' ? command.MoveCall : null;
    if (!moveCall) continue;
    const pkg = shortPackageId(moveCall.package);
    const mod = typeof moveCall.module === 'string' ? moveCall.module : '';
    const fn = typeof moveCall.function === 'string' ? moveCall.function : '';
    const target = `${pkg ?? '?'}::${mod}::${fn}`;
    if (pkg === '0x2' && mod === 'random') {
      note('randomness', `move call ${target}`);
    } else if (
      pkg === '0x3' &&
      (mod === 'sui_system' ||
        mod === 'validator' ||
        mod === 'validator_set' ||
        mod === 'staking_pool')
    ) {
      note('validator-read', `move call ${target}`);
    } else if (
      pkg === '0x2' &&
      mod === 'tx_context' &&
      (fn === 'epoch' || fn === 'epoch_timestamp_ms')
    ) {
      note('epoch', `move call ${target}`);
    } else if (
      pkg === '0x2' &&
      (mod === 'authenticator_state' || mod === 'jwk')
    ) {
      note('epoch', `move call ${target}`);
    }
  }

  return [...byKind.entries()].map(([kind, evidence]) => ({ kind, evidence }));
}

// ---------------------------------------------------------------------------
// Execution provenance extraction (Wave 7): structured journal fields so
// stamp/report never have to parse prose to know what executed.
// ---------------------------------------------------------------------------

export function provenanceFromTxData(data: any): {
  targets: string[];
  objectInputs: JournalObjectRef[];
} {
  const targets: string[] = [];
  const commands: any[] = Array.isArray(data?.commands) ? data.commands : [];
  for (const command of commands) {
    const mc = command?.$kind === 'MoveCall' ? command.MoveCall : null;
    if (!mc) continue;
    const pkg = typeof mc.package === 'string' ? mc.package : '?';
    targets.push(`${pkg}::${mc.module ?? '?'}::${mc.function ?? '?'}`);
  }
  const objectInputs: JournalObjectRef[] = [];
  const inputs: any[] = Array.isArray(data?.inputs) ? data.inputs : [];
  for (const input of inputs) {
    const o = input?.Object;
    const ref =
      o?.ImmOrOwnedObject ?? o?.SharedObject ?? o?.Receiving ?? input?.UnresolvedObject;
    if (!ref || typeof ref.objectId !== 'string') continue;
    const entry: JournalObjectRef = { id: ref.objectId };
    const v = ref.version ?? ref.initialSharedVersion;
    if (v !== undefined && v !== null) entry.versionBefore = String(v);
    if (typeof ref.digest === 'string') entry.digestBefore = ref.digest;
    objectInputs.push(entry);
  }
  return { targets, objectInputs };
}

export function provenanceFromResult(result: any): {
  objectChanges: JournalObjectRef[];
  balanceChanges: JournalBalanceChange[];
  checkpointAfter?: number;
} {
  const objectChanges: JournalObjectRef[] = [];
  const rawChanges: any[] =
    result?.objectChanges ?? result?.effects?.objectChanges ?? result?.effects?.changedObjects ?? [];
  if (Array.isArray(rawChanges)) {
    for (const c of rawChanges) {
      const id = c?.objectId ?? c?.id ?? c?.object_id;
      if (typeof id !== 'string') continue;
      const entry: JournalObjectRef = { id };
      const before = c?.versionBefore ?? c?.inputVersion ?? c?.previousVersion;
      const after = c?.versionAfter ?? c?.outputVersion ?? c?.version;
      if (before !== undefined && before !== null) entry.versionBefore = String(before);
      if (after !== undefined && after !== null) entry.versionAfter = String(after);
      if (typeof c?.digestBefore === 'string') entry.digestBefore = c.digestBefore;
      const dAfter = c?.digestAfter ?? c?.digest;
      if (typeof dAfter === 'string') entry.digestAfter = dAfter;
      const change = c?.change ?? c?.type ?? c?.kind;
      if (typeof change === 'string') entry.change = change;
      objectChanges.push(entry);
    }
  }
  const balanceChanges: JournalBalanceChange[] = [];
  const rawBalances: any[] = result?.balanceChanges ?? result?.balance_changes ?? [];
  if (Array.isArray(rawBalances)) {
    for (const b of rawBalances) {
      const entry: JournalBalanceChange = {};
      const addr = b?.address ?? b?.owner?.AddressOwner ?? b?.owner;
      if (typeof addr === 'string') entry.address = addr;
      const ct = b?.coinType ?? b?.coin_type;
      if (typeof ct === 'string') entry.coinType = ct;
      if (b?.amount !== undefined && b?.amount !== null) entry.amount = String(b.amount);
      if (Object.keys(entry).length > 0) balanceChanges.push(entry);
    }
  }
  const cp = result?.checkpoint ?? result?.effects?.checkpoint;
  const checkpointAfter =
    typeof cp === 'number' && Number.isSafeInteger(cp)
      ? cp
      : typeof cp === 'string' && /^\d+$/.test(cp)
        ? Number(cp)
        : undefined;
  return { objectChanges, balanceChanges, checkpointAfter };
}

// ---------------------------------------------------------------------------
// Actor
// ---------------------------------------------------------------------------

/**
 * Module-private capability token: only SDK-internal call sites can
 * create a genuinely non-impersonated actor (fork.ephemeral) or suppress
 * the impersonated-execute taint entry (deal paths, which log their own
 * 'deal' entry). Without it, `new Actor(fork, whale, false)` would be a
 * forged own-funds actor executing as any mainnet address with zero
 * taint, and `{ _taintExecute: false }` would silence exploit-phase
 * impersonation (Wave 7 Track 5 laundering audit L1/L2).
 */
const INTERNAL = Symbol('suiforge.internal');

export class Actor {
  readonly address: string;
  /**
   * True unless created by fork.ephemeral() (fresh address, deal-funded).
   * The constructor's `impersonated` argument is not trusted: passing
   * false directly still yields an impersonated actor, because only
   * ephemeral() can prove the address is fresh and self-funded.
   */
  readonly impersonated: boolean;
  private readonly fork: Fork;

  constructor(
    fork: Fork,
    address: string,
    impersonated: boolean,
    internalToken?: symbol,
  ) {
    this.fork = fork;
    this.address = normalizeAddress(address);
    this.impersonated = !(impersonated === false && internalToken === INTERNAL);
  }

  /**
   * Execute a Transaction as this actor with empty signatures [] (fork
   * impersonation). Sets sender to this actor; auto gas: gasPrice 100,
   * budget default 50_000_000 MIST (capped at the actor's total SUI —
   * coin objects + address balance — when that is smaller), and the
   * fewest/largest SUI coin objects needed as gas payment.
   *
   * Gas model on the current protocol (verified e2e): address balance
   * tops up gas payment, so one small coin object + a rich address
   * balance pays a large budget, and the coin object survives. Merging
   * many coins into gas payment is destructive — the remainder lands in
   * address balance, leaving one small coin — so selection is minimal:
   * enough coins to cover the budget shortfall address balance cannot,
   * or opts.minGasCoinTotal when the tx splits from tx.gas (splitCoins
   * cannot spend address balance). Explicitly preset gas payment /
   * price / budget on the tx are respected. Also accepts pre-built tx
   * bytes (Uint8Array), executed as-is.
   *
   * Resolves with the executed transaction {digest, effects,
   * balanceChanges, events, checkpoint}. Throws TransactionAbortError
   * (result attached) when Move aborts; RPC/validation errors propagate.
   */
  async execute(tx: any, opts?: ExecuteOptions, internalToken?: symbol): Promise<any> {
    const fork = this.fork;
    let bytes: Uint8Array;
    let bytesSender: string | undefined;
    let bytesGasOwner: string | undefined;
    let txData: any = null;
    if (tx instanceof Uint8Array) {
      bytes = tx;
      try {
        const data: any = Transaction.from(bytes).getData();
        txData = data;
        bytesSender = data?.sender ?? undefined;
        bytesGasOwner = data?.gasData?.owner ?? undefined;
      } catch {
        throw new Error('SuiForge: Actor.execute could not parse tx bytes; refusing untainted execution');
      }
      const norm = (a?: string) => { try { return a ? normalizeAddress(a) : undefined; } catch { return a?.toLowerCase(); } };
      if (norm(bytesSender) !== norm(this.address)) {
        fork.logTaint('execute', `impersonated execute as ${bytesSender ?? 'unknown'} (tx bytes sender differs from actor ${this.address})`);
      }
      if (bytesGasOwner && norm(bytesGasOwner) !== norm(bytesSender)) {
        fork.logTaint('execute', `impersonated execute gas-owner ${bytesGasOwner} (sponsored tx bytes)`);
      }
    } else if (tx && typeof tx.build === 'function') {
      bytes = await this.prepareAndBuild(tx, opts);
      // Post-build data: bare tx.object(0x8) inputs are resolved to
      // shared-object refs by then, and both forms are detected.
      try {
        txData = typeof tx.getData === 'function' ? tx.getData() : null;
      } catch {
        txData = null;
      }
      if (!txData) {
        // Foreign builder without getData: inspect the built bytes so
        // fidelity taint cannot be dodged by hiding the PTB shape.
        try {
          txData = Transaction.from(bytes).getData();
        } catch {
          throw new Error(
            'SuiForge: Actor.execute could not inspect built tx for ' +
              'randomness/system/epoch dependence; refusing untainted execution',
          );
        }
      }
    } else {
      throw new Error(
        'SuiForge: Actor.execute expects a Transaction or Uint8Array tx bytes',
      );
    }

    // GAP 11 fidelity auto-taint, journalled BEFORE sending (fail
    // closed: an aborted/RPC-failed attempt still depended on the
    // fictional/frozen state, and catching the error must not launder
    // it into a clean journal). Phase is the fork's current phase, so
    // exploit-phase dependence stamps RED, setup YELLOW.
    for (const signal of detectFidelitySignals(txData)) {
      fork.logTaint(
        signal.kind,
        `${signal.kind}: execute touches ${signal.evidence.join('; ')}`,
      );
    }

    const client = fork.client;
    let raw: any;
    try {
      if (client?.transactionExecutionService?.executeTransaction) {
        const res = await client.transactionExecutionService.executeTransaction({
          transaction: { bcs: { value: bytes } },
          signatures: [],
          readMask: {
            paths: [
              'digest',
              'effects',
              'events',
              'balance_changes',
              'checkpoint',
              'timestamp',
            ],
          },
        });
        raw = res?.response ?? res;
      } else if (typeof coreOf(client)?.executeTransaction === 'function') {
        raw = await coreOf(client).executeTransaction({
          transaction: bytes,
          signatures: [],
        });
      } else {
        throw new Error(
          'SuiForge: client has no transactionExecutionService.executeTransaction',
        );
      }
    } catch (err) {
      fork.logJournal(
        'execute-error',
        `sender=${this.address} error=${err instanceof Error ? err.message : String(err)}`,
        undefined,
        undefined,
        {
          sender: this.address,
          impersonated: this.impersonated,
          status: 'error',
          ...provenanceFromTxData(txData),
        },
      );
      throw err;
    }

    const result = raw?.transaction ?? raw;
    const abort = extractAbort(result);
    fork.logJournal(
      'execute',
      `sender=${this.address} impersonated=${this.impersonated} ` +
        `status=${abort ? 'abort' : 'success'}` +
        (abort?.abortCode !== undefined ? ` abortCode=${abort.abortCode}` : ''),
      result?.digest,
      (() => { const g = result?.effects?.gasUsed; if (!g) return undefined;
        try { return (BigInt(g.computationCost ?? 0) + BigInt(g.storageCost ?? 0) - BigInt(g.storageRebate ?? 0)).toString(); } catch { return undefined; } })(),
      {
        sender: this.address,
        impersonated: this.impersonated,
        status: abort ? 'abort' : 'success',
        ...provenanceFromTxData(txData),
        ...provenanceFromResult(result),
      },
    );
    if (this.impersonated && !(opts?._taintExecute === false && internalToken === INTERNAL)) {
      fork.logTaint(
        'execute',
        `impersonated execute as ${this.address}` +
          (result?.digest ? ` digest=${result.digest}` : ''),
      );
    }
    if (abort) throw new TransactionAbortError(result, abort);
    return result;
  }

  private async prepareAndBuild(tx: any, opts?: ExecuteOptions): Promise<Uint8Array> {
    let data: any = null;
    try {
      data = typeof tx.getData === 'function' ? tx.getData() : null;
    } catch {
      data = null;
    }
    // Preset gas owner != actor is sponsored execution: someone else's
    // consent/funds pay for this tx. The raw-bytes path taints this;
    // the Transaction path must too (laundering audit L3), before build
    // so a later failure cannot launder it.
    const presetGasOwner = data?.gasData?.owner;
    if (typeof presetGasOwner === 'string' && presetGasOwner !== '') {
      let ownerNorm: string | undefined;
      try { ownerNorm = normalizeAddress(presetGasOwner); } catch { ownerNorm = undefined; }
      if (ownerNorm !== this.address) {
        this.fork.logTaint(
          'execute',
          `impersonated execute gas-owner ${presetGasOwner} (sponsored tx, actor ${this.address})`,
        );
      }
    }
    tx.setSender(this.address);

    const presetPrice = data?.gasData?.price;
    if (presetPrice === null || presetPrice === undefined) {
      tx.setGasPrice(opts?.gasPrice ?? DEFAULT_GAS_PRICE);
    }
    const presetBudget = data?.gasData?.budget;
    const hasPresetBudget = presetBudget !== null && presetBudget !== undefined;
    const presetPayment: any[] = Array.isArray(data?.gasData?.payment)
      ? data.gasData.payment
      : [];

    if (presetPayment.length === 0) {
      const allCoins =
        opts?._gasCoins ?? (await selectGasCoins(this.fork.client, this.address));
      // Gas-coin/input collision: an object already used as a PTB input
      // (resolved or bare tx.object(id)) cannot also be gas payment.
      const usedAsInput = inputObjectIds(data);
      const coins = allCoins.filter(
        (c) => !usedAsInput.has(normalizeObjectId(c.objectId)),
      );
      if (coins.length === 0) {
        throw new Error(
          `SuiForge: actor ${this.address} has no SUI coin objects to pay gas ` +
            'with. Enumeration/balances are seed-bounded on the fork (seed ' +
            'the address or its coins at fork start), and an empty gas ' +
            'payment needs a ValidDuring expiration this SDK does not set. ' +
            'Fund the actor via fork.deal() from a seeded whale first.',
        );
      }
      const coinTotal = coins.reduce((sum, c) => sum + c.balance, 0n);
      const allCoinTotal = allCoins.reduce((sum, c) => sum + c.balance, 0n);
      // Address balance (total SUI minus ALL coin objects, incl. any
      // excluded as PTB inputs) tops up gas payment. Best-effort: if
      // the balance read fails, assume none.
      let addressBalance = 0n;
      let totalFunds = coinTotal;
      try {
        const total = await fetchBalance(this.fork, this.address, SUI_COIN_TYPE);
        if (total > allCoinTotal) {
          addressBalance = total - allCoinTotal;
          totalFunds = coinTotal + addressBalance;
        }
      } catch {
        // Seed-bounded / unavailable balance read: coin objects only.
      }
      const explicitBudget =
        opts?.gasBudget !== undefined ? toMist(opts.gasBudget, 'gasBudget') : undefined;
      const budget = hasPresetBudget
        ? BigInt(presetBudget)
        : explicitBudget !== undefined
          ? explicitBudget
          : minBigInt(DEFAULT_GAS_BUDGET, totalFunds);
      if (budget <= 0n) {
        throw new Error(
          `SuiForge: actor ${this.address} holds ${totalFunds} MIST total SUI; ` +
            'cannot set a positive gas budget',
        );
      }
      // Minimal coin selection (see gas model above): cover only the
      // budget shortfall address balance cannot, plus any split-from-gas
      // requirement. At least one coin object is always required.
      let target = budget > addressBalance ? budget - addressBalance : 0n;
      if (opts?.minGasCoinTotal !== undefined) {
        const minTotal = toMist(opts.minGasCoinTotal, 'minGasCoinTotal');
        if (minTotal > target) target = minTotal;
      }
      const selected: GasCoin[] = [];
      let selectedTotal = 0n;
      for (const coin of coins) {
        if (selected.length >= MAX_GAS_COINS) break;
        if (selected.length > 0 && selectedTotal >= target) break;
        selected.push(coin);
        selectedTotal += coin.balance;
      }
      tx.setGasPayment(
        selected.map((c) => ({
          objectId: c.objectId,
          version: c.version,
          digest: c.digest,
        })),
      );
      if (!hasPresetBudget) tx.setGasBudget(budget);
    } else if (!hasPresetBudget) {
      if (opts?.gasBudget !== undefined) {
        tx.setGasBudget(toMist(opts.gasBudget, 'gasBudget'));
      } else {
        // Preset payment, no budget: cap the default at the payment total
        // when we can price the preset coins, else use the default.
        let budget = DEFAULT_GAS_BUDGET;
        try {
          const coins = await selectGasCoins(this.fork.client, this.address);
          const byId = new Map(coins.map((c) => [c.objectId, c.balance]));
          let total = 0n;
          let priced = 0;
          for (const payment of presetPayment) {
            const balance = byId.get(payment.objectId);
            if (balance !== undefined) {
              total += balance;
              priced++;
            }
          }
          if (priced === presetPayment.length && total > 0n) {
            budget = minBigInt(DEFAULT_GAS_BUDGET, total);
          }
        } catch {
          // Enumeration failed; fall through with the default budget and
          // let the fork's own validation speak.
        }
        tx.setGasBudget(budget);
      }
    }

    // Bare tx.object(id) inputs resolve against fork state via our
    // build plugin (Gap 3): stock tx resolution is unsupported with
    // the gRPC client (Gate0 S6a), so no {client} is passed. Foreign
    // tx-like builders without addBuildPlugin skip resolution.
    if (opts?.resolveObjects !== false) {
      resolveUnresolvedObjects(this.fork, tx, {
        mutable: opts?.mutableObjects ?? true,
      });
    }
    return tx.build();
  }

  /** Split `amountMist` from the gas coin and transfer it to `to`. */
  async transferSui(to: string, amountMist: bigint | number): Promise<any> {
    const recipient = normalizeAddress(to);
    const amount = toMist(amountMist, 'transferSui amount');
    const tx = new Transaction();
    const [coin] = tx.splitCoins(tx.gas, [amount]);
    tx.transferObjects([coin], recipient);
    // Split amount + gas headroom must sit in gas coin objects:
    // splitCoins cannot spend address balance.
    return this.execute(tx, { minGasCoinTotal: amount + 2_000_000n });
  }
}

// ---------------------------------------------------------------------------
// Fork
// ---------------------------------------------------------------------------

export class Fork {
  readonly rpcUrl: string;
  client: any;
  engine: Engine | null;
  readonly taint: TaintEntry[] = [];
  readonly journal: JournalEntry[] = [];
  readonly whale?: string;
  readonly treasuryCapId?: string;
  readonly network: string;
  currentPhase: Phase = 'setup';
  private readonly binaryPath?: string;
  private readonly binarySource?: BinarySource;
  private readonly binarySha256?: string;
  private lastResolved: ResolvedBinary | null = null;
  private closed = false;

  constructor(opts: ForkOptions) {
    // Hard safety rail first: never hold a client pointed at non-loopback.
    assertLoopbackRpc(opts.rpcUrl);
    this.rpcUrl = opts.rpcUrl;
    this.engine = opts.engine ?? null;
    this.network = opts.network ?? 'mainnet';
    this.whale = opts.whale ? normalizeAddress(opts.whale) : undefined;
    this.treasuryCapId = opts.treasuryCapId
      ? normalizeAddress(opts.treasuryCapId)
      : undefined;
    this.binaryPath = opts.binaryPath;
    this.binarySource = opts.binarySource;
    this.binarySha256 = opts.binarySha256;
    this.client =
      opts.client ??
      new SuiGrpcClient({
        baseUrl: this.rpcUrl,
        network: this.network as any,
        // Loopback assert validates the initial URL only; fetch would
        // otherwise follow a 307/308 from a squatted/malicious loopback
        // endpoint and re-POST the tx body to a non-loopback host
        // (mainnet included). A fork RPC never legitimately redirects.
        fetchInit: { redirect: 'error' },
      });
  }

  /** Verified engine binary (path/source/sha256/pinned) once resolved. */
  get resolvedBinary(): ResolvedBinary | null {
    return this.engine?.resolvedBinary ?? this.lastResolved;
  }

  logJournal(
    kind: string,
    detail: string,
    digest?: string,
    gasUsed?: string,
    extra?: Partial<JournalEntry>,
  ): void {
    const entry: JournalEntry = {
      kind,
      detail,
      at: nowIso(),
      phase: this.currentPhase,
      ...extra,
    };
    if (digest) entry.digest = digest;
    if (gasUsed) entry.gasUsed = gasUsed;
    this.journal.push(entry);
  }

  logTaint(
    kind: TaintEntry['kind'],
    detail: string,
    opts?: { strategy?: TaintEntry['strategy'] },
  ): void {
    const entry: TaintEntry = {
      kind,
      phase: this.currentPhase,
      detail,
      at: nowIso(),
    };
    if (opts?.strategy) entry.strategy = opts.strategy;
    this.taint.push(entry);
  }

  /** Set the phase subsequent taint entries are recorded under. */
  phase(p: Phase): void {
    if (p !== 'setup' && p !== 'exploit') {
      throw new Error(
        `SuiForge: phase must be 'setup' or 'exploit', got ${JSON.stringify(p)}`,
      );
    }
    this.currentPhase = p;
    this.logJournal('phase', `phase=${p}`);
  }

  /** Impersonate an existing address (empty-signature execution). Taint-logged. */
  as(address: string): Actor {
    const normalized = normalizeAddress(address);
    const already = this.taint.some(
      (t) =>
        t.kind === 'impersonate' &&
        t.phase === this.currentPhase &&
        t.detail === `impersonate ${normalized}`,
    );
    if (!already) this.logTaint('impersonate', `impersonate ${normalized}`);
    return new Actor(this, normalized, true);
  }

  /**
   * Fresh random address funded via deal() from the configured whale.
   * Throws a clear error when no whale is configured — there is no magic
   * minting. Default funding is EPHEMERAL_DEFAULT_MIST (0.01 SUI).
   */
  async ephemeral(amountMist: bigint | number = EPHEMERAL_DEFAULT_MIST): Promise<Actor> {
    if (!this.whale) {
      throw new Error(
        'SuiForge: ephemeral() needs a whale to fund the fresh address. ' +
          'Pass { whale } to createFork (a seeded, funded address) or fund ' +
          'an address explicitly with fork.deal(addr, amount, { from }).',
      );
    }
    const address = `0x${randomBytes(32).toString('hex')}`;
    await this.deal(address, amountMist, { from: this.whale });
    this.logJournal('ephemeral', `ephemeral ${address} funded from whale ${this.whale}`);
    return new Actor(this, address, false, INTERNAL);
  }

  /**
   * Transfer SUI to `address` by impersonating `opts.from` (default: the
   * configured whale) and split+transferring from its gas coin. Returns
   * the tx digest. Taint-logged as 'deal'.
   *
   * Limit: only the source's SUI *coin objects* can be spent this way.
   * SUI held as address balance (which getAllBalances includes) is not
   * reachable via splitCoins, so a whale can read rich and still be
   * unable to deal — the pre-check error names both numbers.
   */
  async deal(
    address: string,
    amountMist: bigint | number,
    opts?: { from?: string },
  ): Promise<string> {
    const recipient = normalizeAddress(address);
    const fromRaw = opts?.from ?? this.whale;
    if (!fromRaw) {
      throw new Error(
        'SuiForge: deal() needs a source: pass { from } or configure ' +
          '{ whale } in createFork. The source must be seeded at fork ' +
          'start and hold SUI coin objects.',
      );
    }
    const from = normalizeAddress(fromRaw);
    if (from === recipient) {
      throw new Error(`SuiForge: deal() source and recipient are both ${from}`);
    }
    const amount = toMist(amountMist, 'deal amount');
    const coins = await selectGasCoins(this.client, from);
    const total = coins.reduce((sum, c) => sum + c.balance, 0n);
    if (total <= amount) {
      throw new Error(
        `SuiForge: deal() source ${from} holds ${total} MIST in SUI coin ` +
          `objects, cannot deal ${amount} MIST plus gas. (Address-balance ` +
          'SUI is included in getAllBalances but cannot be split/transferred ' +
          'this way; seed a whale holding large SUI coin objects, or deal less.)',
      );
    }
    const tx = new Transaction();
    const [coin] = tx.splitCoins(tx.gas, [amount]);
    tx.transferObjects([coin], recipient);
    const source = new Actor(this, from, true);
    const result = await source.execute(
      tx,
      {
        // Split amount + gas headroom in coin objects (splitCoins cannot
        // spend address balance; gas itself can be topped up from it).
        minGasCoinTotal: amount + 2_000_000n,
        _gasCoins: coins,
        _taintExecute: false,
      },
      INTERNAL,
    );
    const digest = result?.digest;
    // Taint BEFORE the digest check: the transfer executed, so a missing
    // digest must not leave a catchable error over an untainted deal (L5).
    this.logTaint(
      'deal',
      `deal ${amount} MIST ${from} -> ${recipient} digest=${
        typeof digest === 'string' && digest !== '' ? digest : 'unknown'
      }`,
      { strategy: 'whale-transfer' },
    );
    this.logJournal(
      'deal',
      `deal ${amount} MIST ${from} -> ${recipient}`,
      typeof digest === 'string' && digest !== '' ? digest : undefined,
    );
    if (typeof digest !== 'string' || digest === '') {
      throw new Error('SuiForge: deal() executed but returned no digest');
    }
    return digest;
  }

  /**
   * Fund `address` with `amount` (smallest unit) of an arbitrary coin
   * type. Strategy chain (planner: planDeal): whale-transfer of real
   * Coin<T> objects first, TreasuryCap mint (new supply) as fallback,
   * explicit DealError when neither works — never a faked balance.
   * SUI delegates to deal(). Exactly one 'deal' taint entry, recorded
   * under the CURRENT phase: setup ⇒ YELLOW stamp, exploit ⇒ RED.
   * (recordStrategy defaults phase to 'setup'; passing currentPhase
   * explicitly is what prevents an exploit-phase deal laundering to
   * YELLOW.) Failed attempts add no taint.
   */
  async dealCoin(
    address: string,
    coinType: string,
    amount: bigint | number,
    opts?: DealCoinOptions,
  ): Promise<DealCoinResult> {
    const recipient = normalizeAddress(address);
    const strategyOpt = opts?.strategy ?? 'auto';
    if (
      strategyOpt !== 'auto' &&
      strategyOpt !== 'whale-transfer' &&
      strategyOpt !== 'treasurycap-mint'
    ) {
      throw new DealError(
        `SuiForge: dealCoin strategy must be 'auto', 'whale-transfer' or ` +
          `'treasurycap-mint', got ${JSON.stringify(opts?.strategy)}`,
        'invalid-strategy',
      );
    }
    // SUI fast path (forced mint falls through to the planner, which
    // produces the canonical SUI-cannot-mint DealError).
    if (strategyOpt !== 'treasurycap-mint' && isSuiDealCoinType(coinType)) {
      const from = opts?.from ?? opts?.whale;
      const digest = await this.deal(recipient, amount, { from });
      return {
        digest,
        strategy: 'whale-transfer',
        coinType: SUI_COIN_TYPE,
        amount: toMist(amount, 'dealCoin amount'),
        recipient,
      };
    }

    const whaleRaw = opts?.from ?? opts?.whale ?? this.whale;
    const treasuryCapId = opts?.treasuryCapId ?? this.treasuryCapId;
    // Enumerate whale coins first so the planner sees the real
    // spendable balance and can rule the whale out up front. A failed
    // enumeration leaves whaleBalance unknown (planner stays viable;
    // the attempt itself will surface the error).
    let whaleCoins: GasCoin[] | undefined;
    let whaleBalance: bigint | undefined;
    if (whaleRaw !== undefined && strategyOpt !== 'treasurycap-mint') {
      try {
        whaleCoins = await selectCoinObjects(
          this.client,
          normalizeAddress(whaleRaw),
          coinType,
        );
        whaleBalance = whaleCoins.reduce((sum, c) => sum + c.balance, 0n);
      } catch {
        whaleCoins = undefined;
        whaleBalance = undefined;
      }
    }
    const plan = planDeal({
      coinType,
      amount,
      whale: whaleRaw,
      treasuryCapId,
      treasuryCapOwner: opts?.treasuryCapOwner,
      recipient,
      whaleBalance,
    });
    const normalizedType = (plan[0] as DealStrategy).coinType;
    const amountBig = (plan[0] as DealStrategy).amount;
    const attempts = plan.filter(
      (s) =>
        s.kind !== 'explicit-failure' &&
        s.available &&
        (strategyOpt === 'auto' || s.kind === strategyOpt),
    );
    if (attempts.length === 0) {
      if (strategyOpt !== 'auto') {
        const forced = plan.find((s) => s.kind === strategyOpt);
        throw new DealError(
          `SuiForge: dealCoin strategy ${strategyOpt} is not available: ` +
            `${forced?.reason ?? 'unknown'} ` +
            '(SuiForge never fakes a balance.)',
          'no-viable-strategy',
          plan,
        );
      }
      throw noViableStrategyError(plan);
    }

    const failures: string[] = [];
    for (const strategy of attempts) {
      let digest: string;
      try {
        digest =
          strategy.kind === 'whale-transfer'
            ? await this.dealCoinFromWhale(strategy, recipient, whaleCoins, opts)
            : await this.dealCoinByMint(strategy, recipient, opts);
      } catch (err) {
        // Executed-but-unrecordable (no digest in result): funds already
        // moved. Taint it and stop — falling through to the next
        // strategy would double-fund with the first leg untainted (L4).
        if ((err as { executedWithoutDigest?: unknown })?.executedWithoutDigest === true) {
          this.logTaint(
            'deal',
            `deal ${amountBig} ${normalizedType} via ${strategy.kind} -> ${recipient} digest=unknown`,
            { strategy: strategy.kind as 'whale-transfer' | 'treasurycap-mint' },
          );
          this.logJournal(
            'deal',
            `deal ${amountBig} ${normalizedType} via ${strategy.kind} -> ${recipient}`,
          );
          throw new DealError(
            `SuiForge: dealCoin ${strategy.kind} executed but returned no ` +
              'digest; the transfer is taint-logged and no fallback strategy ' +
              'was attempted (it would double-fund the recipient).',
            'execution-failed',
            plan,
          );
        }
        failures.push(
          `${strategy.kind}: ${err instanceof Error ? err.message : String(err)}`,
        );
        continue;
      }
      // Execution succeeded: recording failure must never trigger a
      // second strategy. Fall back to a plain deal taint entry (L4).
      try {
        recordStrategy(this.taint, strategy, {
          phase: this.currentPhase,
          recipient,
          digest,
        });
      } catch (recordErr) {
        this.logTaint(
          'deal',
          `deal ${amountBig} ${normalizedType} via ${strategy.kind} -> ${recipient} ` +
            `digest=${digest} (recordStrategy failed: ${
              recordErr instanceof Error ? recordErr.message : String(recordErr)
            })`,
          { strategy: strategy.kind as 'whale-transfer' | 'treasurycap-mint' },
        );
      }
      this.logJournal(
        'deal',
        `deal ${amountBig} ${normalizedType} via ${strategy.kind} -> ${recipient}`,
        digest,
      );
      return {
        digest,
        strategy: strategy.kind as DealCoinResult['strategy'],
        coinType: normalizedType,
        amount: amountBig,
        recipient,
      };
    }
    throw new DealError(
      `SuiForge: cannot deal ${amountBig} of ${normalizedType} to ` +
        `${recipient}: every viable strategy failed at execution. ` +
        `${failures.join('; ')}. SuiForge never fakes a balance.`,
      'execution-failed',
      plan,
    );
  }

  private async dealCoinFromWhale(
    strategy: DealStrategy,
    recipient: string,
    enumerated: GasCoin[] | undefined,
    opts?: DealCoinOptions,
  ): Promise<string> {
    const whale = strategy.whale as string;
    const coins =
      enumerated ??
      (await selectCoinObjects(this.client, whale, strategy.coinType));
    const total = coins.reduce((sum, c) => sum + c.balance, 0n);
    if (total < strategy.amount) {
      throw new Error(
        `whale ${whale} holds ${total} of ${strategy.coinType} in ` +
          `enumerated coin objects (${coins.length} object(s), ` +
          'seed-bounded; enumeration capped at 1000), less than the ' +
          `${strategy.amount} requested. Address-balance funds of this ` +
          'coin are not spendable coin objects; seed the whale / its ' +
          'coins at fork start.',
      );
    }
    // Largest-first prefix covering the amount; single-coin split
    // preferred, merge only when no single coin covers it (merging
    // rewrites the whale's coin-object structure on the fork).
    const prefix: GasCoin[] = [];
    let prefixTotal = 0n;
    for (const coin of coins) {
      if (prefixTotal >= strategy.amount) break;
      prefix.push(coin);
      prefixTotal += coin.balance;
    }
    if (prefix.length > 64) {
      throw new Error(
        `whale ${whale} coin objects are too fragmented: covering ` +
          `${strategy.amount} needs ${prefix.length} Coin objects ` +
          '(cap 64). Consolidate the whale or deal less.',
      );
    }
    const tx = new Transaction();
    const refOf = (c: GasCoin) =>
      tx.objectRef({ objectId: c.objectId, version: c.version, digest: c.digest });
    let coinArg: any;
    if (prefix.length === 1 && (prefix[0] as GasCoin).balance === strategy.amount) {
      coinArg = refOf(prefix[0] as GasCoin);
    } else if (prefix.length === 1) {
      [coinArg] = tx.splitCoins(refOf(prefix[0] as GasCoin), [strategy.amount]);
    } else {
      const primary = refOf(prefix[0] as GasCoin);
      tx.mergeCoins(primary, prefix.slice(1).map(refOf));
      [coinArg] = tx.splitCoins(primary, [strategy.amount]);
      this.logJournal(
        'deal-merge',
        `dealCoin merged ${prefix.length} whale coin objects: ` +
          prefix.map((c) => c.objectId).join(', '),
      );
    }
    tx.transferObjects([coinArg], recipient);
    const source = new Actor(this, whale, true);
    const result = await source.execute(
      tx,
      { gasBudget: opts?.gasBudget, _taintExecute: false },
      INTERNAL,
    );
    const digest = result?.digest;
    if (typeof digest !== 'string' || digest === '') {
      const err = new Error('whale-transfer executed but returned no digest');
      (err as { executedWithoutDigest?: boolean }).executedWithoutDigest = true;
      throw err;
    }
    return digest;
  }

  private async dealCoinByMint(
    strategy: DealStrategy,
    recipient: string,
    opts?: DealCoinOptions,
  ): Promise<string> {
    const capId = strategy.treasuryCapId as string;
    const { objects, missing } = await fetchObjects(this, [capId]);
    const cap = objects.get(capId);
    if (!cap) {
      throw new Error(
        `TreasuryCap ${capId} not found on fork` +
          (missing[0]?.error ? `: ${missing[0].error}` : '') +
          ' (seed it at fork start)',
      );
    }
    const expectedType =
      '0x0000000000000000000000000000000000000000000000000000000000000002' +
      `::coin::TreasuryCap<${strategy.coinType}>`;
    if (!cap.type || normalizeCoinType(cap.type) !== expectedType) {
      throw new Error(
        `object ${capId} is ${cap.type ?? 'of unknown type'}, not exactly ` +
          `${expectedType}; refusing to mint through a wrong-type cap`,
      );
    }
    if (cap.owner.kind !== 'address') {
      throw new Error(
        `TreasuryCap ${capId} owner kind is ${cap.owner.kind}, not ` +
          'address-owned; mint requires impersonating an address owner ' +
          '(shared/frozen caps cannot be spent as owned inputs)',
      );
    }
    const owner = cap.owner.address;
    if (
      strategy.treasuryCapOwner !== undefined &&
      normalizeAddress(strategy.treasuryCapOwner) !== owner
    ) {
      throw new Error(
        `TreasuryCap ${capId} is owned by ${owner}, not the configured ` +
          `treasuryCapOwner ${strategy.treasuryCapOwner}; refusing to ` +
          'impersonate a different owner than configured',
      );
    }
    const supply = await coinObjectBalance(cap.raw, cap.objectId);
    const MAX_U64 = (1n << 64n) - 1n;
    if (supply > 0n && supply + strategy.amount > MAX_U64) {
      throw new Error(
        `minting ${strategy.amount} would overflow u64 total supply ` +
          `(current supply ${supply})`,
      );
    }
    const tx = new Transaction();
    const [coin] = tx.moveCall({
      target: '0x2::coin::mint',
      typeArguments: [strategy.coinType],
      arguments: [
        tx.objectRef({
          objectId: cap.objectId,
          version: cap.version,
          digest: cap.digest,
        }),
        tx.pure.u64(strategy.amount),
      ],
    });
    tx.transferObjects([coin as any], recipient);
    const source = new Actor(this, owner, true);
    const result = await source.execute(
      tx,
      { gasBudget: opts?.gasBudget, _taintExecute: false },
      INTERNAL,
    );
    const digest = result?.digest;
    if (typeof digest !== 'string' || digest === '') {
      const err = new Error('treasurycap-mint executed but returned no digest');
      (err as { executedWithoutDigest?: boolean }).executedWithoutDigest = true;
      throw err;
    }
    return digest;
  }

  /**
   * Advance the fork Clock by `seconds`. Clock only: epoch, validators,
   * rewards and reference gas price do NOT move. Taint-logged as 'warp'.
   */
  async warp(seconds: number): Promise<void> {
    if (!Number.isFinite(seconds) || seconds <= 0) {
      throw new Error(
        `SuiForge: warp seconds must be a positive number, got ${JSON.stringify(seconds)}`,
      );
    }
    let detail = `warp +${seconds}s`;
    if (this.engine) {
      const res = await this.engine.warp(seconds);
      if (res.digest) detail += ` digest=${res.digest}`;
      detail += ` timestampMs=${res.status.timestampMs} checkpoint=${res.status.checkpoint}`;
      this.logJournal('warp', detail, res.digest);
    } else {
      const durationMs = Math.max(1, Math.round(seconds * 1000));
      const stdout = await this.runBinaryCli([
        '--json',
        'advance-clock',
        '--rpc-addr',
        this.rpcAddr(),
        '--duration-ms',
        String(durationMs),
      ]);
      const digest = parseDigest(stdout);
      if (digest) detail += ` digest=${digest}`;
      this.logJournal('warp', detail, digest);
    }
    this.logTaint('warp', detail);
  }

  /** Seal a new local checkpoint without advancing the Clock. Taint-logged. */
  async advanceCheckpoint(): Promise<void> {
    if (this.engine) {
      const status = await this.engine.advanceCheckpoint();
      this.logJournal(
        'advance',
        `advanceCheckpoint checkpoint=${status.checkpoint} timestampMs=${status.timestampMs}`,
      );
    } else {
      await this.runBinaryCli([
        '--json',
        'advance-checkpoint',
        '--rpc-addr',
        this.rpcAddr(),
      ]);
      this.logJournal('advance', 'advanceCheckpoint');
    }
    this.logTaint('advance', 'advanceCheckpoint');
  }

  async status(): Promise<ForkStatus> {
    if (this.engine) return this.engine.status();
    const stdout = await this.runBinaryCli([
      '--json',
      'status',
      '--rpc-addr',
      this.rpcAddr(),
    ]);
    return parseStatus(stdout, this.rpcUrl);
  }

  /** Balance helper (getAllBalances path; see fetchBalance). */
  async balance(
    address: string,
    coinType: string = SUI_COIN_TYPE,
  ): Promise<bigint> {
    return fetchBalance(this, address, coinType);
  }

  /**
   * List a parent's dynamic fields (Gap 2). Seed-bounded: empty means
   * not seeded/visible, not empty — see result warnings. Pure read:
   * no taint, no stamp effect.
   */
  async listDynamicFields(
    parentId: string,
    opts?: { limit?: number; cursor?: string | null },
  ): Promise<ListDynamicFieldsResult> {
    return listDynamicFieldsImpl(this, parentId, opts);
  }

  /** Read one dynamic field by name {type, bcs}. Pure read, no taint. */
  async getDynamicField(
    parentId: string,
    name: DynamicFieldNameInput,
  ): Promise<GetDynamicFieldResult> {
    return getDynamicFieldImpl(this, parentId, name);
  }

  /**
   * BFS dynamic-field closure from root ids; `seedObjects` in the
   * result feeds a re-boot's createFork({seedObjects}). Truncation is
   * explicit, enumeration is a lower bound (seed-bounded). Journalled,
   * never tainted.
   */
  async dynamicFieldClosure(
    rootIds: string[],
    opts?: { maxDepth?: number; maxObjects?: number },
  ): Promise<DynamicFieldClosureResult> {
    const result = await dynamicFieldClosureImpl(this, rootIds, opts);
    this.logJournal(
      'dynamic-field-closure',
      `roots=${rootIds.length} fields=${result.fields.length} ` +
        `seedObjects=${result.seedObjects.length} truncated=${result.truncated}`,
    );
    return result;
  }

  /**
   * Snapshot the owned fork's dataDir: stop engine, copy dataDir to
   * `<dataDir>.snapshots/<id>`, restart. Owned engine only — in attach
   * mode SuiForge does not own the process or its data, so this throws.
   * Returns the snapshot id for revert().
   *
   * GAP 6: dataDir and snapRoot must be real directories (a planted
   * `<dataDir>.snapshots` link must not redirect the copy), and the
   * data tree must contain no symlinks (`cp` would copy them as links
   * for a later revert to re-plant). Validation runs before the engine
   * stops, so a refused snapshot leaves the fork running. The copy
   * lands in a staging sibling and is renamed into place, so a failed
   * copy never leaves a partial snapshot under a real id.
   */
  async snapshot(): Promise<string> {
    const { dataDir, snapRoot } = this.snapshotPaths();
    const id = `snap-${Date.now()}-${randomBytes(4).toString('hex')}`;
    const dest = join(snapRoot, id);
    const staging = join(
      snapRoot,
      `.staging-${id}-${randomBytes(4).toString('hex')}`,
    );
    assertSafeDir(dataDir);
    await assertSafeTree(dataDir);
    assertSafeDir(snapRoot, { allowMissing: true });
    const engine = this.engine as Engine;
    await engine.stop();
    try {
      // Re-validate quiescent: the tree could have changed under the
      // running engine between the pre-stop check and now.
      assertSafeDir(dataDir);
      await assertSafeTree(dataDir);
      ensureSafeDir(snapRoot);
      await cp(dataDir, staging, {
        recursive: true,
        dereference: false,
        errorOnExist: true,
        force: false,
      });
      await assertSafeTree(staging);
      await rename(staging, dest);
    } catch (err) {
      await rm(staging, { recursive: true, force: true }).catch(() => undefined);
      await this.restartEngine().catch(() => undefined);
      throw new Error(
        `SuiForge: snapshot copy ${dataDir} -> ${dest} failed: ` +
          `${err instanceof Error ? err.message : String(err)} ` +
          '(engine restart attempted)',
      );
    }
    // Taint before restart: the snapshot exists on disk even if the
    // engine fails to come back, and a catch must not launder it (L5).
    this.logTaint('snapshot', `snapshot ${id}`);
    this.logJournal('snapshot', `snapshot ${id} dataDir=${dataDir}`);
    await this.restartEngine();
    return id;
  }

  /**
   * Revert the owned fork to a snapshot: stop engine, replace dataDir
   * with the snapshot copy, restart. The snapshot is kept, so reverting
   * again to the same id works. Owned engine only.
   *
   * GAP 6: the snapshot source is lstat-checked (a planted
   * `<snapRoot>/<id>` symlink to any directory is refused — the old
   * stat() check accepted it, rm'd the real dataDir, and installed
   * the link as the new dataDir for the engine to write through),
   * both trees must be symlink-free, and all validation runs before
   * the engine stops, so a refused revert leaves dataDir intact and
   * the fork running. Replacement is a staging-swap: copy to a staging
   * sibling, rename dataDir aside, rename staging in, delete the old
   * tree — a copy failure never destroys the current dataDir.
   */
  async revert(id: string): Promise<void> {
    const { dataDir, snapRoot } = this.snapshotPaths();
    if (!/^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(id) || id.includes('..')) {
      throw new Error(`SuiForge: invalid snapshot id ${JSON.stringify(id)}`);
    }
    const src = join(snapRoot, id);
    if (dirname(src) !== snapRoot) {
      throw new Error(`SuiForge: invalid snapshot id ${JSON.stringify(id)}`);
    }
    let srcStat;
    try {
      srcStat = await lstat(src);
    } catch {
      throw new Error(
        `SuiForge: snapshot ${JSON.stringify(id)} not found under ${snapRoot}`,
      );
    }
    if (srcStat.isSymbolicLink() || !srcStat.isDirectory()) {
      throw new Error(
        `SuiForge: refusing revert to snapshot ${JSON.stringify(id)}: ` +
          `${src} is ${srcStat.isSymbolicLink() ? 'a symlink' : 'not a directory'}, ` +
          'not a real snapshot directory. Remove the planted entry and retry; ' +
          'dataDir and the running fork are untouched.',
      );
    }
    assertSafeDir(snapRoot);
    await assertSafeTree(src);
    assertSafeDir(dataDir, { allowMissing: true });
    // A missing dataDir is fine (staging-swap recreates it); a
    // symlink-bearing one refuses before the engine stops.
    const dataDirExists = await lstat(dataDir).then(
      () => true,
      () => false,
    );
    if (dataDirExists) await assertSafeTree(dataDir);
    const engine = this.engine as Engine;
    await engine.stop();
    const staging = `${dataDir}.revert-staging-${randomBytes(6).toString('hex')}`;
    const oldDir = `${dataDir}.old-${randomBytes(6).toString('hex')}`;
    try {
      // Re-validate quiescent before copying anything.
      assertSafeDir(snapRoot);
      await assertSafeTree(src);
      assertSafeDir(dataDir, { allowMissing: true });
      await cp(src, staging, {
        recursive: true,
        dereference: false,
        errorOnExist: true,
        force: false,
      });
      await assertSafeTree(staging);
      let movedAside = false;
      try {
        await rename(dataDir, oldDir);
        movedAside = true;
      } catch (err) {
        if ((err as { code?: string })?.code !== 'ENOENT') throw err;
      }
      try {
        await rename(staging, dataDir);
      } catch (err) {
        // Put the original dataDir back before reporting failure.
        if (movedAside) await rename(oldDir, dataDir).catch(() => undefined);
        throw err;
      }
      if (movedAside) {
        // The swap already landed; a leftover old tree is clutter,
        // not a failed revert. Best-effort delete.
        await rm(oldDir, { recursive: true, force: true }).catch(() => undefined);
      }
    } catch (err) {
      await rm(staging, { recursive: true, force: true }).catch(() => undefined);
      // dataDir is intact (staging-swap), so bring the fork back up
      // rather than leaving it stopped on a failed revert.
      const restarted = await this.restartEngine()
        .then(() => true)
        .catch(() => false);
      throw new Error(
        `SuiForge: revert to snapshot ${id} failed while replacing ` +
          `${dataDir}: ${err instanceof Error ? err.message : String(err)}. ` +
          `Snapshot preserved at ${src}; original dataDir preserved; ` +
          (restarted ? 'engine restarted.' : 'engine restart also failed.'),
      );
    }
    // Taint before restart: state already reverted even if the engine
    // fails to come back (L5). Taint/journal themselves are in-memory
    // and are never reverted — history survives across reverts.
    this.logTaint('revert', `revert ${id}`);
    this.logJournal('revert', `revert ${id} dataDir=${dataDir}`);
    await this.restartEngine();
  }

  /**
   * Close the fork. Owned mode stops the engine; attach mode is a no-op
   * (SuiForge never kills a fork it did not start). Idempotent.
   */
  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    this.logJournal(
      'close',
      this.engine ? 'close (stopping owned engine)' : 'close (attach mode, fork left running)',
    );
    if (this.engine) await this.engine.stop();
  }

  // -- internals ------------------------------------------------------------

  /**
   * Restart the owned engine on its existing dataDir (snapshot/revert).
   * sui-fork refuses `start` with --address/--object seed args when a
   * seed_manifest.json already exists in the dataDir ("To fork the same
   * checkpoint with different seeds, use a different --data-dir") — even
   * for identical seeds. Resuming without seed args works and the
   * manifest in the dataDir carries the seed scope (verified e2e:
   * checkpoint/state preserved across stop -> copy -> resume). So when
   * the engine was configured with seeds, swap in a seedless Engine on
   * the same dataDir/port for the restart. Side effect: state.json's
   * seed lists are rewritten empty by the resumed engine.
   */
  private async restartEngine(): Promise<void> {
    const engine = this.engine as Engine;
    const cfg = engine.config;
    if (cfg.seedAddresses?.length || cfg.seedObjects?.length) {
      this.engine = new Engine({
        ...cfg,
        seedAddresses: undefined,
        seedObjects: undefined,
      });
    }
    await (this.engine as Engine).start();
    this.recreateClient();
  }

  private recreateClient(): void {
    // Fresh transport after an engine restart on the same rpcUrl. Only
    // when the client is ours (a SuiGrpcClient); injected mock clients in
    // tests are left alone.
    if (this.client instanceof SuiGrpcClient) {
      this.client = new SuiGrpcClient({
        baseUrl: this.rpcUrl,
        network: this.network as any,
        // See constructor: never follow redirects off loopback.
        fetchInit: { redirect: 'error' },
      });
    }
  }

  private snapshotPaths(): { dataDir: string; snapRoot: string } {
    if (!this.engine) {
      throw new Error(
        'SuiForge: snapshot()/revert() require an owned engine ' +
          '(createFork without rpcUrl). In attach mode SuiForge does not ' +
          'own the fork process or its dataDir.',
      );
    }
    const dataDir = resolve(this.engine.config.dataDir);
    // Refuse to rm/cp anything that looks like a root/home directory.
    // Segment count via path.parse/sep (the old split('/') always
    // refused on Windows backslash paths, and passed /home/<user>).
    const { root } = parse(dataDir);
    const segments = dataDir
      .slice(root.length)
      .split(sep)
      .filter((part) => part.length > 0);
    const home = resolve(homedir());
    const samePath = (a: string, b: string) =>
      process.platform === 'win32'
        ? a.toLowerCase() === b.toLowerCase()
        : a === b;
    if (
      dataDir === root ||
      basename(dataDir) === '' ||
      segments.length < 2 ||
      samePath(dataDir, home)
    ) {
      throw new Error(
        `SuiForge: refusing snapshot/revert on suspicious dataDir ${dataDir}`,
      );
    }
    return { dataDir, snapRoot: `${dataDir}.snapshots` };
  }

  private rpcAddr(): string {
    const url = new URL(this.rpcUrl);
    const host = url.hostname.replace(/^\[(.*)\]$/, '$1');
    const port = url.port || (url.protocol === 'https:' ? '443' : '80');
    return host === '::1' ? `[::1]:${port}` : `${host}:${port}`;
  }

  /** Attach-mode warp/advance/status go through the sui-fork CLI. */
  private runBinaryCli(args: string[]): Promise<string> {
    let binary: ResolvedBinary | null;
    try {
      // Trust gate (GAP 5): ambient binaries are digest-checked before
      // this probe executes them; a refusal rejects, never executes.
      binary = resolveBinary(this.binaryPath, {
        source: this.binarySource,
        expectedSha256: this.binarySha256,
      });
    } catch (err) {
      return Promise.reject(err);
    }
    if (!binary) {
      return Promise.reject(
        new Error(
          'SuiForge: attach-mode warp/advanceCheckpoint/status need the ' +
            'sui-fork binary. Run `suiforge engine pull`, set SUIFORGE_ENGINE, ' +
            'pass { binaryPath } to createFork, or use owned mode ' +
            '(createFork without rpcUrl).',
        ),
      );
    }
    this.lastResolved = binary;
    const binaryPath = binary.path;
    return new Promise((resolvePromise, reject) => {
      execFile(
        binaryPath,
        args,
        { timeout: 60_000, maxBuffer: 16 * 1024 * 1024, env: engineEnv() },
        (err: Error | null, stdout: string, stderr: string) => {
          if (err) {
            reject(
              new Error(
                `SuiForge: \`sui-fork ${args.join(' ')}\` failed: ` +
                  `${(stderr || stdout || err.message).trim()}`,
              ),
            );
          } else {
            resolvePromise(stdout);
          }
        },
      );
    });
  }
}

function parseJsonObject(text: string): Record<string, unknown> | null {
  const trimmed = text.trim();
  try {
    const parsed: unknown = JSON.parse(trimmed);
    return parsed !== null && typeof parsed === 'object'
      ? (parsed as Record<string, unknown>)
      : null;
  } catch {
    const start = trimmed.indexOf('{');
    const end = trimmed.lastIndexOf('}');
    if (start >= 0 && end > start) {
      try {
        const parsed: unknown = JSON.parse(trimmed.slice(start, end + 1));
        return parsed !== null && typeof parsed === 'object'
          ? (parsed as Record<string, unknown>)
          : null;
      } catch {
        return null;
      }
    }
    return null;
  }
}

function parseDigest(stdout: string): string | undefined {
  const raw = parseJsonObject(stdout);
  if (raw) {
    for (const key of ['tx_digest', 'digest', 'transaction_digest', 'txDigest']) {
      const v = raw[key];
      if (typeof v === 'string' && v !== '') return v;
    }
  }
  const match =
    /(?:tx_digest|digest)["']?\s*[:=]\s*["']?([A-Za-z0-9+/=_-]{20,})/.exec(stdout);
  return match?.[1];
}

function parseStatus(stdout: string, rpcUrl: string): ForkStatus {
  const raw = parseJsonObject(stdout);
  if (!raw) {
    throw new Error(
      `SuiForge: could not parse sui-fork status output: ${stdout.trim().slice(0, 500)}`,
    );
  }
  const num = (...keys: string[]): number => {
    for (const key of keys) {
      const v = raw[key];
      if (typeof v === 'number' && Number.isFinite(v)) return v;
      if (typeof v === 'string' && v.trim() !== '' && Number.isFinite(Number(v))) {
        return Number(v);
      }
    }
    return NaN;
  };
  const status: ForkStatus = {
    epoch: num('epoch'),
    checkpoint: num('checkpoint_sequence_number', 'checkpoint', 'checkpointSequenceNumber'),
    timestampMs: num('timestamp_ms', 'timestampMs'),
    forkedAtCheckpoint: num('forked_at_checkpoint', 'forkedAtCheckpoint'),
    rpcUrl,
  };
  if (
    !Number.isFinite(status.epoch) ||
    !Number.isFinite(status.checkpoint) ||
    !Number.isFinite(status.forkedAtCheckpoint)
  ) {
    throw new Error(
      `SuiForge: unexpected sui-fork status shape: ${stdout.trim().slice(0, 500)}`,
    );
  }
  if (!Number.isFinite(status.timestampMs)) {
    const ts = typeof raw.timestamp === 'string' ? Date.parse(raw.timestamp) : NaN;
    status.timestampMs = Number.isFinite(ts) ? ts : 0;
  }
  return status;
}

// ---------------------------------------------------------------------------
// createFork
// ---------------------------------------------------------------------------

/**
 * Create a Fork.
 *
 * Attach mode (`rpcUrl` given): assertLoopbackRpc runs FIRST — a mainnet
 * (or any non-loopback) endpoint is refused with MainnetRefusalError
 * before a client exists and before any transaction could be sent.
 *
 * Owned mode (no rpcUrl): constructs an Engine (dataDir default
 * '.suiforge/data') and starts it unless `start: false`.
 */
export async function createFork(opts: CreateForkOptions = {}): Promise<Fork> {
  // Checkpoint 0 is not a pin (GAP 8) — reject in attach mode too, where
  // the option would otherwise be silently ignored.
  if (
    opts.checkpoint !== undefined &&
    (!Number.isInteger(opts.checkpoint) || opts.checkpoint <= 0)
  ) {
    throw new Error(
      `SuiForge: invalid checkpoint ${JSON.stringify(opts.checkpoint)} ` +
        '(checkpoint must be positive (> 0); omit it to fork the latest checkpoint)',
    );
  }
  if (opts.rpcUrl !== undefined) {
    assertLoopbackRpc(opts.rpcUrl);
    const fork = new Fork({
      rpcUrl: opts.rpcUrl,
      whale: opts.whale,
      treasuryCapId: opts.treasuryCapId,
      network: opts.network,
      binaryPath: opts.binaryPath,
      binarySource: opts.binarySource,
      binarySha256: opts.binarySha256,
    });
    fork.logJournal('attach', `attach rpcUrl=${opts.rpcUrl}`);
    return fork;
  }

  const engine = new Engine({
    network: opts.network,
    checkpoint: opts.checkpoint,
    port: opts.port,
    dataDir: opts.dataDir ?? '.suiforge/data',
    seedAddresses: opts.seedAddresses,
    seedObjects: opts.seedObjects,
    binaryPath: opts.binaryPath,
    binarySource: opts.binarySource,
    binarySha256: opts.binarySha256,
  });
  assertLoopbackRpc(engine.rpcUrl);
  const fork = new Fork({
    rpcUrl: engine.rpcUrl,
    engine,
    whale: opts.whale,
    treasuryCapId: opts.treasuryCapId,
    network: opts.network,
    binaryPath: opts.binaryPath,
    binarySource: opts.binarySource,
    binarySha256: opts.binarySha256,
  });
  if (opts.start !== false) {
    const status = await engine.start();
    fork.logJournal(
      'create',
      `create rpcUrl=${engine.rpcUrl} checkpoint=${status.checkpoint} ` +
        `forkedAtCheckpoint=${status.forkedAtCheckpoint} epoch=${status.epoch}`,
    );
  } else {
    fork.logJournal('create', `create rpcUrl=${engine.rpcUrl} (engine not started)`);
  }
  return fork;
}

export { balanceDelta, expectDrain, expectBricked, expectFrozen, expectWorks, measureDelta, expectDrainBy, toBalance, toSignedDelta, drainedPct, expectBalanceDelta, expectBalanceGain, expectBalanceLoss, expectBalanceDeltaBy, expectBalanceGainBy, expectBalanceLossBy, ImpactAssertionError } from './impact.js';
export type { BalanceLike, SignedDeltaLike, DrainOptions, DrainResult, FrozenResult, FrozenOptions, BrickedOptions, ImpactOptions, MeasureDeltaResult, ImpactKind } from './impact.js';
export { planDeal, firstViableStrategy, noViableStrategyError, isSuiDealCoinType, recordStrategy, DealError, DEAL_STRATEGY_ORDER } from './deal-strategies.js';
export type { DealPlanInput, DealStrategy, DealStrategyKind, DealErrorCode, RecordStrategyOptions, DealPhase, DealTaintEntry, DealTaintLog } from './deal-strategies.js';
export { fetchObjects, parseObjectOwner, normalizeObjectId, objectContentBytes, contentUidOffset } from './objects.js';
export type { FetchedObject, FetchObjectsResult, ObjectOwnerInfo } from './objects.js';
export { listDynamicFields, getDynamicField, dynamicFieldClosure, DYNAMIC_FIELD_SEED_WARNING } from './dynamic-fields.js';
export type { DynamicFieldEntry, DynamicFieldNameInput, ListDynamicFieldsResult, GetDynamicFieldResult, DynamicFieldClosureResult } from './dynamic-fields.js';
export { TaintJournal } from './taint.js';
