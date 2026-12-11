/**
 * ForkSUI SDK: cheatcodes over a local sui-fork.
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
 * fresh address, which is the permissionless sequence a report must show.
 * Every action (tainted or not) is recorded in fork.journal.
 */
import { execFile } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { cp, mkdir, rm, stat } from 'node:fs/promises';
import { basename, dirname, join, resolve } from 'node:path';
import { SuiGrpcClient } from '@mysten/sui/grpc';
import { Transaction } from '@mysten/sui/transactions';
import {
  Engine,
  assertLoopbackRpc,
  findBinary,
  type ForkStatus,
} from '../engine/index.js';

export { MainnetRefusalError } from '../engine/index.js';
export type { ForkStatus } from '../engine/index.js';

export type Phase = 'setup' | 'exploit';

export interface TaintEntry {
  kind:
    | 'impersonate'
    | 'warp'
    | 'deal'
    | 'advance'
    | 'snapshot'
    | 'revert'
    | 'execute';
  phase: Phase;
  detail: string;
  at: string;
}

export interface JournalEntry {
  kind: string;
  digest?: string;
  detail: string;
  at: string;
  gasUsed?: string;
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
  /** Attach to an already-running fork. Must be loopback; refused otherwise. */
  rpcUrl?: string;
  /** Funded (seeded) address deal()/ephemeral() draw SUI coin objects from. */
  whale?: string;
  /** Owned mode only: set false to construct without starting the engine. */
  start?: boolean;
}

export interface ForkOptions {
  rpcUrl: string;
  /** Inject a client (tests / advanced use). Default: SuiGrpcClient on rpcUrl. */
  client?: any;
  engine?: Engine | null;
  whale?: string;
  network?: string;
  binaryPath?: string;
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
  /** Internal: pre-selected gas coins (deal() already enumerated them). */
  _gasCoins?: GasCoin[];
  /** Internal: suppress the execute taint entry (deal() logs its own). */
  _taintExecute?: boolean;
}

/** Canonical padded SUI coin type. */
export const SUI_COIN_TYPE =
  '0x0000000000000000000000000000000000000000000000000000000000000002::sui::SUI';
const SUI_COIN_OBJECT_TYPE =
  '0x0000000000000000000000000000000000000000000000000000000000000002::coin::Coin<' +
  SUI_COIN_TYPE +
  '>';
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
      `ForkSUI: invalid Sui address ${JSON.stringify(address)} ` +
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
      `ForkSUI: ${label} must be a bigint or safe-integer number of MIST, ` +
        `got ${JSON.stringify(amount)}`,
    );
  }
  if (value <= 0n) {
    throw new Error(`ForkSUI: ${label} must be positive, got ${value} MIST`);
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
      `ForkSUI: transaction aborted on fork` +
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
        `ForkSUI expectAbort: expected a Move abort, got non-abort error: ${message}`,
      );
    }
    if (code === undefined) return err;
    if (abortMatches(info, message, code)) return err;
    throw new Error(
      `ForkSUI expectAbort: expected abort ${JSON.stringify(code)}, ` +
        `got error: ${message}`,
    );
  }
  const info = extractAbort(result);
  if (!info) {
    throw new Error(
      `ForkSUI expectAbort: expected abort` +
        (code !== undefined ? ` ${JSON.stringify(code)}` : '') +
        ` but transaction succeeded` +
        (result?.digest ? ` (digest ${result.digest})` : ''),
    );
  }
  if (code !== undefined && !abortMatches(info, info.description ?? '', code)) {
    throw new Error(
      `ForkSUI expectAbort: expected abort ${JSON.stringify(code)}, got ` +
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
      `ForkSUI expectEvent: no events present in result, so cannot confirm ` +
        `${JSON.stringify(typeIncludes)}` +
        (eventsDigest
          ? ` (effects carry eventsDigest ${eventsDigest}: events fired but ` +
            'were not returned by the fork execute response)'
          : ' (transaction may have emitted none, or the fork did not return them)'),
    );
  }
  throw new Error(
    `ForkSUI expectEvent: no event type includes ${JSON.stringify(typeIncludes)}; ` +
      `saw: ${events.map(typeOf).join(', ')}`,
  );
}

// ---------------------------------------------------------------------------
// Gas coins + balances (fork-broken stock paths avoided)
// ---------------------------------------------------------------------------

async function coinObjectBalance(obj: any): Promise<bigint> {
  let content: any;
  try {
    content = await obj?.content;
  } catch {
    return 0n;
  }
  let bytes: Uint8Array | null = null;
  if (content instanceof Uint8Array) {
    bytes = content;
  } else if (ArrayBuffer.isView(content)) {
    bytes = new Uint8Array(content.buffer, content.byteOffset, content.byteLength);
  } else if (content instanceof ArrayBuffer) {
    bytes = new Uint8Array(content);
  } else if (Array.isArray(content)) {
    bytes = Uint8Array.from(content);
  } else if (content?.value instanceof Uint8Array) {
    bytes = content.value;
  }
  // Coin BCS: UID (32 bytes) || balance u64 LE. Balance is the last 8 bytes.
  if (!bytes || bytes.length < 40) return 0n;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  return view.getBigUint64(bytes.length - 8, true);
}

/**
 * Enumerate an address's SUI coin objects via getOwnedObjects (stock
 * getCoins/getBalance are broken against the fork — Gate0 evidence),
 * decoding each balance from the coin's BCS content (last 8 bytes, LE).
 * Sorted largest-first. Enumeration is seed-bounded on the fork: an
 * unseeded address enumerates silently empty, which means "not seeded",
 * not "holds nothing".
 */
export async function selectGasCoins(
  client: any,
  address: string,
  opts?: { limit?: number },
): Promise<GasCoin[]> {
  const owner = normalizeAddress(address);
  const core = coreOf(client);
  if (!core || typeof core.getOwnedObjects !== 'function') {
    throw new Error('ForkSUI: client.core.getOwnedObjects is unavailable');
  }
  const coins: GasCoin[] = [];
  const seen = new Set<string>();
  let cursor: string | null = null;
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
      if (normalizeCoinType(type) !== SUI_COIN_OBJECT_TYPE) continue;
      const objectId = obj.id ?? obj.objectId;
      if (typeof objectId !== 'string' || seen.has(objectId)) continue;
      seen.add(objectId);
      coins.push({
        objectId,
        version: String(obj.version),
        digest: String(obj.digest),
        balance: await coinObjectBalance(obj),
      });
    }
    cursor = res?.cursor ?? null;
    if (!res?.hasNextPage || !cursor) break;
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
    throw new Error('ForkSUI: client.core.getAllBalances is unavailable');
  }
  let total = 0n;
  let cursor: string | null = null;
  for (let page = 0; page < 20; page++) {
    const res: any = await getAllBalances({ address: owner, limit: 50, cursor });
    const balances: any[] = Array.isArray(res?.balances) ? res.balances : [];
    for (const entry of balances) {
      if (normalizeCoinType(String(entry?.coinType ?? '')) === wanted) {
        total += BigInt(entry.balance);
      }
    }
    cursor = res?.cursor ?? null;
    if (!res?.hasNextPage || !cursor) break;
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
      `ForkSUI expectBalance: ${normalizeAddress(address)} ` +
        `${normalizeCoinType(coinType)} expected ${wanted}, got ${actual} ` +
        '(balance reads are seed-bounded on the fork: an unseeded address ' +
        'reads empty, not zero)',
    );
  }
}

function toMistOrZero(amount: bigint | number): bigint {
  if (typeof amount === 'bigint') {
    if (amount < 0n) throw new Error(`ForkSUI: expected balance must be >= 0, got ${amount}`);
    return amount;
  }
  if (typeof amount === 'number' && Number.isSafeInteger(amount) && amount >= 0) {
    return BigInt(amount);
  }
  throw new Error(
    `ForkSUI: expected balance must be a bigint or safe-integer, got ${JSON.stringify(amount)}`,
  );
}

// ---------------------------------------------------------------------------
// Actor
// ---------------------------------------------------------------------------

export class Actor {
  readonly address: string;
  /** True when created via fork.as() (impersonating an existing address). */
  readonly impersonated: boolean;
  private readonly fork: Fork;

  constructor(fork: Fork, address: string, impersonated: boolean) {
    this.fork = fork;
    this.address = normalizeAddress(address);
    this.impersonated = impersonated;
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
  async execute(tx: any, opts?: ExecuteOptions): Promise<any> {
    const fork = this.fork;
    let bytes: Uint8Array;
    let bytesSender: string | undefined;
    let bytesGasOwner: string | undefined;
    if (tx instanceof Uint8Array) {
      bytes = tx;
      try {
        const data: any = Transaction.from(bytes).getData();
        bytesSender = data?.sender ?? undefined;
        bytesGasOwner = data?.gasData?.owner ?? undefined;
      } catch {
        throw new Error('ForkSUI: Actor.execute could not parse tx bytes; refusing untainted execution');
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
    } else {
      throw new Error(
        'ForkSUI: Actor.execute expects a Transaction or Uint8Array tx bytes',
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
          'ForkSUI: client has no transactionExecutionService.executeTransaction',
        );
      }
    } catch (err) {
      fork.logJournal(
        'execute-error',
        `sender=${this.address} error=${err instanceof Error ? err.message : String(err)}`,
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
    );
    if (this.impersonated && opts?._taintExecute !== false) {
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
      const coins =
        opts?._gasCoins ?? (await selectGasCoins(this.fork.client, this.address));
      if (coins.length === 0) {
        throw new Error(
          `ForkSUI: actor ${this.address} has no SUI coin objects to pay gas ` +
            'with. Enumeration/balances are seed-bounded on the fork (seed ' +
            'the address or its coins at fork start), and an empty gas ' +
            'payment needs a ValidDuring expiration this SDK does not set. ' +
            'Fund the actor via fork.deal() from a seeded whale first.',
        );
      }
      const coinTotal = coins.reduce((sum, c) => sum + c.balance, 0n);
      // Address balance (total SUI minus coin objects) tops up gas
      // payment. Best-effort: if the balance read fails, assume none.
      let addressBalance = 0n;
      let totalFunds = coinTotal;
      try {
        const total = await fetchBalance(this.fork, this.address, SUI_COIN_TYPE);
        if (total > coinTotal) {
          addressBalance = total - coinTotal;
          totalFunds = total;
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
          `ForkSUI: actor ${this.address} holds ${totalFunds} MIST total SUI; ` +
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

    // No {client}: tx resolution is not supported with the gRPC client
    // (Gate0 S6a). Sender/gas are fully specified above.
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
  readonly network: string;
  currentPhase: Phase = 'setup';
  private readonly binaryPath?: string;
  private closed = false;

  constructor(opts: ForkOptions) {
    // Hard safety rail first: never hold a client pointed at non-loopback.
    assertLoopbackRpc(opts.rpcUrl);
    this.rpcUrl = opts.rpcUrl;
    this.engine = opts.engine ?? null;
    this.network = opts.network ?? 'mainnet';
    this.whale = opts.whale ? normalizeAddress(opts.whale) : undefined;
    this.binaryPath = opts.binaryPath;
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

  logJournal(kind: string, detail: string, digest?: string, gasUsed?: string): void {
    const entry: JournalEntry = { kind, detail, at: nowIso() };
    if (digest) entry.digest = digest;
    if (gasUsed) entry.gasUsed = gasUsed;
    this.journal.push(entry);
  }

  logTaint(kind: TaintEntry['kind'], detail: string): void {
    this.taint.push({ kind, phase: this.currentPhase, detail, at: nowIso() });
  }

  /** Set the phase subsequent taint entries are recorded under. */
  phase(p: Phase): void {
    if (p !== 'setup' && p !== 'exploit') {
      throw new Error(
        `ForkSUI: phase must be 'setup' or 'exploit', got ${JSON.stringify(p)}`,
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
        'ForkSUI: ephemeral() needs a whale to fund the fresh address. ' +
          'Pass { whale } to createFork (a seeded, funded address) or fund ' +
          'an address explicitly with fork.deal(addr, amount, { from }).',
      );
    }
    const address = `0x${randomBytes(32).toString('hex')}`;
    await this.deal(address, amountMist, { from: this.whale });
    this.logJournal('ephemeral', `ephemeral ${address} funded from whale ${this.whale}`);
    return new Actor(this, address, false);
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
        'ForkSUI: deal() needs a source: pass { from } or configure ' +
          '{ whale } in createFork. The source must be seeded at fork ' +
          'start and hold SUI coin objects.',
      );
    }
    const from = normalizeAddress(fromRaw);
    if (from === recipient) {
      throw new Error(`ForkSUI: deal() source and recipient are both ${from}`);
    }
    const amount = toMist(amountMist, 'deal amount');
    const coins = await selectGasCoins(this.client, from);
    const total = coins.reduce((sum, c) => sum + c.balance, 0n);
    if (total <= amount) {
      throw new Error(
        `ForkSUI: deal() source ${from} holds ${total} MIST in SUI coin ` +
          `objects, cannot deal ${amount} MIST plus gas. (Address-balance ` +
          'SUI is included in getAllBalances but cannot be split/transferred ' +
          'this way; seed a whale holding large SUI coin objects, or deal less.)',
      );
    }
    const tx = new Transaction();
    const [coin] = tx.splitCoins(tx.gas, [amount]);
    tx.transferObjects([coin], recipient);
    const source = new Actor(this, from, true);
    const result = await source.execute(tx, {
      // Split amount + gas headroom in coin objects (splitCoins cannot
      // spend address balance; gas itself can be topped up from it).
      minGasCoinTotal: amount + 2_000_000n,
      _gasCoins: coins,
      _taintExecute: false,
    });
    const digest = result?.digest;
    if (typeof digest !== 'string' || digest === '') {
      throw new Error('ForkSUI: deal() executed but returned no digest');
    }
    this.logTaint('deal', `deal ${amount} MIST ${from} -> ${recipient} digest=${digest}`);
    this.logJournal('deal', `deal ${amount} MIST ${from} -> ${recipient}`, digest);
    return digest;
  }

  /**
   * Advance the fork Clock by `seconds`. Clock only: epoch, validators,
   * rewards and reference gas price do NOT move. Taint-logged as 'warp'.
   */
  async warp(seconds: number): Promise<void> {
    if (!Number.isFinite(seconds) || seconds <= 0) {
      throw new Error(
        `ForkSUI: warp seconds must be a positive number, got ${JSON.stringify(seconds)}`,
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
   * Snapshot the owned fork's dataDir: stop engine, copy dataDir to
   * `<dataDir>.snapshots/<id>`, restart. Owned engine only — in attach
   * mode ForkSUI does not own the process or its data, so this throws.
   * Returns the snapshot id for revert().
   */
  async snapshot(): Promise<string> {
    const { dataDir, snapRoot } = this.snapshotPaths();
    const id = `snap-${Date.now()}-${randomBytes(4).toString('hex')}`;
    const dest = join(snapRoot, id);
    const engine = this.engine as Engine;
    await engine.stop();
    try {
      await mkdir(snapRoot, { recursive: true });
      await cp(dataDir, dest, { recursive: true });
    } catch (err) {
      await this.restartEngine().catch(() => undefined);
      throw new Error(
        `ForkSUI: snapshot copy ${dataDir} -> ${dest} failed: ` +
          `${err instanceof Error ? err.message : String(err)} ` +
          '(engine restart attempted)',
      );
    }
    await this.restartEngine();
    this.logTaint('snapshot', `snapshot ${id}`);
    this.logJournal('snapshot', `snapshot ${id} dataDir=${dataDir}`);
    return id;
  }

  /**
   * Revert the owned fork to a snapshot: stop engine, replace dataDir
   * with the snapshot copy, restart. The snapshot is kept, so reverting
   * again to the same id works. Owned engine only.
   */
  async revert(id: string): Promise<void> {
    const { dataDir, snapRoot } = this.snapshotPaths();
    if (!/^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(id) || id.includes('..')) {
      throw new Error(`ForkSUI: invalid snapshot id ${JSON.stringify(id)}`);
    }
    const src = join(snapRoot, id);
    if (dirname(src) !== snapRoot) {
      throw new Error(`ForkSUI: invalid snapshot id ${JSON.stringify(id)}`);
    }
    try {
      const info = await stat(src);
      if (!info.isDirectory()) throw new Error('not a directory');
    } catch {
      throw new Error(
        `ForkSUI: snapshot ${JSON.stringify(id)} not found under ${snapRoot}`,
      );
    }
    const engine = this.engine as Engine;
    await engine.stop();
    try {
      await rm(dataDir, { recursive: true, force: true });
      await cp(src, dataDir, { recursive: true });
    } catch (err) {
      throw new Error(
        `ForkSUI: revert to snapshot ${id} failed while replacing ` +
          `${dataDir}: ${err instanceof Error ? err.message : String(err)}. ` +
          `Snapshot preserved at ${src}; engine left stopped.`,
      );
    }
    await this.restartEngine();
    this.logTaint('revert', `revert ${id}`);
    this.logJournal('revert', `revert ${id} dataDir=${dataDir}`);
  }

  /**
   * Close the fork. Owned mode stops the engine; attach mode is a no-op
   * (ForkSUI never kills a fork it did not start). Idempotent.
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
        'ForkSUI: snapshot()/revert() require an owned engine ' +
          '(createFork without rpcUrl). In attach mode ForkSUI does not ' +
          'own the fork process or its dataDir.',
      );
    }
    const dataDir = resolve(this.engine.config.dataDir);
    // Refuse to rm/cp anything that looks like a root/home directory.
    if (dataDir === '/' || basename(dataDir) === '' || dataDir.split('/').length < 3) {
      throw new Error(
        `ForkSUI: refusing snapshot/revert on suspicious dataDir ${dataDir}`,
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
    const binary = findBinary(this.binaryPath);
    if (!binary) {
      return Promise.reject(
        new Error(
          'ForkSUI: attach-mode warp/advanceCheckpoint/status need the ' +
            'sui-fork binary. Run `forksui engine pull`, set FORKSUI_ENGINE, ' +
            'pass { binaryPath } to createFork, or use owned mode ' +
            '(createFork without rpcUrl).',
        ),
      );
    }
    return new Promise((resolvePromise, reject) => {
      execFile(
        binary,
        args,
        { timeout: 60_000, maxBuffer: 16 * 1024 * 1024 },
        (err: Error | null, stdout: string, stderr: string) => {
          if (err) {
            reject(
              new Error(
                `ForkSUI: \`sui-fork ${args.join(' ')}\` failed: ` +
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
      `ForkSUI: could not parse sui-fork status output: ${stdout.trim().slice(0, 500)}`,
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
      `ForkSUI: unexpected sui-fork status shape: ${stdout.trim().slice(0, 500)}`,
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
 * '.forksui/data') and starts it unless `start: false`.
 */
export async function createFork(opts: CreateForkOptions = {}): Promise<Fork> {
  if (opts.rpcUrl !== undefined) {
    assertLoopbackRpc(opts.rpcUrl);
    const fork = new Fork({
      rpcUrl: opts.rpcUrl,
      whale: opts.whale,
      network: opts.network,
      binaryPath: opts.binaryPath,
    });
    fork.logJournal('attach', `attach rpcUrl=${opts.rpcUrl}`);
    return fork;
  }

  const engine = new Engine({
    network: opts.network,
    checkpoint: opts.checkpoint,
    port: opts.port,
    dataDir: opts.dataDir ?? '.forksui/data',
    seedAddresses: opts.seedAddresses,
    seedObjects: opts.seedObjects,
    binaryPath: opts.binaryPath,
  });
  assertLoopbackRpc(engine.rpcUrl);
  const fork = new Fork({
    rpcUrl: engine.rpcUrl,
    engine,
    whale: opts.whale,
    network: opts.network,
    binaryPath: opts.binaryPath,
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
export { TaintJournal } from './taint.js';
