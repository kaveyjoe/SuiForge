// ForkSUI compat balance proxy (engineer #10).
//
// Gate0 evidence (~/workspace/forksui/GATE0-REPORT.md §S5): against a
// sui-fork, stock @mysten/sui `getBalance`/`getCoins` throw client-side
// (`Cannot read properties of undefined (reading 'includes')`, seeded and
// unseeded), while `listBalances`/`getAllBalances` work, and enumeration of
// an UNSEEDED address silently returns empty — for an address that holds
// many coins on mainnet. That silent empty is the dangerous part: "not
// seeded" is indistinguishable from "holds nothing", so a PoC can assert a
// zero balance that is simply a lie.
//
// This proxy synthesizes the three missing balance reads on top of the
// surface that does work:
//
//   getBalance(owner, coinType?)  -> filtered/aggregated listBalances
//   listBalances(owner)           -> normalized, fully paginated balances
//   getCoinInfo(coinType)         -> synthesized metadata (see below)
//   getAllBalances / getCoins / getCoinMetadata: aliases for stock shapes
//
// and refuses — loudly, with UnseededAddressError — to answer for any
// address that is not in the caller-supplied seed set. A zero balance or an
// empty list is only ever returned for a seeded address, where empty really
// means empty (at the pinned checkpoint, for seeded state).
//
// Deliberately dependency-free and import-free (not even ../sdk): the SDK
// is expected to wrap this module, so importing it back would cycle. The
// address/coin-type normalizers below intentionally mirror src/sdk's.
//
// Known limits (never hidden):
// - Seed set is caller-declared. This module cannot discover what the
//   engine was booted with; pass the same seedAddresses given to the fork,
//   and call addSeedAddress() for fresh/ephemeral addresses created on the
//   fork (their state is local and complete by construction).
// - getCoinInfo has no upstream source on the fork. SUI metadata is known
//   exactly; other coins get name/symbol derived from the struct name and
//   NO decimals (decimals are never fabricated — supply them via
//   opts.coinMetadata if you know them). `synthesized: true` says so.
// - If the client exposes neither listBalances nor getAllBalances, balances
//   fall back to enumerating Coin<T> objects via getOwnedObjects. Object
//   enumeration cannot see SIP-58 address balances (accumulator funds), so
//   that fallback can under-report; it is used only when no balance method
//   exists at all, never to mask an error from a balance method.

/** Canonical (zero-padded) SUI coin type. `0x2::sui::SUI` normalizes to this. */
export const SUI_COIN_TYPE =
  '0x0000000000000000000000000000000000000000000000000000000000000002::sui::SUI';

const COIN_OBJECT_PREFIX =
  '0x0000000000000000000000000000000000000000000000000000000000000002::coin::Coin<';

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

/** One balance entry, @mysten/sui core-client shape. Balance is a decimal string. */
export interface CoinBalance {
  coinType: string;
  balance: string;
}

export interface GetBalanceResult extends CoinBalance {
  /** Alias of `balance`, for old JSON-RPC-shaped consumers. */
  totalBalance: string;
}

export interface ListBalancesResult {
  balances: CoinBalance[];
  hasNextPage: boolean;
  cursor: string | null;
}

export interface CoinMetadata {
  id?: string;
  /** Absent when unknown — synthesized info never invents decimals. */
  decimals?: number;
  name?: string;
  symbol?: string;
  description?: string;
  iconUrl?: string;
}

export interface GetCoinInfoResult {
  coinType: string;
  metadata: CoinMetadata | null;
  treasury: null;
  regulatedMetadata: null;
  /** True when metadata was synthesized locally rather than read upstream. */
  synthesized: boolean;
  source: 'known' | 'caller-supplied' | 'synthesized-from-type';
}

export interface GetCoinsResult {
  objects: any[];
  hasNextPage: boolean;
  cursor: string | null;
}

/**
 * The client surface this proxy needs. Methods may live on `client.core`
 * (stock SuiGrpcClient) or directly on the client. At least one balance
 * method (`listBalances` or `getAllBalances`) or `getOwnedObjects` must
 * exist; `getOwnedObjects` is also what powers `getCoins`.
 */
export interface BalanceClientLike {
  core?: BalanceCoreLike;
  listBalances?: (options: any) => Promise<any>;
  getAllBalances?: (options: any) => Promise<any>;
  getOwnedObjects?: (options: any) => Promise<any>;
}

export interface BalanceCoreLike {
  listBalances?: (options: any) => Promise<any>;
  getAllBalances?: (options: any) => Promise<any>;
  getOwnedObjects?: (options: any) => Promise<any>;
}

export interface BalanceProxyOptions {
  /** Addresses seeded into the fork (`--address` at engine boot). */
  seedAddresses?: Iterable<string>;
  /** Alias for seedAddresses. */
  seededAddresses?: Iterable<string>;
  /** Alias for seedAddresses. */
  seeds?: Iterable<string>;
  /**
   * Known coin metadata by coin type (any address form; keys are
   * normalized). Merged over the synthesized info in getCoinInfo.
   */
  coinMetadata?: Record<string, CoinMetadata>;
  /** Page size requested from the underlying client. Default 50. */
  pageSize?: number;
  /**
   * Hard cap on upstream pages followed before failing loudly instead of
   * returning a silently truncated balance. Default 100.
   */
  maxPages?: number;
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/**
 * Thrown when a balance read names an address outside the seed set. On the
 * fork such an address enumerates silently empty, so answering would risk
 * reporting a false zero; the proxy refuses instead.
 */
export class UnseededAddressError extends Error {
  readonly code = 'UNSEEDED_ADDRESS';
  /** Normalized address that was queried. */
  readonly address: string;
  /** Normalized seed set at throw time. */
  readonly seedAddresses: string[];

  constructor(address: string, seedAddresses: string[]) {
    super(
      `ForkSUI BalanceProxy: refusing balance read for unseeded address ${address}. ` +
        'On a sui-fork, an address that was not seeded at boot enumerates ' +
        'silently empty, so a zero/empty answer would be a lie, not a ' +
        'balance. Seed it (engine --address / seedAddresses at fork ' +
        'creation, then pass the same list to BalanceProxy), or call ' +
        'addSeedAddress() if it is a fresh address created on the fork. ' +
        `Seeded addresses: ${seedAddresses.length ? seedAddresses.join(', ') : '(none)'}`,
    );
    this.name = 'UnseededAddressError';
    this.address = address;
    this.seedAddresses = [...seedAddresses];
  }
}

/** Thrown when the wrapped client exposes no usable balance surface. */
export class BalanceProxyUnavailableError extends Error {
  readonly code = 'BALANCE_PROXY_UNAVAILABLE';
  constructor(message: string) {
    super(message);
    this.name = 'BalanceProxyUnavailableError';
  }
}

// ---------------------------------------------------------------------------
// Normalization (mirrors src/sdk; kept local to avoid an import cycle)
// ---------------------------------------------------------------------------

/** Normalize a Sui address to 0x + 64 lowercase hex chars. Throws on garbage. */
export function normalizeAddress(address: string): string {
  const a = typeof address === 'string' ? address.trim() : '';
  if (!/^0x[0-9a-fA-F]{1,64}$/.test(a)) {
    throw new Error(
      `ForkSUI BalanceProxy: invalid Sui address ${JSON.stringify(address)} ` +
        '(expected 0x-prefixed hex, <= 32 bytes)',
    );
  }
  return `0x${a.slice(2).toLowerCase().padStart(64, '0')}`;
}

/**
 * Normalize a coin type for comparison/output: every package address
 * (including nested type arguments) is zero-padded and lowercased, so
 * `0x2::sui::SUI` and its padded form are the same type. Module/type names
 * keep their case — they are case-sensitive in Move. Coin types must never
 * be compared with raw ===.
 */
export function normalizeCoinType(coinType: string): string {
  const t = typeof coinType === 'string' ? coinType.trim() : '';
  if (!/^0x[0-9a-fA-F]{1,64}::[A-Za-z_][A-Za-z0-9_]*::[A-Za-z_][A-Za-z0-9_]*(<.+>)?$/.test(t)) {
    throw new Error(
      `ForkSUI BalanceProxy: invalid coin type ${JSON.stringify(coinType)} ` +
        '(expected 0x<addr>::<module>::<Name>, e.g. 0x2::sui::SUI)',
    );
  }
  return t.replace(/0x[0-9a-fA-F]+(?=::)/g, (m) =>
    `0x${m.slice(2).toLowerCase().padStart(64, '0')}`,
  );
}

// ---------------------------------------------------------------------------
// BalanceProxy
// ---------------------------------------------------------------------------

export class BalanceProxy {
  readonly #client: BalanceClientLike;
  readonly #seeds = new Set<string>();
  readonly #coinMetadata = new Map<string, CoinMetadata>();
  readonly #pageSize: number;
  readonly #maxPages: number;

  constructor(
    client: BalanceClientLike,
    opts: BalanceProxyOptions | Iterable<string> = {},
  ) {
    if (!client || typeof client !== 'object') {
      throw new BalanceProxyUnavailableError(
        'ForkSUI BalanceProxy: a client-like object is required ' +
          '({ core: { listBalances/getAllBalances, getOwnedObjects } })',
      );
    }
    this.#client = client;
    const options: BalanceProxyOptions = isIterableOfStrings(opts)
      ? { seedAddresses: opts }
      : (opts as BalanceProxyOptions);
    for (const list of [
      options.seedAddresses,
      options.seededAddresses,
      options.seeds,
    ]) {
      if (list) for (const address of list) this.addSeedAddress(address);
    }
    for (const [coinType, metadata] of Object.entries(
      options.coinMetadata ?? {},
    )) {
      this.#coinMetadata.set(normalizeCoinType(coinType), { ...metadata });
    }
    this.#pageSize = positiveInt(options.pageSize, 50, 'pageSize');
    this.#maxPages = positiveInt(options.maxPages, 100, 'maxPages');
  }

  /** Normalized seed set, insertion order. */
  get seedAddresses(): string[] {
    return [...this.#seeds];
  }

  /** Alias of seedAddresses. */
  get seededAddresses(): string[] {
    return this.seedAddresses;
  }

  isSeeded(address: string): boolean {
    return this.#seeds.has(normalizeAddress(address));
  }

  /**
   * Declare an address seeded/readable. Use for addresses seeded at engine
   * boot and for fresh addresses created on the fork. Returns `this`.
   */
  addSeedAddress(address: string): this {
    this.#seeds.add(normalizeAddress(address));
    return this;
  }

  addSeedAddresses(addresses: Iterable<string>): this {
    for (const address of addresses) this.addSeedAddress(address);
    return this;
  }

  /** Alias of addSeedAddress. */
  markSeeded(address: string): this {
    return this.addSeedAddress(address);
  }

  /**
   * All balances for a seeded owner, aggregated across upstream pages and
   * duplicate coin types, coin types normalized. With `limit`/`cursor`,
   * pages over the aggregated list (cursor is an opaque offset string
   * returned by a previous call). Throws UnseededAddressError for an
   * unseeded owner — never a silent empty list.
   */
  async listBalances(
    ownerOrOptions:
      | string
      | { address?: string; owner?: string; limit?: number; cursor?: string | null },
    maybeOptions?: { limit?: number; cursor?: string | null },
  ): Promise<ListBalancesResult> {
    const { owner, limit, cursor } = parseOwnerArgs(ownerOrOptions, maybeOptions);
    const all = await this.#allBalances(owner);
    if (limit === undefined && (cursor === undefined || cursor === null)) {
      return { balances: all, hasNextPage: false, cursor: null };
    }
    const pageSize = positiveInt(limit, 50, 'limit');
    const offset = parseOffsetCursor(cursor);
    const balances = all.slice(offset, offset + pageSize);
    const next = offset + balances.length;
    return {
      balances,
      hasNextPage: next < all.length,
      cursor: next < all.length ? String(next) : null,
    };
  }

  /** Stock core-client alias of listBalances. */
  async getAllBalances(
    ownerOrOptions:
      | string
      | { address?: string; owner?: string; limit?: number; cursor?: string | null },
    maybeOptions?: { limit?: number; cursor?: string | null },
  ): Promise<ListBalancesResult> {
    return this.listBalances(ownerOrOptions as any, maybeOptions);
  }

  /**
   * Balance of one coin type (default SUI) for a seeded owner, synthesized
   * from listBalances. A missing entry is a true 0 — but only because the
   * owner is seeded; unseeded owners throw UnseededAddressError.
   */
  async getBalance(
    ownerOrOptions: string | { address?: string; owner?: string; coinType?: string },
    coinTypeArg?: string,
  ): Promise<GetBalanceResult> {
    const { owner } = parseOwnerArgs(ownerOrOptions);
    const coinType = normalizeCoinType(
      coinTypeArg ??
        (typeof ownerOrOptions === 'object' ? ownerOrOptions.coinType : undefined) ??
        SUI_COIN_TYPE,
    );
    const all = await this.#allBalances(owner);
    const entry = all.find((b) => b.coinType === coinType);
    const balance = entry?.balance ?? '0';
    return { coinType, balance, totalBalance: balance };
  }

  /**
   * Coin objects of one type owned by a seeded owner, via getOwnedObjects
   * (stock getCoins is broken on the fork — Gate0). All pages aggregated.
   */
  async getCoins(
    ownerOrOptions: string | { address?: string; owner?: string; coinType?: string },
    coinTypeArg?: string,
  ): Promise<GetCoinsResult> {
    const { owner } = parseOwnerArgs(ownerOrOptions);
    this.#assertSeeded(owner);
    const coinType = normalizeCoinType(
      coinTypeArg ??
        (typeof ownerOrOptions === 'object' ? ownerOrOptions.coinType : undefined) ??
        SUI_COIN_TYPE,
    );
    const objects = (await this.#ownedObjects(owner)).filter(
      (obj) => coinTypeOfObject(obj) === coinType,
    );
    return { objects, hasNextPage: false, cursor: null };
  }

  /**
   * Synthesized coin info. SUI metadata is exact; caller-supplied
   * opts.coinMetadata wins for any coin; otherwise name/symbol are derived
   * from the struct name and decimals are omitted (never fabricated).
   * No seed check: coin info is not address state.
   */
  async getCoinInfo(
    coinTypeOrOptions: string | { coinType: string },
  ): Promise<GetCoinInfoResult> {
    const coinType = normalizeCoinType(
      typeof coinTypeOrOptions === 'string'
        ? coinTypeOrOptions
        : coinTypeOrOptions?.coinType,
    );
    const supplied = this.#coinMetadata.get(coinType);
    if (supplied) {
      return {
        coinType,
        metadata: { ...supplied },
        treasury: null,
        regulatedMetadata: null,
        synthesized: true,
        source: 'caller-supplied',
      };
    }
    if (coinType === SUI_COIN_TYPE) {
      return {
        coinType,
        metadata: {
          decimals: 9,
          name: 'Sui',
          symbol: 'SUI',
          description: 'The native token of the Sui blockchain.',
        },
        treasury: null,
        regulatedMetadata: null,
        synthesized: true,
        source: 'known',
      };
    }
    const structName = coinType.split('::')[2]?.split('<')[0] ?? coinType;
    return {
      coinType,
      metadata: { name: structName, symbol: structName },
      treasury: null,
      regulatedMetadata: null,
      synthesized: true,
      source: 'synthesized-from-type',
    };
  }

  /** Alias returning just the metadata half of getCoinInfo. */
  async getCoinMetadata(
    coinTypeOrOptions: string | { coinType: string },
  ): Promise<CoinMetadata | null> {
    return (await this.getCoinInfo(coinTypeOrOptions)).metadata;
  }

  // -- internals ------------------------------------------------------------

  #assertSeeded(owner: string): void {
    if (!this.#seeds.has(owner)) {
      throw new UnseededAddressError(owner, this.seedAddresses);
    }
  }

  #method(name: 'listBalances' | 'getAllBalances' | 'getOwnedObjects'):
    | ((options: any) => Promise<any>)
    | null {
    const core: any = (this.#client as any)?.core;
    if (core && typeof core[name] === 'function') return core[name].bind(core);
    const top: any = this.#client;
    if (typeof top?.[name] === 'function') return top[name].bind(top);
    return null;
  }

  async #allBalances(owner: string): Promise<CoinBalance[]> {
    this.#assertSeeded(owner);
    const fetchPage =
      this.#method('listBalances') ?? this.#method('getAllBalances');
    const totals = new Map<string, bigint>();
    const add = (coinType: string, amount: bigint) => {
      totals.set(coinType, (totals.get(coinType) ?? 0n) + amount);
    };

    if (fetchPage) {
      await this.#paginate(async (cursor) => {
        const res: any = await fetchPage({
          address: owner,
          owner,
          limit: this.#pageSize,
          cursor,
        });
        const entries: any[] = Array.isArray(res)
          ? res
          : Array.isArray(res?.balances)
            ? res.balances
            : Array.isArray(res?.data)
              ? res.data
              : [];
        for (const entry of entries) {
          const rawType = entry?.coinType ?? entry?.coin_type ?? entry?.type;
          if (typeof rawType !== 'string' || !rawType) continue;
          add(
            normalizeCoinType(rawType),
            parseBalance(
              entry.balance ?? entry.totalBalance ?? entry.amount ?? 0,
              rawType,
            ),
          );
        }
        return res;
      });
    } else if (this.#method('getOwnedObjects')) {
      // Fallback only: object enumeration misses SIP-58 address balances.
      for (const obj of await this.#ownedObjects(owner)) {
        const coinType = coinTypeOfObject(obj);
        if (!coinType) continue;
        add(coinType, await coinObjectBalance(obj));
      }
    } else {
      throw new BalanceProxyUnavailableError(
        'ForkSUI BalanceProxy: wrapped client exposes neither ' +
          'core.listBalances/getAllBalances nor core.getOwnedObjects, so ' +
          'no balance can be synthesized (stock getBalance is broken on ' +
          'the fork — Gate0).',
      );
    }

    return [...totals.entries()].map(([coinType, balance]) => ({
      coinType,
      balance: balance.toString(),
    }));
  }

  async #ownedObjects(owner: string): Promise<any[]> {
    const getOwnedObjects = this.#method('getOwnedObjects');
    if (!getOwnedObjects) {
      throw new BalanceProxyUnavailableError(
        'ForkSUI BalanceProxy: wrapped client exposes no ' +
          'core.getOwnedObjects, so coin objects cannot be enumerated.',
      );
    }
    const objects: any[] = [];
    await this.#paginate(async (cursor) => {
      const res: any = await getOwnedObjects({
        address: owner,
        owner,
        limit: this.#pageSize,
        cursor,
      });
      const page: any[] = Array.isArray(res)
        ? res
        : Array.isArray(res?.objects)
          ? res.objects
          : Array.isArray(res?.data)
            ? res.data
            : [];
      objects.push(...page);
      return res;
    });
    return objects;
  }

  /**
   * Follow cursor pagination to exhaustion. A repeated cursor or more
   * than maxPages pages is a loud error, never a truncated result.
   */
  async #paginate(fetchPage: (cursor: string | null) => Promise<any>): Promise<void> {
    let cursor: string | null = null;
    const seen = new Set<string>();
    for (let page = 0; page < this.#maxPages; page++) {
      const res: any = await fetchPage(cursor);
      const next: unknown =
        res?.cursor ?? res?.nextCursor ?? res?.nextPageToken ?? null;
      const hasNext =
        res?.hasNextPage === true ||
        (res?.hasNextPage === undefined && next !== null && next !== undefined && next !== '');
      if (!hasNext || next === null || next === undefined || next === '') return;
      const nextCursor = typeof next === 'string' ? next : String(next);
      if (seen.has(nextCursor)) {
        throw new BalanceProxyUnavailableError(
          `ForkSUI BalanceProxy: upstream pagination repeated cursor ` +
            `${JSON.stringify(nextCursor)}; refusing to return a possibly ` +
            'truncated balance.',
        );
      }
      seen.add(nextCursor);
      cursor = nextCursor;
    }
    throw new BalanceProxyUnavailableError(
      `ForkSUI BalanceProxy: upstream pagination exceeded maxPages=` +
        `${this.#maxPages}; refusing to return a truncated balance ` +
        '(raise opts.maxPages if this address really has that many pages).',
    );
  }
}

/** Convenience factory mirroring the constructor. */
export function createBalanceProxy(
  client: BalanceClientLike,
  opts: BalanceProxyOptions | Iterable<string> = {},
): BalanceProxy {
  return new BalanceProxy(client, opts);
}

export default BalanceProxy;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function isIterableOfStrings(value: unknown): value is Iterable<string> {
  return (
    value !== null &&
    typeof value === 'object' &&
    typeof (value as any)[Symbol.iterator] === 'function'
  );
}

function positiveInt(value: number | undefined, fallback: number, label: string): number {
  if (value === undefined) return fallback;
  if (!Number.isSafeInteger(value) || value <= 0) {
    throw new Error(
      `ForkSUI BalanceProxy: ${label} must be a positive integer, got ${JSON.stringify(value)}`,
    );
  }
  return value;
}

function parseOwnerArgs(
  ownerOrOptions: string | { address?: string; owner?: string; limit?: number; cursor?: string | null },
  maybeOptions?: { limit?: number; cursor?: string | null },
): { owner: string; limit?: number; cursor?: string | null } {
  if (typeof ownerOrOptions === 'string') {
    return {
      owner: normalizeAddress(ownerOrOptions),
      limit: maybeOptions?.limit,
      cursor: maybeOptions?.cursor,
    };
  }
  const raw = ownerOrOptions?.address ?? ownerOrOptions?.owner;
  if (typeof raw !== 'string') {
    throw new Error(
      'ForkSUI BalanceProxy: owner address is required ' +
        '(pass a string, or { address } / { owner })',
    );
  }
  return {
    owner: normalizeAddress(raw),
    limit: maybeOptions?.limit ?? ownerOrOptions.limit,
    cursor: maybeOptions?.cursor ?? ownerOrOptions.cursor,
  };
}

function parseOffsetCursor(cursor: string | null | undefined): number {
  if (cursor === undefined || cursor === null || cursor === '') return 0;
  if (!/^\d+$/.test(cursor) || !Number.isSafeInteger(Number(cursor))) {
    throw new Error(
      `ForkSUI BalanceProxy: invalid listBalances cursor ${JSON.stringify(cursor)} ` +
        '(use the cursor returned by a previous listBalances call)',
    );
  }
  return Number(cursor);
}

function parseBalance(value: unknown, coinType: string): bigint {
  let amount: bigint;
  if (typeof value === 'bigint') {
    amount = value;
  } else if (typeof value === 'number' && Number.isSafeInteger(value)) {
    amount = BigInt(value);
  } else if (typeof value === 'string' && /^\d+$/.test(value.trim())) {
    amount = BigInt(value.trim());
  } else {
    throw new BalanceProxyUnavailableError(
      `ForkSUI BalanceProxy: upstream returned a non-integer balance ` +
        `${JSON.stringify(String(value))} for ${coinType}; refusing to guess.`,
    );
  }
  if (amount < 0n) {
    throw new BalanceProxyUnavailableError(
      `ForkSUI BalanceProxy: upstream returned a negative balance ${amount} ` +
        `for ${coinType}; refusing to guess.`,
    );
  }
  return amount;
}

/** Inner coin type of a Coin<T> object entry, normalized, or null. */
function coinTypeOfObject(obj: any): string | null {
  const type = obj?.type ?? obj?.objectType;
  if (typeof type !== 'string') return null;
  let normalized: string;
  try {
    normalized = normalizeCoinType(type);
  } catch {
    return null;
  }
  if (!normalized.startsWith(COIN_OBJECT_PREFIX) || !normalized.endsWith('>')) {
    return null;
  }
  const inner = normalized.slice(COIN_OBJECT_PREFIX.length, -1);
  try {
    return normalizeCoinType(inner);
  } catch {
    return null;
  }
}

/**
 * Balance of a Coin<T> object: explicit `balance` field when the client
 * provides one (core CoinResponse), else the BCS content's trailing u64 LE
 * (Coin BCS = UID(32) || balance u64). Content may be bytes or a promise
 * of bytes (core ObjectResponse.content).
 */
async function coinObjectBalance(obj: any): Promise<bigint> {
  if (obj?.balance !== undefined && obj?.balance !== null) {
    return parseBalance(obj.balance, String(obj?.type ?? 'coin object'));
  }
  const content = await obj?.content;
  const bytes: Uint8Array | null =
    content instanceof Uint8Array
      ? content
      : Array.isArray(content)
        ? Uint8Array.from(content)
        : content?.bcs instanceof Uint8Array
          ? content.bcs
          : null;
  if (!bytes || bytes.length < 40) {
    throw new BalanceProxyUnavailableError(
      'ForkSUI BalanceProxy: coin object has neither a balance field nor ' +
        'BCS content (>= 40 bytes) to decode; refusing to report it as 0.',
    );
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  return view.getBigUint64(bytes.length - 8, true);
}
