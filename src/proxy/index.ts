// SuiForge compat balance proxy (engineer #10).
//
// Gate0 evidence (~/workspace/suiforge/GATE0-REPORT.md §S5): against a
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
// Hardening (engineer 24): upstream data is never silently repaired.
// Malformed pages/entries, a missing balance field, balances above u64,
// hasNextPage without a cursor, repeated/conflicting coin objects, objects
// owned by someone else, and malformed Coin<T> types all fail loudly
// instead of under-/over-reporting. Caller-supplied coin metadata is
// validated (decimals must be a u8 integer) so getCoinInfo cannot pass
// through invented precision either.
//
// - If the client exposes neither listBalances nor getAllBalances, balances
//   fall back to enumerating Coin<T> objects via getOwnedObjects. Object
//   enumeration cannot see SIP-58 address balances (accumulator funds), so
//   that fallback can under-report; it is used only when no balance method
//   exists at all, never to mask an error from a balance method.

/** Canonical (zero-padded) SUI coin type. `0x2::sui::SUI` normalizes to this. */
export const SUI_COIN_TYPE =
  '0x0000000000000000000000000000000000000000000000000000000000000002::sui::SUI';

/** Balances are u64 on chain; anything larger is upstream corruption. */
const MAX_U64 = (1n << 64n) - 1n;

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

/**
 * Flat shape: `{ coinType, balance, totalBalance }`. Note this deliberately
 * differs from stock core `getBalance`, which nests `{ balance: CoinBalance }`
 * — stock getBalance is broken on the fork (Gate0), so there is no working
 * shape to stay compatible with; flat + totalBalance serves JSON-RPC-shaped
 * consumers. Do not "fix" to nested without a breaking-change note.
 */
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
   * normalized). Replaces the synthesized info in getCoinInfo; validated
   * at construction (decimals must be a u8 integer when present).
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
      `SuiForge BalanceProxy: refusing balance read for unseeded address ${address}. ` +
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
      `SuiForge BalanceProxy: invalid Sui address ${JSON.stringify(address)} ` +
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
 *
 * The type is fully parsed, not regex-matched: unbalanced generics, empty
 * or garbage type arguments (`Coin<garbage>`, `Coin<>`, `Coin<0xZZ::a::B>`)
 * throw instead of becoming a distinct "type" whose balance reads as a
 * false 0. Whitespace around tokens is canonicalized away (`, ` between
 * type arguments), so spacing variants unify instead of splitting totals.
 * Type arguments may be struct types, Move primitives, or `vector<...>`.
 */
export function normalizeCoinType(coinType: string): string {
  const t = typeof coinType === 'string' ? coinType.trim() : '';
  const fail = (): never => {
    throw new Error(
      `SuiForge BalanceProxy: invalid coin type ${JSON.stringify(coinType)} ` +
        '(expected 0x<addr>::<module>::<Name>, e.g. 0x2::sui::SUI)',
    );
  };
  if (!t) fail();
  let pos = 0;
  const skipWs = () => { while (pos < t.length && /\s/.test(t[pos])) pos++; };
  const ident = (): string => {
    skipWs();
    const m = /^[A-Za-z_][A-Za-z0-9_]*/.exec(t.slice(pos));
    if (!m) fail();
    pos += m![0].length;
    return m![0];
  };
  const expect = (tok: string) => {
    skipWs();
    if (!t.startsWith(tok, pos)) fail();
    pos += tok.length;
  };
  const PRIMITIVES = new Set([
    'bool', 'u8', 'u16', 'u32', 'u64', 'u128', 'u256', 'address', 'signer',
  ]);
  const parseType = (topLevel: boolean): string => {
    skipWs();
    if (t.startsWith('0x', pos)) {
      const m = /^0x[0-9a-fA-F]{1,64}(?![0-9a-fA-F])/.exec(t.slice(pos));
      if (!m) fail();
      pos += m![0].length;
      const addr = `0x${m![0].slice(2).toLowerCase().padStart(64, '0')}`;
      expect('::');
      const mod = ident();
      expect('::');
      const name = ident();
      skipWs();
      let args = '';
      if (t[pos] === '<') {
        pos++;
        const parts = [parseType(false)];
        for (;;) {
          skipWs();
          if (t[pos] === ',') { pos++; parts.push(parseType(false)); continue; }
          if (t[pos] === '>') { pos++; break; }
          fail();
        }
        args = `<${parts.join(', ')}>`;
      }
      return `${addr}::${mod}::${name}${args}`;
    }
    if (topLevel) fail();
    const name = ident();
    if (name === 'vector') {
      expect('<');
      const inner = parseType(false);
      expect('>');
      return `vector<${inner}>`;
    }
    if (!PRIMITIVES.has(name)) fail();
    return name;
  };
  const normalized = parseType(true);
  skipWs();
  if (pos !== t.length) fail();
  return normalized;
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
        'SuiForge BalanceProxy: a client-like object is required ' +
          '({ core: { listBalances/getAllBalances, getOwnedObjects } })',
      );
    }
    this.#client = client;
    if (opts === null || typeof opts === 'string' || typeof opts !== 'object') {
      throw new Error(
        'SuiForge BalanceProxy: options must be an options object or an ' +
          'iterable of seed addresses (a bare string is one address, not ' +
          'a seed list — wrap it: [address] or { seedAddresses: [address] })',
      );
    }
    const options: BalanceProxyOptions = isIterableOfStrings(opts)
      ? { seedAddresses: opts }
      : (opts as BalanceProxyOptions);
    for (const list of [
      options.seedAddresses,
      options.seededAddresses,
      options.seeds,
    ]) {
      if (list === undefined) continue;
      if (typeof list === 'string' || !isIterableOfStrings(list)) {
        throw new Error(
          'SuiForge BalanceProxy: seedAddresses must be an iterable of ' +
            'address strings, not a bare string/value',
        );
      }
      for (const address of list) this.addSeedAddress(address);
    }
    if (
      options.coinMetadata !== undefined &&
      (options.coinMetadata === null ||
        typeof options.coinMetadata !== 'object' ||
        Array.isArray(options.coinMetadata))
    ) {
      throw new Error(
        'SuiForge BalanceProxy: coinMetadata must be an object keyed by coin type',
      );
    }
    for (const [coinType, metadata] of Object.entries(
      options.coinMetadata ?? {},
    )) {
      const key = normalizeCoinType(coinType);
      const clean = validateCoinMetadata(metadata, coinType);
      const prior = this.#coinMetadata.get(key);
      if (prior && JSON.stringify(prior) !== JSON.stringify(clean)) {
        throw new Error(
          `SuiForge BalanceProxy: conflicting coinMetadata for ${key} ` +
            '(same coin type given twice in different address forms with ' +
            'different values); refusing to pick one silently',
        );
      }
      this.#coinMetadata.set(key, clean);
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
   * Forget a seed declaration; later reads for it throw
   * UnseededAddressError again. Use after a revert that removed a fresh
   * on-fork address. Returns whether it was seeded.
   */
  removeSeedAddress(address: string): boolean {
    return this.#seeds.delete(normalizeAddress(address));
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
    // Validate paging args before any upstream call (and before the seed
    // check inside #allBalances, so a malformed call is reported as such).
    const pageSize =
      limit === undefined && (cursor === undefined || cursor === null)
        ? null
        : positiveInt(limit, 50, 'limit');
    const offset = parseOffsetCursor(cursor);
    const all = await this.#allBalances(owner);
    if (pageSize === null) {
      return { balances: all, hasNextPage: false, cursor: null };
    }
    if (offset > all.length) {
      throw new Error(
        `SuiForge BalanceProxy: listBalances cursor ${JSON.stringify(cursor)} ` +
          `is past the end (${all.length} balances); refusing to return a ` +
          'silent empty page for a cursor this proxy never issued',
      );
    }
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
    // #ownedObjects already refused foreign-owned / malformed objects.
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
      const total = (totals.get(coinType) ?? 0n) + amount;
      if (total > MAX_U64) {
        throw new BalanceProxyUnavailableError(
          `SuiForge BalanceProxy: aggregated balance for ${coinType} ` +
            `exceeds u64 (${total}); upstream entries are inconsistent ` +
            '(e.g. a repeated page) — refusing to report it.',
        );
      }
      totals.set(coinType, total);
    };

    if (fetchPage) {
      await this.#paginate(async (cursor) => {
        const res: any = await fetchPage({
          address: owner,
          owner,
          limit: this.#pageSize,
          cursor,
        });
        const entries = pageEntries(res, ['balances', 'data'], 'balance');
        for (const entry of entries) {
          const rawType = entry?.coinType ?? entry?.coin_type ?? entry?.type;
          if (typeof rawType !== 'string' || !rawType) {
            throw new BalanceProxyUnavailableError(
              'SuiForge BalanceProxy: upstream balance entry has no coin ' +
                `type (${JSON.stringify(entry)}); refusing to skip it and ` +
                'under-report.',
            );
          }
          let coinType: string;
          try {
            coinType = normalizeCoinType(rawType);
          } catch {
            throw new BalanceProxyUnavailableError(
              `SuiForge BalanceProxy: upstream returned malformed coin ` +
                `type ${JSON.stringify(rawType)}; refusing to skip it ` +
                'and under-report.',
            );
          }
          const rawBalance =
            entry.balance ?? entry.totalBalance ?? entry.amount;
          if (rawBalance === undefined || rawBalance === null) {
            throw new BalanceProxyUnavailableError(
              `SuiForge BalanceProxy: upstream balance entry for ` +
                `${coinType} has no balance field; refusing to report ` +
                'it as 0.',
            );
          }
          add(coinType, parseBalance(rawBalance, rawType));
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
        'SuiForge BalanceProxy: wrapped client exposes neither ' +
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
        'SuiForge BalanceProxy: wrapped client exposes no ' +
          'core.getOwnedObjects, so coin objects cannot be enumerated.',
      );
    }
    const objects: any[] = [];
    const seenById = new Map<string, string>();
    await this.#paginate(async (cursor) => {
      const res: any = await getOwnedObjects({
        address: owner,
        owner,
        limit: this.#pageSize,
        cursor,
      });
      for (const obj of pageEntries(res, ['objects', 'data'], 'owned-object')) {
        const inner = unwrapObject(obj);
        assertObjectOwner(inner, owner);
        // Validate the type now (malformed Coin<T> must not be skipped
        // later as "not a coin"); 'package' objects are the one typeless
        // shape Sui returns and are simply not coins.
        if (inner?.type !== 'package') coinTypeOfObject(obj);
        const rawId = inner?.id ?? inner?.objectId;
        if (rawId !== undefined && rawId !== null) {
          let id: string;
          try {
            id = normalizeAddress(String(rawId));
          } catch {
            throw new BalanceProxyUnavailableError(
              `SuiForge BalanceProxy: upstream object has malformed id ` +
                `${JSON.stringify(rawId)}; refusing to enumerate it.`,
            );
          }
          const fingerprint = JSON.stringify([
            inner?.type ?? null,
            inner?.version ?? null,
            inner?.digest ?? null,
          ]);
          const prior = seenById.get(id);
          if (prior !== undefined) {
            if (prior !== fingerprint) {
              throw new BalanceProxyUnavailableError(
                `SuiForge BalanceProxy: upstream returned object ${id} ` +
                  'twice with different type/version/digest; refusing ' +
                  'to guess which is real.',
              );
            }
            continue; // identical repeat across pages: count once
          }
          seenById.set(id, fingerprint);
        }
        objects.push(obj);
      }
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
      if (
        res?.hasNextPage !== undefined &&
        typeof res.hasNextPage !== 'boolean'
      ) {
        throw new BalanceProxyUnavailableError(
          `SuiForge BalanceProxy: upstream hasNextPage is ` +
            `${JSON.stringify(res.hasNextPage)}, not a boolean; refusing ` +
            'to guess whether the result is truncated.',
        );
      }
      const hasNext =
        res?.hasNextPage === true ||
        (res?.hasNextPage === undefined && next !== null && next !== undefined && next !== '');
      if (!hasNext) return;
      if (next === null || next === undefined || next === '') {
        throw new BalanceProxyUnavailableError(
          'SuiForge BalanceProxy: upstream says hasNextPage but gave no ' +
            'cursor; refusing to return a silently truncated result.',
        );
      }
      if (typeof next !== 'string' && typeof next !== 'number') {
        throw new BalanceProxyUnavailableError(
          `SuiForge BalanceProxy: upstream cursor is not a string ` +
            `(${JSON.stringify(next)}); refusing to guess.`,
        );
      }
      const nextCursor = String(next);
      if (nextCursor === cursor || seen.has(nextCursor)) {
        throw new BalanceProxyUnavailableError(
          `SuiForge BalanceProxy: upstream pagination repeated cursor ` +
            `${JSON.stringify(nextCursor)}; refusing to return a possibly ` +
            'truncated balance.',
        );
      }
      seen.add(nextCursor);
      cursor = nextCursor;
    }
    throw new BalanceProxyUnavailableError(
      `SuiForge BalanceProxy: upstream pagination exceeded maxPages=` +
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
      `SuiForge BalanceProxy: ${label} must be a positive integer, got ${JSON.stringify(value)}`,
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
      'SuiForge BalanceProxy: owner address is required ' +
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
      `SuiForge BalanceProxy: invalid listBalances cursor ${JSON.stringify(cursor)} ` +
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
      `SuiForge BalanceProxy: upstream returned a non-integer balance ` +
        `${JSON.stringify(String(value))} for ${coinType}; refusing to guess.`,
    );
  }
  if (amount < 0n || amount > MAX_U64) {
    throw new BalanceProxyUnavailableError(
      `SuiForge BalanceProxy: upstream returned an out-of-u64 balance ` +
        `${amount} for ${coinType}; refusing to guess.`,
    );
  }
  return amount;
}

/** Unwrap JSON-RPC `{ data: {...} }` object entries; core shape passes through. */
function unwrapObject(obj: any): any {
  return obj && typeof obj === 'object' && obj.data && typeof obj.data === 'object' &&
    (obj.data.type !== undefined || obj.data.objectId !== undefined)
    ? obj.data
    : obj;
}

/**
 * Entries of an upstream page, strictly: an array response, or an object
 * whose first present key among `keys` is an array. Anything else (null,
 * an error-shaped object, a non-array field) is loud — defaulting to []
 * would fabricate an empty balance.
 */
function pageEntries(res: any, keys: string[], label: string): any[] {
  if (Array.isArray(res)) return res;
  if (res && typeof res === 'object') {
    for (const key of keys) {
      if (res[key] !== undefined) {
        if (Array.isArray(res[key])) return res[key];
        throw new BalanceProxyUnavailableError(
          `SuiForge BalanceProxy: upstream ${label} page field ` +
            `${JSON.stringify(key)} is not an array; refusing to treat ` +
            'it as empty.',
        );
      }
    }
  }
  throw new BalanceProxyUnavailableError(
    `SuiForge BalanceProxy: upstream ${label} page has none of ` +
      `${keys.join('/')} (${JSON.stringify(res)?.slice(0, 200)}); ` +
      'refusing to treat it as empty.',
  );
}

/**
 * If an enumerated object declares an owner, it must be the queried
 * address. Counting a foreign/object/shared-owned coin toward this
 * address would inflate the balance. Ownerless entries (some client
 * shapes omit it) are left to the caller's client.
 */
function assertObjectOwner(inner: any, owner: string): void {
  const declared = inner?.owner;
  if (declared === undefined || declared === null) return;
  const addressOwner =
    typeof declared === 'string'
      ? declared
      : typeof declared?.AddressOwner === 'string'
        ? declared.AddressOwner
        : typeof declared?.address === 'string'
          ? declared.address
          : null;
  let matches = false;
  if (addressOwner !== null) {
    try {
      matches = normalizeAddress(addressOwner) === owner;
    } catch {
      matches = false;
    }
  }
  if (!matches) {
    throw new BalanceProxyUnavailableError(
      `SuiForge BalanceProxy: upstream enumeration for ${owner} returned ` +
        `an object owned by ${JSON.stringify(declared)}; refusing to ` +
        'count it toward this address.',
    );
  }
}

/**
 * Inner coin type of a Coin<T> object entry, normalized; null for a
 * well-formed non-coin type (or 'package'). A malformed type — above all
 * a malformed Coin<...> — throws: silently treating it as "not a coin"
 * would under-report the balance.
 */
function coinTypeOfObject(obj: any): string | null {
  const type = unwrapObject(obj)?.type ?? unwrapObject(obj)?.objectType;
  if (type === 'package') return null;
  if (typeof type !== 'string' || !type) {
    throw new BalanceProxyUnavailableError(
      'SuiForge BalanceProxy: upstream object has no type; refusing to ' +
        'assume it is not a coin and under-report.',
    );
  }
  let normalized: string;
  try {
    normalized = normalizeCoinType(type);
  } catch {
    throw new BalanceProxyUnavailableError(
      `SuiForge BalanceProxy: upstream object type ${JSON.stringify(type)} ` +
        'is malformed; refusing to skip it and under-report.',
    );
  }
  if (!normalized.startsWith(COIN_OBJECT_PREFIX) || !normalized.endsWith('>')) {
    return null;
  }
  return normalizeCoinType(normalized.slice(COIN_OBJECT_PREFIX.length, -1));
}

/**
 * Balance of a Coin<T> object: explicit `balance` field when the client
 * provides one (core CoinResponse), else JSON-RPC `content.fields.balance`,
 * else BCS content (Coin BCS = UID(32) || balance u64 LE, exactly 40
 * bytes — any other length is not a Coin and is refused, never decoded
 * from trailing bytes). Content may be bytes or a promise of bytes.
 */
async function coinObjectBalance(obj: any): Promise<bigint> {
  const inner = unwrapObject(obj);
  const label = String(inner?.type ?? 'coin object');
  if (inner?.balance !== undefined && inner?.balance !== null) {
    return parseBalance(inner.balance, label);
  }
  const fieldsBalance =
    inner?.content?.fields?.balance ?? inner?.fields?.balance;
  if (fieldsBalance !== undefined && fieldsBalance !== null) {
    return parseBalance(fieldsBalance, label);
  }
  const content = await inner?.content;
  const bytes: Uint8Array | null =
    content instanceof Uint8Array
      ? content
      : Array.isArray(content)
        ? Uint8Array.from(content)
        : content?.bcs instanceof Uint8Array
          ? content.bcs
          : null;
  if (!bytes || bytes.length !== 40) {
    throw new BalanceProxyUnavailableError(
      'SuiForge BalanceProxy: coin object has neither a balance field, ' +
        'fields.balance, nor exactly-40-byte BCS content to decode; ' +
        'refusing to report it as 0.',
    );
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  return view.getBigUint64(32, true);
}

/**
 * Validate caller-supplied metadata so getCoinInfo cannot pass through
 * invented precision: decimals, when present, must be a u8 integer (its
 * on-chain type); string fields must be strings; unknown keys are dropped
 * rather than forwarded as if they were chain data.
 */
function validateCoinMetadata(
  metadata: CoinMetadata,
  coinType: string,
): CoinMetadata {
  if (!metadata || typeof metadata !== 'object' || Array.isArray(metadata)) {
    throw new Error(
      `SuiForge BalanceProxy: coinMetadata[${JSON.stringify(coinType)}] ` +
        'must be a metadata object',
    );
  }
  const clean: CoinMetadata = {};
  if (metadata.decimals !== undefined) {
    if (
      !Number.isInteger(metadata.decimals) ||
      metadata.decimals < 0 ||
      metadata.decimals > 255
    ) {
      throw new Error(
        `SuiForge BalanceProxy: coinMetadata decimals for ${coinType} ` +
          `must be an integer 0-255 (u8 on chain), got ` +
          `${JSON.stringify(metadata.decimals)}; decimals are never ` +
          'fabricated or rounded here',
      );
    }
    clean.decimals = metadata.decimals;
  }
  for (const key of ['name', 'symbol', 'description', 'iconUrl'] as const) {
    const value = metadata[key];
    if (value !== undefined) {
      if (typeof value !== 'string') {
        throw new Error(
          `SuiForge BalanceProxy: coinMetadata ${key} for ${coinType} ` +
            `must be a string, got ${JSON.stringify(value)}`,
        );
      }
      clean[key] = value;
    }
  }
  if (metadata.id !== undefined) {
    clean.id = normalizeAddress(metadata.id);
  }
  return clean;
}
