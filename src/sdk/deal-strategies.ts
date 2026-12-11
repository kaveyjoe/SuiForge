/**
 * SuiForge deal strategies: the pure planning layer behind `fork.deal()`.
 *
 * Foundry's `vm.deal` conjures a balance. Sui has no equivalent cheatcode:
 * a fork executes real Move against real mainnet state, so funding an
 * address means either moving real coins that already exist on the fork or
 * minting new ones through a real `TreasuryCap<T>`. There is no third
 * option, and pretending otherwise would manufacture balances a report
 * cannot stand behind. This module makes that chain explicit and ordered:
 *
 *   1. `whale-transfer`    — impersonate a seeded whale and transfer real
 *                            `Coin<T>` objects. No supply change; the coins
 *                            existed at the pinned checkpoint.
 *   2. `treasurycap-mint`  — impersonate the owner of a seeded
 *                            `TreasuryCap<T>` and mint. Creates new supply,
 *                            so balances/supply diverge from mainnet; this
 *                            is setup taint and must never run in the
 *                            exploit phase. Impossible for SUI, which has
 *                            no TreasuryCap.
 *   3. `explicit-failure`  — terminal fallback. When neither strategy is
 *                            viable, `deal()` must throw a `DealError`
 *                            naming what to seed, never fake a balance.
 *
 * Everything here is pure: no client, no RPC, no I/O, no mutation of the
 * input. `planDeal` decides *what could work and why*; the SDK executor
 * (src/sdk/index.ts) walks the plan, attempts each available strategy
 * against the fork, and records the one that executed via
 * `recordStrategy`. Planning availability means "worth attempting first",
 * not "guaranteed": only the executor can see whether the whale actually
 * holds spendable coin objects (address-balance funds cannot be split or
 * transferred) or whether the TreasuryCap is seeded and owned as expected.
 * Each strategy's `requires` list names those executor-side checks.
 *
 * This module deliberately imports nothing — in particular not
 * `./index.js` — so the SDK can import it without a cycle. Taint entries
 * are typed structurally to stay assignable with the SDK's `TaintEntry[]`.
 */

/** Strategy kinds, in the exact order `planDeal` returns them. */
export type DealStrategyKind =
  | 'whale-transfer'
  | 'treasurycap-mint'
  | 'explicit-failure';

/** Canonical strategy order: real coins first, minting second, failure last. */
export const DEAL_STRATEGY_ORDER: readonly DealStrategyKind[] = [
  'whale-transfer',
  'treasurycap-mint',
  'explicit-failure',
];

/** Phase a recorded deal is tainted under (mirrors the SDK's `Phase`). */
export type DealPhase = 'setup' | 'exploit';

export type DealErrorCode =
  | 'invalid-coin-type'
  | 'invalid-amount'
  | 'invalid-address'
  | 'invalid-strategy'
  | 'invalid-taint'
  | 'no-viable-strategy'
  /** Strategies were viable but every execution attempt failed. */
  | 'execution-failed';

/**
 * Thrown for invalid deal inputs and, via `noViableStrategyError`, when the
 * plan reaches `explicit-failure`. Carries a machine-readable `code` and,
 * for `no-viable-strategy`, the full plan so callers can render every
 * strategy's reason instead of only the final message.
 */
export class DealError extends Error {
  readonly code: DealErrorCode;
  readonly strategies?: DealStrategy[];

  constructor(
    message: string,
    code: DealErrorCode = 'no-viable-strategy',
    strategies?: DealStrategy[],
  ) {
    super(message);
    this.name = 'DealError';
    this.code = code;
    if (strategies !== undefined) this.strategies = strategies;
  }
}

export interface DealPlanInput {
  /** Coin type to fund, e.g. `0x2::sui::SUI` or `0xabc…::usdc::USDC`. */
  coinType: string;
  /** Amount in the coin's smallest unit (MIST for SUI). Positive, ≤ u64 max. */
  amount: bigint | number;
  /** Seeded, funded address to transfer real coins from, if configured. */
  whale?: string | null;
  /** Seeded `TreasuryCap<coinType>` object id, if one is available. */
  treasuryCapId?: string | null;
  /** Recipient address, if known at plan time (enables self-deal checks). */
  recipient?: string | null;
  /**
   * Whale's spendable coin-object balance of `coinType`, if the caller has
   * already enumerated it. Lets the planner rule the whale out up front
   * instead of leaving the executor to discover the shortfall.
   */
  whaleBalance?: bigint | number | null;
  /**
   * Owner of the TreasuryCap, if known. Minting requires impersonating the
   * owner (owned-object input), so the executor needs this address.
   */
  treasuryCapOwner?: string | null;
}

export interface DealStrategy {
  kind: DealStrategyKind;
  /**
   * Whether the executor should attempt this strategy. For
   * `explicit-failure`, true exactly when no earlier strategy is viable —
   * i.e. the plan's outcome is to throw.
   */
  available: boolean;
  /** Human-readable why: why this strategy is viable, or what blocks it. */
  reason: string;
  /** Normalized coin type (package addresses zero-padded, lowercased). */
  coinType: string;
  /** Amount in the coin's smallest unit. */
  amount: bigint;
  recipient?: string;
  whale?: string;
  treasuryCapId?: string;
  treasuryCapOwner?: string;
  /** Executor-side preconditions planning cannot verify (seeded objects…). */
  requires: string[];
  /** `explicit-failure` only: code for the `DealError` the SDK should throw. */
  errorCode?: DealErrorCode;
  /** `explicit-failure` only: full failure message naming every blocker. */
  message?: string;
  /** `explicit-failure` only: what to seed/configure to make deal possible. */
  remediation?: string;
}

/** Structural taint entry; assignable into the SDK's `TaintEntry`. */
export interface DealTaintEntry {
  kind: 'deal';
  phase: DealPhase;
  detail: string;
  at: string;
  strategy: 'whale-transfer' | 'treasurycap-mint';
  seq?: number;
}

/**
 * Structural view of the SDK taint log. The element type is intentionally
 * wider than `DealTaintEntry` so a `TaintEntry[]` from src/sdk/index.ts is
 * directly assignable here without this module importing the SDK.
 */
export type DealTaintLog = {
  kind: string;
  phase: string;
  detail: string;
  at: string;
  strategy?: 'whale-transfer' | 'treasurycap-mint';
  seq?: number;
}[];

export interface RecordStrategyOptions {
  /** Phase to taint under. Default `'setup'` — dealing is privileged setup. */
  phase?: DealPhase;
  /** Recipient, if not already on the strategy. */
  recipient?: string;
  /** Executed transaction digest, appended to the taint detail. */
  digest?: string;
  /** ISO timestamp override (deterministic tests). Default: now. */
  at?: string;
  /** Shared journal/taint seq (SDK dealCoin passes its counter). */
  seq?: number;
}

/** Canonical padded SUI coin type (kept local; index.ts owns the export). */
const SUI_COIN_TYPE =
  '0x0000000000000000000000000000000000000000000000000000000000000002::sui::SUI';
const MAX_U64 = (1n << 64n) - 1n;
const ADDRESS_RE = /^0x[0-9a-fA-F]{1,64}$/;
const IDENT_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;

// ---------------------------------------------------------------------------
// Validation / normalization (local copies: no import from ./index.js)
// ---------------------------------------------------------------------------

const ZERO_ADDRESS = `0x${'0'.repeat(64)}`;

function normalizeAddress(
  address: string,
  label: string,
  opts: { allowZero?: boolean } = {},
): string {
  const a = typeof address === 'string' ? address.trim() : '';
  if (!ADDRESS_RE.test(a)) {
    throw new DealError(
      `SuiForge: invalid ${label} ${JSON.stringify(address)} ` +
        '(expected 0x-prefixed hex, <= 32 bytes)',
      'invalid-address',
    );
  }
  const normalized = `0x${a.slice(2).toLowerCase().padStart(64, '0')}`;
  if (opts.allowZero === false && normalized === ZERO_ADDRESS) {
    throw new DealError(
      `SuiForge: invalid ${label} ${JSON.stringify(address)} ` +
        '(the zero address is not a valid object id / package)',
      'invalid-address',
    );
  }
  return normalized;
}

function optionalAddress(
  address: string | null | undefined,
  label: string,
  opts: { allowZero?: boolean } = {},
): string | undefined {
  if (address === undefined || address === null) return undefined;
  return normalizeAddress(address, label, opts);
}

/**
 * Validate and normalize a coin type: every package address (including in
 * type arguments) is zero-padded and lowercased; module/type names keep
 * their case. Coin types must never be compared with raw `===` —
 * `0x2::sui::SUI` and the padded form are the same type.
 */
/** Move primitive types legal as generic type arguments (never `signer`). */
const PRIMITIVE_TYPE_ARGS = new Set([
  'u8', 'u16', 'u32', 'u64', 'u128', 'u256', 'bool', 'address',
]);

/**
 * Wrapper types that are NOT a coin type `T`: passing `Coin<USDC>` (or the
 * cap/balance/supply of it) where `USDC` belongs would plan a whale holding
 * `Coin<Coin<USDC>>` and a mint through `TreasuryCap<Coin<USDC>>` — both
 * nonexistent. Reject loudly with the unwrap instead of planning nonsense.
 */
const WRAPPER_TYPES = new Set([
  'coin::Coin',
  'coin::TreasuryCap',
  'balance::Balance',
  'balance::Supply',
]);
const FRAMEWORK_PACKAGE =
  '0x0000000000000000000000000000000000000000000000000000000000000002';

function splitTopLevelArgs(inner: string, invalid: () => DealError): string[] {
  const args: string[] = [];
  let depth = 0;
  let start = 0;
  for (let i = 0; i < inner.length; i += 1) {
    const ch = inner[i];
    if (ch === '<') depth += 1;
    else if (ch === '>') depth -= 1;
    else if (ch === ',' && depth === 0) {
      args.push(inner.slice(start, i));
      start = i + 1;
    }
    if (depth < 0) throw invalid();
  }
  if (depth !== 0) throw invalid();
  args.push(inner.slice(start));
  // Empty list, leading/trailing/doubled commas: all malformed.
  if (args.some((a) => a === '')) throw invalid();
  return args;
}

function normalizeTypeArg(arg: string, invalid: () => DealError): string {
  if (PRIMITIVE_TYPE_ARGS.has(arg)) return arg;
  if (arg.startsWith('vector<') && arg.endsWith('>')) {
    const inner = arg.slice('vector<'.length, -1);
    const parts = splitTopLevelArgs(inner, invalid);
    if (parts.length !== 1) throw invalid();
    return `vector<${normalizeTypeArg(parts[0] as string, invalid)}>`;
  }
  return normalizeStructTag(arg, invalid);
}

/** Normalize one struct tag, recursively validating every type argument. */
function normalizeStructTag(raw: string, invalid: () => DealError): string {
  const lt = raw.indexOf('<');
  const base = lt === -1 ? raw : raw.slice(0, lt);
  const args = lt === -1 ? '' : raw.slice(lt);
  let normalizedArgs = '';
  if (args !== '') {
    if (!args.endsWith('>')) throw invalid();
    const inner = args.slice(1, -1);
    normalizedArgs = `<${splitTopLevelArgs(inner, invalid)
      .map((a) => normalizeTypeArg(a, invalid))
      .join(',')}>`;
  }
  const parts = base.split('::');
  if (parts.length !== 3) throw invalid();
  const [pkg, moduleName, typeName] = parts as [string, string, string];
  if (!ADDRESS_RE.test(pkg) || !IDENT_RE.test(moduleName) || !IDENT_RE.test(typeName)) {
    throw invalid();
  }
  let normalizedPkg: string;
  try {
    normalizedPkg = normalizeAddress(pkg, 'coin type package', { allowZero: false });
  } catch {
    throw invalid();
  }
  return `${normalizedPkg}::${moduleName}::${typeName}${normalizedArgs}`;
}

function normalizeCoinType(coinType: string): string {
  const raw = typeof coinType === 'string' ? coinType.trim() : '';
  const invalid = (): DealError =>
    new DealError(
      `SuiForge: invalid coin type ${JSON.stringify(coinType)} ` +
        '(expected 0x<package>::<module>::<Type>, optionally with <…> type arguments)',
      'invalid-coin-type',
    );
  if (raw === '' || /\s/.test(raw)) throw invalid();

  const normalized = normalizeStructTag(raw, invalid);
  const lt = normalized.indexOf('<');
  const base = lt === -1 ? normalized : normalized.slice(0, lt);
  const [pkg, moduleName, typeName] = base.split('::') as [string, string, string];

  if (pkg === FRAMEWORK_PACKAGE && WRAPPER_TYPES.has(`${moduleName}::${typeName}`)) {
    const inner = lt === -1 ? '' : normalized.slice(lt + 1, -1);
    throw new DealError(
      `SuiForge: invalid coin type ${JSON.stringify(coinType)}: ` +
        `${moduleName}::${typeName}<…> is a wrapper, not a coin type` +
        (inner !== '' && !inner.includes(',')
          ? ` — pass the inner type instead: ${inner}`
          : ' — pass the inner coin type T instead'),
      'invalid-coin-type',
    );
  }
  // `SUI<…>` is not SUI (which takes no type arguments) and does not exist;
  // planning it as a mintable arbitrary coin would be a manufactured type.
  if (lt !== -1 && base.toLowerCase() === SUI_COIN_TYPE.toLowerCase()) {
    throw invalid();
  }
  return normalized;
}

/**
 * SUI detection is case-insensitive on the whole tag: a variant spelling of
 * SUI must never be planned as mintable, since SUI has no TreasuryCap.
 */
function isSuiCoinType(normalizedCoinType: string): boolean {
  return normalizedCoinType.toLowerCase() === SUI_COIN_TYPE.toLowerCase();
}

export function isSuiDealCoinType(coinType: string): boolean {
  return isSuiCoinType(normalizeCoinType(coinType));
}

function toAmount(amount: bigint | number, label: string): bigint {
  let value: bigint;
  if (typeof amount === 'bigint') {
    value = amount;
  } else if (typeof amount === 'number' && Number.isSafeInteger(amount)) {
    value = BigInt(amount);
  } else {
    throw new DealError(
      `SuiForge: ${label} must be a bigint or safe-integer number ` +
        `(smallest unit), got ${String(amount)}`,
      'invalid-amount',
    );
  }
  if (value <= 0n) {
    throw new DealError(
      `SuiForge: ${label} must be positive, got ${value}`,
      'invalid-amount',
    );
  }
  if (value > MAX_U64) {
    throw new DealError(
      `SuiForge: ${label} ${value} exceeds the u64 coin-balance maximum ${MAX_U64}`,
      'invalid-amount',
    );
  }
  return value;
}

function toBalance(balance: bigint | number): bigint {
  let value: bigint;
  if (typeof balance === 'bigint') {
    value = balance;
  } else if (typeof balance === 'number' && Number.isSafeInteger(balance)) {
    value = BigInt(balance);
  } else {
    throw new DealError(
      'SuiForge: whaleBalance must be a bigint or safe-integer number ' +
        `(smallest unit), got ${String(balance)}`,
      'invalid-amount',
    );
  }
  if (value < 0n) {
    throw new DealError(
      `SuiForge: whaleBalance must not be negative, got ${value}`,
      'invalid-amount',
    );
  }
  // Total supply of any coin is u64-bounded, so a larger "balance" is a
  // unit/decimal error in the caller, not a rich whale.
  if (value > MAX_U64) {
    throw new DealError(
      `SuiForge: whaleBalance ${value} exceeds the u64 coin-supply maximum ${MAX_U64}`,
      'invalid-amount',
    );
  }
  return value;
}

// ---------------------------------------------------------------------------
// Planning
// ---------------------------------------------------------------------------

/**
 * Plan how to fund `amount` of `coinType`, as an ordered strategy chain:
 * `[whale-transfer, treasurycap-mint, explicit-failure]`, always all three,
 * each with `available` and a `reason`. The executor attempts available
 * strategies in order and, if none is available (or every attempt fails),
 * throws `noViableStrategyError(plan)` — an explicit failure, never a
 * silently faked balance.
 *
 * Throws `DealError` on malformed input (coin type, amount, addresses).
 * Pure: the input object is not mutated and each call returns fresh objects.
 */
export function planDeal(input: DealPlanInput): DealStrategy[] {
  if (input === null || typeof input !== 'object') {
    throw new DealError(
      `SuiForge: planDeal input must be an object, got ${JSON.stringify(input)}`,
      'invalid-coin-type',
    );
  }
  const coinType = normalizeCoinType(input.coinType);
  const amount = toAmount(input.amount, 'deal amount');
  const whale = optionalAddress(input.whale, 'whale address');
  const treasuryCapId = optionalAddress(input.treasuryCapId, 'treasuryCapId', {
    allowZero: false,
  });
  const treasuryCapOwner = optionalAddress(
    input.treasuryCapOwner,
    'treasuryCapOwner address',
  );
  const recipient = optionalAddress(input.recipient, 'recipient address');
  const whaleBalance =
    input.whaleBalance === undefined || input.whaleBalance === null
      ? undefined
      : toBalance(input.whaleBalance);
  const isSui = isSuiCoinType(coinType);

  const shared: Pick<DealStrategy, 'coinType' | 'amount'> & {
    recipient?: string;
  } = { coinType, amount };
  if (recipient !== undefined) shared.recipient = recipient;

  // --- 1. whale-transfer: real coins, no supply change -------------------
  let whaleStrategy: DealStrategy;
  if (whale === undefined) {
    whaleStrategy = {
      ...shared,
      kind: 'whale-transfer',
      available: false,
      reason:
        'no whale configured: pass { whale } (a seeded, funded address) ' +
        'so real coins can be transferred' +
        (whaleBalance !== undefined
          ? ` (whaleBalance ${whaleBalance} was given but names no whale; ignored)`
          : ''),
      requires: ['seeded whale address holding spendable coin objects'],
    };
  } else if (recipient !== undefined && recipient === whale) {
    whaleStrategy = {
      ...shared,
      kind: 'whale-transfer',
      available: false,
      whale,
      reason: `recipient and whale are both ${whale}: a self-transfer funds nothing`,
      requires: ['recipient different from the whale'],
    };
  } else if (whaleBalance !== undefined && whaleBalance < amount) {
    whaleStrategy = {
      ...shared,
      kind: 'whale-transfer',
      available: false,
      whale,
      reason:
        `whale ${whale} holds ${whaleBalance} of ${coinType} in spendable ` +
        `coin objects, less than the ${amount} requested`,
      requires: [`whale coin-object balance >= ${amount}`],
    };
  } else if (isSui && whaleBalance !== undefined && whaleBalance === amount) {
    // SUI deals split from the whale's gas coin: dealing the entire balance
    // leaves nothing for gas, so the executor pre-check would reject it.
    whaleStrategy = {
      ...shared,
      kind: 'whale-transfer',
      available: false,
      whale,
      reason:
        `whale ${whale} holds exactly ${amount} MIST in SUI coin objects; ` +
        'a SUI deal splits from the gas coin and must leave MIST for gas',
      requires: [`whale SUI coin-object balance > ${amount} (amount plus gas)`],
    };
  } else {
    whaleStrategy = {
      ...shared,
      kind: 'whale-transfer',
      available: true,
      whale,
      reason:
        `whale ${whale} configured: impersonate it and transfer ${amount} ` +
        `of ${coinType} from its real coin objects (no supply change)`,
      requires: [
        'whale seeded at fork start',
        `whale holds spendable Coin<${coinType}> objects totalling >= ${amount}` +
          (isSui ? ' plus gas (address-balance SUI cannot be split)' : ''),
        // Wrong-type guard: a same-symbol coin from another package, or a
        // lookalike module/type spelling, must never satisfy the deal.
        `executor verifies every spent coin object's type is exactly ` +
          `Coin<${coinType}> by normalized comparison (never raw ===, ` +
          'never symbol-only)',
        ...(isSui ? [] : ['whale holds SUI coin objects for gas']),
      ],
    };
  }

  // --- 2. treasurycap-mint: new supply, setup taint only -----------------
  let mintStrategy: DealStrategy;
  if (isSui) {
    mintStrategy = {
      ...shared,
      kind: 'treasurycap-mint',
      available: false,
      ...(treasuryCapId !== undefined ? { treasuryCapId } : {}),
      reason:
        'SUI has no TreasuryCap: SUI cannot be minted, only transferred ' +
        'from an address that already holds it',
      requires: ['a coin type with a TreasuryCap (never SUI)'],
    };
  } else if (treasuryCapId === undefined) {
    mintStrategy = {
      ...shared,
      kind: 'treasurycap-mint',
      available: false,
      reason:
        `no treasuryCapId configured: pass the seeded TreasuryCap<${coinType}> ` +
        'object id to mint new supply' +
        (treasuryCapOwner !== undefined
          ? ` (treasuryCapOwner ${treasuryCapOwner} was given but names no cap; ignored)`
          : ''),
      requires: [`seeded TreasuryCap<${coinType}> object`],
    };
  } else {
    mintStrategy = {
      ...shared,
      kind: 'treasurycap-mint',
      available: true,
      treasuryCapId,
      ...(treasuryCapOwner !== undefined ? { treasuryCapOwner } : {}),
      reason:
        `TreasuryCap ${treasuryCapId} configured: impersonate its owner and ` +
        `mint ${amount} of ${coinType}. This creates new supply, so balances ` +
        'and total supply diverge from mainnet — setup taint only, never ' +
        'in the exploit phase',
      requires: [
        `TreasuryCap<${coinType}> object seeded at fork start`,
        // Wrong-type guard: a cap for a same-symbol coin from another
        // package mints the wrong asset; the id alone proves nothing.
        `executor verifies the seeded object's type is exactly ` +
          `TreasuryCap<${coinType}> by normalized comparison (never raw ===) ` +
          'and that it is address-owned, not shared/frozen',
        treasuryCapOwner !== undefined
          ? `impersonate TreasuryCap owner ${treasuryCapOwner}`
          : 'resolve and impersonate the TreasuryCap owner (owned-object input)',
        `existing total supply + ${amount} does not overflow u64 ` +
          '(mint aborts on supply overflow)',
        'owner holds SUI coin objects for gas',
      ],
    };
  }

  // --- 3. explicit-failure: throw, never fake ----------------------------
  const viable = [whaleStrategy, mintStrategy].filter((s) => s.available);
  const blockers = [whaleStrategy, mintStrategy]
    .filter((s) => !s.available)
    .map((s) => `${s.kind}: ${s.reason}`);
  const remediation = isSui
    ? 'Seed a whale holding SUI coin objects and pass { whale } to ' +
      'createFork (or { from } to deal); SUI cannot be minted.'
    : `Seed a whale holding Coin<${coinType}> objects and pass { whale }, ` +
      `or seed the TreasuryCap<${coinType}> and pass { treasuryCapId }.`;
  const failureMessage =
    `SuiForge: cannot deal ${amount} of ${coinType}: no viable strategy. ` +
    `${blockers.join('; ')}. ${remediation} ` +
    'SuiForge never fakes a balance.';
  const failureStrategy: DealStrategy = {
    ...shared,
    kind: 'explicit-failure',
    available: viable.length === 0,
    reason:
      viable.length === 0
        ? 'no earlier strategy is viable: deal() must throw DealError ' +
          'naming what to seed, rather than manufacture a balance'
        : `terminal fallback only: ${viable.map((s) => s.kind).join(', ')} ` +
          'is viable, so this is reached only if every attempt fails',
    requires: [],
    errorCode: 'no-viable-strategy',
    message: failureMessage,
    remediation,
  };

  return [whaleStrategy, mintStrategy, failureStrategy];
}

function assertStrategyArray(
  strategies: DealStrategy[],
  fn: string,
): DealStrategy[] {
  if (!Array.isArray(strategies)) {
    throw new DealError(
      `SuiForge: ${fn} strategies must be the array returned by planDeal, ` +
        `got ${JSON.stringify(strategies)}`,
      'invalid-strategy',
    );
  }
  return strategies;
}

/**
 * First strategy the executor should attempt, or null if the plan fails.
 * Selection follows DEAL_STRATEGY_ORDER, not array position, so a shuffled
 * or filtered plan can never promote minting ahead of a real-coin transfer.
 */
export function firstViableStrategy(
  strategies: DealStrategy[],
): DealStrategy | null {
  assertStrategyArray(strategies, 'firstViableStrategy');
  for (const kind of DEAL_STRATEGY_ORDER) {
    if (kind === 'explicit-failure') continue;
    const found = strategies.find(
      (s) => s !== null && typeof s === 'object' && s.kind === kind && s.available === true,
    );
    if (found !== undefined) return found;
  }
  return null;
}

/**
 * Build the `DealError` for a plan with no viable strategy, carrying the
 * full plan on `error.strategies`. Throws `DealError` itself if called on a
 * plan that does have a viable strategy — that is an executor bug, and
 * masking it as a funding failure would misreport the run.
 */
export function noViableStrategyError(strategies: DealStrategy[]): DealError {
  assertStrategyArray(strategies, 'noViableStrategyError');
  const viable = firstViableStrategy(strategies);
  if (viable !== null) {
    throw new DealError(
      `SuiForge: noViableStrategyError called but ${viable.kind} is viable`,
      'invalid-strategy',
      strategies,
    );
  }
  const failure = strategies.find(
    (s) => s !== null && typeof s === 'object' && s.kind === 'explicit-failure',
  );
  return new DealError(
    failure?.message ??
      'SuiForge: cannot deal: no viable strategy and no explicit-failure ' +
        'strategy in the plan. SuiForge never fakes a balance.',
    'no-viable-strategy',
    strategies,
  );
}

// ---------------------------------------------------------------------------
// Taint recording
// ---------------------------------------------------------------------------

/**
 * Record an executed deal strategy in the taint log and return the entry.
 * Call this only after the strategy actually executed on the fork: taint is
 * the record a report's stamp is computed from, so recording a strategy
 * that did not run (unavailable, or the explicit-failure terminal) would
 * falsely mark the run as manufactured. Those cases throw `DealError`.
 */
export function recordStrategy(
  taint: DealTaintLog,
  strategy: DealStrategy,
  opts: RecordStrategyOptions = {},
): DealTaintEntry {
  if (!Array.isArray(taint) || Object.isFrozen(taint)) {
    throw new DealError(
      'SuiForge: recordStrategy taint must be a mutable array ' +
        '(fork.taint is a frozen snapshot — record via fork.logTaint)',
      'invalid-taint',
    );
  }
  if (opts === null || typeof opts !== 'object' || Array.isArray(opts)) {
    throw new DealError(
      `SuiForge: recordStrategy opts must be an object, got ${JSON.stringify(opts)}`,
      'invalid-strategy',
    );
  }
  if (
    strategy === null ||
    typeof strategy !== 'object' ||
    !DEAL_STRATEGY_ORDER.includes(strategy.kind)
  ) {
    throw new DealError(
      `SuiForge: recordStrategy strategy kind must be one of ` +
        `${DEAL_STRATEGY_ORDER.join(', ')}, got ${JSON.stringify(strategy?.kind)}`,
      'invalid-strategy',
    );
  }
  if (strategy.kind === 'explicit-failure') {
    throw new DealError(
      'SuiForge: explicit-failure executed nothing and must not be ' +
        'recorded as deal taint',
      'invalid-strategy',
    );
  }
  if (strategy.available !== true) {
    throw new DealError(
      `SuiForge: ${strategy.kind} was not available (${String(strategy.reason)}) ` +
        'and must not be recorded as executed deal taint',
      'invalid-strategy',
    );
  }
  const phaseOpt = opts.phase;
  const recipientOpt = opts.recipient;
  const atOpt = opts.at;
  const digestOpt = opts.digest;
  const seqOpt = opts.seq;
  const phase = phaseOpt ?? 'setup';
  if (phase !== 'setup' && phase !== 'exploit') {
    throw new DealError(
      `SuiForge: recordStrategy phase must be 'setup' or 'exploit', ` +
        `got ${JSON.stringify(phaseOpt)}`,
      'invalid-strategy',
    );
  }
  // A hand-built/forged strategy must not write corrupt taint
  // ("deal undefined undefined via …"): re-validate every field the
  // detail line is built from, and canonicalize before recording.
  const coinType = normalizeCoinType(strategy.coinType);
  const amount = toAmount(strategy.amount, 'recorded deal amount');
  let whale: string | undefined;
  let treasuryCapId: string | undefined;
  if (strategy.kind === 'whale-transfer') {
    if (strategy.whale === undefined || strategy.whale === null) {
      throw new DealError(
        'SuiForge: whale-transfer strategy carries no whale address; ' +
          'refusing to record unattributed deal taint',
        'invalid-strategy',
      );
    }
    whale = normalizeAddress(strategy.whale, 'whale address');
  } else {
    if (isSuiCoinType(coinType)) {
      throw new DealError(
        'SuiForge: SUI has no TreasuryCap; a treasurycap-mint of SUI ' +
          'cannot have executed and must not be recorded',
        'invalid-strategy',
      );
    }
    if (strategy.treasuryCapId === undefined || strategy.treasuryCapId === null) {
      throw new DealError(
        'SuiForge: treasurycap-mint strategy carries no treasuryCapId; ' +
          'refusing to record unattributed mint taint',
        'invalid-strategy',
      );
    }
    treasuryCapId = normalizeAddress(strategy.treasuryCapId, 'treasuryCapId', {
      allowZero: false,
    });
  }
  const plannedRecipient =
    strategy.recipient === undefined || strategy.recipient === null
      ? undefined
      : normalizeAddress(strategy.recipient, 'recipient address');
  const recipient =
    recipientOpt !== undefined
      ? normalizeAddress(recipientOpt, 'recipient address')
      : plannedRecipient;
  if (
    plannedRecipient !== undefined &&
    recipient !== undefined &&
    plannedRecipient !== recipient
  ) {
    throw new DealError(
      `SuiForge: recordStrategy recipient ${recipient} does not match the ` +
        `planned recipient ${plannedRecipient}; refusing to misattribute deal taint`,
      'invalid-strategy',
    );
  }
  if (whale !== undefined && recipient !== undefined && whale === recipient) {
    throw new DealError(
      `SuiForge: whale and recipient are both ${whale}: a self-transfer ` +
        'funds nothing and must not be recorded as a deal',
      'invalid-strategy',
    );
  }
  const at = atOpt ?? new Date().toISOString();
  if (typeof at !== 'string' || Number.isNaN(Date.parse(at))) {
    throw new DealError(
      `SuiForge: recordStrategy at must be an ISO-8601 timestamp, got ${JSON.stringify(atOpt)}`,
      'invalid-strategy',
    );
  }
  // Digest goes into the taint detail the stamp/report renders: base58
  // only, so whitespace/newlines/markers cannot be smuggled into the log.
  if (
    digestOpt !== undefined &&
    (typeof digestOpt !== 'string' ||
      !/^[1-9A-HJ-NP-Za-km-z]{1,64}$/.test(digestOpt))
  ) {
    throw new DealError(
      `SuiForge: recordStrategy digest must be a base58 transaction digest, ` +
        `got ${JSON.stringify(digestOpt)}`,
      'invalid-strategy',
    );
  }

  let detail = `deal ${amount} ${coinType} via ${strategy.kind}`;
  if (whale !== undefined) detail += ` from ${whale}`;
  if (treasuryCapId !== undefined) {
    detail += ` cap=${treasuryCapId} (new supply minted)`;
  }
  if (recipient !== undefined) detail += ` -> ${recipient}`;
  if (digestOpt !== undefined) detail += ` digest=${digestOpt}`;

  if (
    seqOpt !== undefined &&
    (typeof seqOpt !== 'number' || !Number.isInteger(seqOpt) || seqOpt < 0)
  ) {
    throw new DealError(
      `SuiForge: recordStrategy seq must be a non-negative integer, got ${JSON.stringify(seqOpt)}`,
      'invalid-strategy',
    );
  }
  const entry: DealTaintEntry = { kind: 'deal', phase, detail, at, strategy: strategy.kind };
  if (seqOpt !== undefined) entry.seq = seqOpt;
  Object.freeze(entry);
  try {
    taint.push(entry);
  } catch {
    throw new DealError(
      'SuiForge: recordStrategy taint log rejected the entry (frozen/sealed?)',
      'invalid-taint',
    );
  }
  return entry;
}
