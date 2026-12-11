/**
 * SuiForge seed guardrails: pure, offline checks that run before the engine
 * is spawned with `--address` / `--object` seed arguments.
 *
 * Why this exists (Gate0 evidence): seeding is the fork's scope boundary.
 * Enumeration and balances are seed-bounded — an unseeded address reads
 * silently empty, not zero — and every seed costs startup work: a seeded
 * object is fetched once, a seeded address expands to everything it owns.
 * Seeds also ride on the engine's command line (~76 bytes of argv each),
 * so an unbounded manifest eventually fails at spawn time with an opaque
 * OS error instead of a config error. These helpers turn all of that into
 * explicit warnings/errors up front.
 *
 * This module is deliberately dependency-free and side-effect-free: it
 * never spawns the engine, never touches the network, and never throws on
 * bad *user* input (`validateSeedManifest` reports it). Programmer errors
 * in the numeric helpers (`pickWhaleCoin`, `estimateSeedCost`) do throw,
 * because silently guessing with money or counts is worse than failing.
 */

/** Total seeds (addresses + objects) above which seeding gets slow. */
export const SEED_WARN_THRESHOLD = 1_000;
/** Total seeds above which the manifest is refused outright. */
export const SEED_ERROR_THRESHOLD = 10_000;

/**
 * Heuristic seed-cost model. These are order-of-magnitude planning
 * numbers, NOT measurements: real cost depends on how many objects each
 * seeded address owns (a whale/exchange address can own thousands) and on
 * upstream fetch latency. Exported so callers/tests can see the model
 * instead of treating the estimate as a promise.
 */
export const SEED_COST_MODEL = {
  /** Fixed engine start + checkpoint pin cost, seconds. */
  baseSeconds: 2,
  /** Per seeded address: expand + fetch its owned objects. */
  secondsPerAddress: 0.25,
  /** Per seeded object: one fetch. */
  secondsPerObject: 0.02,
  /** Rough local state per seeded address (its owned-object set). */
  bytesPerAddress: 64 * 1024,
  /** Rough local state per seeded object. */
  bytesPerObject: 2 * 1024,
} as const;

/** Same acceptance as the engine's seed validation: 0x + 1..64 hex. */
const SEED_ID_RE = /^0x[0-9a-fA-F]{1,64}$/;

/** Cap per-category examples in messages; the rest become "and N more". */
const MAX_EXAMPLES = 10;

/**
 * Canonical form of a seed id: `0x` + 64 lowercase hex chars, left-padded.
 * Short forms are real Sui ids (`0x2` framework, `0x6` Clock), so
 * `0x2`, `0x02` and the fully padded form are the *same* seed — duplicate
 * detection must compare canonical forms, not raw strings.
 * Returns null for anything that is not a valid seed id.
 */
export function normalizeSeedId(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const v = value.trim();
  if (!SEED_ID_RE.test(v)) return null;
  return '0x' + v.slice(2).toLowerCase().padStart(64, '0');
}

export interface SeedManifestInput {
  addresses?: readonly unknown[] | null;
  objects?: readonly unknown[] | null;
  /** Aliases matching ForkConfig / suiforge.toml naming. */
  seedAddresses?: readonly unknown[] | null;
  seedObjects?: readonly unknown[] | null;
}

export interface SeedManifestResult {
  /** True when there are no errors. Warnings do not block startup. */
  ok: boolean;
  warnings: string[];
  errors: string[];
  counts: { addresses: number; objects: number; total: number };
}

export interface SeedGuardOptions {
  /** Total-seed warning threshold. Default SEED_WARN_THRESHOLD. */
  warnThreshold?: number;
  /** Total-seed error threshold. Default SEED_ERROR_THRESHOLD. */
  errorThreshold?: number;
  /**
   * Hard cap on seeded addresses (each expands to all owned objects, so
   * address count is the real boot-cost driver). Exceeding it is an
   * error. Unset = no per-kind cap beyond the total thresholds.
   */
  maxAddresses?: number;
  /** Hard cap on seeded objects. Exceeding it is an error. */
  maxObjects?: number;
  /** Suppress the empty-manifest warning (seedless fork on purpose). */
  allowEmpty?: boolean;
}

/** Thrown by the assert* guardrails; carries the structured verdict. */
export class SeedGuardError extends Error {
  readonly code = 'SEED_GUARD';
  readonly errors: string[];
  readonly warnings: string[];
  readonly counts: { addresses: number; objects: number; total: number };

  constructor(
    message: string,
    details: {
      errors?: string[];
      warnings?: string[];
      counts?: { addresses: number; objects: number; total: number };
    } = {},
  ) {
    super(message);
    this.name = 'SeedGuardError';
    this.errors = details.errors ?? [];
    this.warnings = details.warnings ?? [];
    this.counts = details.counts ?? { addresses: 0, objects: 0, total: 0 };
  }
}

function resolveThresholds(opts?: SeedGuardOptions): {
  warn: number;
  error: number;
} {
  const warn = opts?.warnThreshold ?? SEED_WARN_THRESHOLD;
  const error = opts?.errorThreshold ?? SEED_ERROR_THRESHOLD;
  for (const [label, value] of [
    ['warnThreshold', warn],
    ['errorThreshold', error],
    ['maxAddresses', opts?.maxAddresses],
    ['maxObjects', opts?.maxObjects],
  ] as const) {
    if (
      value !== undefined &&
      (!Number.isSafeInteger(value) || value < 0)
    ) {
      throw new TypeError(
        `seed guard: ${label} must be a non-negative integer, got ${show(value)}`,
      );
    }
  }
  if (warn >= error) {
    throw new TypeError(
      `seed guard: warnThreshold (${warn}) must be below errorThreshold (${error})`,
    );
  }
  return { warn, error };
}

/** JSON.stringify that cannot throw on BigInt/circular malformed input. */
function show(value: unknown): string {
  try {
    return JSON.stringify(value) ?? String(value);
  } catch {
    return typeof value;
  }
}

function examples(items: string[]): string {
  const shown = items.slice(0, MAX_EXAMPLES).join(', ');
  const extra = items.length - MAX_EXAMPLES;
  return extra > 0 ? `${shown}, and ${extra} more` : shown;
}

/**
 * Validate one seed list in place, appending to warnings/errors.
 * Returns the raw entry count (invalid entries still count toward the
 * size thresholds: they were going to cost argv/startup all the same).
 */
function checkList(
  values: readonly unknown[] | null | undefined,
  label: 'address' | 'object',
  warnings: string[],
  errors: string[],
): number {
  if (values === undefined || values === null) return 0;
  if (!Array.isArray(values)) {
    errors.push(
      `seed ${label}s must be an array of 0x-prefixed hex strings, got ${typeof values}`,
    );
    return 0;
  }
  const invalid: string[] = [];
  const duplicates: string[] = [];
  const duplicateSeen = new Set<string>();
  const seen = new Set<string>();
  let zeroCount = 0;
  for (const value of values) {
    const canonical = normalizeSeedId(value);
    if (canonical === null) {
      invalid.push(show(value));
      continue;
    }
    if (seen.has(canonical)) {
      // Report each duplicated id once, however many times it repeats.
      if (!duplicateSeen.has(canonical)) {
        duplicateSeen.add(canonical);
        duplicates.push(canonical);
      }
    } else {
      seen.add(canonical);
    }
    if (/^0x0+$/.test(canonical)) zeroCount += 1;
  }
  if (invalid.length > 0) {
    errors.push(
      `invalid seed ${label} id${invalid.length === 1 ? '' : 's'} ` +
        `(expected 0x-prefixed hex, <= 32 bytes): ${examples(invalid)}`,
    );
  }
  if (duplicates.length > 0) {
    // Warning, not error: the engine dedupes, so this cannot break a
    // fork — but it almost always means a config copy/paste mistake,
    // and the seed the user *meant* to add is missing.
    warnings.push(
      `duplicate seed ${label} id${duplicates.length === 1 ? '' : 's'} ` +
        `(compared canonically, so 0x2 == 0x000...002; engine dedupes, ` +
        `check for a missing seed): ${examples(duplicates)}`,
    );
  }
  if (zeroCount > 0) {
    warnings.push(
      `seed ${label} list contains the zero ${label === 'address' ? 'address' : 'object id'} ` +
        `(0x000...000), which owns nothing and seeds nothing`,
    );
  }
  return values.length;
}

/**
 * Validate a seed manifest before engine start.
 *
 * Rules:
 * - every entry must be `0x` + 1..64 hex chars (short forms like `0x6`
 *   are valid); anything else is an error;
 * - duplicates within one list (canonical comparison) are a warning —
 *   the engine dedupes them. The same id in *both* lists is not flagged:
 *   seeding an address plus one of its objects explicitly is legitimate;
 * - total seeds > {@link SEED_WARN_THRESHOLD} warns (slow start);
 * - total seeds > {@link SEED_ERROR_THRESHOLD} is an error (startup cost
 *   plus argv size; split the hunt or seed narrower);
 * - an empty manifest warns: enumeration/balances are seed-bounded, so
 *   unseeded reads come back silently empty.
 *
 * Never throws on bad input — malformed manifests come back as errors.
 */
export function validateSeedManifest(
  input: SeedManifestInput | null | undefined,
  opts: SeedGuardOptions = {},
): SeedManifestResult {
  const { warn: warnThreshold, error: errorThreshold } =
    resolveThresholds(opts);
  const warnings: string[] = [];
  const errors: string[] = [];
  const manifest: SeedManifestInput =
    input && typeof input === 'object' ? input : {};
  if (input !== undefined && input !== null && typeof input !== 'object') {
    errors.push(
      `seed manifest must be an object {addresses, objects}, got ${typeof input}`,
    );
  }

  // Both spellings present: merge, never silently drop one list (a
  // dropped alias list is a seed the user believes is seeded).
  const mergeLists = (
    a: readonly unknown[] | null | undefined,
    b: readonly unknown[] | null | undefined,
  ): readonly unknown[] | null | undefined => {
    if (a === undefined || a === null) return b;
    if (b === undefined || b === null) return a;
    if (Array.isArray(a) && Array.isArray(b)) return [...a, ...b];
    return Array.isArray(a) ? b : a; // surface the malformed list as error
  };
  const addresses = checkList(
    mergeLists(manifest.addresses, manifest.seedAddresses),
    'address',
    warnings,
    errors,
  );
  const objects = checkList(
    mergeLists(manifest.objects, manifest.seedObjects),
    'object',
    warnings,
    errors,
  );
  const total = addresses + objects;

  if (opts.maxAddresses !== undefined && addresses > opts.maxAddresses) {
    errors.push(
      `too many seed addresses: ${addresses} exceeds the ${opts.maxAddresses} cap. ` +
        'Each seeded address expands to every object it owns at boot; ' +
        'seed specific object IDs instead of addresses where possible.',
    );
  }
  if (opts.maxObjects !== undefined && objects > opts.maxObjects) {
    errors.push(
      `too many seed objects: ${objects} exceeds the ${opts.maxObjects} cap. ` +
        'Seed narrower — the specific objects under test — or split the run.',
    );
  }

  if (total > errorThreshold) {
    const cost = estimateSeedCost({ addresses, objects }, opts);
    errors.push(
      `too many seeds: ${total} total (${addresses} addresses + ${objects} objects) ` +
        `exceeds the ${errorThreshold} limit (${cost.summary}; ` +
        `~${estimateSeedArgvBytes({ addresses, objects })} bytes of engine argv). ` +
        `Seed narrower — the specific addresses/objects under test — ` +
        `or split the run.`,
    );
  } else if (total > warnThreshold) {
    const cost = estimateSeedCost({ addresses, objects }, opts);
    warnings.push(
      `large seed manifest: ${total} total (${addresses} addresses + ${objects} objects) ` +
        `exceeds ${warnThreshold}; expect a slow fork start (${cost.summary})`,
    );
  } else if (total === 0 && errors.length === 0 && !opts.allowEmpty) {
    warnings.push(
      'no seeds: enumeration and balances on the fork are seed-bounded, ' +
        'so unseeded addresses/objects read silently empty (not zero). ' +
        'Seed every address/object the test reads.',
    );
  }

  return {
    ok: errors.length === 0,
    warnings,
    errors,
    counts: { addresses, objects, total },
  };
}

// ---------------------------------------------------------------------------
// Whale coin selection
// ---------------------------------------------------------------------------

/**
 * Anything coin-shaped. `balance` is the SDK GasCoin shape (bigint);
 * `amount` and string/number balances cover raw RPC shapes. Identity
 * fields are only used for deterministic tie-breaking.
 */
export interface WhaleCoinLike {
  objectId?: string;
  coinObjectId?: string;
  id?: string;
  balance?: bigint | number | string;
  amount?: bigint | number | string;
  [key: string]: unknown;
}

function coinBalance(coin: WhaleCoinLike, index: number): bigint {
  const raw = coin?.balance ?? coin?.amount;
  if (typeof raw === 'bigint') {
    if (raw < 0n) {
      throw new TypeError(`pickWhaleCoin: coin[${index}] balance is negative (${raw})`);
    }
    return raw;
  }
  if (typeof raw === 'number') {
    if (!Number.isSafeInteger(raw) || raw < 0) {
      throw new TypeError(
        `pickWhaleCoin: coin[${index}] balance ${raw} is not a non-negative safe integer; ` +
          'pass bigint balances for amounts above 2^53',
      );
    }
    return BigInt(raw);
  }
  if (typeof raw === 'string' && /^\d+$/.test(raw.trim())) {
    return BigInt(raw.trim());
  }
  throw new TypeError(
    `pickWhaleCoin: coin[${index}] has no usable balance/amount ` +
      `(got ${show(raw)}); expected bigint, safe-integer number, or decimal string`,
  );
}

function coinId(coin: WhaleCoinLike): string {
  const id = coin?.objectId ?? coin?.coinObjectId ?? coin?.id;
  return typeof id === 'string' ? id : '';
}

/**
 * Pick the largest *single* coin — the one a whale-funded `deal()` or a
 * gas payment can actually spend. Total balance across coins (and
 * address balance in particular) is not spendable via splitCoins, so a
 * whale with 1,000 dust coins is worse than one 10 SUI coin; this picks
 * by single-coin balance only.
 *
 * Returns the original coin object (so version/digest ride along for gas
 * payment), or null when there is no usable coin: empty/nullish input, or
 * every coin is zero-balance. Ties break deterministically by ascending
 * object id (matching selectGasCoins ordering), then input order.
 * Input is not mutated. Malformed balances throw rather than being
 * silently skipped — skipping could quietly pick a smaller coin.
 */
export function pickWhaleCoin<T extends WhaleCoinLike>(
  coins: readonly T[] | null | undefined,
): T | null {
  if (!coins || coins.length === 0) return null;
  let best: T | null = null;
  let bestBalance = 0n;
  for (let i = 0; i < coins.length; i += 1) {
    const coin = coins[i] as T;
    const balance = coinBalance(coin, i);
    if (balance === 0n) continue;
    if (
      best === null ||
      balance > bestBalance ||
      (balance === bestBalance && coinId(coin) !== '' && coinId(coin) < coinId(best))
    ) {
      best = coin;
      bestBalance = balance;
    }
  }
  return best;
}

// ---------------------------------------------------------------------------
// Seed cost estimate
// ---------------------------------------------------------------------------

export interface SeedCounts {
  addresses?: number | readonly unknown[];
  objects?: number | readonly unknown[];
  seedAddresses?: number | readonly unknown[];
  seedObjects?: number | readonly unknown[];
}

export interface SeedCostEstimate {
  addresses: number;
  objects: number;
  total: number;
  /** Heuristic wall-clock seed/start cost. See SEED_COST_MODEL. */
  estimatedSeconds: number;
  /** Heuristic local state size. See SEED_COST_MODEL. */
  estimatedBytes: number;
  /** Same thresholds as validateSeedManifest, on total seeds. */
  level: 'ok' | 'warn' | 'error';
  summary: string;
}

function countOf(
  value: number | readonly unknown[] | undefined,
  label: string,
): number {
  if (value === undefined) return 0;
  if (Array.isArray(value)) return value.length;
  if (typeof value === 'number' && Number.isSafeInteger(value) && value >= 0) {
    return value;
  }
  throw new TypeError(
    `estimateSeedCost: ${label} count must be a non-negative integer or an array, got ${show(value)}`,
  );
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MiB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GiB`;
}

/**
 * Estimate seed/start cost from counts (or the seed arrays themselves).
 * Linear heuristic — see {@link SEED_COST_MODEL}. The summary says so,
 * because a seeded address expands to all its owned objects and real
 * cost is dominated by that unknown.
 */
export function estimateSeedCost(
  counts: SeedCounts | null | undefined,
  opts: SeedGuardOptions = {},
): SeedCostEstimate {
  const { warn: warnThreshold, error: errorThreshold } =
    resolveThresholds(opts);
  const input: SeedCounts = counts && typeof counts === 'object' ? counts : {};
  if (counts !== undefined && counts !== null && typeof counts !== 'object') {
    throw new TypeError(
      `estimateSeedCost: counts must be an object {addresses, objects}, got ${typeof counts}`,
    );
  }
  // Both spellings present: sum, mirroring validateSeedManifest's merge.
  const addresses =
    countOf(input.addresses, 'addresses') +
    countOf(input.seedAddresses, 'seedAddresses');
  const objects =
    countOf(input.objects, 'objects') +
    countOf(input.seedObjects, 'seedObjects');
  const total = addresses + objects;

  const m = SEED_COST_MODEL;
  const estimatedSeconds =
    total === 0
      ? 0
      : Math.round(
          (m.baseSeconds + addresses * m.secondsPerAddress + objects * m.secondsPerObject) *
            100,
        ) / 100;
  const estimatedBytes = addresses * m.bytesPerAddress + objects * m.bytesPerObject;
  const level: SeedCostEstimate['level'] =
    total > errorThreshold ? 'error' : total > warnThreshold ? 'warn' : 'ok';

  const summary =
    total === 0
      ? 'no seeds: nothing to fetch (reads are seed-bounded and will be empty)'
      : `~${estimatedSeconds}s seed/start, ~${formatBytes(estimatedBytes)} local state ` +
        `(heuristic; seeded addresses expand to all owned objects, so ` +
        `whale/exchange addresses cost far more)`;

  return { addresses, objects, total, estimatedSeconds, estimatedBytes, level, summary };
}

/**
 * Bytes one seed costs on the engine command line: `--address ` (10) or
 * `--object ` (9) plus a full 66-char id. Short ids cost less; this is
 * the worst case a manifest author should budget for. At the 10k error
 * threshold that is ~760 KB of argv — well inside Linux ARG_MAX, but
 * already past comfortable spawn limits on some platforms, which is
 * why the count guardrail fires before the OS does.
 */
export const SEED_ARGV_BYTES = {
  perAddress: '--address '.length + 66,
  perObject: '--object '.length + 66,
} as const;

/** Worst-case engine argv bytes for a seed set (counts or arrays). */
export function estimateSeedArgvBytes(
  counts: SeedCounts | null | undefined,
): number {
  const { addresses, objects } = estimateSeedCost(counts);
  return (
    addresses * SEED_ARGV_BYTES.perAddress +
    objects * SEED_ARGV_BYTES.perObject
  );
}

// ---------------------------------------------------------------------------
// Loud guardrail asserts
// ---------------------------------------------------------------------------

/**
 * Validate and throw a loud SeedGuardError when the manifest has errors
 * (warnings pass through in the returned result). Use at boot so an
 * invalid/oversized manifest fails as a config error with the fix,
 * not as an opaque engine spawn failure minutes later.
 */
export function assertSeedManifest(
  input: SeedManifestInput | null | undefined,
  opts: SeedGuardOptions = {},
): SeedManifestResult {
  const result = validateSeedManifest(input, opts);
  if (result.ok) return result;
  const lines = [
    `SuiForge: INVALID SEED MANIFEST — refusing to boot the fork ` +
      `(${result.counts.addresses} addresses + ${result.counts.objects} objects).`,
    ...result.errors.map((e) => `Error: ${e}`),
    ...result.warnings.map((w) => `Warning: ${w}`),
  ];
  throw new SeedGuardError(lines.join('\n'), {
    errors: result.errors,
    warnings: result.warnings,
    counts: result.counts,
  });
}

function manifestIds(
  input: SeedManifestInput | null | undefined,
  kind: 'address' | 'object',
): Set<string> {
  const manifest: SeedManifestInput =
    input && typeof input === 'object' ? input : {};
  const lists =
    kind === 'address'
      ? [manifest.addresses, manifest.seedAddresses]
      : [manifest.objects, manifest.seedObjects];
  const ids = new Set<string>();
  for (const list of lists) {
    if (!Array.isArray(list)) continue;
    for (const entry of list) {
      const canonical = normalizeSeedId(entry);
      if (canonical !== null) ids.add(canonical);
    }
  }
  return ids;
}

/**
 * Is `id` seeded under `kind` in this manifest? Comparison is canonical
 * (0x6 == padded form, case-insensitive) and kind-exact: an id seeded
 * as an object does NOT make its address enumerate, and vice versa.
 * Throws TypeError on a malformed `id` (programmer error — a silent
 * false would read as "not seeded" and send the user chasing config).
 */
export function isSeeded(
  input: SeedManifestInput | null | undefined,
  kind: 'address' | 'object',
  id: string,
): boolean {
  const canonical = normalizeSeedId(id);
  if (canonical === null) {
    throw new TypeError(
      `isSeeded: invalid ${kind} id ${show(id)} (expected 0x-prefixed hex, <= 32 bytes)`,
    );
  }
  return manifestIds(input, kind).has(canonical);
}

/**
 * Loud single-id gate for seed-bounded reads: return the canonical id
 * when seeded, otherwise throw SeedGuardError naming the id, the kind,
 * the cross-kind near-miss when present, and the suiforge.toml line.
 * This is what stops an unseeded read returning a silent empty/zero.
 */
export function assertSeededId(
  input: SeedManifestInput | null | undefined,
  kind: 'address' | 'object',
  id: string,
  context?: string,
): string {
  const canonical = normalizeSeedId(id);
  if (canonical === null) {
    throw new TypeError(
      `assertSeededId: invalid ${kind} id ${show(id)} (expected 0x-prefixed hex, <= 32 bytes)`,
    );
  }
  if (manifestIds(input, kind).has(canonical)) return canonical;
  const otherKind = kind === 'address' ? 'object' : 'address';
  const crossKind = manifestIds(input, otherKind).has(canonical);
  const tomlKey = kind === 'address' ? 'seed_addresses' : 'seed_objects';
  const lines = [
    `SuiForge: NOT SEEDED — ${kind} ${canonical} is not in the boot seed ` +
      `manifest${context ? ` (${context})` : ''}. Enumeration/balances on ` +
      'the fork are seed-bounded: an unseeded read returns silently ' +
      'empty, which is "not seeded", not "holds nothing". Refusing.',
  ];
  if (crossKind) {
    lines.push(
      `Note: ${canonical} IS seeded as an ${otherKind}, but that does not ` +
        (kind === 'address'
          ? 'make the address enumerate — seed it as an address too.'
          : 'pin this object — seed it as an object too.'),
    );
  }
  lines.push(
    `Fix: add "${canonical}" to ${tomlKey} in suiforge.toml (merge into ` +
      'the existing array), then restart the fork on a fresh data dir.',
  );
  throw new SeedGuardError(lines.join('\n'), {
    errors: [`unseeded ${kind} ${canonical}`],
  });
}

// ---------------------------------------------------------------------------
// Whale coin guardrails
// ---------------------------------------------------------------------------

export interface WhaleCoinSummary<T extends WhaleCoinLike = WhaleCoinLike> {
  count: number;
  /** Sum across coins — NOT spendable as one coin (see pickWhaleCoin). */
  totalBalance: bigint;
  /** Largest single coin, or null when no usable coin exists. */
  largest: T | null;
  largestBalance: bigint;
}

/** Summarise a coin set for loud diagnostics (total vs largest single). */
export function summarizeWhaleCoins<T extends WhaleCoinLike>(
  coins: readonly T[] | null | undefined,
): WhaleCoinSummary<T> {
  const list = coins ?? [];
  let totalBalance = 0n;
  for (let i = 0; i < list.length; i += 1) {
    totalBalance += coinBalance(list[i] as T, i);
  }
  const largest = pickWhaleCoin(list);
  return {
    count: list.length,
    totalBalance,
    largest,
    largestBalance: largest ? coinBalance(largest, list.indexOf(largest)) : 0n,
  };
}

/**
 * Pick the whale coin or throw loudly: no usable coin, or the largest
 * single coin below `minBalance`. The message distinguishes the two
 * classic traps — whale address not seeded (empty enumeration) and
 * dust fragmentation (big total, no single spendable coin).
 */
export function assertWhaleCoin<T extends WhaleCoinLike>(
  coins: readonly T[] | null | undefined,
  opts: { minBalance?: bigint; whaleAddress?: string } = {},
): T {
  const summary = summarizeWhaleCoins(coins);
  const min = opts.minBalance ?? 1n;
  if (summary.largest && summary.largestBalance >= min) {
    return summary.largest;
  }
  const where = opts.whaleAddress ? ` for whale ${opts.whaleAddress}` : '';
  const detail =
    summary.count === 0
      ? 'enumeration returned no coins at all — on the fork that usually ' +
        'means the whale address was not seeded at boot (unseeded reads ' +
        'are silently empty), not that the whale holds nothing. Seed ' +
        'the whale address (seed_addresses) and restart on a fresh data dir.'
      : summary.largest === null
        ? `${summary.count} coin(s) enumerated but every balance is zero.`
        : `largest single coin is ${summary.largestBalance} across ` +
          `${summary.count} coin(s) totalling ${summary.totalBalance}; ` +
          'total balance is not spendable via splitCoins/gas — only a ' +
          'single coin counts, so a dust-fragmented whale cannot fund ' +
          'this. Pick a whale holding one large coin, or lower the amount.';
  throw new SeedGuardError(
    `SuiForge: NO USABLE WHALE COIN${where} (need a single coin >= ${min}): ${detail}`,
    { errors: [`no usable whale coin${where}`] },
  );
}
