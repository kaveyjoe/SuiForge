/**
 * ForkSUI seed guardrails: pure, offline checks that run before the engine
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
  /** Aliases matching ForkConfig / forksui.toml naming. */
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
): SeedManifestResult {
  const warnings: string[] = [];
  const errors: string[] = [];
  const manifest: SeedManifestInput =
    input && typeof input === 'object' ? input : {};
  if (input !== undefined && input !== null && typeof input !== 'object') {
    errors.push(
      `seed manifest must be an object {addresses, objects}, got ${typeof input}`,
    );
  }

  const addresses = checkList(
    manifest.addresses ?? manifest.seedAddresses,
    'address',
    warnings,
    errors,
  );
  const objects = checkList(
    manifest.objects ?? manifest.seedObjects,
    'object',
    warnings,
    errors,
  );
  const total = addresses + objects;

  if (total > SEED_ERROR_THRESHOLD) {
    const cost = estimateSeedCost({ addresses, objects });
    errors.push(
      `too many seeds: ${total} total (${addresses} addresses + ${objects} objects) ` +
        `exceeds the ${SEED_ERROR_THRESHOLD} limit (${cost.summary}). ` +
        `Seed narrower — the specific addresses/objects under test — ` +
        `or split the run.`,
    );
  } else if (total > SEED_WARN_THRESHOLD) {
    const cost = estimateSeedCost({ addresses, objects });
    warnings.push(
      `large seed manifest: ${total} total (${addresses} addresses + ${objects} objects) ` +
        `exceeds ${SEED_WARN_THRESHOLD}; expect a slow fork start (${cost.summary})`,
    );
  } else if (total === 0 && errors.length === 0) {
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
export function estimateSeedCost(counts: SeedCounts | null | undefined): SeedCostEstimate {
  const input: SeedCounts = counts && typeof counts === 'object' ? counts : {};
  if (counts !== undefined && counts !== null && typeof counts !== 'object') {
    throw new TypeError(
      `estimateSeedCost: counts must be an object {addresses, objects}, got ${typeof counts}`,
    );
  }
  const addresses = countOf(input.addresses ?? input.seedAddresses, 'addresses');
  const objects = countOf(input.objects ?? input.seedObjects, 'objects');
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
    total > SEED_ERROR_THRESHOLD ? 'error' : total > SEED_WARN_THRESHOLD ? 'warn' : 'ok';

  const summary =
    total === 0
      ? 'no seeds: nothing to fetch (reads are seed-bounded and will be empty)'
      : `~${estimatedSeconds}s seed/start, ~${formatBytes(estimatedBytes)} local state ` +
        `(heuristic; seeded addresses expand to all owned objects, so ` +
        `whale/exchange addresses cost far more)`;

  return { addresses, objects, total, estimatedSeconds, estimatedBytes, level, summary };
}
