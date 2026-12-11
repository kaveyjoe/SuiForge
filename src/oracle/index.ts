/**
 * SuiForge oracle-refresh hardening (engineer #20).
 *
 * Gate 0 Run 2 finding: on a pinned fork, oracle prices go stale — a Navi
 * borrow aborted `1502 invalid_price` with the asset price ~6,137 s old
 * against a 15 s validity window, while deposits (no price read) executed.
 * Oracle keepers are not forked (fidelity N11): prices freeze at the pin
 * and age against the fork Clock, and warping only makes staleness worse.
 *
 * This module is the fence around that failure:
 *  - `checkStaleness` validates readings (units, per-asset validity,
 *    zero/invalid prices, future-dated timestamps) instead of silently
 *    producing a plausible-looking age from garbage input.
 *  - `isStaleOracleAbort` / `explainStaleOracleAbort` recognise the abort
 *    precisely (structured fields, `MoveAbort(…, 1502)`, `invalid_price`)
 *    without matching any string that merely contains "1502".
 *  - `planOracleRefresh` ranks the honest fixes (re-pin, keeper-PTB
 *    replication, feeder impersonation in setup) with their stamp impact.
 *  - `buildOracleRefreshTx` builds the refresh PTB from caller-supplied
 *    Move calls. It never invents a target, a price, or a timestamp, and
 *    it refuses to build a refresh tagged as exploit phase: refreshing an
 *    oracle is setup, and calling it permissionless would be a lie.
 *  - The seed-closure checklist names everything that must be seeded for
 *    an oracle-dependent target before the fork boots.
 *
 * Nothing here talks to a network, signs, or fakes a price.
 */
import { Transaction } from '@mysten/sui/transactions';
import {
  addMoveCall,
  formatMoveTarget,
  normalizeAddress,
  validateTypeArgument,
  type MoveCallTxSpec,
} from '../move/ptb-helpers.js';
import type { TransactionResult } from '@mysten/sui/transactions';
import { normalizeCoinType } from '../proxy/index.js';

// ---------------------------------------------------------------------------
// Constants + errors
// ---------------------------------------------------------------------------

/** Navi's stale/invalid-price abort code, observed in Gate 0 Run 2. */
export const NAVI_STALE_ORACLE_ABORT_CODE = 1502;

/** Default price validity window (Navi's 15 s). Override per asset. */
export const DEFAULT_ORACLE_VALIDITY_MS = 15_000;

/** Sui PTBs cap at 1024 commands; a refresh needing more must be split. */
export const MAX_ORACLE_REFRESH_CALLS = 1024;

/** Thrown when oracle inputs are malformed (bad units, duplicates, …). */
export class OracleInputError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'OracleInputError';
  }
}

/**
 * Thrown by the assert helpers when prices are not usable at the fork
 * timestamp. Carries the verdicts and the refresh plan so callers can
 * render or branch without re-deriving them.
 */
export class StaleOracleError extends Error {
  readonly verdicts: StalenessVerdict[];
  readonly plan: OracleRefreshPlan;
  constructor(message: string, verdicts: StalenessVerdict[], plan: OracleRefreshPlan) {
    super(message);
    this.name = 'StaleOracleError';
    this.verdicts = verdicts;
    this.plan = plan;
  }
}

function inputError(message: string): OracleInputError {
  return new OracleInputError(`SuiForge oracle: ${message}`);
}

// ---------------------------------------------------------------------------
// Timestamps
// ---------------------------------------------------------------------------

/** A timestamp as it may arrive from chain state: number, bigint, or string. */
export type TimestampInput = number | bigint | string;

export type TimestampUnit = 'ms' | 's';

/**
 * Normalize a timestamp to milliseconds.
 *
 * Chain state usually carries ms (`Clock.timestamp_ms`, Navi price
 * timestamps), but keeper APIs and Pyth publish times are often seconds.
 * Mixing them up produces an age of ~54 years or a price from the future,
 * so: pass `unit` when you know it. When `unit` is omitted and a
 * `referenceMs` (the fork timestamp) is given, a value that is plainly
 * epoch-seconds against an epoch-ms reference is converted and reported
 * via the return of {@link checkStaleness} (`timestampUnitInferred`).
 * Pass `inferUnit: false` to disable that heuristic and take the value
 * literally as ms.
 */
export function normalizeTimestampMs(
  value: TimestampInput,
  opts: { unit?: TimestampUnit; referenceMs?: number; inferUnit?: boolean; what?: string } = {},
): number {
  const what = opts.what ?? 'timestamp';
  let numeric: number;
  if (typeof value === 'bigint') {
    if (value > BigInt(Number.MAX_SAFE_INTEGER)) {
      throw inputError(`${what} ${value} exceeds the safe-integer range — check the unit (ns/µs vs ms).`);
    }
    numeric = Number(value);
  } else if (typeof value === 'string') {
    const trimmed = value.trim();
    if (!/^[0-9]+(\.[0-9]+)?$/.test(trimmed)) {
      throw inputError(`${what} ${JSON.stringify(value)} is not a non-negative numeric timestamp.`);
    }
    numeric = Number(trimmed);
  } else if (typeof value === 'number') {
    numeric = value;
  } else {
    throw inputError(`${what} must be a number, bigint, or numeric string; got ${typeof value}.`);
  }
  if (!Number.isFinite(numeric) || numeric < 0) {
    throw inputError(`${what} must be finite and >= 0; got ${String(value)}.`);
  }
  if (opts.unit !== undefined && opts.unit !== 's' && opts.unit !== 'ms') {
    throw inputError(
      `${what} unit ${JSON.stringify(opts.unit)} is not 'ms' or 's' — refusing to guess a unit.`,
    );
  }
  if (opts.unit === 's') return Math.round(numeric * 1000);
  if (opts.unit === 'ms') return numeric;
  if (opts.inferUnit !== false && opts.referenceMs !== undefined && looksLikeEpochSeconds(numeric, opts.referenceMs)) {
    return Math.round(numeric * 1000);
  }
  return numeric;
}

/**
 * Epoch-seconds (~1.7e9) against an epoch-ms reference (~1.7e12): the
 * value is three orders of magnitude too small to be ms at that pin.
 * Small synthetic timestamps (tests, genesis-relative) never trigger it
 * because the reference must itself be epoch-ms scale.
 */
function looksLikeEpochSeconds(value: number, referenceMs: number): boolean {
  return (
    referenceMs >= 1e11 && // reference is epoch-ms (after ~1973 in ms, i.e. real pins)
    value >= 1e8 && // value is epoch-seconds scale (after ~1973 in s)
    value < 1e11 && // …and not already ms
    value * 1000 <= referenceMs * 2 // converted value is in the pin's era, not the far future
  );
}

// ---------------------------------------------------------------------------
// Staleness detection
// ---------------------------------------------------------------------------

export interface PriceReading {
  /** Asset identifier as the protocol names it (e.g. Navi asset id "33"). */
  asset: string;
  /** Price as recorded on chain / from the keeper. Never invented here. */
  price: string;
  /** When the price was last updated, ms since epoch (see timestampUnit). */
  updatedAtMs: number;
  /** Per-asset validity window; overrides the call-level default. */
  validityMs?: number;
  /** Unit of `updatedAtMs` when it is not ms. */
  timestampUnit?: TimestampUnit;
  /** Where the reading came from (object id, keeper API, …) for reports. */
  source?: string;
  /**
   * Epoch the price was recorded in, when the feed carries one.
   * Checked only when the caller also passes `forkEpoch`: the fork
   * epoch is frozen at the pin (warp does not advance it), so a
   * price fresh by timestamp but recorded in another epoch is not
   * usable by epoch-checking protocols (Wave 9 c14).
   */
  epoch?: number | bigint | string;
}

/** A reading whose timestamp may still be bigint/string chain state. */
export type PriceReadingInput = Omit<PriceReading, 'updatedAtMs' | 'price'> & {
  updatedAtMs: TimestampInput;
  price: string | number | bigint;
};

export type StalenessStatus =
  | 'fresh'
  | 'stale'
  | 'future-dated'
  | 'invalid-price'
  | 'epoch-mismatch';

export interface StalenessVerdict {
  asset: string;
  price: string;
  /** Normalized update time, ms since epoch. */
  updatedAtMs: number;
  forkTimestampMs: number;
  /** forkTimestampMs - updatedAtMs; negative when future-dated. */
  ageMs: number;
  ageSeconds: number;
  validityMs: number;
  /** updatedAtMs + validityMs: the last fork time the price is usable. */
  expiresAtMs: number;
  /** validityMs - ageMs; negative once expired. */
  remainingMs: number;
  /** How far past expiry (0 when fresh). */
  overdueMs: number;
  status: StalenessStatus;
  /** Back-compat: true unless the price is usable. */
  stale: boolean;
  usable: boolean;
  reason: string;
  /** Set when the timestamp was inferred to be epoch-seconds. */
  timestampUnitInferred?: TimestampUnit;
  source?: string;
  /** Reading epoch, when supplied. */
  epoch?: number;
  /** Fork epoch the reading was judged against, when supplied. */
  forkEpoch?: number;
}

export interface CheckStalenessOptions {
  /** Default validity window for readings without their own. */
  validityMs?: number;
  /** Per-asset validity windows, keyed by asset id. */
  validityMsByAsset?: Record<string, number>;
  /**
   * How far ahead of the fork Clock a price may be dated before it counts
   * as future-dated (keeper/Clock skew). Default 0: any future date is
   * flagged, because on a fork it usually means a unit mistake.
   */
  futureSkewMs?: number;
  /** Disable epoch-seconds inference for `updatedAtMs`. Default: infer. */
  inferTimestampUnit?: boolean;
  /**
   * Treat a zero/negative/non-numeric price as `invalid-price` (Navi
   * aborts 1502 for it just as for staleness). Default true.
   */
  requirePositivePrice?: boolean;
  /**
   * Fork epoch at the pin (fork.status().epoch). When set, readings
   * carrying an `epoch` from a different epoch are `epoch-mismatch`
   * even if fresh by timestamp. Readings without an epoch are
   * judged by timestamp only.
   */
  forkEpoch?: number | bigint | string;
}

function validateValidityMs(value: unknown, what: string): number {
  if (typeof value !== 'number' || !Number.isFinite(value) || value <= 0) {
    throw inputError(
      `${what} must be a positive finite number of milliseconds; got ${JSON.stringify(value)}. ` +
        'A validity of 0 or NaN would mark every price stale (or none) silently.',
    );
  }
  return value;
}

function parseEpoch(value: unknown, what: string): number {
  let numeric: number;
  if (typeof value === 'bigint') numeric = Number(value);
  else if (typeof value === 'string' && /^\d+$/.test(value.trim())) {
    numeric = Number(value.trim());
  } else if (typeof value === 'number') numeric = value;
  else {
    throw inputError(`${what} must be a non-negative integer epoch; got ${JSON.stringify(value)}.`);
  }
  if (!Number.isSafeInteger(numeric) || numeric < 0) {
    throw inputError(`${what} must be a non-negative integer epoch; got ${JSON.stringify(value)}.`);
  }
  return numeric;
}

function priceIsPositive(price: string): boolean {
  // Decimal or integer string, optionally signed/exponent. Big scaled
  // integers (u256 prices) stay exact via the digit check below.
  if (/^[0-9]+$/.test(price)) return /[1-9]/.test(price);
  const numeric = Number(price);
  return Number.isFinite(numeric) && numeric > 0;
}

/**
 * Judge each reading against the fork timestamp.
 *
 * Boundary: a price exactly `validityMs` old is still usable
 * (`ageMs <= validityMs`); it expires 1 ms later. Duplicate asset ids
 * throw — two readings for one asset is a seeding bug, and picking one
 * silently is how a PoC prices off the wrong feed.
 */
export function checkStaleness(
  readings: readonly PriceReadingInput[],
  forkTimestampMs: TimestampInput,
  validityOrOptions: number | CheckStalenessOptions = {},
): StalenessVerdict[] {
  if (!Array.isArray(readings)) {
    throw inputError('checkStaleness needs an array of price readings.');
  }
  const options: CheckStalenessOptions =
    typeof validityOrOptions === 'number' ? { validityMs: validityOrOptions } : validityOrOptions;
  const forkMs = normalizeTimestampMs(forkTimestampMs, { what: 'forkTimestampMs' });
  const defaultValidity = validateValidityMs(
    options.validityMs ?? DEFAULT_ORACLE_VALIDITY_MS,
    'validityMs',
  );
  const futureSkewMs = options.futureSkewMs ?? 0;
  if (!Number.isFinite(futureSkewMs) || futureSkewMs < 0) {
    throw inputError(`futureSkewMs must be finite and >= 0; got ${String(options.futureSkewMs)}.`);
  }
  const requirePositivePrice = options.requirePositivePrice !== false;
  const forkEpoch =
    options.forkEpoch === undefined
      ? undefined
      : parseEpoch(options.forkEpoch, 'forkEpoch');

  const seen = new Set<string>();
  return readings.map((reading, index) => {
    if (!reading || typeof reading !== 'object') {
      throw inputError(`reading #${index} is not an object — expected { asset, price, updatedAtMs }.`);
    }
    const asset = typeof reading.asset === 'string' ? reading.asset.trim() : '';
    if (!asset) {
      throw inputError(`reading #${index} has no asset id — every verdict must name its asset.`);
    }
    if (seen.has(asset)) {
      throw inputError(
        `duplicate reading for asset ${JSON.stringify(asset)} — resolve which feed is authoritative before checking staleness.`,
      );
    }
    seen.add(asset);

    const validityMs = validateValidityMs(
      reading.validityMs ?? options.validityMsByAsset?.[asset] ?? defaultValidity,
      `validityMs for asset ${asset}`,
    );
    const inferred =
      reading.timestampUnit === undefined &&
      options.inferTimestampUnit !== false &&
      typeof reading.updatedAtMs !== 'bigint' &&
      looksLikeEpochSeconds(Number(reading.updatedAtMs), forkMs);
    const updatedAtMs = normalizeTimestampMs(reading.updatedAtMs, {
      unit: reading.timestampUnit,
      referenceMs: forkMs,
      inferUnit: options.inferTimestampUnit,
      what: `updatedAtMs for asset ${asset}`,
    });
    const price = String(reading.price ?? '').trim();
    const epoch =
      reading.epoch === undefined
        ? undefined
        : parseEpoch(reading.epoch, `epoch for asset ${asset}`);
    const ageMs = forkMs - updatedAtMs;
    const remainingMs = validityMs - ageMs;

    let status: StalenessStatus;
    let reason: string;
    if (requirePositivePrice && !priceIsPositive(price)) {
      status = 'invalid-price';
      reason =
        `price ${JSON.stringify(price || '(empty)')} is not positive — the protocol will abort ` +
        'invalid_price regardless of age; check the feed/seed, do not refresh over it blindly';
    } else if (ageMs < -futureSkewMs) {
      status = 'future-dated';
      reason =
        `price is dated ${formatDuration(-ageMs)} ahead of the fork Clock — usually a ` +
        'seconds-vs-ms unit mistake or a warp/clock mismatch; refreshing will not fix it';
    } else if (
      forkEpoch !== undefined &&
      epoch !== undefined &&
      epoch !== forkEpoch
    ) {
      status = 'epoch-mismatch';
      reason =
        `price was recorded in epoch ${epoch} but the fork epoch is ` +
        `${forkEpoch} (frozen at the pin; warp does not advance it) — ` +
        'fresh by timestamp is not usable for epoch-checking protocols; ' +
        're-pin or refresh in the setup phase';
    } else if (ageMs > validityMs) {
      status = 'stale';
      reason = `price is ${formatDuration(ageMs)} old, past the ${formatDuration(validityMs)} validity window by ${formatDuration(ageMs - validityMs)}`;
    } else {
      status = 'fresh';
      reason = `price is ${formatDuration(Math.max(ageMs, 0))} old, within the ${formatDuration(validityMs)} validity window`;
    }
    if (inferred) {
      reason += '; updatedAtMs was inferred as epoch-seconds and converted to ms (pass timestampUnit to make it explicit)';
    }

    const usable = status === 'fresh';
    return {
      asset,
      price,
      updatedAtMs,
      forkTimestampMs: forkMs,
      ageMs,
      ageSeconds: ageMs / 1000,
      validityMs,
      expiresAtMs: updatedAtMs + validityMs,
      remainingMs,
      overdueMs: Math.max(0, ageMs - validityMs),
      status,
      stale: !usable,
      usable,
      reason,
      ...(inferred ? { timestampUnitInferred: 's' as const } : {}),
      ...(reading.source ? { source: reading.source } : {}),
      ...(epoch !== undefined ? { epoch } : {}),
      ...(forkEpoch !== undefined ? { forkEpoch } : {}),
    };
  });
}

export interface StalenessSummary {
  total: number;
  fresh: number;
  stale: number;
  futureDated: number;
  invalidPrice: number;
  epochMismatch: number;
  allUsable: boolean;
  /** Assets that are not usable, in reading order. */
  unusableAssets: string[];
  /** Oldest usable-or-not reading by age, or null when empty. */
  worstAsset: string | null;
  maxAgeMs: number | null;
  /** Tightest remaining validity across readings, or null when empty. */
  minRemainingMs: number | null;
}

const STALENESS_STATUSES = new Set([
  'fresh', 'stale', 'future-dated', 'invalid-price', 'epoch-mismatch',
]);

/**
 * Verdicts are inputs to plan/assert, possibly deserialized or
 * hand-built: a verdict claiming status 'stale' with usable=true
 * previously planned as none-needed and passed assertVerdictsFresh
 * (Wave 9 c14). Consistency is checked, never assumed.
 */
function validateVerdicts(verdicts: readonly StalenessVerdict[]): void {
  if (!Array.isArray(verdicts)) {
    throw inputError('verdicts must be an array from checkStaleness.');
  }
  const seen = new Set<string>();
  for (const [index, v] of verdicts.entries()) {
    if (!v || typeof v !== 'object' || typeof v.asset !== 'string' || !v.asset) {
      throw inputError(`verdict #${index} has no asset id.`);
    }
    if (seen.has(v.asset)) {
      throw inputError(`duplicate verdict for asset ${JSON.stringify(v.asset)}.`);
    }
    seen.add(v.asset);
    if (!STALENESS_STATUSES.has(v.status)) {
      throw inputError(
        `verdict for asset ${v.asset} has unknown status ${JSON.stringify(v.status)}.`,
      );
    }
    if (v.usable !== (v.status === 'fresh') || v.stale !== !v.usable) {
      throw inputError(
        `verdict for asset ${v.asset} is inconsistent (status ` +
          `${v.status}, usable=${String(v.usable)}, stale=${String(v.stale)}); ` +
          're-run checkStaleness instead of hand-building verdicts',
      );
    }
  }
}

export function summarizeStaleness(verdicts: readonly StalenessVerdict[]): StalenessSummary {
  validateVerdicts(verdicts);
  const count = (status: StalenessStatus) => verdicts.filter((v) => v.status === status).length;
  const worst = verdicts.reduce<StalenessVerdict | null>(
    (acc, v) => (acc === null || v.ageMs > acc.ageMs ? v : acc),
    null,
  );
  return {
    total: verdicts.length,
    fresh: count('fresh'),
    stale: count('stale'),
    futureDated: count('future-dated'),
    invalidPrice: count('invalid-price'),
    epochMismatch: count('epoch-mismatch'),
    allUsable: verdicts.every((v) => v.usable),
    unusableAssets: verdicts.filter((v) => !v.usable).map((v) => v.asset),
    worstAsset: worst?.asset ?? null,
    maxAgeMs: worst?.ageMs ?? null,
    minRemainingMs:
      verdicts.length === 0 ? null : Math.min(...verdicts.map((v) => v.remainingMs)),
  };
}

/** Human duration for ages/windows: `6,137s`, `15s`, `250ms`, `2.5h`. */
export function formatDuration(ms: number): string {
  if (!Number.isFinite(ms)) return String(ms);
  const sign = ms < 0 ? '-' : '';
  const abs = Math.abs(ms);
  if (abs < 1000) return `${sign}${Math.round(abs)}ms`;
  if (abs < 86_400_000) {
    // Seconds stay canonical below a day: oracle ages are judged
    // against second-scale validity windows (6,137s vs 15s).
    const seconds = abs / 1000;
    return `${sign}${Number.isInteger(seconds) ? seconds.toLocaleString('en-US') : seconds.toFixed(1)}s`;
  }
  return `${sign}${(abs / 3_600_000).toFixed(1)}h`;
}

/** One line per asset plus a header — paste-ready for logs and reports. */
export function formatStalenessReport(verdicts: readonly StalenessVerdict[]): string {
  if (verdicts.length === 0) return 'SuiForge oracle: no price readings checked.';
  const summary = summarizeStaleness(verdicts);
  const lines = [
    `SuiForge oracle: ${summary.fresh}/${summary.total} prices usable at fork time ` +
      `${verdicts[0].forkTimestampMs}` +
      (summary.allUsable ? '.' : ` — unusable: ${summary.unusableAssets.join(', ')}.`),
  ];
  for (const v of verdicts) {
    lines.push(
      `  [${v.status}] asset ${v.asset}: age ${formatDuration(v.ageMs)} / validity ` +
        `${formatDuration(v.validityMs)} (remaining ${formatDuration(v.remainingMs)}), price ${v.price}` +
        (v.source ? `, source ${v.source}` : ''),
    );
  }
  return lines.join('\n');
}

// ---------------------------------------------------------------------------
// Abort recognition
// ---------------------------------------------------------------------------

function collectErrorText(err: unknown, depth: number, seen: Set<object>, out: string[]): void {
  if (depth > 6 || err === null || err === undefined) return;
  if (typeof err === 'string' || typeof err === 'number' || typeof err === 'bigint') {
    out.push(String(err));
    return;
  }
  if (typeof err !== 'object') return;
  if (seen.has(err)) return;
  seen.add(err);
  const record = err as Record<string, unknown>;
  for (const key of ['name', 'message', 'description', 'error', 'kind']) {
    if (typeof record[key] === 'string') out.push(record[key] as string);
  }
  // Structured abort fields, rendered in a form the patterns below match.
  for (const key of ['abortCode', 'abort_code', 'moveAbortCode']) {
    const value = record[key];
    // Only a genuine non-negative integer is an abort code: 1502.5 or
    // -1502 rendered as text would otherwise extract as 1502.
    const isCode =
      (typeof value === 'number' && Number.isSafeInteger(value) && value >= 0) ||
      (typeof value === 'bigint' && value >= 0n) ||
      (typeof value === 'string' && /^\d+$/.test(value.trim()));
    if (isCode) out.push(`abort code ${String(value).trim()}`);
  }
  if (typeof record.code === 'number' || typeof record.code === 'bigint') {
    // A bare numeric `code` is only an abort code when the surrounding
    // error says so — otherwise it is just as likely an HTTP status.
    const context = `${String(record.name ?? '')} ${String(record.message ?? '')}`;
    if (/abort|move|invalid_price|stale/i.test(context)) out.push(`abort code ${String(record.code)}`);
  }
  collectErrorText(record.cause, depth + 1, seen, out);
  collectErrorText(record.errorDetails, depth + 1, seen, out);
  collectErrorText(record.details, depth + 1, seen, out);
}

/**
 * Extract a Move abort code from an error, or null.
 *
 * Recognises `MoveAbort(…, 1502)`, `abort code 1502`, structured
 * `abortCode`/`abort_code` fields, and `cause` chains. A bare "1502"
 * buried in a gas amount, digest, or address does NOT match — that false
 * positive is how a real bug gets waved away as "just stale oracle".
 */
export function extractMoveAbortCode(err: unknown): number | null {
  const parts: string[] = [];
  collectErrorText(err, 0, new Set(), parts);
  const text = parts.join('\n');
  const patterns = [
    /MoveAbort\s*\([^)]*?,\s*([0-9]+)\s*\)/i,
    /abort(?:ed)?\s*(?:with\s*)?(?:code\s*)?[:#]?\s*([0-9]+)(?![0-9.])/i,
    /\bcode\s*[:=]\s*([0-9]+)(?![0-9.])[^\n]*(?:abort|invalid_price)/i,
    /(?:abort|invalid_price)[^\n]*\bcode\s*[:=]?\s*([0-9]+)(?![0-9.])/i,
  ];
  for (const pattern of patterns) {
    const match = pattern.exec(text);
    if (match) return Number(match[1]);
  }
  if (text.trim() === String(NAVI_STALE_ORACLE_ABORT_CODE)) return NAVI_STALE_ORACLE_ABORT_CODE;
  return null;
}

/**
 * True when an error is a stale/invalid oracle price abort.
 * Defaults to Navi's 1502; pass `codes` for other protocols' codes.
 * `invalid_price` and explicit stale-price wording also match, since
 * some clients surface the Move error name without the code.
 */
export function isStaleOracleAbort(err: unknown, opts: { codes?: readonly number[] } = {}): boolean {
  const codes = opts.codes ?? [NAVI_STALE_ORACLE_ABORT_CODE];
  const code = extractMoveAbortCode(err);
  if (code !== null && codes.includes(code)) return true;
  const parts: string[] = [];
  collectErrorText(err, 0, new Set(), parts);
  const text = parts.join('\n');
  return /invalid_price|stale[_\s-]*price|price[_\s-]*stale|price[_\s-]*expired|oracle[_\s-]*stale/i.test(text);
}

export interface StaleOracleAbortExplanation {
  code: number | null;
  message: string;
  remediation: string[];
  plan: OracleRefreshPlan | null;
}

/**
 * Explain a stale-oracle abort in fence terms, or return null when the
 * error is something else (so callers never mislabel a real finding).
 * Pass verdicts when available to get the concrete refresh plan.
 */
export function explainStaleOracleAbort(
  err: unknown,
  verdicts?: readonly StalenessVerdict[],
  planOpts: PlanOracleRefreshOptions = {},
): StaleOracleAbortExplanation | null {
  if (!isStaleOracleAbort(err)) return null;
  const code = extractMoveAbortCode(err);
  const plan = verdicts && verdicts.length > 0 ? planOracleRefresh(verdicts, planOpts) : null;
  const message =
    `SuiForge oracle: stale-oracle fence${code !== null ? ` (abort ${code} invalid_price)` : ' (invalid_price)'} — ` +
    'keepers are not forked, so prices froze at the pin and aged past their validity window. ' +
    'This fences price-dependent legs (borrow/liquidate); it is not by itself a protocol bug, ' +
    'and warping makes it worse, never better.' +
    (plan ? `\n${formatStalenessReport(verdicts as StalenessVerdict[])}\nPlan (${plan.strategy}): ${plan.steps.join(' ')} Stamp: ${plan.stampImpact}.` : '');
  return {
    code,
    message,
    remediation: plan
      ? plan.steps
      : [
          'Check staleness with checkStaleness(readings, forkTimestampMs) before the price-dependent leg.',
          'Re-pin to a checkpoint where prices are within validity, or refresh in the setup phase (keeper PTB replication / feeder impersonation) and re-assert freshness.',
          'Never fake a price, and never refresh inside the exploit phase and call it permissionless.',
        ],
    plan,
  };
}

// ---------------------------------------------------------------------------
// Refresh planning
// ---------------------------------------------------------------------------

export type OracleRefreshStrategy =
  | 'none-needed'
  | 'repin-fresh'
  | 'keeper-ptb-replication'
  | 'feeder-impersonation'
  | 'investigate-clock';

export interface OracleRefreshPlan {
  /** Assets that are not usable, deduped, in reading order. */
  staleAssets: string[];
  strategy: OracleRefreshStrategy;
  steps: string[];
  stampImpact: string;
  warnings: string[];
}

export interface PlanOracleRefreshOptions {
  feederCapAvailable?: boolean;
  keeperPtbKnown?: boolean;
  /** Keeper update is callable by anyone (no impersonation needed). */
  keeperPermissionless?: boolean;
  /** A warp is planned before the price-dependent leg. */
  warpPlannedMs?: number;
}

/**
 * Plan the honest fix, in order of preference: nothing, keeper-PTB
 * replication, feeder impersonation in setup, re-pin. Future-dated-only
 * verdicts get `investigate-clock`: no refresh fixes a timestamp from
 * the future, and pretending otherwise wastes the hunt.
 */
export function planOracleRefresh(
  verdicts: readonly StalenessVerdict[],
  opts: PlanOracleRefreshOptions = {},
): OracleRefreshPlan {
  const summary = summarizeStaleness(verdicts);
  const staleAssets = [...new Set(summary.unusableAssets)];
  const warnings: string[] = [];
  if (opts.warpPlannedMs !== undefined && opts.warpPlannedMs !== 0) {
    if (!Number.isFinite(opts.warpPlannedMs)) {
      throw inputError(`warpPlannedMs must be finite; got ${String(opts.warpPlannedMs)}.`);
    }
    if (opts.warpPlannedMs > 0 && staleAssets.length > 0) {
      warnings.push(
        `planned warp of ${formatDuration(opts.warpPlannedMs)} ages prices further past validity — refresh after warping, or do the price-dependent leg before the warp`,
      );
    }
    if (opts.warpPlannedMs < 0) {
      warnings.push('warping backwards to un-stale a price is a setup cheatcode at best; it does not make the PoC permissionless');
    }
  }
  if (summary.futureDated > 0 && summary.futureDated < staleAssets.length) {
    warnings.push(
      'at least one price is future-dated alongside stale prices — a ' +
        'refresh fixes the stale ones only; investigate the future-dated ' +
        'reading (units/clock) or assertPricesFresh will still refuse',
    );
  }
  if (summary.epochMismatch > 0 && summary.epochMismatch < staleAssets.length) {
    warnings.push(
      'at least one price is from a different epoch than the fork pin — a refresh fixes stale prices only; the epoch-mismatched reading needs a re-pin or a setup-phase refresh that rewrites its epoch',
    );
  }
  if (summary.invalidPrice > 0) {
    warnings.push(
      'at least one price is zero/invalid, not merely old — verify the feed and seed closure before refreshing over it',
    );
  }
  if (verdicts.some((v) => v.timestampUnitInferred)) {
    warnings.push('at least one timestamp unit was inferred (epoch-seconds); record the unit explicitly in the report');
  }

  if (staleAssets.length === 0) {
    return {
      staleAssets,
      strategy: 'none-needed',
      steps: [
        verdicts.length === 0
          ? 'No readings supplied — check staleness before the price-dependent leg; an empty check proves nothing.'
          : 'All prices within validity window at pin. Run the price-dependent leg before warping past expiry.',
      ],
      stampImpact: 'none',
      warnings,
    };
  }
  if (
    summary.futureDated + summary.epochMismatch === staleAssets.length &&
    staleAssets.length > 0
  ) {
    return {
      staleAssets,
      strategy: 'investigate-clock',
      steps: [
        'Prices are future-dated against the fork Clock or recorded in a different epoch than the fork pin: check seconds-vs-ms units, the pin/warp arithmetic, and the reading epoch vs fork.status().epoch first.',
        'Re-read the Clock (0x6) timestamp and each price timestamp/epoch from the same checkpoint.',
        'Do not refresh or warp to paper over it — fix the reading, then re-check staleness.',
      ],
      stampImpact: 'none once the reading is fixed; a refresh here would be faking state',
      warnings,
    };
  }
  if (opts.keeperPtbKnown) {
    return {
      staleAssets,
      strategy: 'keeper-ptb-replication',
      steps: [
        'Replicate the keeper update PTB (Pyth/Supra inputs at pin-time values) in the setup phase.',
        'Re-read prices and assert age <= validity for every asset (assertPricesFresh).',
        'Tag the exploit phase only after the refresh; proceed permissionlessly from there.',
      ],
      stampImpact: opts.keeperPermissionless
        ? 'GREEN if the keeper update is genuinely permissionless and run as any user could'
        : 'YELLOW if the keeper is impersonated in setup; GREEN only if refresh is permissionless',
      warnings,
    };
  }
  if (opts.feederCapAvailable) {
    return {
      staleAssets,
      strategy: 'feeder-impersonation',
      steps: [
        'Impersonate the feeder cap holder in the SETUP phase only.',
        'Update stale prices to pin-time mainnet values and record the source for each.',
        'Re-read prices, assert freshness, then tag the exploit phase.',
      ],
      stampImpact: 'YELLOW (setup cheatcode)',
      warnings,
    };
  }
  return {
    staleAssets,
    strategy: 'repin-fresh',
    steps: [
      'Re-pin the fork to a checkpoint where prices are within their validity window, and run the price-dependent leg promptly.',
      'Or fetch the keeper PTB shape / feeder cap into the seed closure and rerun with a setup-phase refresh.',
      'Do not warp: warp makes staleness worse.',
    ],
    stampImpact: 'none if re-pinned; do not warp (warp makes staleness worse)',
    warnings,
  };
}

/** Throw {@link StaleOracleError} unless every verdict is usable. */
export function assertVerdictsFresh(
  verdicts: readonly StalenessVerdict[],
  planOpts: PlanOracleRefreshOptions = {},
): StalenessVerdict[] {
  if (!Array.isArray(verdicts) || verdicts.length === 0) {
    // Vacuous truth is not freshness: zero readings checked proves
    // nothing about the feeds the price-dependent leg will read.
    throw inputError(
      'assertVerdictsFresh/assertPricesFresh needs at least one price ' +
        'reading — an empty check proves nothing and must not pass as fresh.',
    );
  }
  const plan = planOracleRefresh(verdicts, planOpts);
  if (plan.staleAssets.length > 0) {
    throw new StaleOracleError(
      `${formatStalenessReport(verdicts)}\n` +
        `SuiForge oracle: refusing to proceed — ${plan.staleAssets.length} price(s) unusable ` +
        `(${plan.staleAssets.join(', ')}). This is the stale-oracle fence (Navi abort 1502 ` +
        `invalid_price), not yet a finding. Plan (${plan.strategy}): ${plan.steps.join(' ')} ` +
        `Stamp impact: ${plan.stampImpact}.` +
        (plan.warnings.length > 0 ? ` Warnings: ${plan.warnings.join('; ')}.` : ''),
      [...verdicts],
      plan,
    );
  }
  return [...verdicts];
}

/** checkStaleness + assertVerdictsFresh; returns the verdicts when fresh. */
export function assertPricesFresh(
  readings: readonly PriceReadingInput[],
  forkTimestampMs: TimestampInput,
  options: CheckStalenessOptions & PlanOracleRefreshOptions = {},
): StalenessVerdict[] {
  return assertVerdictsFresh(checkStaleness(readings, forkTimestampMs, options), options);
}

// ---------------------------------------------------------------------------
// Refresh PTB helpers
// ---------------------------------------------------------------------------

export interface OracleRefreshCallSpec extends Omit<MoveCallTxSpec, 'tx' | 'sender'> {
  /** Asset this call refreshes, for the manifest/checklist. */
  asset?: string;
  /** Human label, e.g. "Navi keeper update SUI". */
  label?: string;
  /** Where the price input came from — recorded, never invented. */
  priceSource?: string;
}

/** Primitives/vector/struct type argument, nested args fully parsed. */
function validateOracleTypeArgument(typeArg: string): string {
  const t = typeArg.trim();
  const PRIMITIVES = new Set(['bool', 'u8', 'u16', 'u32', 'u64', 'u128', 'u256', 'address', 'signer']);
  if (PRIMITIVES.has(t)) return t;
  if (/^vector\s*</.test(t) && t.endsWith('>')) {
    const inner = t.slice(t.indexOf('<') + 1, -1);
    return `vector<${validateOracleTypeArgument(inner)}>`;
  }
  try {
    return normalizeCoinType(t);
  } catch {
    throw inputError(
      `malformed refresh type argument ${JSON.stringify(typeArg)} — nested ` +
        'type arguments must be real types, not garbage that only fails on chain.',
    );
  }
}

/**
 * Validate and normalize one refresh call. The target must be a real
 * function on the live package version: Gate 0's
 * `update_single_price_for_testing` did not exist on the deployed Navi
 * oracle package (FunctionNotFound), so a guessed target is a fence,
 * not a refresh. Resolve the keeper/feeder entry point from the live
 * package before building.
 */
export function oracleRefreshCall(spec: OracleRefreshCallSpec): OracleRefreshCallSpec {
  if (!spec || typeof spec !== 'object') {
    throw inputError('oracleRefreshCall needs { packageId, module, function, args?, asset?, priceSource? }.');
  }
  const target = formatMoveTarget(spec); // throws InvalidMoveTargetError
  const typeArguments = (spec.typeArguments ?? []).map((t) =>
    validateOracleTypeArgument(validateTypeArgument(t)),
  );
  if (spec.asset !== undefined && typeof spec.asset !== 'string') {
    throw inputError(`oracle refresh asset must be a string, got ${typeof spec.asset}.`);
  }
  if (spec.priceSource !== undefined && typeof spec.priceSource !== 'string') {
    throw inputError('oracle refresh priceSource must be a string.');
  }
  return {
    ...spec,
    packageId: target.packageId,
    module: target.module,
    function: target.function,
    typeArguments,
    asset: spec.asset?.trim() || undefined,
  };
}

export interface BuildOracleRefreshTxOptions {
  calls: readonly OracleRefreshCallSpec[];
  /** Append to this Transaction instead of creating one. */
  tx?: Transaction;
  sender?: string;
  /**
   * Refresh is setup. Anything else is refused: a refresh inside the
   * exploit phase cannot be called permissionless in the report.
   */
  phase?: 'setup';
  strategy?: OracleRefreshStrategy;
}

export interface OracleRefreshTxResult {
  tx: Transaction;
  callCount: number;
  /** Assets named by the calls, deduped, in call order. */
  assets: string[];
  /** `pkg::module::function` per call, in order. */
  targets: string[];
  stampImpact: string;
  warnings: string[];
  /** Pre-flight checklist to run around executing this PTB. */
  checklist: string[];
}

function validateRefreshCalls(
  calls: readonly OracleRefreshCallSpec[],
): OracleRefreshCallSpec[] {
  if (!Array.isArray(calls) || calls.length === 0) {
    throw inputError(
      'a refresh PTB needs at least one call — an empty refresh that "succeeds" is how stale prices survive into the exploit phase.',
    );
  }
  if (calls.length > MAX_ORACLE_REFRESH_CALLS) {
    throw inputError(
      `${calls.length} refresh calls exceed the ${MAX_ORACLE_REFRESH_CALLS}-command PTB limit — split the refresh across PTBs and re-assert freshness after the last one.`,
    );
  }
  const normalized = calls.map(oracleRefreshCall);
  for (const call of normalized) {
    if (typeof call.args === 'function') {
      // A callback receives the caller's tx and can add commands before
      // throwing; there is no way to preflight it atomically. Descriptor
      // / raw-argument arrays only, so no half-built refresh PTB.
      throw inputError(
        'oracle refresh calls take descriptor/raw argument arrays, not ' +
          'args callbacks — a callback mutating the caller tx before ' +
          'throwing would leave a partial refresh behind.',
      );
    }
  }
  // Dry-run every call against a scratch tx so a malformed call fails
  // before the caller's transaction is mutated (no half-built PTB).
  const scratch = new Transaction();
  for (const call of normalized) addMoveCall(scratch, call);
  return normalized;
}

function refreshWarnings(calls: readonly OracleRefreshCallSpec[]): string[] {
  const warnings: string[] = [];
  for (const call of calls) {
    const where = call.asset ? `asset ${call.asset}` : `${call.module}::${call.function}`;
    if (!call.priceSource) {
      warnings.push(`${where}: no priceSource recorded — the report must say where the refreshed price came from`);
    }
    if (/for_testing|test_only|mock/i.test(call.function)) {
      warnings.push(
        `${where}: target ${call.module}::${call.function} looks like a test-only entry point — ` +
          'verify it exists on the live package version (Gate 0 hit FunctionNotFound on exactly this shape)',
      );
    }
  }
  const assets = calls.map((c) => c.asset).filter((a): a is string => Boolean(a));
  const dupes = assets.filter((a, i) => assets.indexOf(a) !== i);
  if (dupes.length > 0) {
    warnings.push(`duplicate refresh calls for asset(s) ${[...new Set(dupes)].join(', ')} — last write wins; make sure that is intended`);
  }
  return warnings;
}

/** Append refresh calls to `tx`; returns each call's result handle. */
export function addOracleRefreshCalls(
  tx: Transaction,
  calls: readonly OracleRefreshCallSpec[],
): TransactionResult[] {
  const normalized = validateRefreshCalls(calls);
  return normalized.map((call) => addMoveCall(tx, call));
}

/**
 * Build the setup-phase refresh PTB. Prices, targets, and arguments are
 * entirely caller-supplied (keeper inputs / feeder values at the pin);
 * this only validates, batches, and stamps the honesty requirements.
 */
export function buildOracleRefreshTx(options: BuildOracleRefreshTxOptions): OracleRefreshTxResult {
  if (!options || typeof options !== 'object') {
    throw inputError('buildOracleRefreshTx needs { calls, tx?, sender?, phase?: "setup" }.');
  }
  if (options.phase !== undefined && options.phase !== 'setup') {
    throw inputError(
      `oracle refresh phase must be "setup", got ${JSON.stringify(options.phase)} — ` +
        'refreshing inside the exploit phase and calling it permissionless misstates the PoC; ' +
        'refresh in setup (YELLOW if impersonated), then tag the exploit phase.',
    );
  }
  if (
    options.strategy !== undefined &&
    options.strategy !== 'keeper-ptb-replication' &&
    options.strategy !== 'feeder-impersonation'
  ) {
    throw inputError(
      `oracle refresh strategy ${JSON.stringify(options.strategy)} does not ` +
        'build a refresh PTB — only keeper-ptb-replication / ' +
        'feeder-impersonation refresh; none-needed/repin/investigate-clock ' +
        'must not be stamped onto a refresh.',
    );
  }
  const calls = validateRefreshCalls(options.calls);
  const tx = options.tx ?? new Transaction();
  if (options.sender !== undefined) {
    tx.setSender(normalizeAddress(options.sender, 'sender'));
  }
  for (const call of calls) addMoveCall(tx, call);

  const stampImpact =
    options.strategy === 'keeper-ptb-replication'
      ? 'YELLOW if the keeper is impersonated in setup; GREEN only if refresh is permissionless'
      : options.strategy === 'feeder-impersonation'
        ? 'YELLOW (setup cheatcode)'
        : 'setup-phase refresh; stamp per strategy (impersonation = YELLOW)';
  return {
    tx,
    callCount: calls.length,
    assets: [...new Set(calls.map((c) => c.asset).filter((a): a is string => Boolean(a)))],
    targets: calls.map((c) => `${c.packageId}::${c.module}::${c.function}`),
    stampImpact,
    warnings: refreshWarnings(calls),
    checklist: [
      'Execute this PTB in the setup phase, before tagging the exploit phase.',
      'Record each price source and the pin checkpoint; never refresh to an invented price.',
      'Re-read every refreshed price and assertPricesFresh before the price-dependent leg.',
      'If a call aborts FunctionNotFound, the target is not on the live package — re-resolve the keeper/feeder entry point instead of guessing.',
      `Report the stamp impact honestly: ${stampImpact}.`,
    ],
  };
}

export interface OracleRefreshVerification {
  ok: boolean;
  verdicts: StalenessVerdict[];
  stillUnusable: string[];
  /** Assets whose timestamp did not advance past the pre-refresh reading. */
  notAdvanced: string[];
  message: string;
}

/**
 * Verify a refresh actually landed: every previously-unusable asset must
 * now be fresh AND carry a newer timestamp. A refresh tx that succeeds
 * while writing the same stale timestamp (wrong feed, wrong asset id)
 * is a silent no-op this catches.
 */
export function verifyOracleRefresh(
  before: readonly StalenessVerdict[],
  afterReadings: readonly PriceReadingInput[],
  forkTimestampMs: TimestampInput,
  options: CheckStalenessOptions = {},
): OracleRefreshVerification {
  const verdicts = checkStaleness(afterReadings, forkTimestampMs, options);
  const afterByAsset = new Map(verdicts.map((v) => [v.asset, v]));
  const stillUnusable: string[] = [];
  const notAdvanced: string[] = [];
  if (before.length === 0) {
    return {
      ok: false,
      verdicts,
      stillUnusable: verdicts.filter((v) => !v.usable).map((v) => v.asset),
      notAdvanced,
      message:
        'SuiForge oracle: refresh NOT verified — no pre-refresh readings ' +
        'were supplied, so an empty verification proves nothing.',
    };
  }
  for (const prior of before) {
    const after = afterByAsset.get(prior.asset);
    if (!after || !after.usable) stillUnusable.push(prior.asset);
    if (!prior.usable && after && after.updatedAtMs <= prior.updatedAtMs) {
      notAdvanced.push(prior.asset);
    }
  }
  // Assets present after but absent before are part of the verified
  // state too: a stale extra feed must not ride along unnoticed.
  for (const v of verdicts) {
    if (!v.usable && !stillUnusable.includes(v.asset)) stillUnusable.push(v.asset);
  }
  const ok = stillUnusable.length === 0 && notAdvanced.length === 0;
  return {
    ok,
    verdicts,
    stillUnusable,
    notAdvanced,
    message: ok
      ? `SuiForge oracle: refresh verified — all ${before.length} asset(s) fresh with advanced timestamps.`
      : `SuiForge oracle: refresh did NOT clear the fence — still unusable: ` +
        `${stillUnusable.join(', ') || 'none'}; timestamp not advanced: ${notAdvanced.join(', ') || 'none'}. ` +
        'Check asset-id mapping and that the refresh wrote the feed the protocol reads.',
  };
}

/** verifyOracleRefresh, throwing {@link StaleOracleError} when not ok. */
export function assertOracleRefreshed(
  before: readonly StalenessVerdict[],
  afterReadings: readonly PriceReadingInput[],
  forkTimestampMs: TimestampInput,
  options: CheckStalenessOptions & PlanOracleRefreshOptions = {},
): OracleRefreshVerification {
  const verification = verifyOracleRefresh(before, afterReadings, forkTimestampMs, options);
  if (!verification.ok) {
    throw new StaleOracleError(
      `${verification.message}\n${formatStalenessReport(verification.verdicts)}`,
      verification.verdicts,
      planOracleRefresh(verification.verdicts, options),
    );
  }
  return verification;
}

// ---------------------------------------------------------------------------
// Seed-closure checklist
// ---------------------------------------------------------------------------

export const ORACLE_SEED_CLOSURE_CHECKLIST = [
  'oracle package (live version, not pinned-old)', 'PriceOracle + OracleConfig shared objects',
  'feeder cap + holder address (fetch at pin)', 'keeper update PTB shape (Pyth/Supra inputs)',
  'price validity window per asset', 'asset id -> coin type mapping',
] as const;

export interface OracleSeedClosureItem {
  id: string;
  label: string;
  required: boolean;
  why: string;
  verify: string;
}

export const ORACLE_SEED_CLOSURE_ITEMS: readonly OracleSeedClosureItem[] = [
  {
    id: 'oracle-package',
    label: 'oracle package (live version, not pinned-old)',
    required: true,
    why: 'Entry points move between versions; a guessed/test-only function aborts FunctionNotFound on the live package.',
    verify: 'Resolve the package id from the PriceOracle object type at the pin, not from docs or an old deployment.',
  },
  {
    id: 'price-oracle-objects',
    label: 'PriceOracle + OracleConfig shared objects',
    required: true,
    why: 'The refresh and the price read must touch the same shared objects the protocol reads.',
    verify: 'Seed both ids and confirm their types at the pin; note initial shared versions.',
  },
  {
    id: 'clock-object',
    label: 'Clock object (0x6) timestamp at the pin',
    required: true,
    why: 'Staleness is judged against the fork Clock; without its pin-time value every age is a guess.',
    verify: 'Read 0x6 timestamp_ms at the pinned checkpoint and pass it as forkTimestampMs.',
  },
  {
    id: 'feeder-cap',
    label: 'feeder cap + holder address (fetch at pin)',
    required: false,
    why: 'Required only for the feeder-impersonation strategy; the holder changes over time.',
    verify: 'Fetch the cap owner at the pin; impersonation is setup-only and stamps YELLOW.',
  },
  {
    id: 'keeper-ptb',
    label: 'keeper update PTB shape (Pyth/Supra inputs)',
    required: false,
    why: 'Required only for keeper-PTB replication; signed inputs must be pin-time values.',
    verify: 'Capture a real keeper update tx near the pin and replicate its call shape, not its stale payload.',
  },
  {
    id: 'validity-windows',
    label: 'price validity window per asset',
    required: true,
    why: 'Windows differ per asset/feed; one global guess misjudges freshness (Navi: 15s).',
    verify: 'Read each asset config at the pin; pass validityMsByAsset or per-reading validityMs.',
  },
  {
    id: 'asset-mapping',
    label: 'asset id -> coin type mapping',
    required: true,
    why: 'Refreshing the wrong asset id is a silent no-op; the protocol reads by its own id.',
    verify: 'Map every refreshed asset to the id the lending/AMM code looks up, and verifyOracleRefresh after.',
  },
  {
    id: 'price-source',
    label: 'pin-time price source for every refreshed asset',
    required: true,
    why: 'A refreshed price with no recorded source is indistinguishable from a faked price.',
    verify: 'Record source + timestamp per asset in the setup manifest and the report.',
  },
  {
    id: 'timestamp-units',
    label: 'timestamp unit per feed (ms vs seconds)',
    required: true,
    why: 'Pyth publish times are seconds, Clock/Navi are ms; mixing them fakes staleness or freshness.',
    verify: 'Note the unit per feed; pass timestampUnit explicitly instead of relying on inference.',
  },
] as const;

/** Structured seed-closure checklist (fresh copies; safe to annotate). */
export function oracleSeedClosureChecklist(): OracleSeedClosureItem[] {
  return ORACLE_SEED_CLOSURE_ITEMS.map((item) => ({ ...item }));
}

export interface OracleSeedClosureValidation {
  complete: boolean;
  present: string[];
  /** Required items not provided, by id. */
  missing: string[];
  /** Optional items not provided, by id (strategy-dependent). */
  missingOptional: string[];
}

/**
 * Check a declared seed closure against the checklist. Accepts a record
 * keyed by item id (truthy = seeded) or a list of ids/labels.
 */
export function validateOracleSeedClosure(
  provided: Record<string, unknown> | readonly string[],
): OracleSeedClosureValidation {
  const providedKeys = new Set<string>();
  if (Array.isArray(provided)) {
    for (const entry of provided) providedKeys.add(String(entry).trim().toLowerCase());
  } else if (provided && typeof provided === 'object') {
    for (const [key, value] of Object.entries(provided)) {
      if (value) providedKeys.add(key.trim().toLowerCase());
    }
  } else {
    throw inputError('validateOracleSeedClosure needs a record of seeded ids or a list of ids/labels.');
  }
  const present: string[] = [];
  const missing: string[] = [];
  const missingOptional: string[] = [];
  for (const item of ORACLE_SEED_CLOSURE_ITEMS) {
    // Exact id or full label only: a substring like 'price' or 'oracle'
    // must not mark several distinct closure items as seeded.
    const seeded =
      providedKeys.has(item.id) || providedKeys.has(item.label.toLowerCase());
    if (seeded) present.push(item.id);
    else if (item.required) missing.push(item.id);
    else missingOptional.push(item.id);
  }
  return { complete: missing.length === 0, present, missing, missingOptional };
}

/** Render the checklist + plan as a pre-flight list for logs/reports. */
export function formatOracleRefreshChecklist(plan?: OracleRefreshPlan): string {
  const lines = ['SuiForge oracle seed-closure / refresh checklist:'];
  for (const item of ORACLE_SEED_CLOSURE_ITEMS) {
    lines.push(`  [ ] ${item.label}${item.required ? '' : ' (strategy-dependent)'} — ${item.verify}`);
  }
  if (plan) {
    lines.push(`Plan (${plan.strategy}), stamp: ${plan.stampImpact}`);
    for (const step of plan.steps) lines.push(`  - ${step}`);
    for (const warning of plan.warnings) lines.push(`  ! ${warning}`);
  }
  return lines.join('\n');
}
