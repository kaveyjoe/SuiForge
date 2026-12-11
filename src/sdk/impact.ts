// Impact assertions for SuiForge PoCs.
//
// A finding counts when impact is demonstrated, not asserted. These helpers
// turn the three impact shapes a hunter actually proves on a fork into
// assertions with failure messages that carry the numbers:
//
//   - drain:   expectDrain(before, after, minPct)   — funds left the victim
//              (optional absolute floor / remaining cap, so 99% of dust
//              cannot pass as a vault drain)
//   - frozen:  expectFrozen(controlFn, exploitFn)   — a legit operation that
//              worked in the control now fails after the exploit (one probe
//              or several: withdraw + deposit + liquidate all frozen)
//   - bricked: expectBricked(fn)                    — an operation fails
//              (weaker than expectFrozen: no control proves it ever worked)
//   - delta:   expectBalanceDelta / expectBalanceGain / expectBalanceLoss
//              — exact signed balance movement (attacker profit, victim loss)
//   - works:   expectWorks(fn)                      — selectivity control:
//              an unaffected operation still succeeds, so the freeze is
//              targeted and not just a dead fork / broken setup
//
// plus balanceDelta(before, after) / drainedPct(before, after) for exact
// bigint arithmetic, and async wrappers (measureDelta / expectDrainBy /
// expectBalanceDeltaBy / expectBalanceGainBy / expectBalanceLossBy) that
// read a balance around an action. Every assertion validates its claim
// (thresholds, match pins) before running any supplied function, so a
// malformed claim never fires the exploit first.
//
// This module is deliberately dependency-free and imports nothing from
// ./index.js, so it can be re-exported from the SDK entry point without a
// cycle, and unit-tested with plain closures. Balance readers are passed in
// as functions, e.g.:
//
//   await expectDrainBy(
//     () => fetchBalance(fork, vault, coinType),
//     () => attacker.execute(drainTx),
//     99,
//     { label: 'vault drain' },
//   );
//
// All balance math is exact bigint arithmetic. Percentages are compared as
// rationals, never via float division of the balances, so a drain boundary
// is decided correctly even for balances far beyond Number.MAX_SAFE_INTEGER.

/** A balance in the smallest unit (MIST for SUI): bigint, safe-integer, or decimal string. */
export type BalanceLike = bigint | number | string;

export type ImpactKind = 'drain' | 'frozen' | 'bricked' | 'delta' | 'works';

/** A signed balance change: bigint, safe-integer, or signed decimal string. */
export type SignedDeltaLike = bigint | number | string;

/**
 * Thrown when an impact assertion does not hold. `kind` says which assertion
 * failed and `details` carries the structured numbers behind the message, so
 * a runner/report can render the failure without parsing text.
 */
export class ImpactAssertionError extends Error {
  readonly kind: ImpactKind;
  readonly details: Record<string, unknown>;
  constructor(kind: ImpactKind, message: string, details: Record<string, unknown> = {}) {
    super(message);
    this.name = 'ImpactAssertionError';
    this.kind = kind;
    this.details = details;
  }
}

export interface ImpactOptions {
  /** Human label for the claim, e.g. 'vault drain'. Included in messages. */
  label?: string;
}

function labelPrefix(opts?: ImpactOptions): string {
  return opts?.label ? ` [${opts.label}]` : '';
}

// ---------------------------------------------------------------------------
// Balance coercion + delta
// ---------------------------------------------------------------------------

/**
 * Coerce a BalanceLike to a non-negative bigint, rejecting anything that
 * could silently lose precision (unsafe integers, floats, hex, junk).
 */
export function toBalance(value: BalanceLike, what = 'balance'): bigint {
  if (typeof value === 'bigint') {
    if (value < 0n) {
      throw new TypeError(`SuiForge: ${what} must be >= 0, got ${value}`);
    }
    return value;
  }
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value) || value < 0) {
      throw new TypeError(
        `SuiForge: ${what} as a number must be a non-negative safe integer, ` +
          `got ${value} (pass a bigint for large balances)`,
      );
    }
    return BigInt(value);
  }
  if (typeof value === 'string') {
    const trimmed = value.trim();
    if (!/^\d+$/.test(trimmed)) {
      throw new TypeError(
        `SuiForge: ${what} as a string must be a non-negative decimal integer, ` +
          `got ${JSON.stringify(value)}`,
      );
    }
    return BigInt(trimmed);
  }
  throw new TypeError(
    `SuiForge: ${what} must be a bigint, safe-integer number, or decimal string, ` +
      `got ${typeof value}`,
  );
}

/**
 * Exact signed change `after - before` as a bigint. Positive = gained,
 * negative = lost, 0n = unchanged. Inputs are balances, so both must be
 * >= 0; the delta itself may be negative.
 */
export function balanceDelta(before: BalanceLike, after: BalanceLike): bigint {
  return toBalance(after, 'after balance') - toBalance(before, 'before balance');
}

/**
 * Coerce a SignedDeltaLike to a bigint. Unlike a balance, a delta may be
 * negative; the same precision rules apply (no floats, unsafe integers,
 * hex, or junk strings).
 */
export function toSignedDelta(value: SignedDeltaLike, what = 'expected delta'): bigint {
  if (typeof value === 'bigint') return value;
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value)) {
      throw new TypeError(
        `SuiForge: ${what} as a number must be a safe integer, got ${value} ` +
          `(pass a bigint for large deltas)`,
      );
    }
    return BigInt(value);
  }
  if (typeof value === 'string') {
    const trimmed = value.trim();
    if (!/^[+-]?\d+$/.test(trimmed)) {
      throw new TypeError(
        `SuiForge: ${what} as a string must be a signed decimal integer, ` +
          `got ${JSON.stringify(value)}`,
      );
    }
    return BigInt(trimmed);
  }
  throw new TypeError(
    `SuiForge: ${what} must be a bigint, safe-integer number, or signed ` +
      `decimal string, got ${typeof value}`,
  );
}

function formatSigned(value: bigint): string {
  return value > 0n ? `+${value}` : `${value}`;
}

// ---------------------------------------------------------------------------
// Balance delta assertions
// ---------------------------------------------------------------------------

export interface BalanceDeltaResult {
  before: bigint;
  after: bigint;
  /** after - before, exact bigint; positive = gained, negative = lost. */
  delta: bigint;
}

export interface BalanceDeltaOptions extends ImpactOptions {
  /**
   * Allowed absolute deviation from the expected delta (default 0 = exact).
   * For gas-noise on the measured account; keep it small and explicit —
   * a loose tolerance can hide a shortfall in the claimed impact.
   */
  tolerance?: BalanceLike;
}

export interface ExpectBalanceDeltaResult extends BalanceDeltaResult {
  expected: bigint;
  /** delta - expected; 0n on an exact match. */
  difference: bigint;
  tolerance: bigint;
}

/**
 * Assert the exact signed balance change:
 *
 *   expectBalanceDelta(attackerBefore, attackerAfter, 995_000n);
 *   expectBalanceDelta(victimBefore, victimAfter, -995_000n, { label: 'victim' });
 *
 * `expected` is signed. `opts.tolerance` (default 0) permits a bounded
 * deviation, e.g. for gas paid from the measured account. Returns the
 * measured numbers for reporting.
 */
export function expectBalanceDelta(
  before: BalanceLike,
  after: BalanceLike,
  expected: SignedDeltaLike,
  opts?: BalanceDeltaOptions,
): ExpectBalanceDeltaResult {
  const beforeBal = toBalance(before, 'before balance');
  const afterBal = toBalance(after, 'after balance');
  const expectedDelta = toSignedDelta(expected);
  const tolerance =
    opts?.tolerance === undefined ? 0n : toBalance(opts.tolerance, 'tolerance');
  const delta = afterBal - beforeBal;
  const difference = delta - expectedDelta;
  const result: ExpectBalanceDeltaResult = {
    before: beforeBal,
    after: afterBal,
    delta,
    expected: expectedDelta,
    difference,
    tolerance,
  };
  const deviation = difference < 0n ? -difference : difference;
  if (deviation <= tolerance) return result;
  throw new ImpactAssertionError(
    'delta',
    `SuiForge expectBalanceDelta${labelPrefix(opts)}: expected balance delta ` +
      `of ${formatSigned(expectedDelta)}` +
      (tolerance > 0n ? ` (±${tolerance})` : '') +
      `, but delta was ${formatSigned(delta)} ` +
      `(before=${beforeBal}, after=${afterBal}, difference=${formatSigned(difference)})`,
    { ...result },
  );
}

export interface ExpectBalanceGainResult extends BalanceDeltaResult {
  minGain: bigint;
  /** delta - minGain; >= 0 on success. */
  excess: bigint;
}

/**
 * Assert the balance gained at least `minGain` — the attacker-profit half
 * of a drain claim. `minGain` of 0 only proves "did not lose"; pass a
 * positive floor to prove profit.
 */
export function expectBalanceGain(
  before: BalanceLike,
  after: BalanceLike,
  minGain: BalanceLike,
  opts?: ImpactOptions,
): ExpectBalanceGainResult {
  const beforeBal = toBalance(before, 'before balance');
  const afterBal = toBalance(after, 'after balance');
  const floor = toBalance(minGain, 'minGain');
  const delta = afterBal - beforeBal;
  const result: ExpectBalanceGainResult = {
    before: beforeBal,
    after: afterBal,
    delta,
    minGain: floor,
    excess: delta - floor,
  };
  if (delta >= floor) return result;
  const why =
    delta < 0n
      ? `balance fell by ${-delta} instead of gaining`
      : delta === 0n
        ? 'balance was unchanged'
        : `only gained ${delta}`;
  throw new ImpactAssertionError(
    'delta',
    `SuiForge expectBalanceGain${labelPrefix(opts)}: expected a gain of at ` +
      `least ${floor}, but ${why} (before=${beforeBal}, after=${afterBal}, ` +
      `delta=${formatSigned(delta)}, shortfall=${floor - delta})`,
    { ...result, shortfall: floor - delta },
  );
}

export interface ExpectBalanceLossResult extends BalanceDeltaResult {
  /** before - after; >= minLoss on success. */
  loss: bigint;
  minLoss: bigint;
  /** loss - minLoss; >= 0 on success. */
  excess: bigint;
}

/**
 * Assert the balance lost at least `minLoss` in absolute terms — the
 * victim half of a drain claim when a percentage alone would be dust.
 * `minLoss` of 0 only proves "did not gain".
 */
export function expectBalanceLoss(
  before: BalanceLike,
  after: BalanceLike,
  minLoss: BalanceLike,
  opts?: ImpactOptions,
): ExpectBalanceLossResult {
  const beforeBal = toBalance(before, 'before balance');
  const afterBal = toBalance(after, 'after balance');
  const floor = toBalance(minLoss, 'minLoss');
  const delta = afterBal - beforeBal;
  const loss = beforeBal - afterBal;
  const result: ExpectBalanceLossResult = {
    before: beforeBal,
    after: afterBal,
    delta,
    loss,
    minLoss: floor,
    excess: loss - floor,
  };
  if (loss >= floor) return result;
  const why =
    loss < 0n
      ? `balance gained ${-loss} instead of losing`
      : loss === 0n
        ? 'balance was unchanged'
        : `only lost ${loss}`;
  throw new ImpactAssertionError(
    'delta',
    `SuiForge expectBalanceLoss${labelPrefix(opts)}: expected a loss of at ` +
      `least ${floor}, but ${why} (before=${beforeBal}, after=${afterBal}, ` +
      `delta=${formatSigned(delta)}, shortfall=${floor - loss})`,
    { ...result, shortfall: floor - loss },
  );
}

// ---------------------------------------------------------------------------
// expectDrain
// ---------------------------------------------------------------------------

export interface DrainOptions extends ImpactOptions {
  /**
   * Absolute floor on the drained amount, in addition to `minPct`. Stops
   * "99% drained" of a dust balance from passing as a vault drain.
   */
  minDrained?: BalanceLike;
  /**
   * Cap on what may remain (`after`), in addition to `minPct`. Equivalent
   * to a drained floor of `before - maxRemaining` when that is positive.
   */
  maxRemaining?: BalanceLike;
}

export interface DrainResult {
  before: bigint;
  after: bigint;
  /** Alias of `after`: what is left in the victim. */
  remaining: bigint;
  /** before - after; >= 0 on success. */
  drained: bigint;
  /** Drained share of `before` as a percentage (0-100), 6 decimal places. */
  drainedPct: number;
  minPct: number;
  /** Minimum drained amount satisfying pct + floor + cap combined. */
  requiredDrained: bigint;
  /** requiredDrained - drained, floored at 0; 0n on success. */
  shortfall: bigint;
}

/**
 * Parse a finite decimal (including exponent form, e.g. 1e-4) into an exact
 * rational numerator/denominator, so percentage comparisons stay in bigint.
 */
function decimalToRational(value: number): { num: bigint; den: bigint } {
  const text = String(value);
  const match = /^([+-]?\d+)(?:\.(\d+))?(?:[eE]([+-]?\d+))?$/.exec(text);
  if (!match) {
    throw new TypeError(`SuiForge: cannot parse percentage ${text}`);
  }
  const [, intPart, fracPart = '', expPart] = match;
  let num = BigInt(intPart + fracPart);
  let den = 10n ** BigInt(fracPart.length);
  const exp = expPart === undefined ? 0 : Number(expPart);
  if (exp > 0) num *= 10n ** BigInt(exp);
  if (exp < 0) den *= 10n ** BigInt(-exp);
  return { num, den };
}

function validateMinPct(minPct: number): void {
  if (typeof minPct !== 'number' || !Number.isFinite(minPct) || minPct < 0 || minPct > 100) {
    throw new TypeError(
      `SuiForge expectDrain: minPct must be a finite number between 0 and 100, got ${minPct}`,
    );
  }
}

/** Drained percentage with 6 decimal places, computed in bigint (floor). */
function drainedPctOf(before: bigint, drained: bigint): number {
  if (before === 0n) return 0;
  // percent * 1e6, floored (bigint division truncates toward zero, so
  // adjust the negative case — drained < 0 when the balance grew).
  const numerator = drained * 100_000_000n;
  let scaled = numerator / before;
  if (numerator % before !== 0n && numerator < 0n) scaled -= 1n;
  return Number(scaled) / 1_000_000;
}

/**
 * Drained share of `before` as a percentage with 6 decimal places, exact
 * bigint arithmetic (floor). Negative when the balance grew. A zero
 * `before` with a zero `after` is 0; zero `before` with funds appearing
 * has no meaningful percentage and throws instead of inventing one.
 */
export function drainedPct(before: BalanceLike, after: BalanceLike): number {
  const beforeBal = toBalance(before, 'before balance');
  const afterBal = toBalance(after, 'after balance');
  if (beforeBal === 0n) {
    if (afterBal === 0n) return 0;
    throw new TypeError(
      `SuiForge drainedPct: before balance is 0 but after is ${afterBal}, ` +
        `so a drained percentage is undefined`,
    );
  }
  return drainedPctOf(beforeBal, beforeBal - afterBal);
}

function parseDrainOptions(opts?: DrainOptions): {
  minDrained?: bigint;
  maxRemaining?: bigint;
} {
  return {
    minDrained:
      opts?.minDrained === undefined
        ? undefined
        : toBalance(opts.minDrained, 'minDrained'),
    maxRemaining:
      opts?.maxRemaining === undefined
        ? undefined
        : toBalance(opts.maxRemaining, 'maxRemaining'),
  };
}

function formatPct(pct: number): string {
  // Trim trailing zeros: 99.900000 -> "99.9", 100 -> "100".
  return String(Number(pct.toFixed(6)));
}

/**
 * Assert at least `minPct` percent of `before` is gone in `after`:
 *
 *   expectDrain(vaultBefore, vaultAfter, 99); // >= 99% drained
 *
 * The boundary is inclusive and exact: draining precisely minPct passes,
 * one smallest-unit short fails, at any balance magnitude. `minPct` may be
 * fractional (99.5, 0.1). `opts.minDrained` adds an absolute floor and
 * `opts.maxRemaining` a cap on what may be left, so a percentage of dust
 * cannot pass. A zero `before` can never prove a drain for minPct > 0
 * (there was nothing to take), so it fails rather than passing vacuously.
 * Failure messages name the shortfall: how much more had to leave.
 * Returns the measured numbers for reporting.
 */
export function expectDrain(
  before: BalanceLike,
  after: BalanceLike,
  minPct: number,
  opts?: DrainOptions,
): DrainResult {
  validateMinPct(minPct);
  const { minDrained, maxRemaining } = parseDrainOptions(opts);
  const beforeBal = toBalance(before, 'before balance');
  const afterBal = toBalance(after, 'after balance');
  const drained = beforeBal - afterBal;
  const pct = drainedPctOf(beforeBal, drained);

  // Minimum drained satisfying the percentage, exact rational ceiling:
  // drained / before >= minPct / 100  <=>  drained >= before*num/(100*den).
  const { num, den } = decimalToRational(minPct);
  const pctRequired =
    beforeBal === 0n ? 0n : (beforeBal * num + 100n * den - 1n) / (100n * den);
  let requiredDrained = pctRequired;
  if (minDrained !== undefined && minDrained > requiredDrained) {
    requiredDrained = minDrained;
  }
  if (maxRemaining !== undefined && beforeBal - maxRemaining > requiredDrained) {
    requiredDrained = beforeBal - maxRemaining;
  }
  const shortfall = requiredDrained > drained ? requiredDrained - drained : 0n;
  const result: DrainResult = {
    before: beforeBal,
    after: afterBal,
    remaining: afterBal,
    drained,
    drainedPct: pct,
    minPct,
    requiredDrained,
    shortfall,
  };

  const ok =
    beforeBal === 0n
      ? minPct === 0 && afterBal === 0n && requiredDrained === 0n
      : drained >= requiredDrained;
  if (ok) return result;

  const reasons: string[] = [];
  if (beforeBal === 0n) {
    reasons.push('before balance is 0, so no drain can be demonstrated');
  } else if (afterBal > beforeBal) {
    reasons.push('balance increased instead of draining');
  } else if (drained < pctRequired) {
    reasons.push(`only ${formatPct(pct)}% drained`);
  }
  if (minDrained !== undefined && drained < minDrained) {
    reasons.push(`drained ${drained} is below the absolute floor ${minDrained}`);
  }
  if (maxRemaining !== undefined && afterBal > maxRemaining) {
    reasons.push(`remaining ${afterBal} exceeds the cap ${maxRemaining}`);
  }
  if (reasons.length === 0) reasons.push(`only ${formatPct(pct)}% drained`);
  const needed =
    requiredDrained > beforeBal
      ? `needed drained >= ${requiredDrained}, which exceeds the before balance`
      : `needed drained >= ${requiredDrained} (remaining <= ${beforeBal - requiredDrained})`;
  throw new ImpactAssertionError(
    'drain',
    `SuiForge expectDrain${labelPrefix(opts)}: expected at least ` +
      `${formatPct(minPct)}% drained, but ${reasons.join('; ')} ` +
      `(before=${beforeBal}, after=${afterBal}, drained=${drained}, ` +
      `shortfall=${shortfall}; ${needed})`,
    { ...result },
  );
}

// ---------------------------------------------------------------------------
// Failure detection shared by expectBricked / expectFrozen
// ---------------------------------------------------------------------------

export interface BrickedOptions extends ImpactOptions {
  /**
   * Pin the expected failure: a Move abort code (number), or a substring /
   * RegExp the failure message or abort description must match. Strongly
   * recommended — without it, any throw (including an infra/RPC error)
   * counts as "bricked".
   */
  match?: number | string | RegExp;
}

type Outcome =
  | { ok: true; value: any }
  | { ok: false; error: any; message: string; abortCode?: bigint };

/**
 * Validate a `match` pin before any supplied function runs, so a malformed
 * claim cannot fire the exploit/control first and only then complain.
 */
function validateMatch(match: number | string | RegExp | undefined, who: string): void {
  if (match === undefined || match instanceof RegExp) return;
  if (typeof match === 'number') {
    if (!Number.isSafeInteger(match) || match < 0) {
      throw new TypeError(
        `SuiForge ${who}: match as a number must be a non-negative safe ` +
          `integer abort code, got ${match}`,
      );
    }
    return;
  }
  if (typeof match === 'string') {
    if (match.length === 0) {
      throw new TypeError(`SuiForge ${who}: match as a string must not be empty`);
    }
    return;
  }
  throw new TypeError(
    `SuiForge ${who}: match must be an abort code number, substring, or ` +
      `RegExp, got ${typeof match}`,
  );
}

function coerceAbortCode(raw: unknown): bigint | undefined {
  if (typeof raw === 'bigint') return raw >= 0n ? raw : undefined;
  if (typeof raw === 'number') {
    return Number.isSafeInteger(raw) && raw >= 0 ? BigInt(raw) : undefined;
  }
  if (typeof raw === 'string' && /^\d+$/.test(raw.trim())) {
    return BigInt(raw.trim());
  }
  return undefined;
}

/**
 * Pull a Move abort code out of the shapes failures actually arrive in:
 * structured fields (including a `cause` chain), then common message
 * spellings. A generic `error.code` is deliberately NOT read — that is
 * usually an RPC/transport code, not a Move abort.
 */
function extractAbortCode(error: any, message?: string): bigint | undefined {
  let current: any = error;
  for (let depth = 0; depth < 4 && current && typeof current === 'object'; depth++) {
    const code =
      coerceAbortCode(current.abortCode) ??
      coerceAbortCode(current.abort_code) ??
      coerceAbortCode(current.moveAbortCode) ??
      coerceAbortCode(current.errorDetails?.abort?.abortCode) ??
      coerceAbortCode(current.errorDetails?.abort?.abort_code) ??
      coerceAbortCode(current.error?.abortCode) ??
      coerceAbortCode(current.error?.abort_code) ??
      coerceAbortCode(current.error?.errorDetails?.abort?.abortCode);
    if (code !== undefined) return code;
    current = current.cause;
  }
  if (message) {
    const patterns = [
      /MoveAbort\([^)]*?,\s*(\d+)\s*\)/,
      /abort(?:ed)?(?:\s+with)?\s+code[:\s#]+(\d+)(?![\d.])/i,
      /abort_code[:=\s]+(\d+)(?![\d.])/i,
      /\babort(?:ed)?\s+(\d+)(?![\d.])/i,
    ];
    for (const pattern of patterns) {
      const found = pattern.exec(message);
      if (found) return BigInt(found[1]);
    }
  }
  return undefined;
}

/**
 * Does a resolved execute() result represent an aborted transaction? Actor
 * execution normally throws on abort, but some paths resolve with a failure
 * status; both shapes count as failure here (mirrors expectAbort).
 */
function abortInfoOf(result: any): { message: string; abortCode?: bigint } | null {
  const candidates = [
    result?.effects?.status,
    result?.transaction?.effects?.status,
    result?.status,
  ];
  for (const status of candidates) {
    if (!status || typeof status !== 'object') continue;
    const failed =
      status.success === false ||
      status.status === 'failure' ||
      status.status === 'failed' ||
      (status.error !== undefined && status.error !== null);
    if (!failed) continue;
    const error = status.error;
    const description =
      (typeof error === 'string' ? error : error?.description) ??
      status.description ??
      'transaction aborted';
    const abortCode =
      extractAbortCode(error, typeof description === 'string' ? description : undefined) ??
      coerceAbortCode(status.abortCode) ??
      coerceAbortCode(status.abort_code);
    return {
      message:
        `transaction aborted${abortCode !== undefined ? ` with abort code ${abortCode}` : ''}` +
        `: ${description}`,
      abortCode,
    };
  }
  return null;
}

async function runOutcome(fn: () => any): Promise<Outcome> {
  let value: any;
  try {
    value = await fn();
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    return { ok: false, error, message, abortCode: extractAbortCode(error, message) };
  }
  const abort = abortInfoOf(value);
  if (abort) {
    return { ok: false, error: value, message: abort.message, abortCode: abort.abortCode };
  }
  return { ok: true, value };
}

function digestOf(value: any): string | undefined {
  const digest = value?.digest ?? value?.transaction?.digest;
  return typeof digest === 'string' ? digest : undefined;
}

function matchesFailure(outcome: Extract<Outcome, { ok: false }>, match: number | string | RegExp): boolean {
  if (typeof match === 'number') {
    return outcome.abortCode !== undefined && outcome.abortCode === BigInt(match);
  }
  if (match instanceof RegExp) {
    // Clone without g/y: a global/sticky RegExp is stateful (lastIndex),
    // so reusing the caller's object across probes could flip a match
    // to a miss. The caller's RegExp is left untouched.
    const flags = match.flags.replace(/[gy]/g, '');
    return new RegExp(match.source, flags).test(outcome.message);
  }
  return outcome.message.includes(match);
}

function describeMatch(match: number | string | RegExp): string {
  return typeof match === 'number' ? `abort code ${match}` : String(match);
}

// ---------------------------------------------------------------------------
// expectBricked
// ---------------------------------------------------------------------------

/**
 * Assert `fn` fails: it throws/rejects, or resolves with an aborted
 * transaction result. Returns the error (or aborted result) for inspection.
 *
 * This is the weak form: it proves the operation fails now, not that it ever
 * worked. Prefer expectFrozen (control + exploit pair) for a freezing claim,
 * and pin `opts.match` so an unrelated infra error cannot fake a brick.
 */
export async function expectBricked(
  fn: () => any,
  opts?: BrickedOptions,
): Promise<any> {
  if (typeof fn !== 'function') {
    throw new TypeError(`SuiForge expectBricked: fn must be a function, got ${typeof fn}`);
  }
  validateMatch(opts?.match, 'expectBricked');
  const outcome = await runOutcome(fn);
  if (outcome.ok) {
    const digest = digestOf(outcome.value);
    throw new ImpactAssertionError(
      'bricked',
      `SuiForge expectBricked${labelPrefix(opts)}: expected the operation to ` +
        `fail (bricked/frozen), but it succeeded` +
        (digest ? ` (digest ${digest})` : ''),
      { digest },
    );
  }
  if (opts?.match !== undefined && !matchesFailure(outcome, opts.match)) {
    throw new ImpactAssertionError(
      'bricked',
      `SuiForge expectBricked${labelPrefix(opts)}: operation failed, but not ` +
        `as expected: wanted ${describeMatch(opts.match)}, got: ${outcome.message}`,
      { abortCode: outcome.abortCode, message: outcome.message },
    );
  }
  return outcome.error;
}

/**
 * Assert `fn` succeeds: it resolves and is not an aborted transaction
 * result. Returns its value.
 *
 * The selectivity control for a freezing claim: after the exploit, an
 * unaffected operation (another user, another market, a plain transfer)
 * still working proves the brick is targeted — not a dead fork, a broken
 * setup, or an RPC outage wearing a freeze costume:
 *
 *   await expectFrozen(control, exploit, { probeFn: withdraw });
 *   await expectWorks(() => otherUser.execute(transferTx),
 *     { label: 'unaffected user still works' });
 */
export async function expectWorks(fn: () => any, opts?: ImpactOptions): Promise<any> {
  if (typeof fn !== 'function') {
    throw new TypeError(`SuiForge expectWorks: fn must be a function, got ${typeof fn}`);
  }
  const outcome = await runOutcome(fn);
  if (!outcome.ok) {
    throw new ImpactAssertionError(
      'works',
      `SuiForge expectWorks${labelPrefix(opts)}: expected the operation to ` +
        `succeed (control/selectivity check), but it failed: ${outcome.message}`,
      { message: outcome.message, abortCode: outcome.abortCode },
    );
  }
  return outcome.value;
}

// ---------------------------------------------------------------------------
// expectFrozen (control / exploit pair)
// ---------------------------------------------------------------------------

export interface FrozenOptions extends BrickedOptions {
  /**
   * Legitimate operation to retry after the exploit. When provided,
   * `exploitFn` is the attack itself and must succeed, then `probeFn` must
   * fail. When omitted, `exploitFn` must itself fail — i.e. its closure
   * performs the exploit and then retries the legitimate operation.
   */
  probeFn?: () => any;
  /** Alias for probeFn. */
  probe?: () => any;
  /**
   * Several legitimate operations that must ALL fail after the exploit
   * (e.g. withdraw, deposit, and liquidate are all frozen). Mutually
   * exclusive with probeFn/probe. `opts.match` pins every probe's failure.
   * Probes run sequentially in order; the first one that succeeds (or
   * fails the wrong way) fails the assertion, naming its position.
   */
  probes?: Array<() => any>;
}

/** Structured record of one expected failure inside expectFrozen. */
export interface FrozenFailure {
  phase: 'exploit' | 'probe';
  /** 1-based probe position; only set in multi-probe mode. */
  probeIndex?: number;
  message: string;
  abortCode?: bigint;
}

export interface FrozenResult {
  /** Control return value (the operation working before the exploit). */
  control: any;
  /** Exploit return value (probe mode) or its error/aborted result. */
  exploit: any;
  /** First probe error/aborted result; only set in probe mode. */
  probe?: any;
  /** Every probe error/aborted result; only set in probe mode. */
  probes?: any[];
  /** Structured failure(s) that proved the freeze, for reporting. */
  failures: FrozenFailure[];
}

/**
 * Prove a freezing/bricking impact with a control/exploit pair:
 *
 *   // Pair form: control works, exploit-then-retry fails.
 *   await expectFrozen(
 *     () => user.execute(withdrawTx),
 *     async () => { await attacker.execute(freezeTx); await user.execute(withdrawTx); },
 *     { label: 'withdrawals frozen' },
 *   );
 *
 *   // Probe form: control works, exploit lands, retry fails.
 *   await expectFrozen(
 *     () => user.execute(withdrawTx),
 *     () => attacker.execute(freezeTx),
 *     { probeFn: () => user.execute(withdrawTx) },
 *   );
 *
 *   // Multi-probe form: every legitimate operation must fail afterwards.
 *   await expectFrozen(control, exploit, {
 *     probes: [withdraw, deposit, liquidate],
 *     match: 7,
 *   });
 *
 * The control runs first and MUST succeed — if it fails, the claim is
 * unproven (broken setup looks exactly like a freeze) and the exploit is
 * not run. Steps run strictly sequentially; state is shared, so use
 * fork.snapshot()/revert() or distinct accounts if the control mutates
 * state the exploit depends on. `opts.match` pins the expected failure of
 * the exploit-side retry/probe, as in expectBricked.
 */
export async function expectFrozen(
  controlFn: () => any,
  exploitFn: () => any,
  opts?: FrozenOptions,
): Promise<FrozenResult> {
  if (typeof controlFn !== 'function' || typeof exploitFn !== 'function') {
    throw new TypeError(
      'SuiForge expectFrozen: controlFn and exploitFn must both be functions',
    );
  }
  validateMatch(opts?.match, 'expectFrozen');
  const probeFn = opts?.probeFn ?? opts?.probe;
  if (probeFn !== undefined && typeof probeFn !== 'function') {
    throw new TypeError('SuiForge expectFrozen: probeFn must be a function');
  }
  if (opts?.probes !== undefined) {
    if (probeFn !== undefined) {
      throw new TypeError(
        'SuiForge expectFrozen: pass either probeFn or probes, not both',
      );
    }
    if (
      !Array.isArray(opts.probes) ||
      opts.probes.length === 0 ||
      opts.probes.some((probe) => typeof probe !== 'function')
    ) {
      throw new TypeError(
        'SuiForge expectFrozen: probes must be a non-empty array of functions',
      );
    }
  }
  const probeFns: Array<() => any> | undefined =
    opts?.probes ?? (probeFn !== undefined ? [probeFn] : undefined);

  const control = await runOutcome(controlFn);
  if (!control.ok) {
    throw new ImpactAssertionError(
      'frozen',
      `SuiForge expectFrozen${labelPrefix(opts)}: control operation failed, ` +
        `so a freeze cannot be proven (the setup may simply be broken); ` +
        `exploit was not run. Control failure: ${control.message}`,
      { phase: 'control', message: control.message, abortCode: control.abortCode },
    );
  }

  const exploit = await runOutcome(exploitFn);

  if (probeFns === undefined) {
    // Pair form: exploitFn (exploit + retry) must fail.
    if (exploit.ok) {
      const digest = digestOf(exploit.value);
      throw new ImpactAssertionError(
        'frozen',
        `SuiForge expectFrozen${labelPrefix(opts)}: control succeeded but the ` +
          `exploit-side attempt also succeeded, so nothing is frozen` +
          (digest ? ` (digest ${digest})` : '') +
          '. If exploitFn only performs the attack, pass opts.probeFn to ' +
          'retry the legitimate operation after it.',
        { phase: 'exploit', digest },
      );
    }
    if (opts?.match !== undefined && !matchesFailure(exploit, opts.match)) {
      throw new ImpactAssertionError(
        'frozen',
        `SuiForge expectFrozen${labelPrefix(opts)}: exploit-side attempt ` +
          `failed, but not as expected: wanted ${describeMatch(opts.match)}, ` +
          `got: ${exploit.message}`,
        { phase: 'exploit', message: exploit.message, abortCode: exploit.abortCode },
      );
    }
    return {
      control: control.value,
      exploit: exploit.error,
      failures: [
        { phase: 'exploit', message: exploit.message, abortCode: exploit.abortCode },
      ],
    };
  }

  // Probe form: exploit must land, then every legitimate operation must fail.
  if (!exploit.ok) {
    throw new ImpactAssertionError(
      'frozen',
      `SuiForge expectFrozen${labelPrefix(opts)}: exploit itself failed, so ` +
        `a freeze cannot be proven; probe was not run. ` +
        `Exploit failure: ${exploit.message}`,
      { phase: 'exploit', message: exploit.message, abortCode: exploit.abortCode },
    );
  }
  const multi = probeFns.length > 1;
  const probeErrors: any[] = [];
  const failures: FrozenFailure[] = [];
  for (let i = 0; i < probeFns.length; i++) {
    const where = multi ? `probe ${i + 1} of ${probeFns.length}` : 'the legitimate operation';
    const probe = await runOutcome(probeFns[i]);
    if (probe.ok) {
      const digest = digestOf(probe.value);
      throw new ImpactAssertionError(
        'frozen',
        `SuiForge expectFrozen${labelPrefix(opts)}: control succeeded and the ` +
          `exploit landed, but ${where} still succeeded ` +
          `afterwards, so nothing is frozen` +
          (digest ? ` (digest ${digest})` : ''),
        { phase: 'probe', probeIndex: multi ? i + 1 : undefined, digest },
      );
    }
    if (opts?.match !== undefined && !matchesFailure(probe, opts.match)) {
      throw new ImpactAssertionError(
        'frozen',
        `SuiForge expectFrozen${labelPrefix(opts)}: ${where} ` +
          `failed after the exploit, but not as expected: wanted ` +
          `${describeMatch(opts.match)}, got: ${probe.message}`,
        {
          phase: 'probe',
          probeIndex: multi ? i + 1 : undefined,
          message: probe.message,
          abortCode: probe.abortCode,
        },
      );
    }
    probeErrors.push(probe.error);
    failures.push({
      phase: 'probe',
      probeIndex: multi ? i + 1 : undefined,
      message: probe.message,
      abortCode: probe.abortCode,
    });
  }
  return {
    control: control.value,
    exploit: exploit.value,
    probe: probeErrors[0],
    probes: probeErrors,
    failures,
  };
}

// ---------------------------------------------------------------------------
// Async balance helpers
// ---------------------------------------------------------------------------

export interface MeasureDeltaResult<T = any> {
  before: bigint;
  after: bigint;
  /** after - before, exact bigint. */
  delta: bigint;
  /** Return value of the measured action. */
  result: T;
}

/**
 * Read a balance, run `fn`, read it again, and report the exact delta:
 *
 *   const { delta } = await measureDelta(
 *     () => fetchBalance(fork, attacker.address, coinType),
 *     () => attacker.execute(exploitTx),
 *   );
 *
 * If `fn` throws, the error propagates and no delta is reported — the
 * post-state is unknown, so a number would be a guess. A resolved
 * aborted-transaction result likewise throws: gas-only movement from a
 * failed action is not impact.
 */
export async function measureDelta<T = any>(
  readBalance: () => Promise<BalanceLike> | BalanceLike,
  fn: () => Promise<T> | T,
): Promise<MeasureDeltaResult<T>> {
  if (typeof readBalance !== 'function' || typeof fn !== 'function') {
    throw new TypeError(
      'SuiForge measureDelta: readBalance and fn must both be functions',
    );
  }
  const before = toBalance(await readBalance(), 'before balance');
  const result = await fn();
  const abort = abortInfoOf(result);
  if (abort) {
    // A resolved-but-aborted tx (gas-only balance movement) must not
    // satisfy a drain/loss/gain claim as if the action had landed.
    throw new ImpactAssertionError(
      'delta',
      `SuiForge measureDelta: action aborted, so no impact delta is ` +
        `reported: ${abort.message}`,
      { before, abortCode: abort.abortCode, message: abort.message },
    );
  }
  const after = toBalance(await readBalance(), 'after balance');
  return { before, after, delta: after - before, result };
}

/**
 * Async expectDrain: read the victim balance, run the exploit, read again,
 * and assert at least `minPct` percent was drained. Returns the drain
 * measurement plus the exploit's return value.
 */
export async function expectDrainBy<T = any>(
  readBalance: () => Promise<BalanceLike> | BalanceLike,
  fn: () => Promise<T> | T,
  minPct: number,
  opts?: DrainOptions,
): Promise<DrainResult & { result: T }> {
  validateMinPct(minPct); // fail before running the exploit on a bad claim
  parseDrainOptions(opts);
  const { before, after, result } = await measureDelta(readBalance, fn);
  const drain = expectDrain(before, after, minPct, opts);
  return { ...drain, result };
}

/**
 * Async expectBalanceDelta: read the balance, run the action, read again,
 * and assert the exact signed change. The claim is validated before the
 * action runs.
 */
export async function expectBalanceDeltaBy<T = any>(
  readBalance: () => Promise<BalanceLike> | BalanceLike,
  fn: () => Promise<T> | T,
  expected: SignedDeltaLike,
  opts?: BalanceDeltaOptions,
): Promise<ExpectBalanceDeltaResult & { result: T }> {
  toSignedDelta(expected); // validate the claim before running the action
  if (opts?.tolerance !== undefined) toBalance(opts.tolerance, 'tolerance');
  const { before, after, result } = await measureDelta(readBalance, fn);
  return { ...expectBalanceDelta(before, after, expected, opts), result };
}

/**
 * Async expectBalanceGain: assert the measured account gained at least
 * `minGain` across the action — e.g. attacker profit around an exploit.
 */
export async function expectBalanceGainBy<T = any>(
  readBalance: () => Promise<BalanceLike> | BalanceLike,
  fn: () => Promise<T> | T,
  minGain: BalanceLike,
  opts?: ImpactOptions,
): Promise<ExpectBalanceGainResult & { result: T }> {
  toBalance(minGain, 'minGain'); // validate the claim before running the action
  const { before, after, result } = await measureDelta(readBalance, fn);
  return { ...expectBalanceGain(before, after, minGain, opts), result };
}

/**
 * Async expectBalanceLoss: assert the measured account lost at least
 * `minLoss` across the action — e.g. victim loss around an exploit.
 */
export async function expectBalanceLossBy<T = any>(
  readBalance: () => Promise<BalanceLike> | BalanceLike,
  fn: () => Promise<T> | T,
  minLoss: BalanceLike,
  opts?: ImpactOptions,
): Promise<ExpectBalanceLossResult & { result: T }> {
  toBalance(minLoss, 'minLoss'); // validate the claim before running the action
  const { before, after, result } = await measureDelta(readBalance, fn);
  return { ...expectBalanceLoss(before, after, minLoss, opts), result };
}
