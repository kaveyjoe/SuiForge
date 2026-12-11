// Impact assertions for ForkSUI PoCs.
//
// A finding counts when impact is demonstrated, not asserted. These helpers
// turn the three impact shapes a hunter actually proves on a fork into
// assertions with failure messages that carry the numbers:
//
//   - drain:   expectDrain(before, after, minPct)   — funds left the victim
//   - frozen:  expectFrozen(controlFn, exploitFn)   — a legit operation that
//              worked in the control now fails after the exploit
//   - bricked: expectBricked(fn)                    — an operation fails
//              (weaker than expectFrozen: no control proves it ever worked)
//
// plus balanceDelta(before, after) for exact bigint arithmetic, and async
// wrappers (measureDelta / expectDrainBy) that read a balance around an
// action.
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

export type ImpactKind = 'drain' | 'frozen' | 'bricked' | 'delta';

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
      throw new TypeError(`ForkSUI: ${what} must be >= 0, got ${value}`);
    }
    return value;
  }
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value) || value < 0) {
      throw new TypeError(
        `ForkSUI: ${what} as a number must be a non-negative safe integer, ` +
          `got ${value} (pass a bigint for large balances)`,
      );
    }
    return BigInt(value);
  }
  if (typeof value === 'string') {
    const trimmed = value.trim();
    if (!/^\d+$/.test(trimmed)) {
      throw new TypeError(
        `ForkSUI: ${what} as a string must be a non-negative decimal integer, ` +
          `got ${JSON.stringify(value)}`,
      );
    }
    return BigInt(trimmed);
  }
  throw new TypeError(
    `ForkSUI: ${what} must be a bigint, safe-integer number, or decimal string, ` +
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

// ---------------------------------------------------------------------------
// expectDrain
// ---------------------------------------------------------------------------

export interface DrainResult {
  before: bigint;
  after: bigint;
  /** before - after; >= 0 on success. */
  drained: bigint;
  /** Drained share of `before` as a percentage (0-100), 6 decimal places. */
  drainedPct: number;
  minPct: number;
}

/**
 * Parse a finite decimal (including exponent form, e.g. 1e-4) into an exact
 * rational numerator/denominator, so percentage comparisons stay in bigint.
 */
function decimalToRational(value: number): { num: bigint; den: bigint } {
  const text = String(value);
  const match = /^([+-]?\d+)(?:\.(\d+))?(?:[eE]([+-]?\d+))?$/.exec(text);
  if (!match) {
    throw new TypeError(`ForkSUI: cannot parse percentage ${text}`);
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
      `ForkSUI expectDrain: minPct must be a finite number between 0 and 100, got ${minPct}`,
    );
  }
}

/** Drained percentage with 6 decimal places, computed in bigint (floor). */
function drainedPctOf(before: bigint, drained: bigint): number {
  if (before === 0n) return 0;
  // percent * 1e6, floored; drained may be negative on failure paths.
  const scaled = (drained * 100_000_000n) / before;
  return Number(scaled) / 1_000_000;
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
 * fractional (99.5, 0.1). A zero `before` can never prove a drain for
 * minPct > 0 (there was nothing to take), so it fails rather than passing
 * vacuously. Returns the measured numbers for reporting.
 */
export function expectDrain(
  before: BalanceLike,
  after: BalanceLike,
  minPct: number,
  opts?: ImpactOptions,
): DrainResult {
  validateMinPct(minPct);
  const beforeBal = toBalance(before, 'before balance');
  const afterBal = toBalance(after, 'after balance');
  const drained = beforeBal - afterBal;
  const drainedPct = drainedPctOf(beforeBal, drained);
  const result: DrainResult = {
    before: beforeBal,
    after: afterBal,
    drained,
    drainedPct,
    minPct,
  };

  // drained / before >= minPct / 100
  //   <=> drained * 100 * den >= before * num   (exact, no floats)
  const { num, den } = decimalToRational(minPct);
  const ok =
    beforeBal === 0n
      ? minPct === 0 && afterBal === 0n
      : drained * 100n * den >= beforeBal * num;
  if (ok) return result;

  const why =
    beforeBal === 0n
      ? 'before balance is 0, so no drain can be demonstrated'
      : afterBal > beforeBal
        ? 'balance increased instead of draining'
        : `only ${formatPct(drainedPct)}% drained`;
  throw new ImpactAssertionError(
    'drain',
    `ForkSUI expectDrain${labelPrefix(opts)}: expected at least ` +
      `${formatPct(minPct)}% drained, but ${why} ` +
      `(before=${beforeBal}, after=${afterBal}, drained=${drained})`,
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
      status.status === 'failed';
    if (!failed) continue;
    const error = status.error;
    const abortCodeRaw =
      error?.errorDetails?.abort?.abortCode ?? error?.abortCode ?? status.abortCode;
    let abortCode: bigint | undefined;
    if (abortCodeRaw !== undefined && abortCodeRaw !== null) {
      try {
        abortCode = BigInt(abortCodeRaw);
      } catch {
        abortCode = undefined;
      }
    }
    const description =
      (typeof error === 'string' ? error : error?.description) ??
      status.description ??
      'transaction aborted';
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
    const abortCodeRaw = (error as any)?.abortCode;
    let abortCode: bigint | undefined;
    if (abortCodeRaw !== undefined && abortCodeRaw !== null) {
      try {
        abortCode = BigInt(abortCodeRaw);
      } catch {
        abortCode = undefined;
      }
    }
    return { ok: false, error, message, abortCode };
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
    if (outcome.abortCode !== undefined) return outcome.abortCode === BigInt(match);
    return new RegExp(`abort(?:ed)?(?:\\s+with)?\\s+code\\s+${match}\\b`, 'i').test(
      outcome.message,
    );
  }
  if (match instanceof RegExp) return match.test(outcome.message);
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
    throw new TypeError(`ForkSUI expectBricked: fn must be a function, got ${typeof fn}`);
  }
  const outcome = await runOutcome(fn);
  if (outcome.ok) {
    const digest = digestOf(outcome.value);
    throw new ImpactAssertionError(
      'bricked',
      `ForkSUI expectBricked${labelPrefix(opts)}: expected the operation to ` +
        `fail (bricked/frozen), but it succeeded` +
        (digest ? ` (digest ${digest})` : ''),
      { digest },
    );
  }
  if (opts?.match !== undefined && !matchesFailure(outcome, opts.match)) {
    throw new ImpactAssertionError(
      'bricked',
      `ForkSUI expectBricked${labelPrefix(opts)}: operation failed, but not ` +
        `as expected: wanted ${describeMatch(opts.match)}, got: ${outcome.message}`,
      { abortCode: outcome.abortCode, message: outcome.message },
    );
  }
  return outcome.error;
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
}

export interface FrozenResult {
  /** Control return value (the operation working before the exploit). */
  control: any;
  /** Exploit return value (probe mode) or its error/aborted result. */
  exploit: any;
  /** Probe error/aborted result; only set in probe mode. */
  probe?: any;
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
      'ForkSUI expectFrozen: controlFn and exploitFn must both be functions',
    );
  }
  const probeFn = opts?.probeFn ?? opts?.probe;
  if (probeFn !== undefined && typeof probeFn !== 'function') {
    throw new TypeError('ForkSUI expectFrozen: probeFn must be a function');
  }

  const control = await runOutcome(controlFn);
  if (!control.ok) {
    throw new ImpactAssertionError(
      'frozen',
      `ForkSUI expectFrozen${labelPrefix(opts)}: control operation failed, ` +
        `so a freeze cannot be proven (the setup may simply be broken); ` +
        `exploit was not run. Control failure: ${control.message}`,
      { phase: 'control', message: control.message, abortCode: control.abortCode },
    );
  }

  const exploit = await runOutcome(exploitFn);

  if (probeFn === undefined) {
    // Pair form: exploitFn (exploit + retry) must fail.
    if (exploit.ok) {
      const digest = digestOf(exploit.value);
      throw new ImpactAssertionError(
        'frozen',
        `ForkSUI expectFrozen${labelPrefix(opts)}: control succeeded but the ` +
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
        `ForkSUI expectFrozen${labelPrefix(opts)}: exploit-side attempt ` +
          `failed, but not as expected: wanted ${describeMatch(opts.match)}, ` +
          `got: ${exploit.message}`,
        { phase: 'exploit', message: exploit.message, abortCode: exploit.abortCode },
      );
    }
    return { control: control.value, exploit: exploit.error };
  }

  // Probe form: exploit must land, then the legitimate operation must fail.
  if (!exploit.ok) {
    throw new ImpactAssertionError(
      'frozen',
      `ForkSUI expectFrozen${labelPrefix(opts)}: exploit itself failed, so ` +
        `a freeze cannot be proven; probe was not run. ` +
        `Exploit failure: ${exploit.message}`,
      { phase: 'exploit', message: exploit.message, abortCode: exploit.abortCode },
    );
  }
  const probe = await runOutcome(probeFn);
  if (probe.ok) {
    const digest = digestOf(probe.value);
    throw new ImpactAssertionError(
      'frozen',
      `ForkSUI expectFrozen${labelPrefix(opts)}: control succeeded and the ` +
        `exploit landed, but the legitimate operation still succeeded ` +
        `afterwards, so nothing is frozen` +
        (digest ? ` (digest ${digest})` : ''),
      { phase: 'probe', digest },
    );
  }
  if (opts?.match !== undefined && !matchesFailure(probe, opts.match)) {
    throw new ImpactAssertionError(
      'frozen',
      `ForkSUI expectFrozen${labelPrefix(opts)}: legitimate operation ` +
        `failed after the exploit, but not as expected: wanted ` +
        `${describeMatch(opts.match)}, got: ${probe.message}`,
      { phase: 'probe', message: probe.message, abortCode: probe.abortCode },
    );
  }
  return { control: control.value, exploit: exploit.value, probe: probe.error };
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
 * post-state is unknown, so a number would be a guess.
 */
export async function measureDelta<T = any>(
  readBalance: () => Promise<BalanceLike> | BalanceLike,
  fn: () => Promise<T> | T,
): Promise<MeasureDeltaResult<T>> {
  if (typeof readBalance !== 'function' || typeof fn !== 'function') {
    throw new TypeError(
      'ForkSUI measureDelta: readBalance and fn must both be functions',
    );
  }
  const before = toBalance(await readBalance(), 'before balance');
  const result = await fn();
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
  opts?: ImpactOptions,
): Promise<DrainResult & { result: T }> {
  validateMinPct(minPct); // fail before running the exploit on a bad claim
  const { before, after, result } = await measureDelta(readBalance, fn);
  const drain = expectDrain(before, after, minPct, opts);
  return { ...drain, result };
}
