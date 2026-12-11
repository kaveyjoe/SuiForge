// SuiForge test runner.
//
// Discovers `*.fork.js` / `*.fork.mjs` / `*.fork.ts` files and runs them
// sequentially against a single fork, forge-test style: per-test
// isolation (snapshot before / revert after, when the fork supports it),
// per-test gas + duration reporting, and `[PASS]`/`[FAIL]` formatting via
// formatResults(). Each module either default-exports
// `async (fork, t) => {}` or exports a named `tests` array whose items are
// functions, `[name, fn]` pairs, or `{ name, run }` objects.
//
// Isolation: ON by default when `fork.snapshot`/`fork.revert` exist;
// opt out with `{ isolation: false }` for multi-transaction PoCs whose
// entries deliberately build on each other's state (a single
// default-exported function is one test, so its internal steps are never
// split). A snapshot failure does NOT fail the test, but the result
// carries a loud warning (state may leak into later tests); a revert
// failure DOES fail the test — the fork may be polluted for everything
// after it, and that must never be swallowed.
//
// Metrics: `durationMs` (test body only, snapshot/revert harness time
// excluded) and `gasUsed` (sum of `gasUsed` over the journal entries the
// test added, when present) are attached for instrumented forks — a real
// Fork always has a journal. A plain-object fork with no journal and no
// snapshot/revert keeps the exact legacy `{ name, ok, detail? }` shape.
//
// `.fork.ts` support: Node 24 strips types natively (verified on
// v24.22.1), but only *erasable* syntax — enums, namespaces and parameter
// properties throw ERR_UNSUPPORTED_TYPESCRIPT_SYNTAX. Import failures are
// reported as a failed test with that explanation, never swallowed.

import { deepStrictEqual } from 'node:assert/strict';
import { readdir, stat } from 'node:fs/promises';
import { basename, join } from 'node:path';
import { pathToFileURL } from 'node:url';

export interface ForkTestResult {
  name: string;
  ok: boolean;
  detail?: string;
  /** Loud non-fatal warning (e.g. isolation snapshot failed, test ran un-isolated). */
  warning?: string;
  /** Sum of journal `gasUsed` added by this test; absent if no entry carried gas data. */
  gasUsed?: number | bigint;
  /** Test-body wall time in ms (snapshot/revert excluded). */
  durationMs?: number;
}

export interface RunForkTestsOptions {
  dir: string;
  fork: any;
  /**
   * Per-test snapshot/revert isolation. Default: true when the fork
   * exposes snapshot()/revert(), otherwise off. `false` opts out even
   * when available; `true` on a fork without snapshot/revert runs
   * un-isolated with a loud warning on every result.
   */
  isolation?: boolean;
  /**
   * Include `acceptance/` subdirectories in discovery. Default false:
   * acceptance scaffolds are opt-in (guarded, seeded, env-driven) and
   * must never be swept into a default `suiforge test` run, where an
   * unguarded scaffold could fake-pass. Pointing `dir` directly at an
   * acceptance directory (or a single scaffold file) always includes
   * it — that is the explicit opt-in.
   */
  includeAcceptance?: boolean;
}

export type ObjectPredicate =
  | ((obj: any) => boolean | Promise<boolean>)
  | Record<string, unknown>;

export interface TestHelpers {
  /** Throw (failing the test) unless `condition` is truthy. */
  assert(condition: unknown, message?: string): void;
  /** Deep-strict equality (bigint-safe); throws with both values shown. */
  assertEqual<T>(actual: T, expected: T, message?: string): void;
  /**
   * Assert that a transaction/promise aborts. Accepts a promise or a thunk
   * returning one. When `code` is given, it must match the abort (Move
   * abort code or substring of the abort description/error). Resolves
   * with the caught error / abort result. Delegates to the SDK's
   * expectAbort when importable (it also catches execute() results that
   * resolve with a failure status instead of throwing).
   */
  expectAbort(
    p: Promise<unknown> | (() => Promise<unknown>),
    code?: number | string,
  ): Promise<unknown>;
  /**
   * Assert an executed-tx result contains an event whose type includes
   * `typeIncludes`. Returns the matched event. Synchronous (like forge's
   * expectEmit): delegates to the SDK helper when it was loadable at run
   * start, else an identical local check.
   */
  expectEvent(result: any, typeIncludes: string): any;
  /**
   * Assert an exact balance (smallest unit) for a coin type. Delegates
   * to the SDK's expectBalance when importable; falls back to
   * listBalances/getAllBalances via `fork.client`. The bound-fork form
   * `t.expectBalance(address, coinType, expected)` also works inside
   * runForkTests / createTestHelpers(fork).
   */
  expectBalance(
    fork: any,
    address: string,
    coinType: string,
    expected: bigint | number | string,
  ): Promise<void>;
  expectBalance(
    address: string,
    coinType: string,
    expected: bigint | number | string,
  ): Promise<void>;
  /**
   * Fetch an object by id via `fork.client` (core.getObject, then
   * getObject/getObjects) and assert `predicate` holds: a function
   * `(obj) => boolean`, or an expected-subset object matched deeply.
   * Returns the fetched (unwrapped) object.
   */
  expectObject(fork: any, id: string, predicate: ObjectPredicate): Promise<any>;
  expectObject(id: string, predicate: ObjectPredicate): Promise<any>;
}

export type ForkTestFn = (fork: any, t: TestHelpers) => Promise<void> | void;

export type ForkTestEntry =
  | ForkTestFn
  | readonly [string, ForkTestFn]
  | { name: string; run: ForkTestFn }
  | { name: string; fn: ForkTestFn }
  | { name: string; test: ForkTestFn };

const FORK_FILE = /\.fork\.(?:js|mjs|ts)$/;
const SKIP_DIRS = new Set(['node_modules', '.suiforge', '.git', 'dist']);

let importCounter = 0;

function safeString(value: unknown): string {
  try {
    return String(value);
  } catch {
    // Object.create(null), throwing toString, revoked proxy, …
    return '<unprintable>';
  }
}

function stringify(value: unknown): string {
  if (typeof value === 'bigint') return `${value}n`;
  try {
    const s = JSON.stringify(value, (_k, v) =>
      typeof v === 'bigint' ? `${v}n` : v,
    );
    return s === undefined ? safeString(value) : s;
  } catch {
    return safeString(value);
  }
}

/** Property read that cannot throw (hostile getters/proxies included). */
function safeGet(obj: unknown, key: string): unknown {
  try {
    return (obj as Record<string, unknown> | null)?.[key];
  } catch {
    return undefined;
  }
}

const MAX_CAUSE_CHAIN = 32;
const MAX_ERROR_TEXT = 2000;

function capErrorText(text: string): string {
  return text.length <= MAX_ERROR_TEXT
    ? text
    : `${text.slice(0, MAX_ERROR_TEXT)}… [truncated]`;
}

function errorHeadline(err: Error): string {
  const message = safeGet(err, 'message');
  if (typeof message === 'string' && message) return message;
  const name = safeGet(err, 'name');
  if (typeof name === 'string' && name) return name;
  return 'Error';
}

function errorText(err: unknown): string {
  if (!(err instanceof Error)) return capErrorText(stringify(err));
  // Include cause chain: SDK/gRPC errors often nest the abort reason.
  // GAP 7b: seen-set + depth cap (a self-cause or a<->b cycle must not
  // hang the run building an unbounded string), safe getters (a
  // throwing cause/message getter must not mask the original failure
  // from inside a catch block), non-Error causes kept, length capped.
  // Mirrors src/cli/errors.ts; duplicated small because the runner
  // must not import cli/.
  let text = errorHeadline(err);
  const seen = new Set<unknown>([err]);
  let cause: unknown = safeGet(err, 'cause');
  let depth = 0;
  while (cause !== undefined && cause !== null) {
    if (seen.has(cause)) {
      text += ' (cause: <cycle>)';
      break;
    }
    if (depth >= MAX_CAUSE_CHAIN) {
      text += ' (cause: <truncated>)';
      break;
    }
    seen.add(cause);
    depth++;
    if (cause instanceof Error) {
      text += ` (cause: ${errorHeadline(cause)})`;
      cause = safeGet(cause, 'cause');
    } else {
      text += ` (cause: ${stringify(cause)})`;
      break;
    }
  }
  return capErrorText(text);
}

// ---------------------------------------------------------------------------
// SDK delegation (lazy: runner must stay usable if the SDK can't load)
// ---------------------------------------------------------------------------

interface SdkHelpers {
  expectAbort?: (p: Promise<any>, code?: number | string) => Promise<any>;
  expectEvent?: (result: any, typeIncludes: string) => any;
  expectBalance?: (
    fork: any,
    address: string,
    coinType: string,
    expected: bigint,
  ) => Promise<void>;
}

let sdkPromise: Promise<SdkHelpers | null> | null = null;

function loadSdkHelpers(): Promise<SdkHelpers | null> {
  if (!sdkPromise) {
    sdkPromise = import('../sdk/index.js').then(
      (mod: any) => mod as SdkHelpers,
      () => null,
    );
  }
  return sdkPromise;
}

/** Local mirror of the SDK's expectEvent (same buckets, same messages). */
function expectEventLocal(result: any, typeIncludes: string): any {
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

/** Pad every package address in a type tag (coin types are case-insensitive on the address part). */
function normalizeCoinTypeLocal(coinType: string): string {
  return String(coinType)
    .trim()
    .replace(/0x[0-9a-fA-F]+(?=::)/g, (m) =>
      `0x${m.slice(2).toLowerCase().padStart(64, '0')}`,
    );
}

function toExpectedBigInt(expected: bigint | number | string): bigint {
  if (typeof expected === 'bigint') return expected;
  if (typeof expected === 'number' && Number.isSafeInteger(expected)) {
    return BigInt(expected);
  }
  if (typeof expected === 'string' && /^-?\d+$/.test(expected.trim())) {
    return BigInt(expected.trim());
  }
  throw new Error(
    `expectBalance: expected must be a bigint, safe-integer number or ` +
      `integer string, got ${stringify(expected)}`,
  );
}

/**
 * Balance fallback when the SDK helper is unavailable (or the client only
 * exposes listBalances): page through listBalances/getAllBalances on
 * fork.client (core first, then top-level). Missing entry means 0 — but
 * reads are seed-bounded on the fork: an unseeded address reads empty.
 */
async function expectBalanceViaClient(
  fork: any,
  address: string,
  coinType: string,
  expected: bigint,
): Promise<void> {
  const client = fork?.client ?? fork;
  const core = client?.core ?? client;
  const listBalances =
    typeof core?.listBalances === 'function'
      ? core.listBalances.bind(core)
      : typeof client?.listBalances === 'function'
        ? client.listBalances.bind(client)
        : null;
  const getAllBalances =
    typeof core?.getAllBalances === 'function'
      ? core.getAllBalances.bind(core)
      : typeof client?.getAllBalances === 'function'
        ? client.getAllBalances.bind(client)
        : null;
  const fetchPage = listBalances ?? getAllBalances;
  if (!fetchPage) {
    throw new Error(
      'expectBalance: SDK helper unavailable and fork.client exposes ' +
        'neither listBalances nor getAllBalances',
    );
  }
  const wanted = normalizeCoinTypeLocal(coinType);
  let total = 0n;
  let cursor: string | null = null;
  for (let page = 0; page < 20; page++) {
    const res: any = await fetchPage({ address, limit: 50, cursor });
    const balances: any[] = Array.isArray(res)
      ? res
      : Array.isArray(res?.balances)
        ? res.balances
        : Array.isArray(res?.data)
          ? res.data
          : [];
    for (const entry of balances) {
      const entryType = entry?.coinType ?? entry?.coin_type ?? '';
      if (normalizeCoinTypeLocal(String(entryType)) === wanted) {
        total += BigInt(entry.balance ?? entry.totalBalance ?? 0);
      }
    }
    cursor = res?.cursor ?? res?.nextCursor ?? null;
    if (!res?.hasNextPage || !cursor) break;
  }
  if (total !== expected) {
    throw new Error(
      `SuiForge expectBalance: ${address} ${wanted} expected ${expected}, ` +
        `got ${total} (balance reads are seed-bounded on the fork: an ` +
        'unseeded address reads empty, not zero)',
    );
  }
}

async function expectBalanceImpl(
  fork: any,
  address: string,
  coinType: string,
  expected: bigint | number | string,
  sdk: SdkHelpers | null | undefined,
): Promise<void> {
  const wanted = toExpectedBigInt(expected);
  // A client that only speaks listBalances can't serve the SDK path
  // (which needs getAllBalances) — go straight to the fallback.
  const client = fork?.client ?? fork;
  const core = client?.core ?? client;
  const hasGetAll =
    typeof core?.getAllBalances === 'function' ||
    typeof client?.getAllBalances === 'function';
  const hasList =
    typeof core?.listBalances === 'function' ||
    typeof client?.listBalances === 'function';
  const helpers = sdk === undefined ? await loadSdkHelpers() : sdk;
  if (helpers?.expectBalance && (hasGetAll || !hasList)) {
    try {
      await helpers.expectBalance(fork, address, coinType, wanted);
      return;
    } catch (err) {
      // Only an unavailable balance surface falls back; a real mismatch
      // (or any other SDK error) must surface, never be masked.
      if (!/getAllBalances is unavailable/.test(errorText(err))) throw err;
    }
  }
  await expectBalanceViaClient(fork, address, coinType, wanted);
}

function isSubset(actual: any, expected: any): boolean {
  if (expected === null || typeof expected !== 'object') {
    return Object.is(actual, expected) || actual === expected;
  }
  if (Array.isArray(expected)) {
    return (
      Array.isArray(actual) &&
      actual.length === expected.length &&
      expected.every((v, i) => isSubset(actual[i], v))
    );
  }
  if (actual === null || typeof actual !== 'object') return false;
  return Object.entries(expected).every(([k, v]) => isSubset(actual[k], v));
}

async function fetchObject(fork: any, id: string): Promise<any> {
  const client = fork?.client ?? fork;
  const core = client?.core ?? client;
  let res: any;
  if (typeof core?.getObject === 'function') {
    res = await core.getObject({ objectId: id });
  } else if (typeof client?.getObject === 'function') {
    res = await client.getObject({ objectId: id });
  } else if (typeof core?.getObjects === 'function') {
    res = await core.getObjects({ objectIds: [id] });
    res = Array.isArray(res?.objects) ? res.objects[0] : res;
    if (res instanceof Error) throw res;
  } else if (typeof fork?.getObject === 'function') {
    res = await fork.getObject(id);
  } else {
    throw new Error(
      'expectObject: fork.client exposes neither core.getObject, ' +
        'getObject nor core.getObjects',
    );
  }
  const obj =
    res && typeof res === 'object' && 'object' in res
      ? res.object
      : res && typeof res === 'object' && 'data' in res
        ? res.data
        : res;
  if (obj === null || obj === undefined || res?.error) {
    throw new Error(
      `expectObject: object ${id} not found on fork` +
        (res?.error ? `: ${errorText(res.error)}` : ''),
    );
  }
  return obj;
}

async function expectObjectImpl(
  fork: any,
  id: string,
  predicate: ObjectPredicate,
): Promise<any> {
  const obj = await fetchObject(fork, id);
  let ok: boolean;
  if (typeof predicate === 'function') {
    try {
      ok = await predicate(obj);
    } catch (err) {
      throw new Error(
        `expectObject: predicate for ${id} threw: ${errorText(err)}`,
      );
    }
  } else if (predicate && typeof predicate === 'object') {
    ok = isSubset(obj, predicate);
  } else {
    throw new Error(
      'expectObject: predicate must be a function or an expected-subset object',
    );
  }
  if (!ok) {
    const shown = stringify(obj);
    throw new Error(
      `expectObject: object ${id} did not match predicate; object: ` +
        (shown.length > 500 ? `${shown.slice(0, 500)}…` : shown),
    );
  }
  return obj;
}

/**
 * The `t` helpers handed to every fork test. `fork` binds the short
 * expectBalance/expectObject forms; `sdk` is internal (runForkTests
 * preloads it so the synchronous expectEvent can delegate).
 */
export function createTestHelpers(fork?: any, sdk?: SdkHelpers | null): TestHelpers {
  const helpers: TestHelpers = {
    assert(condition, message) {
      if (!condition) {
        throw new Error(message ?? 'assertion failed');
      }
    },
    assertEqual(actual, expected, message) {
      try {
        deepStrictEqual(actual, expected);
      } catch {
        throw new Error(
          `${message ?? 'assertEqual failed'}: expected ${stringify(expected)}, ` +
            `got ${stringify(actual)}`,
        );
      }
    },
    async expectAbort(p, code) {
      const promise = typeof p === 'function' ? p() : p;
      // Delegate only when runForkTests preloaded the SDK; a bare
      // createTestHelpers() keeps the local check (and its messages).
      if (sdk?.expectAbort) {
        return sdk.expectAbort(promise, code);
      }
      let result: unknown;
      try {
        result = await promise;
      } catch (err) {
        if (code !== undefined && !errorText(err).includes(String(code))) {
          throw new Error(
            `expectAbort: aborted, but error does not mention code ` +
              `${JSON.stringify(String(code))}: ${errorText(err)}`,
          );
        }
        return err;
      }
      throw new Error(
        `expectAbort: expected an abort${code !== undefined ? ` (code ${code})` : ''}, ` +
          `but the call succeeded${result !== undefined ? ` with ${stringify(result)}` : ''}`,
      );
    },
    expectEvent(result, typeIncludes) {
      if (sdk?.expectEvent) return sdk.expectEvent(result, typeIncludes);
      return expectEventLocal(result, typeIncludes);
    },
    expectBalance(...args: any[]): Promise<void> {
      const [a, b, c, d] = args;
      if (typeof a === 'string') {
        if (fork === undefined) {
          return Promise.reject(
            new Error(
              't.expectBalance(address, coinType, expected) needs a bound ' +
                'fork; use t.expectBalance(fork, address, coinType, expected)',
            ),
          );
        }
        return expectBalanceImpl(fork, a, b, c, sdk);
      }
      return expectBalanceImpl(a, b, c, d, sdk);
    },
    expectObject(...args: any[]): Promise<any> {
      const [a, b, c] = args;
      if (typeof a === 'string') {
        if (fork === undefined) {
          return Promise.reject(
            new Error(
              't.expectObject(id, predicate) needs a bound fork; use ' +
                't.expectObject(fork, id, predicate)',
            ),
          );
        }
        return expectObjectImpl(fork, a, b);
      }
      return expectObjectImpl(a, b, c);
    },
  };
  return helpers;
}

// ---------------------------------------------------------------------------
// Discovery
// ---------------------------------------------------------------------------

/**
 * Discover fork test files under `dir` (recursive, sorted). If `dir` is
 * itself a `*.fork.*` file, returns just it — this backs `suiforge run <file>`.
 * `acceptance/` subdirectories are excluded unless `includeAcceptance`
 * is set or `dir` itself is an acceptance directory (explicit opt-in):
 * guarded acceptance scaffolds must not ride along in a default run.
 */
export async function discoverForkTests(
  dir: string,
  opts?: { includeAcceptance?: boolean },
): Promise<string[]> {
  const info = await stat(dir); // throws with a clear ENOENT for a bad path
  if (info.isFile()) {
    if (!FORK_FILE.test(dir)) {
      throw new Error(
        `discoverForkTests: ${dir} is not a fork test file ` +
          '(expected *.fork.js, *.fork.mjs or *.fork.ts)',
      );
    }
    return [dir];
  }
  const found: string[] = [];
  const rootIsAcceptance = basename(dir.replace(/[/\\]+$/, '')) === 'acceptance';
  const includeAcceptance = opts?.includeAcceptance === true || rootIsAcceptance;
  async function walk(current: string): Promise<void> {
    const entries = await readdir(current, { withFileTypes: true });
    entries.sort((a: { name: string }, b: { name: string }) =>
      a.name.localeCompare(b.name),
    );
    for (const entry of entries) {
      const path = join(current, entry.name);
      if (entry.isDirectory()) {
        if (SKIP_DIRS.has(entry.name)) continue;
        if (entry.name === 'acceptance' && !includeAcceptance) continue;
        await walk(path);
      } else if (entry.isFile() && FORK_FILE.test(entry.name)) {
        found.push(path);
      }
    }
  }
  await walk(dir);
  return found.sort();
}

function testNameFor(file: string): string {
  return basename(file).replace(FORK_FILE, '');
}

function normalizeEntry(
  entry: ForkTestEntry,
  index: number,
): { name: string; fn: ForkTestFn } | null {
  if (typeof entry === 'function') {
    return { name: entry.name || `test ${index + 1}`, fn: entry };
  }
  if (Array.isArray(entry) && typeof entry[1] === 'function') {
    return { name: String(entry[0]), fn: entry[1] };
  }
  if (entry && typeof entry === 'object') {
    const fn =
      (entry as { run?: unknown }).run ??
      (entry as { fn?: unknown }).fn ??
      (entry as { test?: unknown }).test;
    if (typeof fn === 'function') {
      return {
        name: (entry as { name?: string }).name || `test ${index + 1}`,
        fn: fn as ForkTestFn,
      };
    }
  }
  return null;
}

async function loadModule(file: string): Promise<Record<string, unknown>> {
  // Cache-bust so rerunning the same file in one process re-executes it
  // (fresh module state per run; the fork itself is the shared state).
  const url = pathToFileURL(file);
  url.searchParams.set('suiforgeRun', `${Date.now()}-${++importCounter}`);
  try {
    return (await import(url.href)) as Record<string, unknown>;
  } catch (err) {
    if (file.endsWith('.ts')) {
      throw new Error(
        `failed to load ${basename(file)}: ${errorText(err)}. ` +
          'SuiForge runs .fork.ts via Node 24 type stripping, which supports ' +
          'only erasable TypeScript syntax (no enums, namespaces or ' +
          'parameter properties). Remove non-erasable syntax, or compile ' +
          'the test to .fork.js with tsc and run that instead.',
      );
    }
    throw new Error(`failed to load ${basename(file)}: ${errorText(err)}`);
  }
}

// ---------------------------------------------------------------------------
// Gas accounting from the journal delta
// ---------------------------------------------------------------------------

function gasValueToBigInt(value: unknown): bigint | null {
  if (typeof value === 'bigint') return value;
  if (typeof value === 'number' && Number.isFinite(value)) {
    return BigInt(Math.trunc(value));
  }
  if (typeof value === 'string' && /^-?\d+$/.test(value.trim())) {
    return BigInt(value.trim());
  }
  if (value && typeof value === 'object') {
    // Sui effects gasUsed shape: { computationCost, storageCost,
    // storageRebate, nonRefundableStorageFee } — net = comp + storage - rebate.
    const v = value as Record<string, unknown>;
    const computation = gasValueToBigInt(v.computationCost);
    const storage = gasValueToBigInt(v.storageCost);
    if (computation !== null || storage !== null) {
      const rebate = gasValueToBigInt(v.storageRebate) ?? 0n;
      return (computation ?? 0n) + (storage ?? 0n) - rebate;
    }
  }
  return null;
}

/**
 * Sum `gasUsed` over journal entries added since `startLength` on the
 * captured journal array. Returns undefined when no entry in the delta
 * carried parseable gas data (never fabricates gas: 0).
 */
function journalGasDelta(
  fork: any,
  journalRef: unknown,
  startLength: number,
): number | bigint | undefined {
  const journal = fork?.journal;
  if (!Array.isArray(journal)) return undefined;
  const delta =
    journal === journalRef
      ? journal.slice(Math.min(startLength, journal.length))
      : journal.slice();
  let total: bigint | null = null;
  for (const entry of delta) {
    const raw =
      entry?.gasUsed ?? entry?.effects?.gasUsed ?? entry?.result?.effects?.gasUsed;
    const parsed = gasValueToBigInt(raw);
    if (parsed !== null) total = (total ?? 0n) + parsed;
  }
  if (total === null) return undefined;
  return total <= BigInt(Number.MAX_SAFE_INTEGER) &&
    total >= BigInt(Number.MIN_SAFE_INTEGER)
    ? Number(total)
    : total;
}

// ---------------------------------------------------------------------------
// Forge-style formatting
// ---------------------------------------------------------------------------

/**
 * Forge-style result lines:
 *   [PASS] name (gas: N, Xms)
 *   [FAIL] name: detail
 *   N passed, M failed
 * Gas/duration segments are omitted when the result carries no such data
 * (never fabricated); warnings are always shown.
 */
export function formatResults(results: ForkTestResult[]): string {
  const lines: string[] = [];
  let passed = 0;
  let failed = 0;
  for (const r of results) {
    if (r.ok) {
      passed++;
      const metrics: string[] = [];
      if (r.gasUsed !== undefined) metrics.push(`gas: ${r.gasUsed}`);
      if (r.durationMs !== undefined) metrics.push(`${r.durationMs}ms`);
      let line = `[PASS] ${r.name}`;
      if (metrics.length > 0) line += ` (${metrics.join(', ')})`;
      if (r.warning) line += ` — WARNING: ${r.warning}`;
      lines.push(line);
    } else {
      failed++;
      let line = `[FAIL] ${r.name}`;
      if (r.detail) line += `: ${r.detail}`;
      if (r.warning && !(r.detail ?? '').includes(r.warning)) {
        line += ` — WARNING: ${r.warning}`;
      }
      lines.push(line);
    }
  }
  lines.push(`${passed} passed, ${failed} failed`);
  return lines.join('\n');
}

// ---------------------------------------------------------------------------
// Runner
// ---------------------------------------------------------------------------

/**
 * Discover and run fork tests sequentially against `fork`.
 *
 * Isolation (Steer §G): when the fork exposes snapshot()/revert() and
 * `isolation` is not false, each test runs between a snapshot and a
 * revert of it — including when the test throws. Snapshot failure falls
 * back to running un-isolated with a loud warning on the result; revert
 * failure fails the test. Pass `{ isolation: false }` when entries
 * deliberately share state.
 *
 * The runner deliberately does not touch `fork.phase(...)`: test authors
 * tag setup vs exploit themselves (`fork.phase('exploit')` before the
 * permissionless steps) so the report's taint split is their explicit
 * claim, not a runner guess. (Snapshot/revert taint is logged by the
 * Fork itself, as harness steps.)
 *
 * Throws when no test files are discovered — an empty run must never look
 * like a green run.
 */
export async function runForkTests(
  opts: RunForkTestsOptions,
): Promise<ForkTestResult[]> {
  const files = await discoverForkTests(opts.dir, {
    includeAcceptance: opts.includeAcceptance,
  });
  if (files.length === 0) {
    throw new Error(
      `runForkTests: no *.fork.js / *.fork.mjs / *.fork.ts files found in ${opts.dir}`,
    );
  }
  const fork = opts.fork;
  const isolationAvailable =
    typeof fork?.snapshot === 'function' && typeof fork?.revert === 'function';
  const isolationWanted = opts.isolation ?? isolationAvailable;
  // Metrics need instrumentation to measure against; a plain-object fork
  // keeps the exact legacy result shape.
  const instrumented =
    Array.isArray(fork?.journal) || isolationAvailable || opts.isolation !== undefined;
  const sdk = await loadSdkHelpers();
  const t = createTestHelpers(fork, sdk);
  const results: ForkTestResult[] = [];

  for (const file of files) {
    const base = testNameFor(file);
    let mod: Record<string, unknown>;
    try {
      mod = await loadModule(file);
    } catch (err) {
      results.push({ name: base, ok: false, detail: errorText(err) });
      continue;
    }

    let entries: { name: string; fn: ForkTestFn }[] = [];
    if (Array.isArray(mod.tests)) {
      const normalized = (mod.tests as ForkTestEntry[]).map(normalizeEntry);
      if (normalized.some((e) => e === null)) {
        results.push({
          name: base,
          ok: false,
          detail:
            'named `tests` export contains an entry that is not a function, ' +
            '[name, fn] pair, or { name, run } object',
        });
        continue;
      }
      entries = normalized as { name: string; fn: ForkTestFn }[];
    } else if (typeof mod.default === 'function') {
      entries = [{ name: base, fn: mod.default as ForkTestFn }];
    } else if (Array.isArray(mod.default)) {
      const normalized = (mod.default as ForkTestEntry[]).map(normalizeEntry);
      if (normalized.some((e) => e === null)) {
        results.push({
          name: base,
          ok: false,
          detail: 'default-exported array contains an unrecognized test entry',
        });
        continue;
      }
      entries = normalized as { name: string; fn: ForkTestFn }[];
    }

    if (entries.length === 0) {
      results.push({
        name: base,
        ok: false,
        detail:
          'no tests exported: default-export `async (fork, t) => {}` or ' +
          'export a named `tests` array',
      });
      continue;
    }

    const multi = entries.length > 1 || Array.isArray(mod.tests);
    for (const entry of entries) {
      const name = multi ? `${base} › ${entry.name}` : entry.name;
      results.push(
        await runOne(entry.fn, name, fork, t, {
          isolationWanted,
          isolationAvailable,
          instrumented,
        }),
      );
    }
  }
  return results;
}

async function runOne(
  fn: ForkTestFn,
  name: string,
  fork: any,
  t: TestHelpers,
  opts: {
    isolationWanted: boolean;
    isolationAvailable: boolean;
    instrumented: boolean;
  },
): Promise<ForkTestResult> {
  let warning: string | undefined;
  let snapshotId: unknown;
  let haveSnapshot = false;

  if (opts.isolationWanted && !opts.isolationAvailable) {
    warning =
      'isolation requested but fork exposes no snapshot()/revert(); ' +
      'test ran WITHOUT isolation — state may leak into later tests';
  } else if (opts.isolationWanted) {
    try {
      snapshotId = await fork.snapshot();
      haveSnapshot = true;
    } catch (err) {
      warning =
        `isolation snapshot failed (${errorText(err)}); test ran WITHOUT ` +
        'isolation — state may leak into later tests';
    }
  }

  // Journal baseline AFTER snapshot: snapshot/revert journal entries are
  // harness steps, not the test's gas.
  const journalRef = fork?.journal;
  const journalStart = Array.isArray(journalRef) ? journalRef.length : 0;

  let failure: string | undefined;
  const started = performance.now();
  try {
    await fn(fork, t);
  } catch (err) {
    failure = errorText(err);
  }
  const durationMs = Math.max(0, Math.round(performance.now() - started));
  const gasUsed = journalGasDelta(fork, journalRef, journalStart);

  if (haveSnapshot) {
    try {
      await fork.revert(snapshotId);
    } catch (err) {
      const revertFailure =
        `isolation revert failed (${errorText(err)}); fork state may be ` +
        'polluted for later tests';
      failure = failure ? `${failure}; ${revertFailure}` : revertFailure;
    }
  }

  const result: ForkTestResult = { name, ok: failure === undefined };
  if (warning) result.warning = warning;
  if (failure !== undefined) {
    result.detail = warning ? `WARNING: ${warning}; ${failure}` : failure;
  } else if (warning) {
    // Loud even on pass: detail is what CLI/report surfaces print.
    result.detail = `WARNING: ${warning}`;
  }
  if (opts.instrumented) {
    result.durationMs = durationMs;
    if (gasUsed !== undefined) result.gasUsed = gasUsed;
  }
  return result;
}
