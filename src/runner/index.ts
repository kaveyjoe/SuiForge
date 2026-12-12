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
import { normalizeCoinType as normalizeCoinTypeStrict } from '../proxy/index.js';
import type { TestProvenance } from '../stamp/index.js';

export type { TestProvenance };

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
  /**
   * Per-test provenance (Wave 9): journal/taint slice, snapshot id,
   * reverted flag, attached flag, and isolation requested vs actually
   * achieved. Present for instrumented forks; absent on the legacy
   * plain-object-fork result shape.
   */
  provenance?: TestProvenance;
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
   * The fork is attached (booted by someone else, e.g. `suiforge
   * start`): snapshot/revert are unavailable because this process
   * does not own the engine/dataDir. Isolation is still requested
   * by default and its failure is warned + disclosed per test —
   * never silently disabled. Pass `isolation: false` to opt out
   * explicitly (still disclosed in provenance).
   */
  attached?: boolean;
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
   * to the SDK's expectBalance when importable (a real Fork's client
   * is private — SFR-01); falls back to fork.balance(), then to
   * listBalances/getAllBalances on a plain-object fork's client. The
   * bound-fork form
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
   * Fetch an object by id via the fork's instrumented getObject()
   * read (plain-object forks: their client's getObject/getObjects)
   * and assert `predicate` holds: a function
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
  // Strict proxy parser: malformed types throw, never read as false 0.
  return normalizeCoinTypeStrict(coinType);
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
 * Balance fallback when the SDK helper is unavailable: a real Fork
 * answers via its instrumented balance() read (its client is private,
 * SFR-01); a plain-object fork pages through listBalances/
 * getAllBalances on its client (core first, then top-level). Missing
 * entry means 0 — but
 * reads are seed-bounded on the fork: an unseeded address reads empty.
 * Duplicate semantics match SDK fetchBalance / BalanceProxy exactly: a
 * balance enumeration carries at most one entry per coin type (each is
 * already that type's total), so a repeat of any normalized coin type —
 * same page or later page, wanted or not — throws instead of summing.
 */
async function expectBalanceViaClient(
  fork: any,
  address: string,
  coinType: string,
  expected: bigint,
): Promise<void> {
  if (typeof fork?.balance === 'function') {
    const total = BigInt(await fork.balance(address, coinType));
    if (total !== expected) {
      throw new Error(
        `SuiForge expectBalance: ${address} ${normalizeCoinTypeLocal(coinType)} ` +
          `expected ${expected}, got ${total} (balance reads are ` +
          'seed-bounded on the fork: an unseeded address reads empty, not zero)',
      );
    }
    return;
  }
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
      'expectBalance: SDK helper unavailable and the fork exposes ' +
        'neither balance() nor listBalances/getAllBalances',
    );
  }
  // STATE_COMPLETENESS: same warn/strict semantics as SDK expectBalance
  // (this fallback bypasses it). Throws in strict mode.
  fork?.noteBalanceAssertion?.(address);
  const wanted = normalizeCoinTypeLocal(coinType);
  let total = 0n;
  const seenTypes = new Set<string>();
  let cursor: string | null = null;
  const seenCursors = new Set<string>();  for (let page = 0; page < 20; page++) {
    const res: any = await fetchPage({ address, owner: address, limit: 50, cursor });
    // Strict page shape (mirrors SDK fetchBalance / BalanceProxy): a
    // malformed page is never an empty/partial balance.
    let balances: any[];
    if (Array.isArray(res)) balances = res;
    else if (Array.isArray(res?.balances)) balances = res.balances;
    else if (Array.isArray(res?.data)) balances = res.data;
    else {
      throw new Error(
        `SuiForge expectBalance: balance page for ${address} has no ` +
          'balances/data array; refusing to return a partial result',
      );
    }    for (const entry of balances) {
      const entryType = entry?.coinType ?? entry?.coin_type ?? entry?.type;
      if (typeof entryType !== 'string' || !entryType) {
        throw new Error(
          `SuiForge expectBalance: balance entry for ${address} has no ` +
            'coin type; refusing to skip it and under-report',
        );
      }
      const type = normalizeCoinTypeLocal(entryType);
      const raw = entry.balance ?? entry.totalBalance ?? entry.amount;
      if (raw === undefined || raw === null) {
        throw new Error(
          `SuiForge expectBalance: balance entry for ${type} has no ` +
            'balance field; refusing to report it as 0',
        );
      }
      let amount: bigint;
      if (typeof raw === 'bigint') amount = raw;
      else if (typeof raw === 'number' && Number.isSafeInteger(raw)) amount = BigInt(raw);
      else if (typeof raw === 'string' && /^\d+$/.test(raw.trim())) amount = BigInt(raw.trim());
      else {
        throw new Error(
          `SuiForge expectBalance: balance for ${type} is not a ` +
            `non-negative decimal integer (${JSON.stringify(String(raw))})`,
        );      }
      if (amount < 0n || amount > (1n << 64n) - 1n) {
        throw new Error(`SuiForge expectBalance: balance for ${type} is outside u64`);
      }
      if (seenTypes.has(type)) {
        throw new Error(
          `SuiForge expectBalance: duplicate balance entry for ${type} ` +
            `(${address}) in listBalances/getAllBalances enumeration; ` +
            'refusing to double-count (a balance enumeration carries ' +
            'at most one entry per coin type)',
        );
      }
      seenTypes.add(type);
      if (type === wanted) total = amount;
    }
    if (res?.hasNextPage !== undefined && typeof res.hasNextPage !== 'boolean') {
      throw new Error(
        'SuiForge expectBalance: balance pagination hasNextPage is not a ' +
          'boolean; refusing to guess whether the result is truncated',
      );
    }
    const aliases = [res?.cursor, res?.nextCursor, res?.nextPageToken].filter(
      (v) => v !== undefined && v !== null && v !== '',
    );
    if (new Set(aliases.map(String)).size > 1) {
      throw new Error(
        'SuiForge expectBalance: balance page carries conflicting cursors; ' +
          'refusing to return a partial result',
      );
    }
    const rawCursor = aliases[0] ?? res?.cursor ?? null;
    const hasNext =
      res?.hasNextPage === true ||
      (res?.hasNextPage === undefined && rawCursor !== null && rawCursor !== '');
    if (!hasNext) break;
    if (typeof rawCursor !== 'string' || rawCursor === '') {
      throw new Error(
        'SuiForge expectBalance: balance pagination says hasNextPage but ' +
          'gave no usable cursor; refusing to return a partial result',
      );
    }
    if (seenCursors.has(rawCursor)) {
      throw new Error('SuiForge expectBalance: balance pagination cursor loop');
    }
    seenCursors.add(rawCursor);
    cursor = rawCursor;
    if (page === 19) {
      throw new Error(
        'SuiForge expectBalance: balance enumeration truncated at 20 ' +
          'pages; refusing to return a partial balance',
      );    }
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
  // A listBalances-only plain-object client goes straight to the
  // fallback below (it does not normalize addresses the SDK way);
  // a real Fork exposes no client at all (private, SFR-01), so
  // hasList/hasGetAll are both false and the SDK path — which
  // resolves the private client internally — is taken.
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
      if (!/getAllBalances\/listBalances is unavailable|getAllBalances is unavailable/.test(errorText(err))) throw err;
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
  let res: any;
  if (typeof fork?.getObject === 'function' && typeof fork?.balance === 'function') {
    // Real Fork instrumented read (client is private, SFR-01).
    // FetchedObject.raw is the client-shaped object predicates were
    // written against; a plain-object fork's getObject may return the
    // object directly.
    res = await fork.getObject(id);
    res = res?.raw ?? res;
  } else {
    const client = fork?.client ?? fork;
    const core = client?.core ?? client;
    if (typeof core?.getObject === 'function') {
      res = await core.getObject({ objectId: id, include: { content: true } });
    } else if (typeof client?.getObject === 'function') {
      res = await client.getObject({ objectId: id });
    } else if (typeof core?.getObjects === 'function') {
      res = await core.getObjects({ objectIds: [id], include: { content: true } });
      res = Array.isArray(res?.objects) ? res.objects[0] : res;
      if (res instanceof Error) throw res;
    } else if (typeof fork?.getObject === 'function') {
      res = await fork.getObject(id);
      res = res?.raw ?? res;
    } else {
      throw new Error(
        'expectObject: fork exposes neither getObject() nor a client ' +
          'with core.getObject, getObject or core.getObjects',
      );
    }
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
  // Identity: a predicate must never pass against a different object
  // the client returned in this object's slot.
  const declaredId = obj.id ?? obj.objectId;
  if (typeof declaredId === 'string') {
    const norm = (x: string) =>
      /^0x[0-9a-fA-F]{1,64}$/.test(x.trim())
        ? `0x${x.trim().slice(2).toLowerCase().padStart(64, '0')}`
        : null;
    if (norm(declaredId) !== norm(id)) {
      throw new Error(
        `expectObject: client returned ${declaredId} for requested ` +
          `object ${id}; refusing to assert against the wrong object`,
      );
    }
  }
  return obj;
}

async function expectObjectImpl(
  fork: any,
  id: string,
  predicate: ObjectPredicate,
): Promise<any> {
  let obj: any;
  try {
    obj = await fetchObject(fork, id);
  } catch (err) {
    // STATE_COMPLETENESS: missing-object read tracked on the fork.
    try { fork?.noteObjectReadMissing?.(id); } catch { /* tracking only */ }
    throw err;
  }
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
  // fork.journal is a fresh frozen snapshot per read on a real Fork,
  // so array identity no longer proves "same log, appended to".
  // Entry identity does: entries are frozen objects shared between
  // snapshots. Same log iff the baseline's last entry is still at
  // startLength-1 (or the baseline was empty); a replaced/shrunk
  // journal falls back to counting the whole current array.
  const sameLog =
    journal === journalRef ||
    (Array.isArray(journalRef) &&
      journal.length >= startLength &&
      (startLength === 0 || journal[startLength - 1] === journalRef[startLength - 1]));
  const delta = sameLog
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
  const attached = opts.attached === true;
  const isolationAvailable =
    typeof fork?.snapshot === 'function' && typeof fork?.revert === 'function';
  // Attached forks default to isolation REQUESTED (Wave 9): snapshot/
  // revert will fail (no owned engine) and that failure must warn and
  // be disclosed per test, never silently disable isolation the way
  // the CLI previously did with `&& !attached`.
  const isolationWanted = opts.isolation ?? (isolationAvailable || attached);
  // Metrics need instrumentation to measure against; a plain-object fork
  // keeps the exact legacy result shape.
  const instrumented =
    Array.isArray(fork?.journal) || isolationAvailable ||
    opts.isolation !== undefined || attached;
  let testOrdinal = 0;
  const nextTestId = () => `test-${++testOrdinal}`;
  // Failed-to-load / malformed modules are results too: give them
  // provenance (empty slice at the current journal/taint position)
  // so per-test stamps cover every recorded test.
  const notRun = (name: string, detail: string): ForkTestResult => {
    const result: ForkTestResult = { name, ok: false, detail };
    if (instrumented) {
      result.provenance = captureProvenance(fork, {
        testId: nextTestId(),
        testName: name,
        snapshotId: null,
        reverted: false,
        attached,
        isolation: {
          requested: isolationWanted,
          available: isolationAvailable && !attached,
          achieved: false,
          reason: 'test did not run (load/export failure)',
        },
        journalRef: fork?.journal,
        journalStart: Array.isArray(fork?.journal) ? fork.journal.length : 0,
        taintRef: fork?.taint,
        taintStart: Array.isArray(fork?.taint) ? fork.taint.length : 0,
      });
    } else {
      nextTestId();
    }
    return result;
  };
  const sdk = await loadSdkHelpers();
  const t = createTestHelpers(fork, sdk);
  const results: ForkTestResult[] = [];

  for (const file of files) {
    const base = testNameFor(file);
    let mod: Record<string, unknown>;
    try {
      mod = await loadModule(file);
    } catch (err) {
      results.push(notRun(base, errorText(err)));
      continue;
    }

    let entries: { name: string; fn: ForkTestFn }[] = [];
    if (Array.isArray(mod.tests)) {
      const normalized = (mod.tests as ForkTestEntry[]).map(normalizeEntry);
      if (normalized.some((e) => e === null)) {
        results.push(notRun(base,
            'named `tests` export contains an entry that is not a function, ' +
            '[name, fn] pair, or { name, run } object'));
        continue;
      }
      entries = normalized as { name: string; fn: ForkTestFn }[];
    } else if (typeof mod.default === 'function') {
      entries = [{ name: base, fn: mod.default as ForkTestFn }];
    } else if (Array.isArray(mod.default)) {
      const normalized = (mod.default as ForkTestEntry[]).map(normalizeEntry);
      if (normalized.some((e) => e === null)) {
        results.push(notRun(base,
          'default-exported array contains an unrecognized test entry'));
        continue;
      }
      entries = normalized as { name: string; fn: ForkTestFn }[];
    }

    if (entries.length === 0) {
      results.push(notRun(base,
          'no tests exported: default-export `async (fork, t) => {}` or ' +
          'export a named `tests` array'));
      continue;
    }

    const multi = entries.length > 1 || Array.isArray(mod.tests);
    for (const entry of entries) {
      const name = multi ? `${base} › ${entry.name}` : entry.name;
      results.push(
        await runOne(entry.fn, name, fork, t, {
          testId: nextTestId(),
          isolationWanted,
          isolationAvailable,
          instrumented,
          attached,
        }),
      );
    }
  }
  return results;
}


function seqRangeOfSlice(entries: unknown[]): [number, number] | null {
  let lo: number | null = null;
  let hi: number | null = null;
  for (const e of entries) {
    const seq = e !== null && typeof e === 'object'
      ? (e as Record<string, unknown>).seq : undefined;
    if (typeof seq === 'number' && Number.isInteger(seq) && seq >= 0) {
      lo = lo === null ? seq : Math.min(lo, seq);
      hi = hi === null ? seq : Math.max(hi, seq);
    }
  }
  return lo === null || hi === null ? null : [lo, hi];
}

/**
 * Build one test's provenance from the journal/taint positions
 * captured before its snapshot attempt and the arrays as they stand
 * after its revert. If test code replaced fork.journal/fork.taint
 * mid-test, the slice cannot be trusted: mark complete:false (the
 * stamp fails closed on it) instead of fabricating ranges.
 */
function captureProvenance(
  fork: any,
  args: {
    testId: string;
    testName: string;
    snapshotId: string | null;
    reverted: boolean;
    attached: boolean;
    isolation: TestProvenance['isolation'];
    journalRef: unknown;
    journalStart: number;
    taintRef: unknown;
    taintStart: number;
  },
): TestProvenance {
  const journalNow = fork?.journal;
  const taintNow = fork?.taint;
  const journalIntact = Array.isArray(journalNow) && journalNow === args.journalRef;
  const taintIntact = Array.isArray(taintNow) && taintNow === args.taintRef;
  const journalEnd = journalIntact ? journalNow.length : args.journalStart;
  const taintEnd = taintIntact ? taintNow.length : args.taintStart;
  const complete =
    journalNow === args.journalRef && taintNow === args.taintRef;
  return {
    testId: args.testId,
    testName: args.testName,
    snapshotId: args.snapshotId,
    journalIndexRange: [args.journalStart, Math.max(args.journalStart, journalEnd)],
    taintIndexRange: [args.taintStart, Math.max(args.taintStart, taintEnd)],
    journalSeqRange: journalIntact
      ? seqRangeOfSlice(journalNow.slice(args.journalStart, journalEnd)) : null,
    taintSeqRange: taintIntact
      ? seqRangeOfSlice(taintNow.slice(args.taintStart, taintEnd)) : null,
    reverted: args.reverted,
    attached: args.attached,
    isolation: args.isolation,
    ...(complete ? {} : { complete: false }),
  };
}

async function runOne(
  fn: ForkTestFn,
  name: string,
  fork: any,
  t: TestHelpers,
  opts: {
    testId: string;
    isolationWanted: boolean;
    isolationAvailable: boolean;
    instrumented: boolean;
    attached: boolean;
  },
): Promise<ForkTestResult> {
  let warning: string | undefined;
  let snapshotId: unknown;
  let haveSnapshot = false;
  let reverted = false;
  let isolationReason: string | undefined;
  // Attached: snapshot/revert exist on the Fork prototype but throw
  // (no owned engine/dataDir). Available=false until a snapshot
  // actually succeeds on a custom fork that supports it.
  let available = opts.isolationAvailable && !opts.attached;

  // Provenance slice starts BEFORE the snapshot attempt so the
  // harness snapshot/revert entries belong to this test's slice.
  const provJournalRef = fork?.journal;
  const provJournalStart = Array.isArray(provJournalRef) ? provJournalRef.length : 0;
  const provTaintRef = fork?.taint;
  const provTaintStart = Array.isArray(provTaintRef) ? provTaintRef.length : 0;

  if (opts.isolationWanted && !opts.isolationAvailable) {
    isolationReason = opts.attached
      ? 'snapshot/revert unavailable on attached fork (no owned engine)'
      : 'fork exposes no snapshot()/revert()';
    warning =
      `isolation requested but ${isolationReason}; ` +
      'test ran WITHOUT isolation — state may leak into later tests' +
      (opts.attached
        ? ' and pre-attach state is not in this run\'s journal'
        : '');
  } else if (opts.isolationWanted) {
    try {
      snapshotId = await fork.snapshot();
      haveSnapshot = true;
      available = true;
    } catch (err) {
      isolationReason = opts.attached
        ? `snapshot/revert unavailable on attached fork (no owned engine): ${errorText(err)}`
        : `isolation snapshot failed (${errorText(err)})`;
      warning = opts.attached
        ? `isolation requested but ${isolationReason}; test ran WITHOUT ` +
          'isolation — state may leak into later tests and pre-attach ' +
          'state is not in this run\'s journal'
        : `isolation snapshot failed (${errorText(err)}); test ran WITHOUT ` +
          'isolation — state may leak into later tests';
    }
  } else {
    isolationReason = 'isolation not requested (--no-isolation / isolation: false)';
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
      reverted = true;
    } catch (err) {
      isolationReason = `isolation revert failed (${errorText(err)})`;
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
    result.provenance = captureProvenance(fork, {
      testId: opts.testId,
      testName: name,
      snapshotId:
        typeof snapshotId === 'string' ? snapshotId
        : snapshotId === undefined || snapshotId === null ? null
        : safeString(snapshotId).slice(0, 200),
      reverted,
      attached: opts.attached,
      isolation: {
        requested: opts.isolationWanted,
        available,
        achieved: haveSnapshot && reverted,
        ...(haveSnapshot && reverted ? {} : { reason: isolationReason }),
      },
      journalRef: provJournalRef,
      journalStart: provJournalStart,
      taintRef: provTaintRef,
      taintStart: provTaintStart,
    });
  }
  return result;
}
