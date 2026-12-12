/**
 * SDK-internal capability token + bound-phase execution + the Fork
 * operation lock.
 *
 * This module is deliberately NOT in package.json "exports": npm
 * consumers cannot deep-import it, so the token cannot be used to
 * forge a non-impersonated actor, suppress impersonation taint, or
 * backdate an execute() phase. Only SDK-internal call sites
 * (fork.ephemeral, deal paths) and the Move publish/upgrade paths
 * (which bind the phase at publishPackage/upgradePackage entry,
 * before compilation/gas-selection awaits can let a phase flip
 * downgrade an exploit-phase publish to setup) import it.
 */
import { AsyncLocalStorage } from 'node:async_hooks';

export const INTERNAL = Symbol('suiforge.internal');

/**
 * Execute `tx` as `actor` with the taint/journal phase bound to
 * `phase` (captured by the internal caller at submission), instead
 * of whatever phase is current when execute() is finally reached.
 * Foreign actor shapes ignore the extra arguments; a missing/invalid
 * phase falls back to plain execute() (phase sampled at execute).
 */
export function executeAtBoundPhase(
  actor: { execute(tx: any, opts?: any, internalToken?: symbol): Promise<any> },
  tx: any,
  opts: Record<string, unknown> | undefined,
  phase: string | undefined,
): Promise<any> {
  if (phase !== 'setup' && phase !== 'exploit') {
    return actor.execute(tx, opts);
  }
  return actor.execute(tx, { ...opts, _phase: phase }, INTERNAL);
}

/** Phase bound at an internal caller's entry, or undefined. */
export function boundPhaseOf(fork: { currentPhase?: unknown } | null | undefined):
  | 'setup'
  | 'exploit'
  | undefined {
  const p = fork?.currentPhase;
  return p === 'setup' || p === 'exploit' ? p : undefined;
}

// ---------------------------------------------------------------------------
// Fork operation lock (Wave 9 cluster 4)
//
// One FIFO mutex per Fork serializes every state-mutating cheatcode /
// execution: Actor.execute, fork.deal, fork.dealCoin, fork.ephemeral
// (composite: deal + journal), fork.warp, fork.advanceCheckpoint,
// fork.snapshot, fork.revert, publishPackage and upgradePackage.
// Without it, concurrent submissions interleave at every await:
// deal() enumerates whale coins and a concurrent deal spends the same
// coin objects; warp() moves the Clock between an execute's gas
// selection and its submission; snapshot() stops the engine under a
// pending execute; and journal/taint `seq` order (the stamp's
// phase-flip ordering key) reflects completion order, not the
// submission order the researcher actually issued.
//
// Phase binding: SUBMISSION, not lock acquisition. Each public entry
// point samples fork.currentPhase synchronously when called, before
// enqueueing. A queued exploit-phase op therefore stays exploit even
// if the phase flips to setup while it waits (no downgrade/laundering),
// and a queued setup op stays setup if the phase flips to exploit
// while it waits (no upgrade). Because the queue is FIFO, execution
// order == submission order, so journal/taint seq order is the order
// ops were issued in their bound phases. (phase() itself is sync and
// unlocked by design: it only relabels FUTURE submissions, and its
// journal entry lands at flip time, which the stamp's interleaving
// guard already grades fail-closed.)
//
// Reentrancy: internal compositions (deal -> execute, ephemeral ->
// deal, dealCoin -> deal/execute, publish/upgrade -> execute) must
// run inline under the outer op's lock hold, not queue behind
// themselves. Reentry is granted ONLY to call sites presenting the
// INTERNAL token (execute/deal) or calling this helper from SDK code
// with `reentrant: true` — never merely because the async context
// happens to be inside a locked op. User callbacks invoked from
// within a locked op (tx build plugins, args builders, warn sinks)
// inherit the AsyncLocalStorage context, so ALS-presence alone would
// let them bypass serialization; instead a non-internal nested call
// on the same Fork FAILS FAST with a clear error rather than
// deadlocking (awaiting it) or interleaving (reentering). The token
// is a module-private symbol in a non-exported module, so user code
// cannot forge it (Symbol('suiforge.internal') is a different symbol).
//
// The lock instance lives in a WeakMap keyed by the Fork object, not
// on the Fork itself: no property/symbol reflection on a Fork reaches
// it, and foreign fork-shaped objects (publish/upgrade duck-typing)
// get their own per-object lock. A null/non-object fork runs unlocked
// here; an SDK Actor's execute still serializes on its real Fork.
//
// Release: the hold is released in a `finally`, so throws, Move
// aborts (TransactionAbortError) and RPC failures all free the queue;
// the next queued op then runs. Handoff is via queueMicrotask so a
// long queue of synchronously-throwing ops cannot recurse the stack.
// The fast path (lock free) starts the op synchronously, preserving
// the pre-lock sync side effects (submission-phase capture, pre-send
// taint) that callers may observe before awaiting.
// ---------------------------------------------------------------------------

interface OpContext {
  lock: ForkOpLock;
  /** False once the outermost hold is released; stale contexts
   *  (timers/callbacks created inside an op but firing after it
   *  completed) are treated as fresh top-level submissions. */
  active: boolean;
}

const opContext = new AsyncLocalStorage<OpContext>();

class ForkOpLock {
  private held = false;
  // Head index into queue (shift() is O(waiters) per release, O(n^2)
  // for n queued operations — Wave 10). Compacted when drained.
  private queueHead = 0;
  private readonly queue: Array<{
    fn: () => Promise<unknown>;
    resolve: (v: any) => void;
    reject: (e: unknown) => void;
  }> = [];

  run<T>(fn: () => Promise<T>, reentrant: boolean): Promise<T> {
    const ctx = opContext.getStore();
    if (ctx && ctx.lock === this && ctx.active) {
      if (reentrant) return fn();
      throw new Error(
        'SuiForge: nested fork operation from within a running fork ' +
          'operation (e.g. calling execute/deal/warp/snapshot/' +
          'publishPackage inside a transaction build plugin or other ' +
          'callback of a pending operation) would deadlock or break ' +
          'operation serialization. Submit it after the current ' +
          'operation completes instead of awaiting it inside the callback.',
      );
    }
    if (!this.held) {
      this.held = true;
      return this.runHeld(fn);
    }
    return new Promise<T>((resolve, reject) => {
      this.queue.push({
        fn: fn as () => Promise<unknown>,
        resolve,
        reject,
      });
    });
  }

  private async runHeld<T>(fn: () => Promise<T>): Promise<T> {
    const ctx: OpContext = { lock: this, active: true };
    try {
      return await opContext.run(ctx, fn);
    } finally {
      ctx.active = false;
      this.release();
    }
  }

  private release(): void {
    const next = this.queue[this.queueHead];
    if (!next) {
      this.queue.length = 0;
      this.queueHead = 0;
      this.held = false;
      return;
    }
    this.queueHead++;
    if (this.queueHead >= 1024 && this.queueHead * 2 >= this.queue.length) {
      this.queue.splice(0, this.queueHead);
      this.queueHead = 0;
    }
    // Held stays true across the handoff: submissions arriving before
    // the microtask runs queue behind `next`, preserving FIFO.
    queueMicrotask(() => {
      this.runHeld(next.fn).then(next.resolve, next.reject);
    });
  }
}

const locks = new WeakMap<object, ForkOpLock>();

/**
 * Run `fn` serialized on `fork`'s operation lock. `reentrant` must be
 * true only for SDK-internal compositions presenting the INTERNAL
 * token (or internal call sites composing a locked op); public entry
 * points pass false so nested user-callback submissions fail fast.
 */
export function runForkOperation<T>(
  fork: object | null | undefined,
  fn: () => Promise<T>,
  reentrant: boolean,
): Promise<T> {
  if (fork === null || (typeof fork !== 'object' && typeof fork !== 'function')) {
    return fn();
  }
  let lock = locks.get(fork);
  if (!lock) {
    lock = new ForkOpLock();
    locks.set(fork, lock);
  }
  return lock.run(fn, reentrant);
}

// ---------------------------------------------------------------------------
// Private RPC client registry (Wave 10 SFR-01)
//
// Fork#client is a #private field: there is no public `fork.client`
// read any more, because handing out the live stock client let a PoC
// execute/read entirely outside Actor.execute — invisible to the
// journal, taint and stamp, beside an otherwise clean GREEN. SDK-
// internal modules that legitimately need the client for instrumented
// paths (Actor.execute, balance/object/dynamic-field reads, Move
// publish/upgrade gas selection) resolve it through this WeakMap,
// keyed by the Fork object with a getter so custom-client assignment
// and stock-client recreation are always seen current. Like the lock
// WeakMap above, no property/symbol reflection on a Fork reaches it,
// and this module is not in package.json "exports", so npm consumers
// cannot import the resolver. The only public raw access left is
// Fork.rawClient(), which journals + caps the stamp at YELLOW.
//
// Foreign fork-shaped objects (plain-object mocks in tests, duck-typed
// publish/upgrade forks) are not registered: clientOfFork falls back
// to their own `.client` property (undefined when absent — the caller
// decides whether that is fatal), and clientOfForkOrClient falls back
// to `.client ?? itself` for helpers documented as fork-or-client.
// ---------------------------------------------------------------------------

const forkClients = new WeakMap<object, () => any>();

/** Register a real Fork's private-client getter. SDK-internal only. */
export function registerForkClient(fork: object, getter: () => any): void {
  forkClients.set(fork, getter);
}

/** True when `fork` is a real Fork with a registered private client. */
export function hasForkClient(fork: unknown): boolean {
  return (
    fork !== null &&
    (typeof fork === 'object' || typeof fork === 'function') &&
    forkClients.has(fork as object)
  );
}

/**
 * The RPC client behind a Fork-shaped value: a real Fork's #private
 * client, else a foreign object's own `.client` (possibly undefined).
 */
export function clientOfFork(fork: any): any {
  if (hasForkClient(fork)) return forkClients.get(fork as object)!();
  return fork?.client;
}

/**
 * The RPC client behind a fork-or-client value: a real Fork's
 * #private client, else `.client` when present, else the value
 * itself (a bare client/mock passed directly).
 */
export function clientOfForkOrClient(forkOrClient: any): any {
  if (hasForkClient(forkOrClient)) {
    return forkClients.get(forkOrClient as object)!();
  }
  return forkOrClient?.client ?? forkOrClient;
}
