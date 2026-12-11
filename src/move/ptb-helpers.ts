/**
 * SuiForge PTB Move-call helpers .
 *
 * A small, typed layer over `@mysten/sui`'s Transaction builder so fork
 * tests can write a Move call declaratively, with arguments whose Move
 * type is explicit at the call site instead of guessed from JS values:
 *
 *   import { moveCallTx, u64, address, clock, objectId } from
 *     '../move/ptb-helpers.js';
 *
 *   const tx = moveCallTx({
 *     packageId,                       // '0x…' (short forms like 0x2 ok)
 *     module: 'counter',
 *     function: 'increment_by',
 *     typeArguments: ['0x2::sui::SUI'],
 *     args: [objectId(counterId), u64(41n), clock()],
 *   });
 *   await actor.execute(tx);           // SDK Actor sets sender + gas
 *
 * Design notes:
 *  - Argument helpers (`u64()`, `address()`, `clock()`, …) return plain
 *    *descriptors*, not Transaction inputs. Descriptors are validated
 *    eagerly (range, hex shape) and encoded against a concrete
 *    Transaction by `encodeArg`/`moveCallTx`. The same descriptor list
 *    can therefore be reused across transactions.
 *  - Raw Transaction arguments pass through untouched, so anything the
 *    descriptors do not cover still works, either inline in `args` or
 *    via the callback form:
 *      args: (tx) => { const [coin] = tx.splitCoins(tx.gas, [1_000]);
 *                      return [coin, tx.pure.u64(7)]; }
 *    Bare JS primitives in `args` are rejected: `41` is ambiguous
 *    (u8? u64? address?) and silently mis-encoding an argument is how a
 *    PoC ends up calling the wrong thing.
 *  - `objectId(id)` is an *object input* (resolved against fork state
 *    at build time by the SDK/Actor). `id(id)` is the pure `ID` value.
 *    They are not interchangeable in Move.
 *  - Clock (0x6), SuiSystemState (0x5) and Random (0x8) are shared
 *    objects. By default they encode as unresolved object inputs, so
 *    the SDK resolves their shared version from the fork at build
 *    time — the correct behaviour on a fork, where the version is
 *    whatever mainnet had at the pinned checkpoint. Passing
 *    `{ initialSharedVersion }` encodes a fully-resolved shared ref
 *    instead, which is what makes `tx.build()` work offline (tests).
 *  - Nothing here talks to a network or signs anything. Building is
 *    pure; execution stays with the SDK Actor (empty signatures on the
 *    fork). Exact state, exact execution — not exact network, time,
 *    randomness, or economics: a call built here against 0x8 reads the
 *    fork's randomness, not mainnet's future randomness.
 */
import {
  Transaction,
  type TransactionArgument,
  type TransactionResult,
} from '@mysten/sui/transactions';

// ---------------------------------------------------------------------------
// Well-known shared objects (short forms; padded on encode)
// ---------------------------------------------------------------------------

/** Clock shared object, `0x6` (`&Clock` in Move). */
export const CLOCK_ID = '0x6';
/** SuiSystemState shared object, `0x5` (`&mut SuiSystemState`). */
export const SYSTEM_STATE_ID = '0x5';
/** Alias for {@link SYSTEM_STATE_ID}. */
export const SYSTEM_ID = SYSTEM_STATE_ID;
/** Random shared object, `0x8` (`&Random`). */
export const RANDOM_ID = '0x8';

/** Padded (canonical 32-byte) forms of the well-known object IDs. */
export const CLOCK_OBJECT_ID_PADDED =
  '0x0000000000000000000000000000000000000000000000000000000000000006';
export const SYSTEM_STATE_OBJECT_ID_PADDED =
  '0x0000000000000000000000000000000000000000000000000000000000000005';
export const RANDOM_OBJECT_ID_PADDED =
  '0x0000000000000000000000000000000000000000000000000000000000000008';

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/** Thrown when a Move target / package / module / function is malformed. */
export class InvalidMoveTargetError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'InvalidMoveTargetError';
  }
}

/** Thrown when an argument descriptor value is malformed or out of range. */
export class InvalidPtbArgumentError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'InvalidPtbArgumentError';
  }
}

// ---------------------------------------------------------------------------
// Address / identifier validation + normalization
// ---------------------------------------------------------------------------

const HEX_ADDRESS_RE = /^0x[0-9a-fA-F]{1,64}$/;
const MOVE_IDENTIFIER_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;

/**
 * Validate a Sui address / object ID / package ID and return its
 * canonical form: lowercase, `0x` + 64 hex chars. Short forms (`0x2`,
 * `0x6`) are accepted and padded, matching how Move source writes them.
 */
export function normalizeAddress(value: string, what = 'address'): string {
  if (typeof value !== 'string' || !HEX_ADDRESS_RE.test(value.trim())) {
    throw new InvalidPtbArgumentError(
      `SuiForge ptb-helpers: invalid ${what} ${JSON.stringify(value)} — ` +
        'expected 0x followed by 1–64 hex characters.',
    );
  }
  return `0x${value.trim().slice(2).toLowerCase().padStart(64, '0')}`;
}

/** Alias: object IDs and addresses share the same 32-byte shape. */
export const normalizeObjectId = normalizeAddress;

/** True when `value` is a syntactically valid (possibly short) address. */
export function isValidAddress(value: unknown): value is string {
  return typeof value === 'string' && HEX_ADDRESS_RE.test(value.trim());
}

function assertNonZero(normalized: string, what: string): string {
  if (/^0x0+$/.test(normalized)) {
    throw new InvalidPtbArgumentError(
      `SuiForge ptb-helpers: ${what} must not be the zero address (0x0).`,
    );
  }
  return normalized;
}

function validateIdentifier(value: unknown, what: 'module' | 'function'): string {
  if (typeof value !== 'string' || !MOVE_IDENTIFIER_RE.test(value)) {
    throw new InvalidMoveTargetError(
      `SuiForge ptb-helpers: invalid Move ${what} name ` +
        `${JSON.stringify(value)} — expected an identifier ` +
        '([A-Za-z_][A-Za-z0-9_]*), e.g. "counter" / "increment_by".',
    );
  }
  return value;
}

/** Validate a package ID; returns the padded canonical form. */
export function validatePackageId(packageId: string): string {
  let normalized: string;
  try {
    normalized = normalizeAddress(packageId, 'packageId');
  } catch (err) {
    // A bad package is a bad target, not a bad argument.
    throw new InvalidMoveTargetError(
      err instanceof Error ? err.message : String(err),
    );
  }
  if (/^0x0+$/.test(normalized)) {
    throw new InvalidMoveTargetError(
      'SuiForge ptb-helpers: packageId must not be the zero address (0x0).',
    );
  }
  return normalized;
}

// ---------------------------------------------------------------------------
// Move target: pkg::module::function
// ---------------------------------------------------------------------------

export interface MoveTarget {
  /** Padded canonical package ID. */
  packageId: string;
  module: string;
  function: string;
  /** Canonical `pkg::module::function` string (package padded). */
  target: string;
}

/**
 * Validate `{ packageId, module, function }` and return the canonical
 * target. Throws InvalidMoveTargetError on any malformed part.
 */
export function formatMoveTarget(spec: {
  packageId: string;
  module: string;
  function: string;
}): MoveTarget {
  if (!spec || typeof spec !== 'object') {
    throw new InvalidMoveTargetError(
      'SuiForge ptb-helpers: target spec must be { packageId, module, function }.',
    );
  }
  const packageId = validatePackageId(spec.packageId);
  const moduleName = validateIdentifier(spec.module, 'module');
  const fn = validateIdentifier(spec.function, 'function');
  return {
    packageId,
    module: moduleName,
    function: fn,
    target: `${packageId}::${moduleName}::${fn}`,
  };
}

/**
 * Parse and validate a `pkg::module::function` target string.
 * The package part may be short (`0x2::coin::value`); the result is
 * canonicalized to the padded package ID. Exactly three `::`-separated
 * parts are required — type arguments do not belong in the target.
 */
export function parseMoveTarget(target: string): MoveTarget {
  if (typeof target !== 'string') {
    throw new InvalidMoveTargetError(
      `SuiForge ptb-helpers: target must be a string "pkg::module::function", got ${typeof target}.`,
    );
  }
  const parts = target.trim().split('::');
  if (parts.length !== 3) {
    throw new InvalidMoveTargetError(
      `SuiForge ptb-helpers: invalid Move target ${JSON.stringify(target)} — ` +
        'expected exactly "pkg::module::function" ' +
        '(e.g. "0x2::coin::value"); pass type arguments separately.',
    );
  }
  return formatMoveTarget({
    packageId: parts[0],
    module: parts[1],
    function: parts[2],
  });
}

/** Validate a target string; returns its canonical form. */
export function validateMoveTarget(target: string): string {
  return parseMoveTarget(target).target;
}

// ---------------------------------------------------------------------------
// Type arguments
// ---------------------------------------------------------------------------

const PRIMITIVE_TYPES = new Set([
  'bool',
  'u8',
  'u16',
  'u32',
  'u64',
  'u128',
  'u256',
  'address',
  'signer',
]);

/**
 * Validate one Move type argument and canonicalize package IDs inside
 * it (`0x2::sui::SUI` → padded). Accepts primitives, `vector<…>`, and
 * `pkg::module::Name` with optional nested `<…>` type parameters.
 * This is a syntactic check only — whether the type exists is the
 * fork's business at execution time.
 */
export function validateTypeArgument(typeArg: string): string {
  if (typeof typeArg !== 'string' || typeArg.trim().length === 0) {
    throw new InvalidMoveTargetError(
      `SuiForge ptb-helpers: invalid type argument ${JSON.stringify(typeArg)}.`,
    );
  }
  const compact = typeArg.replace(/\s+/g, '');
  // Balanced angle brackets, no empty parameter lists, sane charset.
  let depth = 0;
  for (const ch of compact) {
    if (ch === '<') depth += 1;
    else if (ch === '>') depth -= 1;
    if (depth < 0) break;
  }
  if (
    depth !== 0 ||
    compact.includes('<>') ||
    compact.includes(',,') ||
    !/^[A-Za-z0-9_:<>,]+$/.test(compact)
  ) {
    throw new InvalidMoveTargetError(
      `SuiForge ptb-helpers: malformed type argument ${JSON.stringify(typeArg)}.`,
    );
  }
  // Head (before any '<') must be a primitive, vector, or pkg::mod::Name.
  const head = compact.split('<')[0];
  if (!PRIMITIVE_TYPES.has(head) && head !== 'vector') {
    const parts = head.split('::');
    const ok =
      parts.length === 3 &&
      HEX_ADDRESS_RE.test(parts[0]) &&
      MOVE_IDENTIFIER_RE.test(parts[1]) &&
      MOVE_IDENTIFIER_RE.test(parts[2]);
    if (!ok) {
      throw new InvalidMoveTargetError(
        `SuiForge ptb-helpers: malformed type argument ${JSON.stringify(typeArg)} — ` +
          'expected a primitive, vector<…>, or "pkg::module::Name<…>".',
      );
    }
  }
  // Canonicalize every package ID that precedes a `::`.
  return compact.replace(/0x[0-9a-fA-F]{1,64}(?=::)/g, (m) =>
    normalizeAddress(m, 'type argument package'),
  );
}

// ---------------------------------------------------------------------------
// Argument descriptors
// ---------------------------------------------------------------------------

export type IntegerValue = bigint | number | string;

export interface ObjectRefOptions {
  /** Fully-resolved owned/immutable object: version + digest.
   *  Both or neither; with both, the tx builds offline. */
  version?: string | number | bigint;
  digest?: string;
  /** Fully-resolved shared object. With this set the tx builds
   *  offline; without it the shared version is resolved from the
   *  fork at build time (the normal path). */
  initialSharedVersion?: string | number | bigint;
  /** Shared-object mutability. Defaults: clock/random false,
   *  system state true, plain objectId false. Only consulted when
   *  initialSharedVersion is given (unresolved inputs let the SDK
   *  infer mutability from the called function's signature). */
  mutable?: boolean;
}

export type PtbArg =
  | { kind: 'u8' | 'u16' | 'u32' | 'u64' | 'u128' | 'u256'; value: bigint }
  | { kind: 'bool'; value: boolean }
  | { kind: 'string'; value: string }
  | { kind: 'address'; value: string }
  | { kind: 'id'; value: string }
  | { kind: 'object'; objectId: string; ref?: ObjectRefOptions }
  | { kind: 'vector'; type: string; values: unknown[] }
  | { kind: 'option'; type: string; value: unknown };

const INTEGER_BITS = {
  u8: 8,
  u16: 16,
  u32: 32,
  u64: 64,
  u128: 128,
  u256: 256,
} as const;

function toInteger(
  kind: keyof typeof INTEGER_BITS,
  value: IntegerValue,
): bigint {
  let parsed: bigint;
  if (typeof value === 'bigint') {
    parsed = value;
  } else if (typeof value === 'number') {
    if (!Number.isSafeInteger(value)) {
      throw new InvalidPtbArgumentError(
        `SuiForge ptb-helpers: ${kind} number value ${value} is not a safe ` +
          'integer — pass a bigint or decimal string for large values.',
      );
    }
    parsed = BigInt(value);
  } else if (typeof value === 'string' && /^(0x[0-9a-fA-F]+|[0-9]+)$/.test(value.trim())) {
    parsed = BigInt(value.trim());
  } else {
    throw new InvalidPtbArgumentError(
      `SuiForge ptb-helpers: ${kind} value must be a bigint, safe-integer ` +
        `number, or decimal/0x string; got ${JSON.stringify(value)}.`,
    );
  }
  const max = (1n << BigInt(INTEGER_BITS[kind])) - 1n;
  if (parsed < 0n || parsed > max) {
    throw new InvalidPtbArgumentError(
      `SuiForge ptb-helpers: ${kind} value ${parsed} out of range 0..${max}.`,
    );
  }
  return parsed;
}

function integerArg(kind: keyof typeof INTEGER_BITS) {
  return (value: IntegerValue): PtbArg => ({
    kind,
    value: toInteger(kind, value),
  });
}

/** Pure `u8` argument. */ export const u8 = integerArg('u8');
/** Pure `u16` argument. */ export const u16 = integerArg('u16');
/** Pure `u32` argument. */ export const u32 = integerArg('u32');
/** Pure `u64` argument (bigint | safe number | decimal/0x string). */
export const u64 = integerArg('u64');
/** Pure `u128` argument. */ export const u128 = integerArg('u128');
/** Pure `u256` argument. */ export const u256 = integerArg('u256');

/** Pure `bool` argument. */
export function bool(value: boolean): PtbArg {
  if (typeof value !== 'boolean') {
    throw new InvalidPtbArgumentError(
      `SuiForge ptb-helpers: bool value must be true/false, got ${JSON.stringify(value)}.`,
    );
  }
  return { kind: 'bool', value };
}

/** Pure `0x1::string::String` argument. */
export function stringArg(value: string): PtbArg {
  if (typeof value !== 'string') {
    throw new InvalidPtbArgumentError(
      `SuiForge ptb-helpers: string value must be a string, got ${typeof value}.`,
    );
  }
  return { kind: 'string', value };
}
/** Alias for {@link stringArg} (named to avoid shadowing the global). */
export { stringArg as string };

/** Pure `address` argument. The zero address is a legal value here. */
export function address(value: string): PtbArg {
  return { kind: 'address', value: normalizeAddress(value, 'address argument') };
}

/** Pure `ID` argument (`0x2::object::ID`) — a value, not an object input. */
export function id(value: string): PtbArg {
  return {
    kind: 'id',
    value: assertNonZero(normalizeAddress(value, 'ID argument'), 'ID argument'),
  };
}

/**
 * Object-input argument: the object itself (`&T` / `&mut T` / `T`),
 * resolved against fork state at build time. Pass
 * `{ version, digest }` (owned/immutable) or
 * `{ initialSharedVersion, mutable }` (shared) for a fully-resolved
 * ref that also builds offline.
 */
export function objectId(objectIdValue: string, ref?: ObjectRefOptions): PtbArg {
  const normalized = assertNonZero(
    normalizeAddress(objectIdValue, 'objectId argument'),
    'objectId argument',
  );
  if (ref) validateRefOptions(normalized, ref);
  return { kind: 'object', objectId: normalized, ref };
}

function validateRefOptions(objectIdValue: string, ref: ObjectRefOptions): void {
  const hasVersion = ref.version !== undefined;
  const hasDigest = ref.digest !== undefined;
  if (hasVersion !== hasDigest) {
    throw new InvalidPtbArgumentError(
      `SuiForge ptb-helpers: object ${objectIdValue} ref needs both ` +
        'version and digest, or neither.',
    );
  }
  if (hasVersion && ref.initialSharedVersion !== undefined) {
    throw new InvalidPtbArgumentError(
      `SuiForge ptb-helpers: object ${objectIdValue} cannot be both an ` +
        'owned ref (version/digest) and a shared ref (initialSharedVersion).',
    );
  }
  if (hasDigest && (typeof ref.digest !== 'string' || ref.digest.length === 0)) {
    throw new InvalidPtbArgumentError(
      `SuiForge ptb-helpers: object ${objectIdValue} digest must be a non-empty string.`,
    );
  }
}

function sharedArg(
  idValue: string,
  defaultMutable: boolean,
  opts?: boolean | ObjectRefOptions,
): PtbArg {
  const ref: ObjectRefOptions =
    typeof opts === 'boolean' ? { mutable: opts } : { ...(opts ?? {}) };
  if (ref.version !== undefined || ref.digest !== undefined) {
    throw new InvalidPtbArgumentError(
      `SuiForge ptb-helpers: ${idValue} is a shared object — use ` +
        '{ initialSharedVersion, mutable }, not version/digest.',
    );
  }
  if (ref.mutable === undefined) ref.mutable = defaultMutable;
  // System shared objects have initialSharedVersion 1; encoding it here
  // means the explicit mutability is never silently dropped (Wave 7 G1).
  if (ref.initialSharedVersion === undefined) ref.initialSharedVersion = '1';
  return objectId(idValue, ref);
}

/** Clock shared object (`0x6`, `&Clock`). `clock(true)` for `&mut`. */
export function clock(opts?: boolean | ObjectRefOptions): PtbArg {
  return sharedArg(CLOCK_ID, false, opts);
}

/** SuiSystemState shared object (`0x5`, `&mut SuiSystemState`). */
export function systemState(opts?: boolean | ObjectRefOptions): PtbArg {
  return sharedArg(SYSTEM_STATE_ID, true, opts);
}
/** Alias for {@link systemState}. */
export const system = systemState;

/** Random shared object (`0x8`, `&Random`). */
export function random(opts?: boolean | ObjectRefOptions): PtbArg {
  return sharedArg(RANDOM_ID, false, opts);
}

/**
 * Pure `vector<T>` argument. `type` is a pure type name the SDK
 * understands ('u64', 'address', 'bool', 'string', …); values are raw
 * JS values for that element type (not descriptors).
 */
export function vector(type: string, values: unknown[]): PtbArg {
  if (typeof type !== 'string' || type.length === 0 || !Array.isArray(values)) {
    throw new InvalidPtbArgumentError(
      'SuiForge ptb-helpers: vector(type, values) needs a type name and an array.',
    );
  }
  return { kind: 'vector', type, values: [...values] };
}

/** Pure `Option<T>` argument; pass null/undefined for None. */
export function option(type: string, value: unknown): PtbArg {
  if (typeof type !== 'string' || type.length === 0) {
    throw new InvalidPtbArgumentError(
      'SuiForge ptb-helpers: option(type, value) needs a type name.',
    );
  }
  return { kind: 'option', type, value };
}

/** All descriptor constructors in one namespace, for callback args. */
export const ptbArgs = {
  u8,
  u16,
  u32,
  u64,
  u128,
  u256,
  bool,
  string: stringArg,
  address,
  id,
  objectId,
  clock,
  systemState,
  system,
  random,
  vector,
  option,
} as const;

// ---------------------------------------------------------------------------
// Encoding descriptors against a Transaction
// ---------------------------------------------------------------------------

function isDescriptor(value: unknown): value is PtbArg {
  return (
    typeof value === 'object' &&
    value !== null &&
    typeof (value as { kind?: unknown }).kind === 'string' &&
    [
      'u8', 'u16', 'u32', 'u64', 'u128', 'u256',
      'bool', 'string', 'address', 'id', 'object', 'vector', 'option',
    ].includes((value as { kind: string }).kind)
  );
}

function isRawTransactionArgument(value: unknown): boolean {
  // SDK arguments are tagged unions: { $kind: 'Input'|'Result'|… }.
  // SerializedBcs pure values expose toBytes(). Both pass through.
  if (typeof value !== 'object' || value === null) return false;
  const v = value as Record<string, unknown>;
  return typeof v.$kind === 'string' || typeof v.toBytes === 'function';
}

/** Encode one descriptor (or pass a raw Transaction argument through). */
export function encodeArg(
  tx: Transaction,
  arg: PtbArg | TransactionArgument,
): TransactionArgument {
  if (!isDescriptor(arg)) {
    if (isRawTransactionArgument(arg)) return arg as TransactionArgument;
    throw new InvalidPtbArgumentError(
      'SuiForge ptb-helpers: unsupported argument ' +
        `${JSON.stringify(arg) ?? String(arg)} — wrap values with a helper ` +
        '(u64(…), address(…), bool(…), string(…), objectId(…), clock(), …) ' +
        'or pass a raw Transaction argument (tx.object/tx.pure/…). ' +
        'Bare JS primitives are rejected because their Move type is ambiguous.',
    );
  }
  switch (arg.kind) {
    case 'u8':
      return tx.pure.u8(Number(arg.value));
    case 'u16':
      return tx.pure.u16(Number(arg.value));
    case 'u32':
      return tx.pure.u32(Number(arg.value));
    case 'u64':
      return tx.pure.u64(arg.value);
    case 'u128':
      return tx.pure.u128(arg.value);
    case 'u256':
      return tx.pure.u256(arg.value);
    case 'bool':
      return tx.pure.bool(arg.value);
    case 'string':
      return tx.pure.string(arg.value);
    case 'address':
      return tx.pure.address(arg.value);
    case 'id':
      return tx.pure.id(arg.value);
    case 'vector':
      // Element type/value agreement is checked by the SDK encoder.
      return tx.pure.vector(arg.type as never, arg.values as never);
    case 'option':
      return tx.pure.option(arg.type as never, arg.value as never);
    case 'object': {
      const ref = arg.ref;
      if (ref?.initialSharedVersion !== undefined) {
        return tx.sharedObjectRef({
          objectId: arg.objectId,
          initialSharedVersion: String(ref.initialSharedVersion),
          mutable: ref.mutable ?? false,
        });
      }
      if (ref?.version !== undefined && ref?.digest !== undefined) {
        return tx.objectRef({
          objectId: arg.objectId,
          version: String(ref.version),
          digest: ref.digest,
        });
      }
      if (ref?.mutable !== undefined) {
        // Wave 7 Track 4 G1: never silently drop explicit mutability.
        throw new InvalidPtbArgumentError(
          `SuiForge ptb-helpers: object ${arg.objectId} specifies ` +
            `mutable=${ref.mutable} without initialSharedVersion; pass ` +
            '{ initialSharedVersion, mutable } for a shared ref, or omit ' +
            'mutable to let the fork resolver derive it from the MoveCall.',
        );
      }
      return tx.object(arg.objectId);
    }
  }
}

/** Encode a descriptor/raw argument list against `tx`, in order. */
export function encodeArgs(
  tx: Transaction,
  args: readonly (PtbArg | TransactionArgument)[],
): TransactionArgument[] {
  if (!Array.isArray(args)) {
    throw new InvalidPtbArgumentError(
      'SuiForge ptb-helpers: args must be an array (or a callback returning one).',
    );
  }
  return args.map((arg) => encodeArg(tx, arg));
}

// ---------------------------------------------------------------------------
// moveCallTx
// ---------------------------------------------------------------------------

export interface MoveCallTxSpec {
  packageId: string;
  module: string;
  /** Entry/public function name. */
  function: string;
  typeArguments?: string[];
  /**
   * Arguments: descriptor/raw array, or a callback receiving
   * `(tx, ptbArgs)` and returning one — the callback form is how
   * splitCoins / nested results compose with descriptors.
   */
  args?:
    | readonly (PtbArg | TransactionArgument)[]
    | ((
        tx: Transaction,
        helpers: typeof ptbArgs,
      ) => readonly (PtbArg | TransactionArgument)[]);
  /** Append the call to this Transaction instead of creating one
   *  (multi-call PTBs). The same Transaction is returned. */
  tx?: Transaction;
  /** Optional sender to set (validated). Normally the SDK Actor sets
   *  sender + gas at execute time; set it here for offline builds. */
  sender?: string;
}

/**
 * Append one Move call to `tx` and return the call's result handle
 * (for feeding return values into later PTB commands). The target and
 * type arguments are validated/canonicalized before anything is added,
 * so a malformed spec never leaves a half-built command behind.
 */
export function addMoveCall(
  tx: Transaction,
  spec: Omit<MoveCallTxSpec, 'tx' | 'sender'>,
): TransactionResult {
  const target = formatMoveTarget(spec);
  const typeArguments = (spec.typeArguments ?? []).map(validateTypeArgument);
  const rawArgs =
    typeof spec.args === 'function'
      ? spec.args(tx, ptbArgs)
      : (spec.args ?? []);
  const args = encodeArgs(tx, rawArgs);
  return tx.moveCall({
    package: target.packageId,
    module: target.module,
    function: target.function,
    typeArguments,
    arguments: args,
  });
}

/**
 * Build a Transaction containing one Move call:
 *
 *   const tx = moveCallTx({ packageId, module, function,
 *                           typeArguments, args });
 *
 * Returns the Transaction (ready for `actor.execute(tx)`), creating a
 * fresh one unless `spec.tx` is given. Use {@link addMoveCall} when
 * the call's result handle is needed for PTB composition.
 */
export function moveCallTx(spec: MoveCallTxSpec): Transaction {
  if (!spec || typeof spec !== 'object') {
    throw new InvalidMoveTargetError(
      'SuiForge ptb-helpers: moveCallTx needs { packageId, module, function, typeArguments?, args? }.',
    );
  }
  // Validate the target before touching/creating the Transaction.
  formatMoveTarget(spec);
  const tx = spec.tx ?? new Transaction();
  if (spec.sender !== undefined) {
    tx.setSender(normalizeAddress(spec.sender, 'sender'));
  }
  addMoveCall(tx, spec);
  return tx;
}
