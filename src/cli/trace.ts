// SuiForge PTB trace formatting — professional rendering of an executed
// transaction result: digest, status/abort decode (structured location),
// per-command PTB effects, gas breakdown, balance changes (+ net summary),
// events, changed objects. Text for humans, JSON (`format:'json'` /
// `buildTrace`) for tooling — one model, two renderers, same facts.
//
// Pure and defensive: accepts every result shape the fork pipeline produces
// or a user might paste in, and never throws on malformed input — unknown
// or missing pieces render as "not reported" instead of crashing a test run
// that just wants to show what happened.
//
// Shapes handled:
//   - Actor.execute() result (gRPC ExecutedTransaction):
//       { digest, effects: { status: { success, error }, gasUsed: {…bigint},
//         changedObjects: [{ objectId, inputState, outputState, idOperation,
//         inputVersion, outputVersion, inputOwner, outputOwner, objectType }],
//         epoch, eventsDigest }, events: { events: [{ eventType, packageId,
//         module, sender, json }] } | [...], balanceChanges:
//         [{ address, coinType, amount: string }], checkpoint, timestamp }
//   - Wrapped: { transaction: {…} }, { response: { transaction: {…} } },
//     or a TransactionAbortError-like { result: {…} }.
//   - JSON-RPC SuiTransactionBlockResponse:
//       { digest, effects: { status: { status: 'success'|'failure', error },
//         gasUsed: {…string}, created/mutated/deleted/unwrapped/wrapped:
//         [{ owner, reference: { objectId, version, digest } }] },
//         balanceChanges: [{ owner: { AddressOwner }, coinType, amount }],
//         events: [{ type, packageId, transactionModule, sender, parsedJson }],
//         objectChanges: [{ type, objectId, objectType, version, owner }] }
//   - Core-API-ish variants: status { success, error: { message } },
//     owner { $kind: 'AddressOwner', AddressOwner }, changedObjects with
//     string enum names ('CREATED', 'PACKAGE_WRITE', …).
//
// All amounts are bigint-safe: bigint, safe-integer number, and decimal
// string inputs are parsed exactly; grouping is done by string surgery,
// never via Number, so >2^53 MIST values render digit-for-digit.

export interface TraceOptions {
  /** Show full addresses/object ids instead of 0x1234…cdef shortening. */
  fullIds?: boolean;
  /** Max rows per section before truncating with a "… and N more" line. */
  maxRows?: number;
  /** Output format for formatTrace. Default 'text'. JSON is bigint-safe. */
  format?: 'text' | 'json';
  /** Alias for format:'json'. */
  json?: boolean;
  /**
   * PTB command list to correlate with effects when the result itself does
   * not carry transaction data: a commands array (gRPC / JSON-RPC /
   * @mysten/sui getData() shapes), a ProgrammableTransaction, or a whole
   * transaction-data object. Effects alone carry no command list, so
   * without this (or embedded tx data) commands render "not reported" —
   * never invented.
   */
  commands?: unknown;
  /** Set false to omit the Commands section even when commands are known. */
  showCommands?: boolean;
}

const SUI_TYPE = '0x2::sui::SUI';
const MIST_PER_SUI = 1_000_000_000n;

// ---------------------------------------------------------------------------
// Small defensive helpers
// ---------------------------------------------------------------------------

function isObj(v: unknown): v is Record<string, any> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function asArray(v: unknown): any[] | null {
  return Array.isArray(v) ? v : null;
}

/** Exact bigint parse: bigint | finite number | decimal string | {value}. */
export function toBigIntOrNull(v: unknown): bigint | null {
  if (typeof v === 'bigint') return v;
  if (typeof v === 'number') {
    return Number.isFinite(v) ? BigInt(Math.trunc(v)) : null;
  }
  if (typeof v === 'string') {
    const s = v.trim();
    return /^-?\d+$/.test(s) ? BigInt(s) : null;
  }
  if (isObj(v) && 'value' in v) return toBigIntOrNull(v.value);
  return null;
}

/** Thousands-grouped decimal, bigint-exact: 1234567n -> "1,234,567". */
export function groupDigits(v: bigint): string {
  const neg = v < 0n;
  const digits = (neg ? -v : v).toString();
  const grouped = digits.replace(/\B(?=(\d{3})+(?!\d))/g, ',');
  return neg ? `-${grouped}` : grouped;
}

/** Signed grouped amount: 5n -> "+5", -5n -> "-5", 0n -> "0". */
function signed(v: bigint): string {
  return v > 0n ? `+${groupDigits(v)}` : groupDigits(v);
}

/** MIST -> trimmed SUI decimal string, exact: 1300000n -> "0.0013". */
export function mistToSui(v: bigint): string {
  const neg = v < 0n;
  const abs = neg ? -v : v;
  const whole = abs / MIST_PER_SUI;
  const frac = (abs % MIST_PER_SUI).toString().padStart(9, '0').replace(/0+$/, '');
  const body = frac ? `${groupDigits(whole)}.${frac}` : groupDigits(whole);
  return neg ? `-${body}` : body;
}

function shortId(id: string, full: boolean): string {
  if (full || id.length <= 14) return id;
  return `${id.slice(0, 8)}…${id.slice(-6)}`;
}

/** Shorten the package part of a Move type: 0x<64hex>::vault::Position. */
function shortType(type: string, full: boolean): string {
  if (full) return type;
  return type.replace(/0x[0-9a-fA-F]{20,}/g, (m) => shortId(m, false));
}

function str(v: unknown): string | undefined {
  return typeof v === 'string' && v.length > 0 ? v : undefined;
}

/** JSON.stringify that survives bigint / Uint8Array / cycles, truncated. */
function safeJson(v: unknown, maxLen = 240): string {
  const seen = new WeakSet<object>();
  let out: string;
  try {
    out =
      JSON.stringify(v, (_k, val) => {
        if (typeof val === 'bigint') return val.toString();
        if (val instanceof Uint8Array) return `<${val.length} bytes>`;
        if (isObj(val) || Array.isArray(val)) {
          if (seen.has(val as object)) return '<cycle>';
          seen.add(val as object);
        }
        return val;
      }) ?? String(v);
  } catch {
    out = String(v);
  }
  return out.length > maxLen ? `${out.slice(0, maxLen - 1)}…` : out;
}

/** Deep-convert to JSON-safe plain data: bigint->string, bytes->"<n bytes>", cycles cut. */
function safeJsonValue(v: unknown, seen = new WeakSet<object>()): unknown {
  if (typeof v === 'bigint') return v.toString();
  if (v instanceof Uint8Array) return `<${v.length} bytes>`;
  if (Array.isArray(v)) {
    if (seen.has(v)) return '<cycle>';
    seen.add(v);
    return v.map((x) => safeJsonValue(x, seen));
  }
  if (isObj(v)) {
    if (seen.has(v)) return '<cycle>';
    seen.add(v);
    const out: Record<string, unknown> = {};
    for (const [k, val] of Object.entries(v)) out[k] = safeJsonValue(val, seen);
    return out;
  }
  return v;
}

/**
 * Unwrap a protobuf google.protobuf.Value (gRPC event `json`) into plain JS.
 * Returns undefined when the value is not Value-shaped.
 */
function unwrapProtoValue(v: unknown): unknown {
  if (!isObj(v)) return undefined;
  const kind = v.kind;
  if (isObj(kind) && typeof kind.oneofKind === 'string') {
    switch (kind.oneofKind) {
      case 'structValue':
        return unwrapProtoValue(kind.structValue);
      case 'listValue':
        return (asArray(kind.listValue?.values) ?? []).map(unwrapProtoValue);
      case 'stringValue':
        return kind.stringValue;
      case 'numberValue':
        return kind.numberValue;
      case 'boolValue':
        return kind.boolValue;
      case 'nullValue':
        return null;
      default:
        return undefined;
    }
  }
  if (isObj(v.fields)) {
    const out: Record<string, unknown> = {};
    for (const [k, val] of Object.entries(v.fields)) out[k] = unwrapProtoValue(val);
    return out;
  }
  return undefined;
}

// ---------------------------------------------------------------------------
// Result unwrapping
// ---------------------------------------------------------------------------

interface Unwrapped {
  tx: Record<string, any>; // executed-transaction-like object
  effects: Record<string, any> | null;
}

function unwrapResult(result: unknown): Unwrapped {
  let cur: any = result;
  // { response: { transaction } } / { transaction } / abort-error { result }
  for (let depth = 0; depth < 4 && isObj(cur); depth++) {
    if (isObj(cur.transaction) && (cur.transaction.effects || cur.transaction.digest)) {
      cur = cur.transaction;
    } else if (isObj(cur.response)) {
      cur = cur.response;
    } else if (isObj(cur.result) && !cur.effects && !cur.digest) {
      cur = cur.result;
    } else {
      break;
    }
  }
  const tx: Record<string, any> = isObj(cur) ? cur : {};
  // Bare effects passed directly: it has status/gasUsed but no wrapper.
  const effects = isObj(tx.effects)
    ? tx.effects
    : tx.status || tx.gasUsed || tx.changedObjects
      ? tx
      : null;
  return { tx, effects };
}

// ---------------------------------------------------------------------------
// Status / abort decode
// ---------------------------------------------------------------------------

// sui.rpc.v2 ExecutionErrorKind (numeric enum from @mysten/sui gRPC types).
const ERROR_KINDS: Record<number, string> = {
  0: 'UNKNOWN', 1: 'INSUFFICIENT_GAS', 2: 'INVALID_GAS_OBJECT',
  3: 'INVARIANT_VIOLATION', 4: 'FEATURE_NOT_YET_SUPPORTED',
  5: 'OBJECT_TOO_BIG', 6: 'PACKAGE_TOO_BIG', 7: 'CIRCULAR_OBJECT_OWNERSHIP',
  8: 'INSUFFICIENT_COIN_BALANCE', 9: 'COIN_BALANCE_OVERFLOW',
  10: 'PUBLISH_ERROR_NON_ZERO_ADDRESS', 11: 'SUI_MOVE_VERIFICATION_ERROR',
  12: 'MOVE_PRIMITIVE_RUNTIME_ERROR', 13: 'MOVE_ABORT',
  14: 'VM_VERIFICATION_OR_DESERIALIZATION_ERROR', 15: 'VM_INVARIANT_VIOLATION',
  16: 'FUNCTION_NOT_FOUND', 17: 'ARITY_MISMATCH', 18: 'TYPE_ARITY_MISMATCH',
  19: 'NON_ENTRY_FUNCTION_INVOKED', 20: 'COMMAND_ARGUMENT_ERROR',
  21: 'TYPE_ARGUMENT_ERROR', 22: 'UNUSED_VALUE_WITHOUT_DROP',
  23: 'INVALID_PUBLIC_FUNCTION_RETURN_TYPE', 24: 'INVALID_TRANSFER_OBJECT',
  25: 'EFFECTS_TOO_LARGE', 26: 'PUBLISH_UPGRADE_MISSING_DEPENDENCY',
  27: 'PUBLISH_UPGRADE_DEPENDENCY_DOWNGRADE', 28: 'PACKAGE_UPGRADE_ERROR',
  29: 'WRITTEN_OBJECTS_TOO_LARGE', 30: 'CERTIFICATE_DENIED',
  31: 'SUI_MOVE_VERIFICATION_TIMEDOUT',
  32: 'CONSENSUS_OBJECT_OPERATION_NOT_ALLOWED', 33: 'INPUT_OBJECT_DELETED',
  34: 'EXECUTION_CANCELED_DUE_TO_CONSENSUS_OBJECT_CONGESTION',
  35: 'ADDRESS_DENIED_FOR_COIN', 36: 'COIN_TYPE_GLOBAL_PAUSE',
  37: 'EXECUTION_CANCELED_DUE_TO_RANDOMNESS_UNAVAILABLE',
  38: 'MOVE_VECTOR_ELEM_TOO_BIG', 39: 'MOVE_RAW_VALUE_TOO_BIG',
  40: 'INVALID_LINKAGE',
};

/** Structured Move abort location — every field optional, none invented. */
export interface AbortLocation {
  package?: string;
  module?: string;
  /** Function name when reported; else use functionIndex. */
  functionName?: string;
  functionIndex?: bigint;
  instruction?: bigint;
  /** Clever-error source line / constant name, when reported. */
  line?: bigint;
  constantName?: string;
}

/**
 * Format an abort location: `0x1234…cdef::vault::withdraw`, appending
 * `(instruction 10, line 42, constant EInsufficientBalance)` when known.
 * Returns '' when nothing is known. Never throws.
 */
export function formatAbortLocation(
  loc: AbortLocation | null | undefined,
  opts: TraceOptions = {},
): string {
  if (!loc) return '';
  const full = opts.fullIds === true;
  const fn =
    loc.functionName ??
    (loc.functionIndex !== undefined ? `function #${loc.functionIndex}` : undefined);
  const parts = [loc.package ? shortId(loc.package, full) : undefined, loc.module, fn].filter(
    Boolean,
  );
  const extras: string[] = [];
  if (loc.instruction !== undefined) extras.push(`instruction ${loc.instruction}`);
  if (loc.line !== undefined && loc.line > 0n) extras.push(`line ${loc.line}`);
  if (loc.constantName) extras.push(`constant ${loc.constantName}`);
  const base = parts.join('::');
  if (!base) return extras.join(', ');
  return extras.length > 0 ? `${base} (${extras.join(', ')})` : base;
}

export interface DecodedStatus {
  /** true = success, false = failure, null = not reported / unrecognised. */
  success: boolean | null;
  /** One-line human summary, e.g. "FAILURE — MoveAbort code 7 in 0x..::vault::withdraw (command 2)". */
  headline: string;
  abortCode?: bigint;
  kind?: string;
  description?: string;
  command?: bigint;
  /** Structured abort location (package/module/function/instruction/line). */
  location?: AbortLocation;
  /** Rendered location, e.g. "0x1234…cdef::vault::withdraw (instruction 10)". */
  locationText?: string;
}

/** Decode effects.status from any supported shape. Never throws. */
export function decodeStatus(result: unknown, opts: TraceOptions = {}): DecodedStatus {
  const { tx, effects } = unwrapResult(result);
  const status = effects?.status ?? tx.status;
  if (!isObj(status)) {
    return { success: null, headline: 'UNKNOWN (no status reported)' };
  }

  const error = status.error;
  const failed =
    status.success === false ||
    status.status === 'failure' ||
    (error !== undefined && error !== null && error !== '');
  const succeeded = status.success === true || status.status === 'success';

  if (!failed && succeeded) return { success: true, headline: 'SUCCESS' };
  if (!failed) return { success: null, headline: 'UNKNOWN (unrecognised status shape)' };

  // --- failure: dig out kind / abort code / location / command ----------
  const full = opts.fullIds === true;
  let kind: string | undefined;
  let abortCode: bigint | undefined;
  let location: AbortLocation | undefined;
  let command: bigint | undefined;
  let description: string | undefined;
  const extras: string[] = [];

  if (typeof error === 'string') {
    description = error;
    // JSON-RPC: MoveAbort(MoveLocation { module: ModuleId { address: 0x..,
    // name: Identifier("vault") }, function: 3, instruction: 10,
    // function_name: Some("withdraw") }, 7) in command 2
    const m =
      /MoveAbort\(MoveLocation\s*\{\s*module:\s*ModuleId\s*\{\s*address:\s*([^,]+),\s*name:\s*Identifier\("([^"]+)"\)\s*\}(?:,\s*function:\s*(\d+))?(?:,\s*instruction:\s*(\d+))?(?:,\s*function_name:\s*(?:Some\("([^"]+)"\)|None))?[^}]*\}\s*,\s*(\d+)\)(?:\s+in command\s+(\d+))?/.exec(
        error,
      );
    if (m) {
      kind = 'MOVE_ABORT';
      abortCode = BigInt(m[6] as string);
      location = { package: (m[1] as string).trim(), module: m[2] };
      if (m[5]) location.functionName = m[5];
      if (m[3] !== undefined) location.functionIndex = BigInt(m[3]);
      if (m[4] !== undefined) {
        location.instruction = BigInt(m[4]);
        extras.push(`instruction ${m[4]}`);
      }
      if (m[7] !== undefined) command = BigInt(m[7]);
    } else {
      const codeMatch = /abort(?:ed)?(?:\s+with)?\s+code\s+(\d+)/i.exec(error);
      if (codeMatch) {
        kind = 'MOVE_ABORT';
        abortCode = BigInt(codeMatch[1] as string);
      }
      const cmdMatch = /\bin command\s+(\d+)\b/.exec(error);
      if (cmdMatch) command = BigInt(cmdMatch[1] as string);
    }
  } else if (isObj(error)) {
    description = str(error.description) ?? str(error.message) ?? str(status.errorMessage);
    if (typeof error.kind === 'number') kind = ERROR_KINDS[error.kind] ?? `KIND_${error.kind}`;
    else if (typeof error.kind === 'string') kind = error.kind;
    command = toBigIntOrNull(error.command) ?? undefined;

    const details = isObj(error.errorDetails) ? error.errorDetails : null;
    const abort =
      (details?.oneofKind === 'abort' ? details.abort : undefined) ??
      details?.abort ??
      (error.abortCode !== undefined ? error : undefined);
    if (isObj(abort)) {
      kind = kind ?? 'MOVE_ABORT';
      abortCode = toBigIntOrNull(abort.abortCode) ?? undefined;
      const loc = isObj(abort.location) ? abort.location : null;
      if (loc) {
        location = {};
        const pkg = str(loc.package) ?? str(loc.packageId) ?? str(loc.address);
        if (pkg) location.package = pkg;
        const mod = str(loc.module);
        if (mod) location.module = mod;
        const fnName = str(loc.functionName) ?? str(loc.function_name);
        if (fnName) location.functionName = fnName;
        const fnIdx = toBigIntOrNull(loc.functionIndex ?? loc.function);
        if (fnIdx !== null) location.functionIndex = fnIdx;
        const instr = toBigIntOrNull(loc.instruction);
        if (instr !== null) {
          location.instruction = instr;
          extras.push(`instruction ${instr}`);
        }
        if (Object.keys(location).length === 0) location = undefined;
      }
      const clever = isObj(abort.cleverError) ? abort.cleverError : null;
      if (clever) {
        const bits: string[] = [];
        const ec = toBigIntOrNull(clever.errorCode);
        if (ec !== null) bits.push(`error_code ${ec}`);
        if (str(clever.constantName)) {
          bits.push(`constant ${clever.constantName}`);
          location = { ...(location ?? {}), constantName: clever.constantName };
        }
        const line = toBigIntOrNull(clever.lineNumber);
        if (line !== null && line > 0n) {
          bits.push(`line ${line}`);
          location = { ...(location ?? {}), line };
        }
        const rendered =
          clever.value?.oneofKind === 'rendered' ? str(clever.value.rendered) : undefined;
        if (rendered) bits.push(rendered);
        if (bits.length > 0) extras.push(`clever error: ${bits.join(', ')}`);
      }
    }
    // Other oneof details: surface the salient ids, don't dump the proto.
    if (details && details.oneofKind && details.oneofKind !== 'abort') {
      const d = details[details.oneofKind];
      if (typeof d === 'string') extras.push(`${details.oneofKind}: ${shortId(d, full)}`);
      else if (isObj(d)) {
        const bits = Object.entries(d)
          .filter(([, v]) => ['string', 'number', 'bigint'].includes(typeof v))
          .map(([k, v]) => `${k}=${typeof v === 'string' ? shortId(v, full) : v}`);
        if (bits.length > 0) extras.push(`${details.oneofKind}: ${bits.join(', ')}`);
      }
    }
  }

  const label =
    kind === 'MOVE_ABORT'
      ? `MoveAbort${abortCode !== undefined ? ` code ${abortCode}` : ''}`
      : kind
        ? kind
        : 'execution failure';
  const locationText = location ? formatAbortLocation(location, opts) : undefined;
  // Headline keeps the bare pkg::module::fn (instruction etc. stay in extras,
  // as before); locationText carries the full professional rendering.
  const headlineLoc = location
    ? formatAbortLocation(
        { package: location.package, module: location.module,
          functionName: location.functionName, functionIndex: location.functionIndex },
        opts,
      )
    : '';
  let headline = `FAILURE — ${label}`;
  if (headlineLoc) headline += ` in ${headlineLoc}`;
  if (command !== undefined) headline += ` (command ${command})`;
  if (extras.length > 0) headline += ` [${extras.join('; ')}]`;

  const out: DecodedStatus = { success: false, headline };
  if (abortCode !== undefined) out.abortCode = abortCode;
  if (kind !== undefined) out.kind = kind;
  if (description !== undefined) out.description = description;
  if (command !== undefined) out.command = command;
  if (location !== undefined) out.location = location;
  if (locationText) out.locationText = locationText;
  return out;
}

// ---------------------------------------------------------------------------
// Gas
// ---------------------------------------------------------------------------

export interface GasBreakdown {
  computationCost: bigint | null;
  storageCost: bigint | null;
  storageRebate: bigint | null;
  nonRefundableStorageFee: bigint | null;
  /** computation + storage − rebate (what the sender actually paid). */
  net: bigint | null;
}

/** Extract the gas breakdown from any supported shape. Never throws. */
export function gasBreakdown(result: unknown): GasBreakdown | null {
  const { tx, effects } = unwrapResult(result);
  const gas = effects?.gasUsed ?? tx.gasUsed;
  if (!isObj(gas)) {
    const scalar = toBigIntOrNull(gas);
    if (scalar === null) return null;
    return {
      computationCost: null, storageCost: null, storageRebate: null,
      nonRefundableStorageFee: null, net: scalar,
    };
  }
  const computationCost = toBigIntOrNull(gas.computationCost);
  const storageCost = toBigIntOrNull(gas.storageCost);
  const storageRebate = toBigIntOrNull(gas.storageRebate);
  const nonRefundableStorageFee = toBigIntOrNull(gas.nonRefundableStorageFee);
  const net =
    computationCost !== null || storageCost !== null
      ? (computationCost ?? 0n) + (storageCost ?? 0n) - (storageRebate ?? 0n)
      : null;
  if (net === null && storageRebate === null && nonRefundableStorageFee === null) {
    return null;
  }
  return { computationCost, storageCost, storageRebate, nonRefundableStorageFee, net };
}

// ---------------------------------------------------------------------------
// Owners / changed objects
// ---------------------------------------------------------------------------

// sui.rpc.v2 OwnerKind numeric enum.
const OWNER_KINDS: Record<number, string> = {
  1: 'address', 2: 'object', 3: 'shared', 4: 'immutable', 5: 'consensus-address',
};

function formatOwner(owner: unknown, full: boolean): string | undefined {
  if (owner === undefined || owner === null) return undefined;
  if (typeof owner === 'string') return owner; // 'Immutable'
  if (!isObj(owner)) return String(owner);
  // gRPC: { kind: 1..5, address, version }
  if (typeof owner.kind === 'number' || typeof owner.kind === 'string') {
    const kindName =
      typeof owner.kind === 'number'
        ? (OWNER_KINDS[owner.kind] ?? `kind ${owner.kind}`)
        : owner.kind.toLowerCase();
    const addr = str(owner.address);
    if (kindName === 'immutable') return 'immutable';
    if (kindName === 'shared') {
      return `shared${owner.version !== undefined ? ` (initial v${owner.version})` : ''}`;
    }
    if (addr) {
      return kindName === 'address' ? shortId(addr, full) : `${kindName} ${shortId(addr, full)}`;
    }
    return kindName;
  }
  // JSON-RPC / core: { AddressOwner: '0x..' } | { ObjectOwner } |
  // { Shared: { initial_shared_version } } | { $kind: 'AddressOwner', … }
  const addr = str(owner.AddressOwner) ?? str(owner.address);
  if (addr) return shortId(addr, full);
  const objOwner = str(owner.ObjectOwner);
  if (objOwner) return `object ${shortId(objOwner, full)}`;
  if (isObj(owner.Shared)) {
    const v = owner.Shared.initial_shared_version ?? owner.Shared.initialSharedVersion;
    return `shared${v !== undefined ? ` (initial v${v})` : ''}`;
  }
  if (owner.Immutable !== undefined || owner.$kind === 'Immutable') return 'immutable';
  if (typeof owner.$kind === 'string') return owner.$kind;
  return undefined;
}

interface ChangedRow {
  action: string;
  objectId: string; // raw, unshortened (renderers shorten)
  version?: string;
  inputVersion?: bigint;
  outputVersion?: bigint;
  ownerRaw?: unknown;
  type?: string; // raw Move type
}

function changedRows(tx: Record<string, any>, effects: Record<string, any> | null): ChangedRow[] | null {
  // gRPC / core: effects.changedObjects (also tx.changedObjects / objectChanges)
  const list =
    asArray(effects?.changedObjects) ?? asArray(tx.changedObjects) ?? asArray(tx.objectChanges);
  if (list) {
    return list.filter(isObj).map((e) => {
      const objectId = str(e.objectId) ?? str(e.id) ?? str(e.object_id) ?? '(unknown id)';
      // Action: explicit type (objectChanges) > idOperation > state pair.
      let action = str(e.type) && e.objectType ? (e.type as string) : undefined;
      if (!action) {
        const op = e.idOperation;
        // PACKAGE_WRITE first: a fresh package also has idOperation CREATED.
        if (e.outputState === 3 || e.outputState === 'PACKAGE_WRITE') action = 'package';
        else if (op === 2 || op === 'CREATED') action = 'created';
        else if (op === 3 || op === 'DELETED') action = 'deleted';
        else if (e.inputState === 1 || e.inputState === 'DOES_NOT_EXIST') action = 'created';
        else if (e.outputState === 1 || e.outputState === 'DOES_NOT_EXIST') action = 'deleted';
        else action = 'mutated';
      }
      const inV = toBigIntOrNull(e.inputVersion ?? e.previousVersion);
      const outV = toBigIntOrNull(e.outputVersion ?? e.version);
      const version =
        inV !== null && outV !== null && inV !== outV
          ? `v${inV} -> v${outV}`
          : outV !== null
            ? `v${outV}`
            : inV !== null
              ? `v${inV}`
              : undefined;
      const row: ChangedRow = { action, objectId };
      if (version) row.version = version;
      if (inV !== null) row.inputVersion = inV;
      if (outV !== null) row.outputVersion = outV;
      if (e.outputOwner ?? e.owner) row.ownerRaw = e.outputOwner ?? e.owner;
      const type = str(e.objectType);
      if (type && type !== 'package') row.type = type;
      return row;
    });
  }
  // JSON-RPC buckets: created/mutated/deleted/unwrapped/wrapped
  if (effects) {
    const buckets = ['created', 'mutated', 'deleted', 'unwrapped', 'wrapped'] as const;
    if (buckets.some((b) => Array.isArray(effects[b]))) {
      const rows: ChangedRow[] = [];
      for (const bucket of buckets) {
        for (const e of asArray(effects[bucket]) ?? []) {
          if (!isObj(e)) continue;
          const ref = isObj(e.reference) ? e.reference : e;
          const objectId = str(ref.objectId) ?? str(e.objectId) ?? '(unknown id)';
          const row: ChangedRow = { action: bucket, objectId };
          const v = toBigIntOrNull(ref.version);
          if (v !== null) { row.version = `v${v}`; row.outputVersion = v; }
          if (e.owner) row.ownerRaw = e.owner;
          rows.push(row);
        }
      }
      return rows;
    }
  }
  return null;
}

// ---------------------------------------------------------------------------
// Balance changes / events
// ---------------------------------------------------------------------------

interface BalanceRow {
  address: string;
  coinType: string;
  amount: bigint | null;
  rawAmount?: string;
}

function balanceRows(tx: Record<string, any>): BalanceRow[] | null {
  const list = asArray(tx.balanceChanges) ?? asArray(tx.balance_changes);
  if (!list) return null;
  return list.filter(isObj).map((e) => {
    // Raw address (unshortened) so JSON mode is exact; text shortens.
    const ownerAddr = isObj(e.owner)
      ? (str(e.owner.AddressOwner) ?? str(e.owner.address) ?? str(e.owner.ObjectOwner))
      : undefined;
    const address =
      str(e.address) ?? ownerAddr ?? formatOwner(e.owner, true) ?? '(unknown owner)';
    const coinType = str(e.coinType) ?? str(e.coin_type) ?? '(unknown coin)';
    const amount = toBigIntOrNull(e.amount);
    const row: BalanceRow = { address, coinType, amount };
    if (amount === null && e.amount !== undefined) row.rawAmount = String(e.amount);
    return row;
  });
}

export interface BalanceSummaryRow {
  address: string;
  coinType: string;
  /** Net amount across all entries for this address+coin (exact). */
  net: bigint;
  entries: number;
}

/**
 * Aggregate balance changes by (address, coinType), first-seen order.
 * Entries with unparseable amounts are skipped (they stay visible in the
 * raw list; a net that silently dropped them would be a lie if included).
 */
export function summarizeBalances(
  rows: ReadonlyArray<{ address: string; coinType: string; amount: bigint | null }>,
): BalanceSummaryRow[] {
  const byKey = new Map<string, BalanceSummaryRow>();
  for (const r of rows) {
    if (r.amount === null) continue;
    const key = `${r.address}\0${r.coinType}`;
    const cur = byKey.get(key);
    if (cur) { cur.net += r.amount; cur.entries += 1; }
    else byKey.set(key, { address: r.address, coinType: r.coinType, net: r.amount, entries: 1 });
  }
  return [...byKey.values()];
}

interface EventRow {
  type: string; // raw
  sender?: string; // raw
  payload?: string;
  payloadValue?: unknown;
  packageId?: string;
  module?: string;
}

function eventRows(tx: Record<string, any>, effects: Record<string, any> | null): EventRow[] | null {
  const raw = tx.events ?? effects?.events;
  const list = asArray(raw) ?? (isObj(raw) ? asArray(raw.events) : null);
  if (!list) return null;
  return list.filter(isObj).map((e) => {
    const type =
      str(e.eventType) ??
      str(e.type) ??
      (str(e.packageId) && (str(e.module) ?? str(e.transactionModule))
        ? `${e.packageId}::${str(e.module) ?? str(e.transactionModule)}::(event)`
        : '(unknown event)');
    const row: EventRow = { type };
    const sender = str(e.sender);
    if (sender) row.sender = sender;
    if (str(e.packageId)) row.packageId = e.packageId;
    const mod = str(e.module) ?? str(e.transactionModule);
    if (mod) row.module = mod;
    const payload = e.parsedJson ?? unwrapProtoValue(e.json) ?? (isObj(e.json) ? e.json : undefined);
    if (payload !== undefined && payload !== null) {
      row.payload = safeJson(payload);
      row.payloadValue = safeJsonValue(payload);
    }
    return row;
  });
}

// ---------------------------------------------------------------------------
// Per-command PTB effects
//
// Sui effects are transaction-level: balance/object/event changes carry no
// command index, and gas is not split per command. This section therefore
// correlates honestly instead of fabricating attribution:
//   - command list comes from opts.commands or embedded transaction data
//     (gRPC / JSON-RPC / @mysten/sui getData() shapes), never invented;
//   - per-command status is derived from the tx status + abort command
//     index (success: all executed; abort at N: <N executed-then-rolled-
//     back, N aborted, >N not reached — PTB atomicity);
//   - explicit per-command effects, when a caller supplies them
//     (commandEffects / perCommandEffects), are surfaced verbatim;
//   - tx-level effects stay tx-level (attribution: 'transaction').
// ---------------------------------------------------------------------------

export type CommandStatus =
  | 'executed'
  | 'aborted'
  | 'rolled-back'
  | 'not-reached'
  | 'unknown';

export interface CommandTrace {
  index: number;
  /** MoveCall | TransferObjects | SplitCoins | MergeCoins | Publish | MakeMoveVec | Upgrade | Unknown */
  kind: string;
  /** One-line label, full ids (text renderer shortens). */
  label: string;
  status: CommandStatus;
  moveCall?: {
    package?: string;
    module?: string;
    function?: string;
    typeArguments: string[];
  };
  arguments: string[];
  /** Verbatim caller-supplied per-command effects, when provided. */
  effects?: Record<string, unknown>;
}

function formatArgument(arg: unknown): string {
  if (arg === null || arg === undefined) return '?';
  if (typeof arg === 'string') return arg; // 'GasCoin' etc.
  if (!isObj(arg)) return String(arg);
  // @mysten/sui getData(): { $kind:'Input', Input:0 } | Result | NestedResult | GasCoin
  if (typeof arg.$kind === 'string') {
    if (arg.$kind === 'GasCoin') return 'GasCoin';
    if (arg.$kind === 'Input') return `Input(${arg.Input ?? '?'})`;
    if (arg.$kind === 'Result') return `Result(${arg.Result ?? '?'})`;
    if (arg.$kind === 'NestedResult' && Array.isArray(arg.NestedResult)) {
      return `NestedResult(${arg.NestedResult.join(', ')})`;
    }
    return arg.$kind;
  }
  // JSON-RPC: { Input: 0 } | { Result: 1 } | { NestedResult: [1,0] } | 'GasCoin'
  if (arg.Input !== undefined) return `Input(${arg.Input})`;
  if (arg.Result !== undefined) return `Result(${arg.Result})`;
  if (Array.isArray(arg.NestedResult)) return `NestedResult(${arg.NestedResult.join(', ')})`;
  if (arg.GasCoin !== undefined) return 'GasCoin';
  // gRPC Argument: { kind: 1=GAS|2=INPUT|3=RESULT, input, result, subresult }
  const kind =
    typeof arg.kind === 'number'
      ? ({ 1: 'GAS', 2: 'INPUT', 3: 'RESULT' } as Record<number, string>)[arg.kind]
      : typeof arg.kind === 'string'
        ? arg.kind.toUpperCase()
        : undefined;
  if (kind === 'GAS') return 'GasCoin';
  if (kind === 'INPUT') return `Input(${arg.input ?? '?'})`;
  if (kind === 'RESULT') {
    return arg.subresult !== undefined
      ? `NestedResult(${arg.result ?? '?'}, ${arg.subresult})`
      : `Result(${arg.result ?? '?'})`;
  }
  return safeJson(arg, 60);
}

function formatArgs(args: unknown): string[] {
  return (asArray(args) ?? []).map(formatArgument);
}

const COMMAND_KINDS: Record<string, string> = {
  moveCall: 'MoveCall', MoveCall: 'MoveCall',
  transferObjects: 'TransferObjects', TransferObjects: 'TransferObjects',
  splitCoins: 'SplitCoins', SplitCoins: 'SplitCoins',
  mergeCoins: 'MergeCoins', MergeCoins: 'MergeCoins',
  publish: 'Publish', Publish: 'Publish',
  makeMoveVector: 'MakeMoveVec', MakeMoveVec: 'MakeMoveVec',
  upgrade: 'Upgrade', Upgrade: 'Upgrade',
};

/** Normalise one raw command (any supported shape) to kind + body. */
function normalizeCommand(raw: unknown): { kind: string; body: Record<string, any> } {
  if (!isObj(raw)) return { kind: 'Unknown', body: {} };
  // gRPC: { command: { oneofKind:'moveCall', moveCall:{…} } }
  if (isObj(raw.command) && typeof raw.command.oneofKind === 'string') {
    const k = raw.command.oneofKind;
    const body = isObj(raw.command[k]) ? raw.command[k] : {};
    return { kind: COMMAND_KINDS[k] ?? k, body };
  }
  // @mysten/sui getData(): { $kind:'MoveCall', MoveCall:{…} }
  if (typeof raw.$kind === 'string' && isObj(raw[raw.$kind])) {
    return { kind: COMMAND_KINDS[raw.$kind] ?? raw.$kind, body: raw[raw.$kind] };
  }
  // JSON-RPC: { MoveCall:{…} } | { TransferObjects:[…] } (array bodies wrapped)
  for (const key of Object.keys(COMMAND_KINDS)) {
    if (raw[key] !== undefined) {
      const v = raw[key];
      const body = isObj(v) ? v : Array.isArray(v) ? { _array: v } : {};
      return { kind: COMMAND_KINDS[key] as string, body };
    }
  }
  // Bare MoveCall body { package, module, function }
  if (str(raw.package) && str(raw.module)) return { kind: 'MoveCall', body: raw };
  return { kind: 'Unknown', body: raw };
}

function commandLabel(kind: string, body: Record<string, any>): {
  label: string;
  moveCall?: CommandTrace['moveCall'];
  args: string[];
} {
  const arr: any[] = asArray(body._array) ?? [];
  switch (kind) {
    case 'MoveCall': {
      const typeArguments = (asArray(body.typeArguments) ?? asArray(body.type_arguments) ?? [])
        .filter((t): t is string => typeof t === 'string');
      const target = [str(body.package), str(body.module), str(body.function)]
        .filter(Boolean).join('::') || '(unknown target)';
      const generics = typeArguments.length > 0 ? `<${typeArguments.join(', ')}>` : '';
      const args = formatArgs(body.arguments);
      return {
        label: `MoveCall ${target}${generics}${args.length ? ` (${args.join(', ')})` : ''}`,
        moveCall: {
          ...(str(body.package) ? { package: body.package } : {}),
          ...(str(body.module) ? { module: body.module } : {}),
          ...(str(body.function) ? { function: body.function } : {}),
          typeArguments,
        },
        args,
      };
    }
    case 'TransferObjects': {
      // JSON-RPC array body: [objects, address]; object body: {objects,address}
      const objects = formatArgs(body.objects ?? arr[0]);
      const address = formatArgument(body.address ?? arr[1]);
      return { label: `TransferObjects [${objects.join(', ')}] -> ${address}`, args: [...objects, address] };
    }
    case 'SplitCoins': {
      const coin = formatArgument(body.coin ?? arr[0]);
      const amounts = formatArgs(body.amounts ?? arr[1]);
      return { label: `SplitCoins ${coin} [${amounts.join(', ')}]`, args: [coin, ...amounts] };
    }
    case 'MergeCoins': {
      const coin = formatArgument(body.coin ?? arr[0]);
      const coins = formatArgs(body.coinsToMerge ?? body.coins_to_merge ?? arr[1]);
      return { label: `MergeCoins ${coin} <- [${coins.join(', ')}]`, args: [coin, ...coins] };
    }
    case 'Publish': {
      const modules = asArray(body.modules)?.length ?? 0;
      const deps = (asArray(body.dependencies) ?? []).filter((d) => typeof d === 'string');
      return {
        label: `Publish ${modules} module(s)${deps.length ? ` deps [${deps.join(', ')}]` : ''}`,
        args: deps as string[],
      };
    }
    case 'MakeMoveVec': {
      const type = str(body.elementType) ?? str(body.type) ?? str(body.element_type);
      const elements = formatArgs(body.elements ?? arr);
      return {
        label: `MakeMoveVec${type ? `<${type}>` : ''} [${elements.join(', ')}]`,
        args: elements,
      };
    }
    case 'Upgrade': {
      const modules = asArray(body.modules)?.length ?? 0;
      const pkg = str(body.package) ?? str(body.packageId);
      const ticket = body.ticket !== undefined ? formatArgument(body.ticket) : undefined;
      return {
        label: `Upgrade ${modules} module(s)${pkg ? ` package ${pkg}` : ''}${ticket ? ` ticket ${ticket}` : ''}`,
        args: ticket ? [ticket] : [],
      };
    }
    default:
      return { label: `Unknown ${safeJson(body, 80)}`, args: [] };
  }
}

/** Find a commands array in opts / embedded tx data. Null = not reported. */
function findCommands(
  tx: Record<string, any>,
  opts: TraceOptions,
): unknown[] | null {
  const candidates: unknown[] = [
    opts.commands,
    tx.commands,
    tx.transaction?.data?.transaction?.commands,
    tx.transaction?.data?.commands,
    tx.transaction?.commands,
    tx.transaction?.kind?.programmableTransaction?.commands,
    tx.transaction?.kind?.ProgrammableTransaction?.commands,
    tx.kind?.programmableTransaction?.commands,
    tx.programmableTransaction?.commands,
    tx.data?.transaction?.commands,
    tx.data?.commands,
  ];
  for (const c of candidates) {
    if (Array.isArray(c)) return c;
    if (isObj(c)) {
      // ProgrammableTransaction / tx-data object passed directly.
      const inner =
        asArray(c.commands) ??
        asArray((c as any).kind?.programmableTransaction?.commands) ??
        asArray((c as any).transaction?.commands) ??
        asArray((c as any).data?.transaction?.commands);
      if (inner) return inner;
    }
  }
  return null;
}

/** Explicit per-command effects supplied by a caller, keyed by index. */
function explicitCommandEffects(
  tx: Record<string, any>,
  effects: Record<string, any> | null,
): Map<number, Record<string, unknown>> {
  const list =
    asArray(tx.commandEffects) ?? asArray(tx.perCommandEffects) ??
    asArray(effects?.commandEffects) ?? asArray(effects?.perCommandEffects);
  const map = new Map<number, Record<string, unknown>>();
  (list ?? []).forEach((e, i) => {
    if (!isObj(e)) return;
    const idx = toBigIntOrNull(e.command ?? e.index ?? e.commandIndex);
    map.set(idx !== null ? Number(idx) : i, safeJsonValue(e) as Record<string, unknown>);
  });
  return map;
}

/**
 * Per-command trace rows, or null when no command list is reported.
 * Status derivation is documented at the section head — attribution of
 * balance/object/event changes to individual commands is NOT fabricated.
 */
export function commandTraces(
  result: unknown,
  opts: TraceOptions = {},
): CommandTrace[] | null {
  const { tx, effects } = unwrapResult(result);
  const raw = findCommands(tx, opts);
  if (!raw) return null;
  const status = decodeStatus(result, opts);
  const abortAt = status.command !== undefined ? Number(status.command) : null;
  const explicit = explicitCommandEffects(tx, effects);
  return raw.map((cmd, index) => {
    const { kind, body } = normalizeCommand(cmd);
    const { label, moveCall, args } = commandLabel(kind, body);
    let cmdStatus: CommandStatus = 'unknown';
    if (status.success === true) cmdStatus = 'executed';
    else if (status.success === false && abortAt !== null) {
      cmdStatus = index < abortAt ? 'rolled-back' : index === abortAt ? 'aborted' : 'not-reached';
    }
    const row: CommandTrace = { index, kind, label, status: cmdStatus, arguments: args };
    if (moveCall) row.moveCall = moveCall;
    const eff = explicit.get(index);
    if (eff) row.effects = eff;
    return row;
  });
}

// ---------------------------------------------------------------------------
// Main entry
// ---------------------------------------------------------------------------

function table(headers: string[], rows: string[][], rightAlign: number[] = []): string[] {
  const widths = headers.map((h, i) =>
    Math.max(h.length, ...rows.map((r) => (r[i] ?? '').length)),
  );
  const fmt = (cells: string[]) =>
    '  ' +
    cells
      .map((c, i) =>
        rightAlign.includes(i)
          ? c.padStart(widths[i] as number)
          : c.padEnd(widths[i] as number),
      )
      .join('  ')
      .trimEnd();
  return [fmt(headers), ...rows.map(fmt)];
}

function cap<T>(rows: T[], maxRows: number): { shown: T[]; hidden: number } {
  return rows.length > maxRows
    ? { shown: rows.slice(0, maxRows), hidden: rows.length - maxRows }
    : { shown: rows, hidden: 0 };
}

/**
 * Render an executed-transaction result as a human PTB trace.
 * Never throws; missing sections say so explicitly (absent ≠ empty).
 */
export function formatTrace(result: unknown, opts: TraceOptions = {}): string {
  if (opts.format === 'json' || opts.json === true) return formatTraceJson(result, opts);
  const full = opts.fullIds === true;
  const maxRows = Math.max(1, opts.maxRows ?? 50);
  const { tx, effects } = unwrapResult(result);
  const lines: string[] = ['SuiForge trace'];

  // --- header -----------------------------------------------------------
  const digest =
    str(tx.digest) ?? str(effects?.transactionDigest) ?? str(tx.transactionDigest);
  lines.push(`  digest:     ${digest ?? '(not reported)'}`);

  const status = decodeStatus(result, opts);
  lines.push(`  status:     ${status.headline}`);
  if (status.description && status.success === false) {
    // Skip echoing a description the headline already fully decoded, unless
    // it carries extra text beyond the MoveAbort(...) form.
    const d = status.description;
    if (!(status.abortCode !== undefined && d.startsWith('MoveAbort('))) {
      lines.push(`  error:      ${d.length > 300 ? `${d.slice(0, 299)}…` : d}`);
    }
  }

  if (status.success === false && (status.locationText || status.abortCode !== undefined)) {
    const bits: string[] = [];
    if (status.abortCode !== undefined) bits.push(`code ${status.abortCode}`);
    if (status.locationText) bits.push(`at ${status.locationText}`);
    if (status.command !== undefined) bits.push(`command ${status.command}`);
    lines.push(`  abort:      ${bits.join('  ')}`);
  }

  const meta: string[] = [];
  const checkpoint = toBigIntOrNull(tx.checkpoint);
  if (checkpoint !== null) meta.push(`checkpoint ${checkpoint}`);
  const epoch = toBigIntOrNull(effects?.epoch ?? tx.epoch);
  if (epoch !== null) meta.push(`epoch ${epoch}`);
  const ts = tx.timestamp;
  if (typeof ts === 'number' && ts > 0) meta.push(new Date(ts).toISOString());
  else if (isObj(ts) && ts.seconds !== undefined) {
    const secs = toBigIntOrNull(ts.seconds);
    if (secs !== null) meta.push(new Date(Number(secs) * 1000).toISOString());
  } else if (typeof ts === 'string' && ts) meta.push(ts);
  const sender =
    str(tx.sender) ?? str(tx.transaction?.data?.sender) ?? str(tx.transaction?.sender);
  if (sender) meta.push(`sender ${shortId(sender, full)}`);
  if (meta.length > 0) lines.push(`  ${meta.join('   ')}`);

  // --- per-command effects --------------------------------------------------
  if (opts.showCommands !== false) {
    lines.push('');
    const cmds = commandTraces(result, opts);
    if (cmds === null) {
      lines.push(
        status.command !== undefined
          ? `Commands: not reported (abort at command ${status.command}; pass { commands } or a result with transaction data to correlate)`
          : 'Commands: not reported (effects carry no PTB command list; pass { commands } or a result with transaction data)',
      );
    } else if (cmds.length === 0) {
      lines.push('Commands: none');
    } else {
      lines.push(`Commands (${cmds.length}):`);
      const { shown, hidden } = cap(cmds, maxRows);
      for (const c of shown) {
        const marker =
          c.status === 'aborted' ? '  <- ABORTED HERE'
          : c.status === 'rolled-back' ? '  (executed, rolled back)'
          : c.status === 'not-reached' ? '  (not reached)'
          : '';
        lines.push(`  [${c.index}] ${shortType(c.label, full)}${marker}`);
        if (c.effects) lines.push(`      effects: ${safeJson(c.effects)}`);
      }
      if (hidden > 0) lines.push(`  … and ${hidden} more`);
      lines.push(
        '  note: balance/object/event changes below are transaction-level; Sui effects carry no per-command attribution',
      );
    }
  }

  // --- gas --------------------------------------------------------------
  const gas = gasBreakdown(result);
  lines.push('');
  if (!gas) {
    lines.push('Gas: not reported');
  } else {
    lines.push('Gas (MIST):');
    const row = (label: string, v: bigint | null, note = '') => {
      if (v !== null) lines.push(`  ${label.padEnd(22)}${groupDigits(v).padStart(16)}${note}`);
    };
    row('computation', gas.computationCost);
    row('storage', gas.storageCost);
    row('storage rebate', gas.storageRebate === null ? null : -gas.storageRebate);
    row('non-refundable fee', gas.nonRefundableStorageFee, '  (included in storage)');
    if (gas.net !== null) {
      lines.push(
        `  ${'net paid'.padEnd(22)}${groupDigits(gas.net).padStart(16)}  (${mistToSui(gas.net)} SUI)`,
      );
    }
  }

  // --- balance changes ----------------------------------------------------
  lines.push('');
  const balances = balanceRows(tx);
  if (balances === null) {
    lines.push('Balance changes: not reported');
  } else if (balances.length === 0) {
    lines.push('Balance changes: none');
  } else {
    lines.push(`Balance changes (${balances.length}):`);
    const { shown, hidden } = cap(balances, maxRows);
    const rows = shown.map((b) => [
      shortId(b.address, full),
      shortType(b.coinType, full),
      b.amount !== null ? signed(b.amount) : (b.rawAmount ?? '?'),
      b.amount !== null && (b.coinType === SUI_TYPE || b.coinType.endsWith('::sui::SUI'))
        ? `(${b.amount > 0n ? '+' : ''}${mistToSui(b.amount)} SUI)`
        : '',
    ]);
    lines.push(...table(['address', 'coin', 'amount', ''], rows, [2]));
    if (hidden > 0) lines.push(`  … and ${hidden} more`);
    const summary = summarizeBalances(balances);
    if (summary.length > 0 && summary.length < balances.length) {
      lines.push('  net by address/coin:');
      const srows = summary.map((r) => [
        shortId(r.address, full),
        shortType(r.coinType, full),
        signed(r.net),
        r.entries > 1 ? `(${r.entries} entries)` : '',
        r.coinType.endsWith('::sui::SUI')
          ? `(${r.net > 0n ? '+' : ''}${mistToSui(r.net)} SUI)`
          : '',
      ]);
      lines.push(...table(['address', 'coin', 'net', '', ''], srows, [2]).slice(1));
    }
  }

  // --- events -------------------------------------------------------------
  lines.push('');
  const events = eventRows(tx, effects);
  if (events === null) {
    const eventsDigest = str(effects?.eventsDigest);
    lines.push(
      eventsDigest
        ? `Events: not reported (effects carry eventsDigest ${eventsDigest} — events fired but were not fetched)`
        : 'Events: not reported',
    );
  } else if (events.length === 0) {
    lines.push('Events: none');
  } else {
    lines.push(`Events (${events.length}):`);
    const { shown, hidden } = cap(events, maxRows);
    shown.forEach((e, i) => {
      lines.push(
        `  [${i}] ${shortType(e.type, full)}${e.sender ? `  sender ${shortId(e.sender, full)}` : ''}`,
      );
      if (e.payload) lines.push(`      ${e.payload}`);
    });
    if (hidden > 0) lines.push(`  … and ${hidden} more`);
  }

  // --- changed objects ------------------------------------------------------
  lines.push('');
  const changed = changedRows(tx, effects);
  if (changed === null) {
    lines.push('Changed objects: not reported');
  } else if (changed.length === 0) {
    lines.push('Changed objects: none');
  } else {
    lines.push(`Changed objects (${changed.length}):`);
    const { shown, hidden } = cap(changed, maxRows);
    const rows = shown.map((c) => {
      const owner = formatOwner(c.ownerRaw, full);
      return [
        c.action,
        shortId(c.objectId, full),
        c.version ?? '',
        owner ? `owner ${owner}` : '',
        c.type ? shortType(c.type, full) : '',
      ];
    });
    lines.push(...table(['action', 'object', 'version', 'owner', 'type'], rows));
    if (hidden > 0) lines.push(`  … and ${hidden} more`);
  }

  return lines.join('\n');
}

// ---------------------------------------------------------------------------
// JSON mode — one structured model (buildTrace), bigint-safe serialization.
// Amounts/versions/codes are decimal strings; ids/types are always full
// (fullIds is a text-display concern). Absent sections are null, empty
// sections are [] — absent ≠ empty, same as text mode.
// ---------------------------------------------------------------------------

export interface TraceReport {
  schemaVersion: 1;
  digest: string | null;
  status: {
    success: boolean | null;
    headline: string;
    kind: string | null;
    abortCode: string | null;
    command: string | null;
    location: {
      package: string | null;
      module: string | null;
      functionName: string | null;
      functionIndex: string | null;
      instruction: string | null;
      line: string | null;
      constantName: string | null;
      text: string | null;
    } | null;
    description: string | null;
  };
  checkpoint: string | null;
  epoch: string | null;
  timestamp: string | null;
  sender: string | null;
  /** null when no command list is reported (never invented). */
  commands: CommandTrace[] | null;
  gas: {
    computationCost: string | null;
    storageCost: string | null;
    storageRebate: string | null;
    nonRefundableStorageFee: string | null;
    net: string | null;
    netSui: string | null;
  } | null;
  balanceChanges: Array<{
    address: string;
    coinType: string;
    amount: string | null;
    amountSui: string | null;
  }> | null;
  balanceSummary: Array<{
    address: string;
    coinType: string;
    net: string;
    netSui: string | null;
    entries: number;
  }> | null;
  events: Array<{
    index: number;
    type: string;
    packageId: string | null;
    module: string | null;
    sender: string | null;
    payload: unknown;
  }> | null;
  eventsDigest: string | null;
  changedObjects: Array<{
    action: string;
    objectId: string;
    inputVersion: string | null;
    outputVersion: string | null;
    owner: string | null;
    type: string | null;
  }> | null;
  /** Attribution honesty: Sui effects are tx-level, not per-command. */
  attribution: 'transaction';
}

const bs = (v: bigint | null | undefined): string | null =>
  v === null || v === undefined ? null : v.toString();
const isSui = (coinType: string): boolean =>
  coinType === SUI_TYPE || coinType.endsWith('::sui::SUI');

/** Build the structured trace model. Never throws on malformed input. */
export function buildTrace(result: unknown, opts: TraceOptions = {}): TraceReport {
  const { tx, effects } = unwrapResult(result);
  const status = decodeStatus(result, { ...opts, fullIds: true });
  const gas = gasBreakdown(result);
  const balances = balanceRows(tx);
  const events = eventRows(tx, effects);
  const changed = changedRows(tx, effects);

  let timestamp: string | null = null;
  const ts = tx.timestamp;
  if (typeof ts === 'number' && ts > 0) timestamp = new Date(ts).toISOString();
  else if (isObj(ts) && ts.seconds !== undefined) {
    const secs = toBigIntOrNull(ts.seconds);
    if (secs !== null) timestamp = new Date(Number(secs) * 1000).toISOString();
  } else if (typeof ts === 'string' && ts) timestamp = ts;

  const loc = status.location;
  return {
    schemaVersion: 1,
    digest:
      str(tx.digest) ?? str(effects?.transactionDigest) ?? str(tx.transactionDigest) ?? null,
    status: {
      success: status.success,
      headline: status.headline,
      kind: status.kind ?? null,
      abortCode: bs(status.abortCode),
      command: bs(status.command),
      location: loc
        ? {
            package: loc.package ?? null,
            module: loc.module ?? null,
            functionName: loc.functionName ?? null,
            functionIndex: bs(loc.functionIndex),
            instruction: bs(loc.instruction),
            line: bs(loc.line),
            constantName: loc.constantName ?? null,
            text: status.locationText ?? null,
          }
        : null,
      description: status.description ?? null,
    },
    checkpoint: bs(toBigIntOrNull(tx.checkpoint)),
    epoch: bs(toBigIntOrNull(effects?.epoch ?? tx.epoch)),
    timestamp,
    sender:
      str(tx.sender) ?? str(tx.transaction?.data?.sender) ?? str(tx.transaction?.sender) ?? null,
    commands: opts.showCommands === false ? null : commandTraces(result, opts),
    gas: gas
      ? {
          computationCost: bs(gas.computationCost),
          storageCost: bs(gas.storageCost),
          storageRebate: bs(gas.storageRebate),
          nonRefundableStorageFee: bs(gas.nonRefundableStorageFee),
          net: bs(gas.net),
          netSui: gas.net !== null ? mistToSui(gas.net) : null,
        }
      : null,
    balanceChanges:
      balances === null
        ? null
        : balances.map((b) => ({
            address: b.address,
            coinType: b.coinType,
            amount: bs(b.amount),
            amountSui: b.amount !== null && isSui(b.coinType) ? mistToSui(b.amount) : null,
          })),
    balanceSummary:
      balances === null
        ? null
        : summarizeBalances(balances).map((r) => ({
            address: r.address,
            coinType: r.coinType,
            net: r.net.toString(),
            netSui: isSui(r.coinType) ? mistToSui(r.net) : null,
            entries: r.entries,
          })),
    events:
      events === null
        ? null
        : events.map((e, index) => ({
            index,
            type: e.type,
            packageId: e.packageId ?? null,
            module: e.module ?? null,
            sender: e.sender ?? null,
            payload: e.payloadValue ?? null,
          })),
    eventsDigest: str(effects?.eventsDigest) ?? null,
    changedObjects:
      changed === null
        ? null
        : changed.map((c) => ({
            action: c.action,
            objectId: c.objectId,
            inputVersion: bs(c.inputVersion),
            outputVersion: bs(c.outputVersion),
            owner: formatOwner(c.ownerRaw, true) ?? null,
            type: c.type ?? null,
          })),
    attribution: 'transaction',
  };
}

/** JSON trace string (2-space indent). Bigint-safe; never throws. */
export function formatTraceJson(result: unknown, opts: TraceOptions = {}): string {
  return JSON.stringify(buildTrace(result, opts), null, 2);
}
