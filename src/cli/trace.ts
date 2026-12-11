// ForkSUI PTB trace formatting — human-readable rendering of an executed
// transaction result: digest, status/abort decode, gas breakdown, balance
// changes, events, changed objects.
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

export interface DecodedStatus {
  /** true = success, false = failure, null = not reported / unrecognised. */
  success: boolean | null;
  /** One-line human summary, e.g. "FAILURE — MoveAbort code 7 in 0x..::vault::withdraw (command 2)". */
  headline: string;
  abortCode?: bigint;
  kind?: string;
  description?: string;
  command?: bigint;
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
  let location: string | undefined;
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
      const fn = m[5] ?? (m[3] !== undefined ? `function #${m[3]}` : undefined);
      location =
        `${shortId((m[1] as string).trim(), full)}::${m[2]}` + (fn ? `::${fn}` : '');
      if (m[4] !== undefined) extras.push(`instruction ${m[4]}`);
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
        const pkg = str(loc.package);
        const mod = str(loc.module);
        const fn =
          str(loc.functionName) ??
          (loc.function !== undefined ? `function #${loc.function}` : undefined);
        const parts = [pkg ? shortId(pkg, full) : undefined, mod, fn].filter(Boolean);
        if (parts.length > 0) location = parts.join('::');
        if (loc.instruction !== undefined) extras.push(`instruction ${loc.instruction}`);
      }
      const clever = isObj(abort.cleverError) ? abort.cleverError : null;
      if (clever) {
        const bits: string[] = [];
        const ec = toBigIntOrNull(clever.errorCode);
        if (ec !== null) bits.push(`error_code ${ec}`);
        if (str(clever.constantName)) bits.push(`constant ${clever.constantName}`);
        const line = toBigIntOrNull(clever.lineNumber);
        if (line !== null && line > 0n) bits.push(`line ${line}`);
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
  let headline = `FAILURE — ${label}`;
  if (location) headline += ` in ${location}`;
  if (command !== undefined) headline += ` (command ${command})`;
  if (extras.length > 0) headline += ` [${extras.join('; ')}]`;

  const out: DecodedStatus = { success: false, headline };
  if (abortCode !== undefined) out.abortCode = abortCode;
  if (kind !== undefined) out.kind = kind;
  if (description !== undefined) out.description = description;
  if (command !== undefined) out.command = command;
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
  objectId: string;
  version?: string;
  owner?: string;
  type?: string;
}

function changedRows(tx: Record<string, any>, effects: Record<string, any> | null, full: boolean): ChangedRow[] | null {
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
      const row: ChangedRow = { action, objectId: shortId(objectId, full) };
      if (version) row.version = version;
      const owner = formatOwner(e.outputOwner ?? e.owner, full);
      if (owner) row.owner = owner;
      const type = str(e.objectType) ?? (e.objectType ? undefined : undefined);
      if (type && type !== 'package') row.type = shortType(type, full);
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
          const row: ChangedRow = { action: bucket, objectId: shortId(objectId, full) };
          const v = toBigIntOrNull(ref.version);
          if (v !== null) row.version = `v${v}`;
          const owner = formatOwner(e.owner, full);
          if (owner) row.owner = owner;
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

function balanceRows(tx: Record<string, any>, full: boolean): BalanceRow[] | null {
  const list = asArray(tx.balanceChanges) ?? asArray(tx.balance_changes);
  if (!list) return null;
  return list.filter(isObj).map((e) => {
    const address =
      str(e.address) ?? formatOwner(e.owner, full) ?? '(unknown owner)';
    const coinType = shortType(str(e.coinType) ?? str(e.coin_type) ?? '(unknown coin)', full);
    const amount = toBigIntOrNull(e.amount);
    const row: BalanceRow = { address: shortId(address, full), coinType, amount };
    if (amount === null && e.amount !== undefined) row.rawAmount = String(e.amount);
    return row;
  });
}

interface EventRow {
  type: string;
  sender?: string;
  payload?: string;
}

function eventRows(tx: Record<string, any>, effects: Record<string, any> | null, full: boolean): EventRow[] | null {
  const raw = tx.events ?? effects?.events;
  const list = asArray(raw) ?? (isObj(raw) ? asArray(raw.events) : null);
  if (!list) return null;
  return list.filter(isObj).map((e) => {
    const type =
      str(e.eventType) ??
      str(e.type) ??
      (str(e.packageId) && str(e.module)
        ? `${shortId(e.packageId as string, full)}::${e.module}::(event)`
        : '(unknown event)');
    const row: EventRow = { type: shortType(type, full) };
    const sender = str(e.sender);
    if (sender) row.sender = shortId(sender, full);
    const payload = e.parsedJson ?? unwrapProtoValue(e.json) ?? (isObj(e.json) ? e.json : undefined);
    if (payload !== undefined && payload !== null) row.payload = safeJson(payload);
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
  const full = opts.fullIds === true;
  const maxRows = Math.max(1, opts.maxRows ?? 50);
  const { tx, effects } = unwrapResult(result);
  const lines: string[] = ['ForkSUI trace'];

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
  const balances = balanceRows(tx, full);
  if (balances === null) {
    lines.push('Balance changes: not reported');
  } else if (balances.length === 0) {
    lines.push('Balance changes: none');
  } else {
    lines.push(`Balance changes (${balances.length}):`);
    const { shown, hidden } = cap(balances, maxRows);
    const rows = shown.map((b) => [
      b.address,
      b.coinType,
      b.amount !== null ? signed(b.amount) : (b.rawAmount ?? '?'),
      b.amount !== null && (b.coinType === SUI_TYPE || b.coinType.endsWith('::sui::SUI'))
        ? `(${b.amount > 0n ? '+' : ''}${mistToSui(b.amount)} SUI)`
        : '',
    ]);
    lines.push(...table(['address', 'coin', 'amount', ''], rows, [2]));
    if (hidden > 0) lines.push(`  … and ${hidden} more`);
  }

  // --- events -------------------------------------------------------------
  lines.push('');
  const events = eventRows(tx, effects, full);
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
      lines.push(`  [${i}] ${e.type}${e.sender ? `  sender ${e.sender}` : ''}`);
      if (e.payload) lines.push(`      ${e.payload}`);
    });
    if (hidden > 0) lines.push(`  … and ${hidden} more`);
  }

  // --- changed objects ------------------------------------------------------
  lines.push('');
  const changed = changedRows(tx, effects, full);
  if (changed === null) {
    lines.push('Changed objects: not reported');
  } else if (changed.length === 0) {
    lines.push('Changed objects: none');
  } else {
    lines.push(`Changed objects (${changed.length}):`);
    const { shown, hidden } = cap(changed, maxRows);
    const rows = shown.map((c) => [
      c.action,
      c.objectId,
      c.version ?? '',
      c.owner ? `owner ${c.owner}` : '',
      c.type ?? '',
    ]);
    lines.push(...table(['action', 'object', 'version', 'owner', 'type'], rows));
    if (hidden > 0) lines.push(`  … and ${hidden} more`);
  }

  return lines.join('\n');
}
