/**
 * SuiForge SDK: cheatcodes over a local sui-fork.
 *
 * Exact state, exact execution — not exact network, time, randomness, or
 * economics. Impersonation here is empty-signature execution against a
 * loopback fork (proven Gate0 run2, probe-impersonate.mjs): signature
 * verification is skipped by the fork, Move input checks / ownership /
 * capability semantics are not.
 *
 * Safety: a fork keeps the forked network's chain identity (mainnet by
 * default; testnet/devnet via { network }) and Sui transactions carry
 * no chain-id, so a fork transaction is replayable on that network. Every entry
 * point therefore asserts a loopback RPC endpoint before any transaction
 * can be built or sent (see assertLoopbackRpc in ../engine).
 *
 * Taint model: privileged cheatcodes (impersonate / deal / warp / advance /
 * snapshot / revert, and execute() from an impersonated actor) are recorded
 * in fork.taint with the current phase ('setup' | 'exploit'). An ephemeral
 * actor's own execute() is NOT tainted — it spends only funds dealt to a
 * fresh address, which is the permissionless sequence a report must show —
 * unless the PTB detectably touches randomness (0x8), system/validator
 * state (0x5), DenyList state (0x403), Bridge state (0x9), or
 * epoch-bound state (0x7 / tx_context epoch reads), which
 * execute() auto-journals as fidelity taint in the current phase (GAP 11;
 * see detectFidelitySignals for the detection limits). Every action
 * (tainted or not) is recorded in fork.journal.
 *
 * Provenance storage is private (#taint/#journal/#currentPhase):
 * fork.taint / fork.journal return a fresh frozen copy on every read
 * (entries themselves are frozen, nested journal fields deep-frozen)
 * and fork.currentPhase is getter-only. History can therefore only
 * grow, via logTaint()/logJournal(), and the phase can only move via
 * fork.phase() — a test author cannot splice out an exploit-phase
 * cheatcode, rewrite an entry, or flip the phase by assignment to
 * launder the stamp. Reads (length, iteration, find/filter/map,
 * indexing, JSON.stringify, passing to computeStamp/report) work as
 * before; each read is a snapshot, so a retained view does not grow.
 */
import { randomBytes } from 'node:crypto';
import { cp, lstat, rename, rm } from 'node:fs/promises';
import { homedir } from 'node:os';
import { basename, dirname, join, parse, resolve, sep } from 'node:path';
import {
  assertSafeDir,
  assertSafeTree,
  ensureSafeDir,
} from '../fs/safe-write.js';
import { SuiGrpcClient } from '@mysten/sui/grpc';
import { Ed25519Keypair } from '@mysten/sui/keypairs/ed25519';
import { Inputs, Transaction } from '@mysten/sui/transactions';
import { fromBase64 } from '@mysten/sui/utils';
import type { ExecutionTier } from '../stamp/index.js';

export type { ExecutionTier } from '../stamp/index.js';
export {
  EXECUTION_TIER_INFO,
  classifyExecutionTier,
} from '../stamp/index.js';
import {
  DealError,
  isSuiDealCoinType,
  noViableStrategyError,
  planDeal,
  recordStrategy,
  type DealStrategy,
} from './deal-strategies.js';
import {
  dynamicFieldClosure as dynamicFieldClosureImpl,
  getDynamicField as getDynamicFieldImpl,
  listDynamicFields as listDynamicFieldsImpl,
  type DynamicFieldClosureResult,
  type DynamicFieldNameInput,
  type GetDynamicFieldResult,
  type ListDynamicFieldsResult,
} from './dynamic-fields.js';
import {
  fetchObjects,
  normalizeObjectId,
  parseObjectOwner,
  contentUidOffset,
  objectContentBytes,
  verifySeededObjects,
  SeedIntegrityError,
  type ExpectedSeedObjectRef,
  type FetchedObject,
  type FetchObjectsResult,
  type VerifiedSeedObject,
} from './objects.js';
import {
  INTERNAL,
  clientOfFork,
  clientOfForkOrClient,
  registerForkClient,
  runForkOperation,
} from './internal.js';
import {
  BalanceProxy,
  normalizeCoinType as normalizeCoinTypeStrict,
  type BalanceProxyOptions,
} from '../proxy/index.js';
import {
  deriveStateCompleteness,
  type DynamicFieldLimitHit,
  type StateCompleteness,
  type UnknownSeedStatusRead,
  type UnseededReadWarning,
} from './state-completeness.js';
import {
  analyzePackageDependencies,
  detectPostExecutionSignals,
  eventTypesFromResult,
  packageLinkageFetcher,
  type DependencyProvenance,
} from './transitive.js';
export {
  analyzePackageDependencies,
  detectPostExecutionSignals,
  eventTypesFromResult,
  opaqueCalledPackages,
  packageLinkageFetcher,
  parsePackageLinkage,
} from './transitive.js';
export type { DependencyProvenance } from './transitive.js';
export type {
  StateCompleteness,
  StateCompletenessStatus,
  UnseededReadWarning,
  DynamicFieldLimitHit,
  UnknownSeedStatusRead,
} from './state-completeness.js';
export { deriveStateCompleteness, stateCompletenessFromRecord } from './state-completeness.js';
import {
  Engine,
  EngineTrustError,
  assertLoopbackRpc,
  execVerifiedBinary,
  normalizeLoopbackRpcUrl,
  resolveBinary,
  type BinarySource,
  type ForkStatus,
  type ResolvedBinary,
} from '../engine/index.js';

import {
  assertNetwork,
  FAUCET_URLS,
  defaultGasPriceForNetwork,
  graphqlUrlForNetwork,
  explorerCheckpointUrl,
  explorerObjectUrl,
  explorerUrlForNetwork,
  networkCaveat,
  NETWORKS,
  type Network,
} from '../network.js';

export { MainnetRefusalError } from '../engine/index.js';
export {
  assertNetwork,
  defaultGasPriceForNetwork,
  FAUCET_URLS,
  graphqlUrlForNetwork,
  explorerCheckpointUrl,
  explorerObjectUrl,
  explorerUrlForNetwork,
  networkCaveat,
  NETWORKS,
  type Network,
};
export type { BinarySource, ForkStatus, ResolvedBinary } from '../engine/index.js';
export { EngineTrustError } from '../engine/index.js';

export type Phase = 'setup' | 'exploit';

export interface TaintEntry {
  kind:
    | 'impersonate'
    | 'warp'
    | 'deal'
    | 'advance'
    | 'snapshot'
    | 'revert'
    | 'execute'
    // Fidelity taint (GAP 11): steps whose outcome depends on fork
    // state that is fictional/frozen — epoch (N3), randomness 0x8
    // (N4), validator/system state 0x5 (N2), DenyList 0x403 (real
    // seeded state, updates frozen), Bridge 0x9 (fictional
    // committee/limiter, N11). Same vocabulary as
    // TaintJournal (src/sdk/taint.ts) and the stamp; Actor.execute
    // auto-journals these when a PTB detectably touches them, and
    // authors may logTaint them manually for transitive reads the
    // detector cannot see.
    | 'epoch'
    | 'randomness'
    | 'validator-read'
    | 'denylist-read'
    | 'bridge-read'
    // Transitive dependence capability (Wave 10): called-package
    // linkage reaches 0x3/0xb but this execution taking that path
    // is unproven — YELLOW in both phases, never RED.
    | 'dependency-unknown';
  phase: Phase;
  detail: string;
  at: string;
  strategy?: 'whale-transfer' | 'treasurycap-mint';
  /** Shared journal/taint sequence number: exact cross-array ordering
   *  for the stamp's phase-flip guard (timestamps can tie). */
  seq?: number;
  /** Seq of the phase transition that established this entry's bound
   *  phase (-1 = initial setup). SDK-stamped (Wave 10 SFR-02); the
   *  stamp uses it to distinguish a legitimately queued bound-phase
   *  entry from a relabelled one. */
  phaseSeq?: number;
}

export interface JournalObjectRef {
  id: string;
  versionBefore?: string;
  digestBefore?: string;
  versionAfter?: string;
  digestAfter?: string;
  change?: string;
}

export interface JournalBalanceChange {
  address?: string;
  coinType?: string;
  amount?: string;
}

export interface JournalEntry {
  kind: string;
  digest?: string;
  detail: string;
  at: string;
  gasUsed?: string;
  /** Wave 7 structured provenance (cheatcodes stay in taint, executions here). */
  phase?: Phase;
  sender?: string;
  impersonated?: boolean;
  /**
   * Execution tier (SFR-04): asserted-sender-impersonation /
   * fresh-attacker-controlled / permissionless-entry / real-signed-tx.
   * Asserted-sender is never permissionless evidence; real-signed-tx
   * (real Ed25519 signature submitted, empty-sig impersonation not
   * used) is the highest evidence. See stamp EXECUTION_TIER_INFO.
   */
  executionTier?: ExecutionTier;
  /** True only when a real signature was submitted with the tx bytes. */
  signed?: boolean;
  signatureScheme?: 'ed25519';
  /** Signer address (signed executes); equals sender. Never a secret. */
  signer?: string;
  status?: 'success' | 'abort' | 'error';
  targets?: string[];
  objectInputs?: JournalObjectRef[];
  objectChanges?: JournalObjectRef[];
  balanceChanges?: JournalBalanceChange[];
  /** Event types emitted by this execution (transitive system-package
   *  event detection, Wave 10). Types only, capped. */
  events?: { type: string }[];
  /** Called-package linkage analysis (Wave 10): 'linkage-checked',
   *  'unknown' (stamp discloses, no GREEN cap on opacity alone), or
   *  'framework-only'. Sensitive linkage (0x3/0xb) caps YELLOW. */
  dependencyProvenance?: DependencyProvenance;
  checkpointBefore?: number;
  checkpointAfter?: number;
  strategy?: 'whale-transfer' | 'treasurycap-mint';
  /** True when this entry's evidence came through a custom (injected /
   *  assigned) RPC client rather than the stock loopback client:
   *  client-asserted, not engine-verified. Stamp caps at YELLOW. */
  customClient?: boolean;
  /** Shared journal/taint sequence number (see TaintEntry.seq). */
  seq?: number;
  /** See TaintEntry.phaseSeq. */
  phaseSeq?: number;
  /** Phase-transition entries only (kind 'phase', via fork.phase()). */
  phaseFrom?: Phase;
  phaseTo?: Phase;
}

export interface GasCoin {
  objectId: string;
  version: string;
  digest: string;
  balance: bigint;
}

export interface SeedAddressCheck {
  address: string;
  empty: boolean;
  unverifiable: boolean;
  objects: number | null;
  balances: number | null;
  error?: string;
}

export interface CreateForkOptions {
  /** Network to fork: 'mainnet' (default) | 'testnet' | 'devnet'.
   *  Validated before any client/engine exists; anything else throws.
   *  Only mainnet carries the mainnet-equivalence stamp. In attach
   *  mode this declares the running fork's network (the CLI verifies
   *  it against .suiforge/state.json; bare SDK attach cannot, so the
   *  journal records the declared network). */
  network?: Network;
  checkpoint?: number;
  port?: number;
  dataDir?: string;
  seedAddresses?: string[];
  seedObjects?: string[];
  /**
   * Expected pin refs for seeded objects, keyed by object id. Owned
   * mode verifies every seeded object against actual fork state after
   * boot (presence + well-formed ref, plus these version/digest values
   * when given) and refuses to hand back a fork with partial/wrong
   * seeded state. Attach mode refuses this like the seed lists: it
   * cannot change or prove a running fork's boot manifest.
   */
  expectedSeedObjects?: Record<string, ExpectedSeedObjectRef>;
  /**
   * Seeded-address emptiness: after owned boot, every seedAddress is
   * enumerated. An address enumerating empty (no owned objects, no
   * balances) may be legitimate, but it is also exactly how an
   * archive-unavailable / aged-out pin silently seeds nothing — so it
   * always warns prominently (stderr + journal 'seed-check') and is
   * recorded. strictSeeds:true (or SUIFORGE_STRICT_SEEDS=1) refuses
   * the boot instead. Attach mode: check is available manually via
   * fork.checkSeededAddresses(); boot-time state cannot be proven.
   */
  strictSeeds?: boolean;
  binaryPath?: string;
  /**
   * Provenance of binaryPath. Ambient sources are digest-checked before
   * execution; default 'explicit' (user-named, trusted, digest recorded).
   */
  binarySource?: BinarySource;
  /** Optional expected sha256 for an explicit/env binary. */
  binarySha256?: string;
  /** Attach to an already-running fork. Must be loopback; refused otherwise. */
  rpcUrl?: string;
  /** Funded (seeded) address deal()/ephemeral() draw SUI coin objects from. */
  whale?: string;
  /**
   * Seeded `TreasuryCap<T>` object id dealCoin() may mint through when
   * no whale transfer is viable. Per-call opts override.
   */
  treasuryCapId?: string;
  /** Owned mode only: set false to construct without starting the engine. */
  start?: boolean;
  /**
   * Inject a custom RPC client (tests / advanced use). DISCLOSED, never
   * silent: journal-logged as kind 'custom-client', latched on
   * `fork.customClientUsed`, carried into the run record, and the stamp
   * is capped at YELLOW — a custom client can fabricate digests and
   * balances without touching the fork engine, so its evidence is
   * client-asserted, not engine-verified. Omit for the stock
   * SuiGrpcClient on the loopback rpcUrl (the only GREEN-eligible path).
   */
  client?: any;
}

export interface ForkOptions {
  rpcUrl: string;
  /**
   * Inject a custom RPC client (tests / advanced use). Default: stock
   * SuiGrpcClient on rpcUrl. Injection is journal-logged ('custom-client'),
   * latched (`fork.customClientUsed`), recorded in the run record, and
   * caps the stamp at YELLOW: evidence through a custom client is
   * client-asserted, not engine-verified. See docs/security.md.
   */
  client?: any;
  engine?: Engine | null;
  whale?: string;
  treasuryCapId?: string;
  network?: Network;
  binaryPath?: string;
  binarySource?: BinarySource;
  binarySha256?: string;
  /** Declared COMPLETE boot seed manifest (does not seed anything —
   *  seeds are boot-time). Enables unseeded-read tracking: balance /
   *  object reads of addresses/objects absent from it are recorded in
   *  fork.stateCompleteness and warned. Omit = manifest unknown
   *  (attach); declare later via fork.declareSeedManifest(). */
  seedAddresses?: string[];
  seedObjects?: string[];
  /** Strict seeds: balance assertions on unseeded / seed-status-unknown
   *  addresses throw instead of warning (also SUIFORGE_STRICT_SEEDS=1). */
  strictSeeds?: boolean;
}

export interface ExecuteOptions {
  gasBudget?: bigint | number;
  gasPrice?: bigint | number;
  /**
   * Minimum total balance of selected gas coin objects. Needed when the
   * tx splits a large amount from tx.gas: splitCoins is limited to the
   * gas coin objects' merged balance (address balance tops up gas
   * payment, but cannot be split). transferSui()/deal() set this.
   */
  minGasCoinTotal?: bigint | number;
  /**
   * Resolve bare `tx.object(id)` (UnresolvedObject) inputs against the
   * fork at build time (Gap 3). Default true; set false to restore the
   * offline-build failure for unresolved inputs. Already-resolved PTBs
   * never trigger an RPC either way.
   */
  resolveObjects?: boolean;
  /**
   * Mutability for shared/consensus objects resolved from bare
   * `tx.object(id)`. Default true (matching resolveObjectArg): a
   * mutable shared input satisfies `&T` and `&mut T`; preset mutability
   * on the input (e.g. `tx.object.random()`) always wins.
   */
  mutableObjects?: boolean;
  /**
   * Internal: pre-selected gas coins (deal() already enumerated them).
   * Honored only for SDK-internal callers; user-supplied _gasCoins are
   * ignored and the actor's own coins are enumerated instead.
   */
  _gasCoins?: GasCoin[];
  /**
   * Internal: suppress the execute taint entry (deal() logs its own).
   * Honored only for SDK-internal callers; passing it from user code
   * does not silence impersonation taint.
   */
  _taintExecute?: boolean;
  /**
   * Internal: phase bound at submission by an SDK caller (deal /
   * dealCoin). Honored only with the internal token — user code
   * cannot forge a phase by passing it.
   */
  _phase?: Phase;
}

export interface DealCoinOptions {
  /** Whale to transfer real Coin<T> from. Default: fork.whale. */
  from?: string;
  /** Alias for `from`. */
  whale?: string;
  /** Seeded TreasuryCap<T> id. Default: fork.treasuryCapId. */
  treasuryCapId?: string;
  /** Expected cap owner; verified against chain owner when given. */
  treasuryCapOwner?: string;
  /** Force one strategy instead of auto (whale first, mint fallback). */
  strategy?: 'auto' | 'whale-transfer' | 'treasurycap-mint';
  gasBudget?: bigint | number;
}

export interface DealCoinResult {
  digest: string;
  strategy: 'whale-transfer' | 'treasurycap-mint';
  /** Normalized coin type. */
  coinType: string;
  amount: bigint;
  recipient: string;
}

export interface ResolveObjectsOptions {
  /** Shared/consensus mutability default. Default true. */
  mutable?: boolean;
  /** Internal: phase bound at execute() submission for the journal. */
  _phase?: Phase;
}

/** Canonical padded SUI coin type. */
export const SUI_COIN_TYPE =
  '0x0000000000000000000000000000000000000000000000000000000000000002::sui::SUI';
/** Mainnet reference gas price; auto-gas default on a mainnet fork.
 *  Testnet/devnet forks default to their RGP (1000) — see
 *  defaultGasPriceForNetwork. */
export const DEFAULT_GAS_PRICE = 100;
export const DEFAULT_GAS_BUDGET = 50_000_000n;
/**
 * Default ephemeral() funding: 0.01 SUI. Deliberately small — deal() spends
 * the whale's SUI *coin objects* (see deal), and a seeded whale may hold
 * most of its SUI as address balance, which splitCoins cannot spend.
 * Pass an explicit amount when the whale's coin objects allow it.
 */
export const EPHEMERAL_DEFAULT_MIST = 10_000_000n;
const MAX_GAS_COINS = 256; // protocol cap on gas payment objects

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

function nowIso(): string {
  return new Date().toISOString();
}

/** Normalize a Sui address to 0x + 64 lowercase hex chars. Throws on garbage. */
export function normalizeAddress(address: string): string {
  const a = typeof address === 'string' ? address.trim() : '';
  if (!/^0x[0-9a-fA-F]{1,64}$/.test(a)) {
    throw new Error(
      `SuiForge: invalid Sui address ${JSON.stringify(address)} ` +
        '(expected 0x-prefixed hex, <= 32 bytes)',
    );
  }
  return `0x${a.slice(2).toLowerCase().padStart(64, '0')}`;
}

/**
 * Normalize a type tag for comparison: every package address (including
 * nested type arguments) is zero-padded and lowercased. Module/type names
 * keep their case — they are case-sensitive in Move. Coin types must never
 * be compared with raw === : '0x2::sui::SUI' and the padded form are the
 * same type.
 */
export function normalizeCoinType(coinType: string): string {
  // Same strict parser as BalanceProxy: a malformed type must throw,
  // never become a distinct "type" whose balance reads as a false 0.
  try {
    return normalizeCoinTypeStrict(coinType);
  } catch {
    throw new Error(
      `SuiForge: invalid coin type ${JSON.stringify(coinType)} ` +
        '(expected 0x<addr>::<module>::<Name>, e.g. 0x2::sui::SUI)',
    );
  }
}

function toMist(amount: bigint | number, label: string): bigint {
  let value: bigint;
  if (typeof amount === 'bigint') {
    value = amount;
  } else if (typeof amount === 'number' && Number.isSafeInteger(amount)) {
    value = BigInt(amount);
  } else {
    throw new Error(
      `SuiForge: ${label} must be a bigint or safe-integer number of MIST, ` +
        `got ${JSON.stringify(amount)}`,
    );
  }
  if (value <= 0n) {
    throw new Error(`SuiForge: ${label} must be positive, got ${value} MIST`);
  }
  return value;
}

function minBigInt(a: bigint, b: bigint): bigint {
  return a < b ? a : b;
}

function coreOf(client: any): any {
  return client?.core ?? client;
}

// ---------------------------------------------------------------------------
// Abort inspection / assertions
// ---------------------------------------------------------------------------

export interface AbortInfo {
  abortCode?: bigint;
  description?: string;
  kind?: string;
}

/** Extract abort/failure info from an executed-tx result, or null on success. */
export function extractAbort(result: any): AbortInfo | null {
  const status =
    result?.effects?.status ??
    result?.transaction?.effects?.status ??
    result?.status;
  if (!status) return null;
  const failed =
    status.success === false ||
    status.status === 'failure' ||
    status.status === 'failed' ||
    (status.error !== undefined && status.error !== null);
  if (!failed) return null;
  const error = status.error;
  const description: string | undefined =
    typeof error === 'string'
      ? error
      : (error?.description ?? status.errorMessage ?? undefined);
  let abortCode: bigint | undefined;
  const rawCode =
    error?.errorDetails?.abort?.abortCode ??
    error?.errorDetails?.abort?.abort_code ??
    error?.abortCode ??
    error?.abort_code ??
    error?.moveAbortCode ??
    status.abortCode ??
    status.abort_code ??
    undefined;
  if (rawCode !== undefined && rawCode !== null) {
    try {
      const parsed =
        typeof rawCode === 'string' && !/^\d+$/.test(rawCode.trim())
          ? undefined
          : BigInt(rawCode);
      abortCode = parsed !== undefined && parsed >= 0n ? parsed : undefined;
    } catch {
      abortCode = undefined;
    }
  }
  if (abortCode === undefined && description) {
    const match =
      /MoveAbort\([^)]*?,\s*(\d+)\s*\)/.exec(description) ??
      /abort(?:ed)?(?:\s+with)?\s+code[:\s#]+(\d+)(?![\d.])/i.exec(description) ??
      /abort_code[:=\s]+(\d+)(?![\d.])/i.exec(description) ??
      /\babort(?:ed)?\s+(\d+)(?![\d.])/i.exec(description);
    if (match) abortCode = BigInt(match[1] as string);
  }
  const kind =
    error?.kind !== undefined ? String(error.kind) : undefined;
  return { abortCode, description, kind };
}

/**
 * Thrown by Actor.execute() when the fork executes the tx but Move aborts
 * (effects.status.success === false). The full result is attached so the
 * caller can inspect effects/balanceChanges; expectAbort() catches this.
 */
export class TransactionAbortError extends Error {
  readonly result: any;
  readonly digest?: string;
  readonly abortCode?: bigint;
  readonly description?: string;
  constructor(result: any, info: AbortInfo) {
    super(
      `SuiForge: transaction aborted on fork` +
        (result?.digest ? ` (digest ${result.digest})` : '') +
        (info.abortCode !== undefined ? ` abort code ${info.abortCode}` : '') +
        (info.description ? `: ${info.description}` : ''),
    );
    this.name = 'TransactionAbortError';
    this.result = result;
    this.digest = result?.digest;
    this.abortCode = info.abortCode;
    this.description = info.description;
  }
}

function abortMatches(
  info: AbortInfo | null,
  message: string,
  code: number | string,
): boolean {
  if (typeof code === 'number' || /^\d+$/.test(String(code).trim())) {
    const wanted = BigInt(code);
    if (info?.abortCode !== undefined) return info.abortCode === wanted;
    return (
      new RegExp(`MoveAbort\\([^)]*?,\\s*${wanted}\\s*\\)`).test(message) ||
      new RegExp(
        `abort(?:ed)?(?:\\s+with)?\\s+(?:code[:\\s#]+)?${wanted}(?![\\d.])`,
        'i',
      ).test(message) ||
      new RegExp(`abort_code[:=\\s]+${wanted}(?![\\d.])`, 'i').test(message)
    );
  }
  const needle = String(code);
  return (
    (info?.description?.includes(needle) ?? false) ||
    (info?.kind?.includes(needle) ?? false) ||
    message.includes(needle)
  );
}

/**
 * Assert that a promise (typically actor.execute(tx)) aborts on the fork.
 * Works whether execute() throws TransactionAbortError or resolves with a
 * failure status. `code` is a Move abort code (number) or a substring of
 * the abort description/kind. Returns the error/result for inspection.
 */
export async function expectAbort(
  p: Promise<any>,
  code?: number | string,
): Promise<any> {
  // Validate the matcher up front (Wave 8 Track 2): '' vacuously
  // substring-matched every abort (false pass), and a float code
  // threw a raw BigInt RangeError instead of an assertion failure.
  if (code !== undefined) {
    const valid =
      (typeof code === 'number' && Number.isSafeInteger(code) && code >= 0) ||
      (typeof code === 'string' && code.trim() !== '');
    if (!valid) {
      throw new Error(
        `SuiForge expectAbort: code must be a non-negative integer abort ` +
          `code or a non-empty substring, got ${JSON.stringify(code)}`,
      );
    }
  }
  let result: any;
  try {
    result = await p;
  } catch (err) {
    const info =
      err instanceof TransactionAbortError
        ? { abortCode: err.abortCode, description: err.description }
        : extractAbort((err as any)?.result);
    const message = err instanceof Error ? err.message : String(err);
    const looksAbort = err instanceof TransactionAbortError || info !== null ||
      /MoveAbort|transaction aborted|abort(?:ed)?\s+(?:with\s+)?(?:code\s+)?\d+/i.test(message);
    if (!looksAbort) {
      throw new Error(
        `SuiForge expectAbort: expected a Move abort, got non-abort error: ${message}`,
      );
    }
    if (code === undefined) return err;
    if (abortMatches(info, message, code)) return err;
    throw new Error(
      `SuiForge expectAbort: expected abort ${JSON.stringify(code)}, ` +
        `got error: ${message}`,
    );
  }
  const info = extractAbort(result);
  if (!info) {
    throw new Error(
      `SuiForge expectAbort: expected abort` +
        (code !== undefined ? ` ${JSON.stringify(code)}` : '') +
        ` but transaction succeeded` +
        (result?.digest ? ` (digest ${result.digest})` : ''),
    );
  }
  if (code !== undefined && !abortMatches(info, info.description ?? '', code)) {
    throw new Error(
      `SuiForge expectAbort: expected abort ${JSON.stringify(code)}, got ` +
        `abort code ${info.abortCode ?? 'unknown'}` +
        (info.description ? `: ${info.description}` : ''),
    );
  }
  return result;
}

/**
 * Assert an executed-tx result contains an event whose type includes
 * `typeIncludes`. Returns the matched event. Note: if the fork's execute
 * response carries no events at all, this throws saying so (with the
 * effects eventsDigest when present) rather than claiming no event fired.
 */
export function expectEvent(result: any, typeIncludes: string): any {
  if (typeof typeIncludes !== 'string' || typeIncludes.trim() === '') {
    throw new Error(
      `SuiForge expectEvent: typeIncludes must be a non-empty substring, ` +
        `got ${JSON.stringify(typeIncludes)}`,
    );
  }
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

// ---------------------------------------------------------------------------
// Gas coins + balances (fork-broken stock paths avoided)
// ---------------------------------------------------------------------------

const MAX_U64_BALANCE = (1n << 64n) - 1n;

/**
 * One owned-objects page across @mysten/sui generations: 3.x core
 * exposes `listOwnedObjects({ owner, include })` (content only when
 * requested); 1.x core exposed `getOwnedObjects({ address })` with
 * content always present. Prefer the 3.x name, fall back to the
 * legacy name for custom clients/mocks. Returns null when neither
 * exists so callers keep their own unavailable-error wording.
 */
async function ownedObjectsPage(
  core: any,
  owner: string,
  opts: { limit: number; cursor: string | null; type?: string },
): Promise<any | null> {
  if (core && typeof core.listOwnedObjects === 'function') {
    return core.listOwnedObjects({
      owner,
      ...(opts.type !== undefined ? { type: opts.type } : {}),
      limit: opts.limit,
      cursor: opts.cursor,
      include: { content: true },
    });
  }
  if (core && typeof core.getOwnedObjects === 'function') {
    return core.getOwnedObjects({
      address: owner,
      ...(opts.type !== undefined ? { type: opts.type } : {}),
      limit: opts.limit,
      cursor: opts.cursor,
    });
  }
  return null;
}

/** Strict u64 balance parse (mirrors BalanceProxy): no hex/negative/float. */
function parseU64Balance(value: unknown, label: string): bigint {
  let amount: bigint;
  if (typeof value === 'bigint') amount = value;
  else if (typeof value === 'number' && Number.isSafeInteger(value)) amount = BigInt(value);
  else if (typeof value === 'string' && /^\d+$/.test(value.trim())) amount = BigInt(value.trim());
  else {
    throw new Error(
      `SuiForge: ${label} balance ${JSON.stringify(String(value))} is not a ` +
        'non-negative decimal integer; refusing to guess',
    );
  }
  if (amount < 0n || amount > MAX_U64_BALANCE) {
    throw new Error(
      `SuiForge: ${label} balance ${amount} is outside u64; refusing to report it`,
    );
  }
  return amount;
}

/** Strict upstream page entries: array, or balances/objects/data array. */
function pageEntriesStrict(res: any, keys: string[], label: string, owner: string): any[] {
  if (Array.isArray(res)) return res;
  if (res && typeof res === 'object') {
    for (const key of keys) {
      if (res[key] !== undefined) {
        if (Array.isArray(res[key])) return res[key];
        throw new Error(
          `SuiForge: ${label} page field ${JSON.stringify(key)} for ${owner} ` +
            'is not an array; refusing to return a partial result',
        );
      }
    }
  }
  throw new Error(
    `SuiForge: ${label} page for ${owner} has none of ${keys.join('/')} ` +
      `(${JSON.stringify(res)?.slice(0, 200)}); refusing to treat it as empty`,
  );
}

async function coinObjectBalance(
  obj: any,
  objectId?: string,
): Promise<bigint> {
  const inner = obj?.data && typeof obj.data === 'object' && (obj.data.type !== undefined || obj.data.objectId !== undefined) ? obj.data : obj;
  // Every balance spelling the client may carry, cross-checked
  // (Wave 9 c14): an explicit `balance` field previously won over
  // BCS content unchecked, so a cap whose balance field said 0
  // while its BCS total_supply was near u64 max bypassed the mint
  // supply-overflow pre-check, and a whale coin's overstated field
  // inflated deal totals. TreasuryCap JSON-RPC fields carry
  // total_supply (a Supply struct), not balance.
  const supplyOf = (v: any): unknown =>
    v !== null && typeof v === 'object'
      ? (v.fields?.value ?? v.value)
      : v;
  const explicitValues = [
    inner?.balance,
    inner?.content?.fields?.balance,
    inner?.fields?.balance,
    supplyOf(inner?.total_supply),
    supplyOf(inner?.content?.fields?.total_supply),
    supplyOf(inner?.fields?.total_supply),
  ].filter((v) => v !== undefined && v !== null);
  const explicitSet = new Set(
    explicitValues.map((v) => parseU64Balance(v, 'coin object')),
  );
  if (explicitSet.size > 1) {
    throw new Error(
      'SuiForge: coin object carries conflicting balance/total_supply ' +
        `fields (${[...explicitSet].join(' vs ')}); refusing to pick one`,
    );
  }
  const explicit = explicitSet.size === 1 ? [...explicitSet][0] : undefined;

  const bytes = await objectContentBytes(obj);
  let bcs: bigint | undefined;
  if (bytes && bytes.length >= 40) {
    // Coin<T> / TreasuryCap<T> BCS: UID (32) || u64 LE (balance /
    // total_supply). Client content on the fork carries a type-tag
    // prefix + owner trailer, so locate the UID instead of trusting
    // either end (last-8-bytes read the trailer, proven live Wave 4).
    const id = objectId ?? inner?.id ?? inner?.objectId;
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const candidates = new Set<bigint>();
    if (typeof id === 'string') {
      let uid: Buffer | null = null;
      try {
        uid = Buffer.from(normalizeObjectId(id).slice(2), 'hex');
      } catch {
        uid = null;
      }
      if (uid) {
        const buf = Buffer.from(bytes);
        for (
          let at = buf.indexOf(uid);
          at >= 0;
          at = buf.indexOf(uid, at + 1)
        ) {
          if (at + 40 <= bytes.length) {
            candidates.add(view.getBigUint64(at + 32, true));
          }
        }
      }
    }
    if (candidates.size === 0 && bytes.length === 40) {
      // Synthetic/pure 40-byte content (mocks): balance is the last 8.
      candidates.add(view.getBigUint64(32, true));
    }
    if (candidates.size === 1) bcs = [...candidates][0];
    else if (candidates.size > 1 && explicit !== undefined &&
        candidates.has(explicit)) {
      bcs = explicit;
    } else if (candidates.size > 1) {
      throw new Error(
        'SuiForge: coin object content contains its UID at multiple ' +
          'offsets with different balances; refusing to guess which ' +
          'is the balance/total_supply',
      );
    }
  }
  if (explicit !== undefined && bcs !== undefined && explicit !== bcs) {
    throw new Error(
      `SuiForge: coin object balance field ${explicit} contradicts ` +
        `its BCS balance/total_supply ${bcs}; refusing to report either`,
    );
  }
  const balance = explicit ?? bcs;
  if (balance === undefined) {
    // Never 0: an undecodable coin balance under-reports deal/gas totals
    // (and bypassed the TreasuryCap supply-overflow pre-check).
    throw new Error(
      'SuiForge: coin object has neither a balance field nor decodable ' +
        'BCS content; refusing to report its balance as 0',
    );
  }
  return balance;
}


/**
 * Post-execute deal accounting (Wave 9 c14): when the execute result
 * carries balanceChanges, the recipient's net for the dealt coin
 * must be exactly +amount (and a whale source's net exactly
 * -amount for a non-SUI coin; SUI sources also pay gas). A digest
 * alone previously proved success even when balanceChanges showed
 * the mint/transfer landing elsewhere or for a different amount.
 * Absent/empty balanceChanges (some clients/mocks) cannot verify
 * and do not block. Throws an executedMaybe error: funds may have
 * moved, so dealCoin must taint and stop, never fall back.
 */
function verifyDealBalanceChanges(
  result: any,
  coinType: string,
  recipient: string,
  amount: bigint,
  source?: string,
): void {
  const changes = result?.balanceChanges ?? result?.balance_changes;
  if (!Array.isArray(changes) || changes.length === 0) return;
  const wanted = normalizeCoinType(coinType);
  const net = new Map<string, bigint>();
  const fail = (message: string): never => {
    const err = new Error(message);
    (err as { executedMaybe?: boolean }).executedMaybe = true;
    throw err;
  };
  for (const entry of changes) {
    const rawType = entry?.coinType ?? entry?.coin_type;
    if (typeof rawType !== 'string') {
      fail('deal executed but a balanceChanges entry has no coinType; refusing to claim the recipient was funded');
    }
    let type: string;
    try {
      type = normalizeCoinType(rawType);
    } catch {
      fail(`deal executed but balanceChanges carries malformed coinType ${JSON.stringify(rawType)}`);
    }
    if (type! !== wanted) continue;
    const rawAddr =
      entry?.address ??
      entry?.owner?.AddressOwner ??
      entry?.owner?.address ??
      (typeof entry?.owner === 'string' ? entry.owner : undefined);
    let addr: string;
    try {
      addr = normalizeAddress(rawAddr);
    } catch {
      fail('deal executed but a balanceChanges entry for the dealt coin has no usable owner address');
    }
    const rawAmount = entry?.amount;
    let delta: bigint;
    if (typeof rawAmount === 'bigint') delta = rawAmount;
    else if (typeof rawAmount === 'number' && Number.isSafeInteger(rawAmount)) {
      delta = BigInt(rawAmount);
    } else if (typeof rawAmount === 'string' && /^-?\d+$/.test(rawAmount.trim())) {
      delta = BigInt(rawAmount.trim());
    } else {
      fail(`deal executed but balanceChanges amount ${JSON.stringify(rawAmount)} is not an integer`);
    }
    net.set(addr!, (net.get(addr!) ?? 0n) + delta!);
  }
  const recipientNet = net.get(recipient) ?? 0n;
  if (recipientNet !== amount) {
    fail(
      `deal executed but balanceChanges show recipient ${recipient} ` +
        `net ${recipientNet} of ${wanted}, not +${amount}; refusing to ` +
        'claim the recipient was funded (funds may have moved elsewhere)',
    );
  }
  if (source !== undefined && source !== recipient) {
    const sourceNet = net.get(source) ?? 0n;
    if (sourceNet !== -amount) {
      fail(
        `deal executed but balanceChanges show source ${source} net ` +
          `${sourceNet} of ${wanted}, not -${amount}; refusing to ` +
          'claim a clean whale transfer',
      );
    }
  }
}

/** Exact `Coin<T>` object type for a normalized coin type T. */
function coinObjectType(coinType: string): string {
  return (
    '0x0000000000000000000000000000000000000000000000000000000000000002::coin::Coin<' +
    normalizeCoinType(coinType) +
    '>'
  );
}

/**
 * Pagination continuation guard: hasNextPage without a usable cursor
 * is a truncated result, never a completed enumeration (mirrors
 * BalanceProxy). Returns the next cursor, or null when exhausted.
 */
function nextPageCursor(res: any, owner: string, label: string): string | null {
  if (res?.hasNextPage !== undefined && typeof res.hasNextPage !== 'boolean') {
    throw new Error(
      `SuiForge: ${label} pagination hasNextPage is ` +
        `${JSON.stringify(res.hasNextPage)}, not a boolean, for ${owner}; ` +
        'refusing to guess whether the result is truncated',
    );
  }
  const aliases = [res?.cursor, res?.nextCursor, res?.nextPageToken].filter(
    (v) => v !== undefined && v !== null && v !== '',
  );
  if (new Set(aliases.map(String)).size > 1) {
    throw new Error(
      `SuiForge: ${label} pagination page for ${owner} carries conflicting ` +
        `cursors (${aliases.map((v) => JSON.stringify(v)).join(', ')}); ` +
        'refusing to return a partial result',
    );
  }
  const raw = aliases[0] ?? res?.cursor ?? null;
  const hasNext =
    res?.hasNextPage === true ||
    (res?.hasNextPage === undefined && raw !== null && raw !== '');
  if (!hasNext) return null;
  if (typeof raw !== 'string' || raw === '') {
    throw new Error(
      `SuiForge: ${label} pagination says hasNextPage but gave ` +
        `${raw === null ? 'no cursor' : `an invalid cursor (${JSON.stringify(raw)})`} ` +
        `for ${owner}; refusing to return a partial result`,
    );
  }
  return raw;
}

/**
 * Enumerate an address's `Coin<T>` objects via getOwnedObjects (stock
 * getCoins/getBalance are broken against the fork — Gate0 evidence),
 * decoding each balance from BCS content. Exact normalized type match
 * only: a same-symbol coin from another package never satisfies a
 * deal. Sorted largest-first. Enumeration is seed-bounded and capped
 * at 20 pages x 50 = 1000 objects: empty/short means "not seeded (or
 * capped)", not "holds nothing".
 */
export async function selectCoinObjects(
  forkOrClient: any,
  address: string,
  coinType: string,
  opts?: { limit?: number; fork?: any },
): Promise<GasCoin[]> {
  const owner = normalizeAddress(address);
  if (
    opts?.limit !== undefined &&
    (!Number.isSafeInteger(opts.limit) || opts.limit <= 0)
  ) {
    throw new Error(
      `SuiForge: selectCoinObjects limit must be a positive integer, got ${JSON.stringify(opts.limit)}`,
    );
  }
  const wanted = coinObjectType(coinType);
  if (
    opts?.limit !== undefined &&
    (!Number.isSafeInteger(opts.limit) || opts.limit < 0)
  ) {
    throw new Error(
      `SuiForge: selectCoinObjects limit must be a non-negative integer, got ${JSON.stringify(opts.limit)}`,
    );
  }
  const core = coreOf(clientOfForkOrClient(forkOrClient));
  if (
    !core ||
    (typeof core.listOwnedObjects !== 'function' &&
      typeof core.getOwnedObjects !== 'function')
  ) {
    throw new Error(
      'SuiForge: client.core.listOwnedObjects/getOwnedObjects is unavailable',
    );
  }
  const coins: GasCoin[] = [];
  const seenById = new Map<string, string>();  const seenCursors = new Set<string>();
  let cursor: string | null = null;
  let truncated = false;
  for (let page = 0; page < 20; page++) {
    const res: any = await ownedObjectsPage(core, owner, {
      limit: 50,
      cursor,
    });
    const objects = pageEntriesStrict(res, ['objects', 'data'], 'owned-object', owner);
    for (const rawObj of objects) {
      const obj =
        rawObj?.data && typeof rawObj.data === 'object' &&
        (rawObj.data.type !== undefined || rawObj.data.objectId !== undefined)
          ? rawObj.data
          : rawObj;      const type = obj?.type ?? obj?.objectType;
      if (type === 'package') continue;
      if (typeof type !== 'string' || !type) {
        throw new Error(
          `SuiForge: owned-object enumeration for ${owner} returned an ` +
            'object with no type; refusing to assume it is not a coin ' +
            'and under-report',
        );
      }
      // Strict parse (mirrors BalanceProxy): a malformed Coin<...> must
      // not be skipped as "not the wanted coin".
      const normalizedType = normalizeCoinType(type);
      const rawId = obj.id ?? obj.objectId;
      if (rawId === undefined || rawId === null) {
        throw new Error(
          `SuiForge: owned-object enumeration for ${owner} returned an ` +
            'object with no id/objectId; refusing to enumerate it ' +
            '(a repeat could not be detected)',
        );
      }
      const objectId = normalizeAddress(String(rawId));
      if (obj.owner !== undefined && obj.owner !== null) {
        const declared = parseObjectOwner(obj.owner);
        const declaredAddress =
          declared.kind === 'address' || declared.kind === 'consensus'
            ? declared.address
            : null;
        if (declaredAddress !== owner) {
          throw new Error(
            `SuiForge: owned-object enumeration for ${owner} returned ` +
              `object ${objectId} owned by ${JSON.stringify(obj.owner)}; ` +
              'refusing to count it toward this address',
          );
        }
      }
      // Decoded balance is part of identity: same id/version/digest
      // with different BCS content balance is a conflicting repeat.
      const decodedBalance =
        normalizedType === wanted
          ? (await coinObjectBalance(rawObj, objectId)).toString()
          : null;
      const fingerprint = JSON.stringify([
        normalizedType,
        obj.version ?? null,
        obj.digest ?? null,
        obj.balance ?? null,
        obj.content?.fields?.balance ?? obj.fields?.balance ?? null,
        decodedBalance,
      ]);
      const prior = seenById.get(objectId);
      if (prior !== undefined) {
        if (prior !== fingerprint) {
          throw new Error(
            `SuiForge: owned-object enumeration for ${owner} returned ` +
              `object ${objectId} twice with different type/version/` +
              'digest/balance; refusing to guess which is real',
          );
        }
        continue;
      }
      seenById.set(objectId, fingerprint);
      if (normalizedType !== wanted) continue;
      if (
        obj.version === undefined || obj.version === null || String(obj.version) === '' ||
        typeof obj.digest !== 'string' || obj.digest === ''
      ) {
        throw new Error(
          `SuiForge: coin object ${objectId} for ${owner} has no usable ` +
            'version/digest; refusing to return a bogus coin reference',
        );
      }      coins.push({
        objectId: String(rawId),
        version: String(obj.version),
        digest: obj.digest,
        balance: BigInt(decodedBalance as string),
      });
    }
    cursor = nextPageCursor(res, owner, 'owned-object');
    if (!cursor) break;
    if (seenCursors.has(cursor)) {
      throw new Error(
        `SuiForge: owned-object pagination cursor loop for ${owner}; ` +
          'refusing to return a possibly double-counted coin list',
      );
    }
    seenCursors.add(cursor);
    if (page === 19) truncated = true;
  }
  if (truncated) {
    // Wave 7 Track 3: never silently return a partial coin list — deal/
    // gas totals computed from it would be wrong for >1000-object owners.
    throw new Error(
      `SuiForge: ${owner} owns more than 1000 objects; coin enumeration ` +
        'truncated at the 20-page cap and totals would be wrong. Seed ' +
        'specific coin objects via seed_objects or use a less fragmented whale.',
    );
  }
  // STATE_COMPLETENESS: owned-object enumeration of an unseeded
  // address is partial (local writes only) even when non-empty.
  opts?.fork?.noteOwnedObjectsRead?.(owner, coins.length);
  coins.sort((a, b) =>
    a.balance === b.balance
      ? a.objectId.localeCompare(b.objectId)
      : a.balance > b.balance
        ? -1
        : 1,
  );
  return opts?.limit !== undefined ? coins.slice(0, opts.limit) : coins;
}

/**
 * Enumerate an address's SUI coin objects (see selectCoinObjects).
 * Sorted largest-first; seed-bounded enumeration.
 */
export async function selectGasCoins(
  forkOrClient: any,
  address: string,
  opts?: { limit?: number; fork?: any },
): Promise<GasCoin[]> {
  return selectCoinObjects(forkOrClient, address, SUI_COIN_TYPE, opts);
}

/**
 * Balance of one coin type via getAllBalances/listBalances (stock
 * getBalance is broken on the fork). Missing entry means 0 — but reads
 * are seed-bounded: an unseeded address reads empty, not zero-rich.
 *
 * Duplicate semantics (unified with runner expectBalance and
 * BalanceProxy): a balance enumeration carries at most one entry per
 * coin type — each entry is already that type's total (coin objects +
 * address balance), not a part to be summed. A second entry for the
 * same normalized coin type anywhere in the enumeration (same page or
 * a later page, short/padded/spacing variants included, wanted type
 * or not) is malformed upstream data and throws; it is never summed,
 * since summing would double-count a repeated page/entry. This is
 * distinct from summing distinct Coin<T> *objects* (selectCoinObjects
 * / deal / gas totals), where each object is a part of the total.
 */
export async function fetchBalance(
  fork: Fork,
  address: string,
  coinType: string = SUI_COIN_TYPE,
): Promise<bigint> {
  const wanted = normalizeCoinType(coinType);
  const all = await enumerateBalances(fork, address);
  return all.get(wanted) ?? 0n;
}

/**
 * Every balance entry for an address (see fetchBalance for the
 * strict duplicate/pagination semantics — identical enumeration).
 * Seed-bounded: an unseeded address enumerates empty, not zero-rich.
 */
export async function fetchAllBalances(
  fork: Fork,
  address: string,
): Promise<{ coinType: string; balance: bigint }[]> {
  const all = await enumerateBalances(fork, address);
  return [...all.entries()]
    .map(([coinType, balance]) => ({ coinType, balance }))
    .sort((a, b) => (a.coinType < b.coinType ? -1 : a.coinType > b.coinType ? 1 : 0));
}

async function enumerateBalances(
  fork: Fork,
  address: string,
): Promise<Map<string, bigint>> {
  const owner = normalizeAddress(address);
  const client = clientOfFork(fork);
  const core = coreOf(client);
  // Same preference as BalanceProxy/runner: listBalances, then
  // getAllBalances (core first, then top-level for each).
  const fetchPage =
    (typeof core?.listBalances === 'function'
      ? core.listBalances.bind(core)
      : typeof client?.listBalances === 'function'
        ? client.listBalances.bind(client)
        : null) ??
    (typeof core?.getAllBalances === 'function'
      ? core.getAllBalances.bind(core)
      : typeof client?.getAllBalances === 'function'
        ? client.getAllBalances.bind(client)
        : null);
  if (!fetchPage) {
    throw new Error(
      'SuiForge: client.core.getAllBalances/listBalances is unavailable',
    );
  }
  const totals = new Map<string, bigint>();
  const seenTypes = new Set<string>();
  let cursor: string | null = null;
  const seenCursors = new Set<string>();
  for (let page = 0; page < 20; page++) {
    const res: any = await fetchPage({ address: owner, owner, limit: 50, cursor });
    const balances = pageEntriesStrict(res, ['balances', 'data'], 'balance', owner);    for (const entry of balances) {
      const rawType = entry?.coinType ?? entry?.coin_type ?? entry?.type;
      if (typeof rawType !== 'string' || !rawType) {
        throw new Error(
          `SuiForge: balance entry for ${owner} has no coin type; ` +
            'refusing to skip it and under-report',
        );
      }
      const type = normalizeCoinType(rawType);
      const rawBalance = entry.balance ?? entry.totalBalance ?? entry.amount;
      if (rawBalance === undefined || rawBalance === null) {
        throw new Error(
          `SuiForge: balance entry for ${type} (${owner}) has no balance ` +
            'field; refusing to report it as 0',
        );
      }
      const amount = parseU64Balance(rawBalance, `balance entry for ${type}`);
      if (seenTypes.has(type)) {
        throw new Error(
          `SuiForge: duplicate balance entry for ${type} (${owner}) in ` +
            'listBalances/getAllBalances enumeration; refusing to ' +
            'double-count (a balance enumeration carries at most one ' +
            'entry per coin type)',
        );
      }
      seenTypes.add(type);
      totals.set(type, amount);
    }
    cursor = nextPageCursor(res, owner, 'balance');
    if (!cursor) break;
    if (seenCursors.has(cursor)) {
      throw new Error(`SuiForge: balance pagination cursor loop for ${owner}`);
    }
    seenCursors.add(cursor);
    if (page === 19) {
      throw new Error(
        `SuiForge: balance enumeration for ${owner} truncated at 20 pages; ` +
          'refusing to return a partial balance',
      );
    }
  }
  // STATE_COMPLETENESS: a plain balance read of an unseeded address
  // returning 0 is a false-zero risk — track + warn (deduped). When
  // the manifest is unknown it is counted without warning spam.
  fork?.noteBalanceRead?.(owner);
  return totals;
}

/** Thrown in strict-seeds mode when a balance assertion targets an
 *  address not proven seeded: the read is seed-bounded, so even a
 *  matching 0 proves nothing (false-zero). */
export class UnseededBalanceAssertionError extends Error {
  readonly address: string;
  readonly seedStatus: 'unseeded' | 'unknown';
  constructor(address: string, seedStatus: 'unseeded' | 'unknown') {
    super(
      `SuiForge expectBalance: refusing balance assertion on ` +
        `${seedStatus === 'unseeded' ? 'unseeded' : 'seed-status-unknown'} address ${address} ` +
        '(strictSeeds): balance reads are seed-bounded on the fork, so an ' +
        'unseeded address reads empty — a matching 0 would be a false-zero, ' +
        'not proof the account is empty/drained. Seed the address at fork ' +
        'start (seed_addresses) and restart, declare the manifest via ' +
        'fork.declareSeedManifest(), or pass { allowUnseeded: true } if ' +
        'the seed-bounded read is genuinely what you mean to assert.',
    );
    this.name = 'UnseededBalanceAssertionError';
    this.address = address;
    this.seedStatus = seedStatus;
  }
}

export interface ExpectBalanceOptions {
  /** Throw on unseeded/unknown seed status (default: fork strictSeeds
   *  or SUIFORGE_STRICT_SEEDS=1; otherwise warn + track). */
  strict?: boolean;
  /** Acknowledge the seed-bounded read: still tracked in
   *  stateCompleteness, but no warning and no strict throw. */
  allowUnseeded?: boolean;
}

/**
 * Assert an exact balance (MIST / smallest unit) for a coin type.
 * STATE_COMPLETENESS (SFR-06): asserting on an address not proven
 * seeded warns prominently (stderr + journal 'unseeded-read' +
 * fork.stateCompleteness) by default — an unseeded address reads
 * empty, so `expected=0` passing is a false-zero, not a drain proof.
 * Strict mode (opts.strict, fork strictSeeds, SUIFORGE_STRICT_SEEDS=1)
 * throws UnseededBalanceAssertionError instead.
 */
export async function expectBalance(
  fork: Fork,
  address: string,
  coinType: string,
  expected: bigint,
  opts?: ExpectBalanceOptions,
): Promise<void> {
  const wanted = toMistOrZero(expected);
  fork?.noteBalanceAssertion?.(address, opts);
  const actual = await fetchBalance(fork, address, coinType);
  if (actual !== wanted) {
    throw new Error(
      `SuiForge expectBalance: ${normalizeAddress(address)} ` +
        `${normalizeCoinType(coinType)} expected ${wanted}, got ${actual} ` +
        '(balance reads are seed-bounded on the fork: an unseeded address ' +
        'reads empty, not zero)',
    );
  }
}

function toMistOrZero(amount: bigint | number): bigint {
  if (typeof amount === 'bigint') {
    if (amount < 0n) throw new Error(`SuiForge: expected balance must be >= 0, got ${amount}`);
    return amount;
  }
  if (typeof amount === 'number' && Number.isSafeInteger(amount) && amount >= 0) {
    return BigInt(amount);
  }
  throw new Error(
    `SuiForge: expected balance must be a bigint or safe-integer, got ${JSON.stringify(amount)}`,
  );
}

/**
 * Independent state verification (Wave 7 Track 3, network-aware Wave 9):
 * compare an object's version/digest on the fork against the FORK
 * NETWORK's Sui GraphQL object(atCheckpoint: pin) — a testnet fork is
 * verified against graphql.testnet.sui.io, never mainnet (checkpoint
 * numbers are network-specific, so a mainnet query at a testnet pin
 * would compare against unrelated state). Checkpoint/epoch/timestamp
 * agreement alone is not object-level proof.
 */
export async function verifyObjectAtCheckpoint(
  fork: Fork,
  objectId: string,
  checkpoint: number,
  opts?: {
    /** Override GraphQL endpoint (e.g. an archive provider for the
     *  same network). Default: the fork network's public endpoint. */
    graphqlUrl?: string;
    /** Must equal fork.network when given — verifying a testnet fork
     *  against mainnet is refused, not silently performed. */
    network?: Network;
    fetchFn?: typeof fetch;
    /**
     * Explicit opt-in to compare against a checkpoint other than the
     * fork's actual starting checkpoint. Default false: a mismatch is
     * rejected, so a valid comparison against the wrong checkpoint can
     * never be mistaken for verification of the fork's initial state.
     */
    allowArbitraryCheckpoint?: boolean;
  },
): Promise<{
  objectId: string;
  checkpoint: number;
  forkedAtCheckpoint: number | null;
  /** Network both sides of the comparison belong to. */
  network: Network;
  /** GraphQL endpoint actually queried. */
  graphqlUrl: string;
  forkVersion: string;
  forkDigest: string;
  /** Upstream (fork-network) object version/digest at the pin. */
  upstreamVersion: string;
  upstreamDigest: string;
  /** @deprecated alias of upstreamVersion (pre-multi-network name;
   *  on a testnet/devnet fork this is that network's value, NOT mainnet's). */
  mainnetVersion: string;
  /** @deprecated alias of upstreamDigest. */
  mainnetDigest: string;
  matches: boolean;
}> {
  const id = normalizeObjectId(objectId);
  if (!Number.isInteger(checkpoint) || checkpoint <= 0) {
    throw new Error(
      `SuiForge verify: checkpoint must be a positive integer, got ${JSON.stringify(checkpoint)}`,
    );
  }
  // Legacy structural mocks may lack .network; a real Fork always has
  // a validated one. Absent = historical mainnet default.
  const network = assertNetwork(
    (fork as { network?: unknown })?.network,
    'fork network',
  );
  if (opts?.network !== undefined) {
    const requested = assertNetwork(opts.network, 'verify network');
    if (requested !== network) {
      throw new Error(
        `SuiForge verify: refusing to verify a ${network} fork against ` +
          `${requested} — checkpoint numbers are network-specific and ` +
          'the comparison would be against unrelated state. Omit ' +
          '{ network } to verify against the fork network.',
      );
    }
  }
  const graphqlUrl = opts?.graphqlUrl ?? graphqlUrlForNetwork(network);
  let forkedAtCheckpoint: number | null = null;
  try {
    const status = await fork.status();
    forkedAtCheckpoint =
      typeof status?.forkedAtCheckpoint === 'number' &&
      status.forkedAtCheckpoint > 0
        ? status.forkedAtCheckpoint
        : null;
  } catch {
    forkedAtCheckpoint = null;
  }
  if (!opts?.allowArbitraryCheckpoint) {
    if (forkedAtCheckpoint === null) {
      throw new Error(
        'SuiForge verify: cannot establish the fork\'s actual starting ' +
          'checkpoint (status unavailable), so checkpoint ' +
          `${checkpoint} cannot be proven to be the fork pin; refusing ` +
          'to present this as initial-state verification. Pass ' +
          '{ allowArbitraryCheckpoint: true } for an explicit ' +
          'arbitrary-checkpoint comparison.',
      );
    }
    if (checkpoint !== forkedAtCheckpoint) {
      throw new Error(
        `SuiForge verify: requested checkpoint ${checkpoint} does not ` +
          `equal the fork's actual starting checkpoint ${forkedAtCheckpoint}; ` +
          'comparing against it would not verify the fork\'s initial ' +
          'state. Pass { allowArbitraryCheckpoint: true } if an ' +
          'arbitrary-checkpoint comparison is intended.',
      );
    }
  }
  const { objects, missing } = await fetchObjects(fork, [id]);
  if (missing.length > 0) {
    throw new Error(`SuiForge verify: ${id} not found on fork (seed it first)`);
  }
  const obj = objects.get(id) as FetchedObject;
  const fetchFn = opts?.fetchFn ?? fetch;
  const res = await fetchFn(graphqlUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      query: `query { object(address: "${id}", atCheckpoint: ${checkpoint}) { version digest } }`,
    }),
  });
  const body: any = await res.json();
  const upstream = body?.data?.object;
  if (!upstream) {
    throw new Error(
      `SuiForge verify: ${network} GraphQL (${graphqlUrl}) has no object ` +
        `${id} at checkpoint ${checkpoint}: ` +
        JSON.stringify(body?.errors ?? body).slice(0, 300),
    );
  }
  const forkVersion = String(obj.version);
  const upstreamVersion = String(upstream.version);
  const upstreamDigest = String(upstream.digest);
  return {
    objectId: id,
    checkpoint,
    forkedAtCheckpoint,
    network,
    graphqlUrl,
    forkVersion,
    forkDigest: obj.digest,
    upstreamVersion,
    upstreamDigest,
    mainnetVersion: upstreamVersion,
    mainnetDigest: upstreamDigest,
    matches: forkVersion === upstreamVersion && obj.digest === upstreamDigest,
  };
}

// ---------------------------------------------------------------------------
// Bare tx.object(id) resolution (Gap 3)
// ---------------------------------------------------------------------------

/**
 * Per-Transaction resolution-plugin state (Wave 8 Track 2). The plugin
 * itself is registered once, but it must read the LATEST fork /
 * mutability / enabled flag at build time: capturing the first call's
 * fork and mutable default forever meant a tx first plugged against
 * fork A resolved against A even when executed on fork B, and an
 * explicit `resolveObjects: false` on a later execute was silently
 * ignored because the earlier plugin still ran.
 */
interface ResolvePluginState {
  fork: { logJournal?: Fork['logJournal'] };
  mutable: boolean;
  enabled: boolean;
  boundPhase?: Phase;
}
const resolvePluginStates = new WeakMap<object, ResolvePluginState>();

function inputObjectIds(data: any): Set<string> {
  const ids = new Set<string>();
  const inputs: any[] = Array.isArray(data?.inputs) ? data.inputs : [];
  for (const input of inputs) {
    const raw =
      input?.UnresolvedObject?.objectId ??
      input?.Object?.ImmOrOwnedObject?.objectId ??
      input?.Object?.SharedObject?.objectId ??
      input?.Object?.Receiving?.objectId;
    if (typeof raw === 'string') {
      try {
        ids.add(normalizeObjectId(raw));
      } catch {
        ids.add(raw.toLowerCase());
      }
    }
  }
  return ids;
}

function resolvedInput(
  index: number,
  preset: any,
  fetched: FetchedObject,
  mutableDefault: boolean,
  mutableDerived = false,
): any {
  const objectId = fetched.objectId;
  const owner = fetched.owner;
  // Unknown owner (absent/contradictory upstream spelling) must not
  // default to an owned ObjectRef: that substitutes owned for
  // shared/receiving/consensus and builds a wrong-kind input
  // (Wave 9 c14).
  if (owner.kind === 'unknown') {
    throw new Error(
      `SuiForge: tx input ${index} (${objectId}) fork object entry has ` +
        'an unknown/contradictory owner; refusing to guess owned vs ' +
        'shared vs receiving. Nothing was executed.',
    );
  }
  // Preset fields are nullable in the SDK schema: null means absent.
  const presetField = (name: string) =>
    preset?.[name] === null ? undefined : preset?.[name];
  // A ref needs a real version/digest (shared refs need only the
  // initial shared version, checked below). fetchObjects stringifies
  // absent fields to "undefined" for type-only lookups; refuse here
  // with a clear error instead of a cryptic BigInt build failure
  // (Wave 8 Track 2).
  if (
    owner.kind !== 'shared' &&
    owner.kind !== 'consensus' &&
    (!/^\d+$/.test(fetched.version) ||
      fetched.digest === '' ||
      fetched.digest === 'undefined' ||
      fetched.digest === 'null')
  ) {
    throw new Error(
      `SuiForge: tx input ${index} (${objectId}) fork object entry has ` +
        `no usable version/digest (version=${fetched.version}, ` +
        `digest=${fetched.digest}); refusing to resolve it. Nothing was executed.`,
    );
  }
  const rawPresetMutable = presetField('mutable');
  if (rawPresetMutable !== undefined && typeof rawPresetMutable !== 'boolean') {
    throw new Error(
      `SuiForge: tx input ${index} (${objectId}) preset mutable=` +
        `${JSON.stringify(rawPresetMutable)} is not a boolean; refusing ` +
        'to silently replace the mutability assumption with a default',
    );
  }
  const presetMutable =
    typeof rawPresetMutable === 'boolean' ? rawPresetMutable : undefined;
  if (
    presetMutable !== undefined &&
    mutableDerived &&
    presetMutable !== mutableDefault &&
    (owner.kind === 'shared' || owner.kind === 'consensus')
  ) {
    throw new Error(
      `SuiForge: tx input ${index} (${objectId}) preset mutable=` +
        `${presetMutable} contradicts the MoveCall parameter ` +
        `mutability (mutable=${mutableDefault}) derived from fork ` +
        'function metadata; refusing to build an input the fork ' +
        'would reject. Nothing was executed.',
    );
  }
  const mutable = presetMutable ?? mutableDefault;
  if (owner.kind === 'shared' || owner.kind === 'consensus') {
    const initialSharedVersion =
      owner.kind === 'shared' ? owner.initialSharedVersion : owner.startVersion;
    if (
      presetField('version') !== undefined ||
      presetField('digest') !== undefined
    ) {
      // Mirror of the owned-branch initialSharedVersion check: a
      // preset owned ref (version/digest) for an object that is
      // shared on the fork is a kind assumption mismatch, not a
      // field to silently drop (Wave 9 c14).
      throw new Error(
        `SuiForge: tx input ${index} (${objectId}) preset ` +
          `version/digest but the object is ${owner.kind} on the fork; ` +
          'refusing to silently substitute a shared ref for the ' +
          'preset owned ref',
      );
    }
    if (
      presetField('initialSharedVersion') !== undefined &&
      String(presetField('initialSharedVersion')) !== initialSharedVersion
    ) {
      throw new Error(
        `SuiForge: tx input ${index} (${objectId}) preset ` +
          `initialSharedVersion=${presetField('initialSharedVersion')} does not match ` +
          `fork state ${initialSharedVersion}; refusing to silently ` +
          'substitute a different shared-object version',
      );
    }
    return Inputs.SharedObjectRef({
      objectId,
      initialSharedVersion,
      mutable,
    });
  }
  if (
    presetField('version') !== undefined &&
    String(presetField('version')) !== fetched.version
  ) {
    throw new Error(
      `SuiForge: tx input ${index} (${objectId}) preset version=` +
        `${presetField('version')} does not match fork state ${fetched.version}; ` +
        'refusing to silently substitute a different object version',
    );
  }
  if (
    presetField('digest') !== undefined &&
    String(presetField('digest')) !== fetched.digest
  ) {
    throw new Error(
      `SuiForge: tx input ${index} (${objectId}) preset digest=` +
        `${presetField('digest')} does not match fork state ${fetched.digest}; ` +
        'refusing to silently substitute a different object version',
    );
  }
  if (presetField('initialSharedVersion') !== undefined) {
    throw new Error(
      `SuiForge: tx input ${index} (${objectId}) preset ` +
        `initialSharedVersion=${presetField('initialSharedVersion')} but the object ` +
        `is not shared on the fork (owner kind ${owner.kind})`,
    );
  }
  if (presetMutable !== undefined) {
    throw new Error(
      `SuiForge: tx input ${index} (${objectId}) preset mutable=` +
        `${presetMutable} but the object is not shared on the fork ` +
        `(owner kind ${owner.kind}); owned/receiving/immutable refs ` +
        'carry no mutability, so the preset assumption cannot be honored',
    );
  }
  const ref = {
    objectId,
    version: fetched.version,
    digest: fetched.digest,
  };
  // Object-owned objects can only enter a PTB as Receiving<T>; if the
  // Move parameter is not Receiving, fork validation rejects loudly.
  return owner.kind === 'object'
    ? Inputs.ReceivingRef(ref)
    : Inputs.ObjectRef(ref);
}

/**
 * Derive per-input mutability from MoveCall parameter reference types
 * (upstream resolver semantics): an input used only as `&T` resolves
 * immutable — the fork rejects a mutable shared input where an
 * immutable parameter is expected (proven e2e with `&Clock`) — while
 * `&mut T`, by-value, and non-MoveCall uses (transfer/split/merge/vec)
 * resolve mutable. When function metadata is unavailable, the caller's
 * default stands.
 */
async function deriveMutableUses(
  fork: object,
  transactionData: any,
  unresolvedIndices: Set<number>,
  mutableDefault: boolean,
): Promise<Map<number, { mutable: boolean; derived: boolean }>> {
  const result = new Map<number, { mutable: boolean; derived: boolean }>();
  const commands: any[] = Array.isArray(transactionData?.commands)
    ? transactionData.commands
    : [];
  const core = coreOf(clientOfForkOrClient(fork));
  const paramsCache = new Map<string, any[] | null>();
  const uses = new Map<number, ('immutable' | 'mutable')[]>();
  const note = (index: number, kind: 'immutable' | 'mutable') => {
    const list = uses.get(index) ?? [];
    list.push(kind);
    uses.set(index, list);
  };
  for (const command of commands) {
    const kind = command?.$kind;
    if (kind === 'MoveCall' && command.MoveCall) {
      const moveCall = command.MoveCall;
      const args: any[] = Array.isArray(moveCall.arguments)
        ? moveCall.arguments
        : [];
      const relevant = args.some(
        (arg) => arg?.$kind === 'Input' && unresolvedIndices.has(arg.Input),
      );
      if (!relevant) continue;
      const fnKey = `${moveCall.package}::${moveCall.module}::${moveCall.function}`;
      if (!paramsCache.has(fnKey)) {
        let params: any[] | null = null;
        if (typeof core?.getMoveFunction === 'function') {
          try {
            const res = await core.getMoveFunction({
              packageId: moveCall.package,
              moduleName: moveCall.module,
              name: moveCall.function,
            });
            const parameters = res?.function?.parameters;
            if (Array.isArray(parameters)) {
              params = [...parameters];
              const last = params[params.length - 1];
              const lastType = String(last?.body?.datatype?.typeName ?? '');
              if (/tx_context::TxContext$/.test(lastType)) params.pop();
            }
          } catch {
            params = null;
          }
        }
        paramsCache.set(fnKey, params);
      }
      const params = paramsCache.get(fnKey);
      args.forEach((arg, argIndex) => {
        if (arg?.$kind !== 'Input' || !unresolvedIndices.has(arg.Input)) return;
        const param = params?.[argIndex];
        if (!param) return; // unknown: caller default stands
        // Only the three real reference spellings derive anything:
        // 'immutable' (&T), 'mutable' (&mut T), null (by value). A
        // missing/garbage reference previously derived mutable,
        // silently flipping a &T shared input to mutable.
        if (param.reference === 'immutable') note(arg.Input, 'immutable');
        else if (param.reference === 'mutable' || param.reference === null) {
          note(arg.Input, 'mutable');
        }
      });
    } else if (
      kind === 'TransferObjects' ||
      kind === 'SplitCoins' ||
      kind === 'MergeCoins' ||
      kind === 'MakeMoveVec'
    ) {
      const args: any[] = [
        ...(command[kind]?.objects ?? []),
        ...(command[kind]?.elements ?? []),
        ...(command[kind]?.sources ?? []),
        ...(command[kind]?.coin ? [command[kind].coin] : []),
        ...(command[kind]?.destination ? [command[kind].destination] : []),
      ];
      for (const arg of args) {
        if (arg?.$kind === 'Input' && unresolvedIndices.has(arg.Input)) {
          note(arg.Input, 'mutable');
        }
      }
    }
  }
  for (const index of unresolvedIndices) {
    const list = uses.get(index);
    result.set(
      index,
      list && list.length > 0
        ? { mutable: list.some((u) => u === 'mutable'), derived: true }
        : { mutable: mutableDefault, derived: false },
    );
  }
  return result;
}

/**
 * Register a build plugin on `tx` that resolves bare `tx.object(id)`
 * (UnresolvedObject) inputs against fork state at build time.
 * Actor.execute does this automatically (opt out with
 * `resolveObjects: false`); export is for users building bytes
 * themselves. The plugin registers once per Transaction, but each
 * call updates the fork/mutability it resolves against (latest call
 * wins), and Actor.execute's opt-out disables it. Zero RPC when
 * nothing is unresolved. Resolution is a read: no taint, no stamp
 * effect. UnresolvedPure inputs (raw `tx.pure(value)` without a type)
 * are out of scope and still fail at build as before.
 */
export function resolveUnresolvedObjects(
  fork: { logJournal?: Fork['logJournal'] },
  tx: any,
  opts?: ResolveObjectsOptions,
): void {
  if (!tx || typeof tx.addBuildPlugin !== 'function') return;
  const existing = resolvePluginStates.get(tx);
  if (existing) {
    existing.fork = fork;
    existing.mutable = opts?.mutable ?? true;
    existing.enabled = true;
    existing.boundPhase = opts?._phase;
    return;
  }
  const state: ResolvePluginState = {
    fork,
    mutable: opts?.mutable ?? true,
    enabled: true,
    boundPhase: opts?._phase,
  };
  resolvePluginStates.set(tx, state);
  tx.addBuildPlugin(async (transactionData: any, _options: any, next: any) => {
    if (!state.enabled) return next();
    const fork = state.fork;
    const mutableDefault = state.mutable;
    const boundPhase = state.boundPhase;
    const inputs: any[] = Array.isArray(transactionData?.inputs)
      ? transactionData.inputs
      : [];
    const unresolved = inputs
      .map((input, index) => ({ input, index }))
      .filter(({ input }) => input?.$kind === 'UnresolvedObject');
    if (unresolved.length === 0) return next();
    const ids = [
      ...new Set(
        unresolved.map(({ input }) =>
          normalizeObjectId(input.UnresolvedObject.objectId),
        ),
      ),
    ];
    let fetched: Awaited<ReturnType<typeof fetchObjects>>;
    try {
      fetched = await fetchObjects(fork, ids);
    } catch (err) {
      throw new Error(
        'SuiForge: cannot resolve tx.object(...) inputs: ' +
          `${err instanceof Error ? err.message : String(err)}`,
      );
    }
    if (fetched.missing.length > 0) {
      throw new Error(
        'SuiForge: cannot resolve tx.object(...) input(s) not found on ' +
          `fork: ${fetched.missing.map((m) => m.objectId).join(', ')} ` +
          '(seed them at fork start if they are mainnet objects). ' +
          'Nothing was executed.',
      );
    }
    const mutableByIndex = await deriveMutableUses(
      fork,
      transactionData,
      new Set(unresolved.map(({ index }) => index)),
      mutableDefault,
    );
    for (const { input, index } of unresolved) {
      const objectId = normalizeObjectId(input.UnresolvedObject.objectId);
      const derived = mutableByIndex.get(index);
      inputs[index] = resolvedInput(
        index,
        input.UnresolvedObject,
        fetched.objects.get(objectId) as FetchedObject,
        derived?.mutable ?? mutableDefault,
        derived?.derived ?? false,
      );
    }
    fork.logJournal?.(
      'resolve-objects',
      `resolved ${ids.length} tx.object input(s): ${ids.join(', ')}`,
      undefined,
      undefined,
      boundPhase ? { phase: boundPhase, _internal: INTERNAL } : undefined,
    );
    return next();
  });
}

// ---------------------------------------------------------------------------
// Fidelity auto-taint (GAP 11): randomness / system / epoch detection
// ---------------------------------------------------------------------------
//
// The stamp can only grade the journal, so Actor.execute inspects every
// PTB it sends and journals fidelity taint in the current phase when
// the transaction *detectably* depends on fork state that is
// fictional or frozen: the Random object 0x8 (no DKG, N4), the
// SuiSystemState object 0x5 / validator state (fictional validator
// set, N2), the AuthenticatorState 0x7 (JWKs rotate per epoch, N3),
// the DenyList object 0x403 (real seeded state at the pin, but
// deny-list updates/activation frozen there — no epoch advance),
// the Bridge object 0x9 (fictional committee/limiter, no cross-chain
// messages, N11), framework calls into 0x2::random, 0x3::sui_system /
// validator modules, 0x2::deny_list (and coin deny_list_* entry
// points), the bridge package 0xb / 0x2::bridge, and
// 0x2::tx_context epoch reads. In the exploit phase
// randomness/epoch/bridge-read stamp RED and validator-read (0x5)
// / denylist-read (0x403) — canonical permissionless arguments —
// stamp YELLOW; in setup, all YELLOW.
// Without this, a
// permissionless-looking exploit consuming frozen randomness stamped
// silent GREEN.
//
// Detection limits (honest fence — GREEN still does not exclude
// these, and the GREEN summary says so):
//  - Transitive dependence is instrumented post-execution (Wave 10,
//    src/sdk/transitive.ts): system objects in effects/object
//    changes and system-package events grade like the direct touch,
//    and called-package linkage to 0x3/0xb caps YELLOW
//    ('dependency-unknown': capability, path unproven). Linkage
//    that cannot be established is recorded as provenance
//    'unknown' and disclosed by the stamp without capping GREEN on
//    opacity alone (every real protocol call is an opaque package).
//  - Traceless transitive reads remain invisible: ctx.epoch() /
//    epoch_timestamp_ms() inside a package, and read-only framework
//    logic emitting no event and mutating no system object. (Move
//    cannot fabricate &Random/&SuiSystemState/&DenyList/&Bridge
//    from an address, so those reads need the PTB input above.)
//    The author must logTaint('epoch'|…, …) for known cases; the
//    kinds are first-class for exactly that.
//  - Only exact framework packages (0x2/0x3) and the well-known
//    system object ids are matched. A user package with a module
//    named `random` is not flagged — name-only matching would
//    false-positive honest PoCs.
//  - Object ids are matched in every PTB input form (unresolved,
//    imm-or-owned, shared, receiving). A pure-address argument naming
//    0x8 is not flagged: Move cannot turn an address into &Random.

export type FidelityTaintKind =
  | 'epoch'
  | 'randomness'
  | 'validator-read'
  | 'denylist-read'
  | 'bridge-read';

export interface FidelitySignal {
  kind: FidelityTaintKind;
  /** Human-readable evidence, e.g. "input object 0x8 (Random)". */
  evidence: string[];
}

/** Well-known system objects whose fork state is fictional/frozen. */
const FIDELITY_OBJECTS: Record<string, { kind: FidelityTaintKind; label: string }> = {
  // 0x5 SuiSystemState: validator set/staking/rewards are fictional (N2).
  '0x0000000000000000000000000000000000000000000000000000000000000005': {
    kind: 'validator-read',
    label: 'input object 0x5 (SuiSystemState)',
  },
  // 0x7 AuthenticatorState: JWK set rotates at epoch boundaries (N3).
  '0x0000000000000000000000000000000000000000000000000000000000000007': {
    kind: 'epoch',
    label: 'input object 0x7 (AuthenticatorState/JWK)',
  },
  // 0x8 Random: no DKG on the fork, frozen/predictable (N4).
  '0x0000000000000000000000000000000000000000000000000000000000000008': {
    kind: 'randomness',
    label: 'input object 0x8 (Random)',
  },
  // 0x9 Bridge: fictional committee/limiter, no cross-chain
  // messages on the fork (N11) — RED in exploit.
  '0x0000000000000000000000000000000000000000000000000000000000000009': {
    kind: 'bridge-read',
    label: 'input object 0x9 (Bridge)',
  },
  // 0x403 DenyList: real seeded state at the pin, updates/activation
  // frozen there — YELLOW in exploit, like 0x5.
  '0x0000000000000000000000000000000000000000000000000000000000000403': {
    kind: 'denylist-read',
    label: 'input object 0x403 (DenyList)',
  },
};

/** Short form of a framework package id ('0x000…02' -> '0x2'), else null. */
function shortPackageId(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  try {
    const normalized = normalizeObjectId(raw);
    const short = normalized.replace(/^0x0+/, '0x');
    return short === '0x' ? '0x0' : short;
  } catch {
    return null;
  }
}

/**
 * Inspect PTB data (Transaction.getData() shape, before or after
 * object resolution) for detectable randomness/system/epoch/
 * denylist/bridge dependence. Pure; one signal per kind.
 * See the detection-limits fence above — absence of a signal is
 * not proof of absence.
 */
export function detectFidelitySignals(data: any): FidelitySignal[] {
  const byKind = new Map<FidelityTaintKind, string[]>();
  const note = (kind: FidelityTaintKind, evidence: string) => {
    const list = byKind.get(kind) ?? [];
    if (!list.includes(evidence)) list.push(evidence);
    byKind.set(kind, list);
  };

  for (const id of inputObjectIds(data)) {
    const hit = FIDELITY_OBJECTS[id];
    if (hit) note(hit.kind, hit.label);
  }

  // Epoch-bound validity (Wave 8 Track 2): a tx expiring at the fork's
  // (pin-frozen, past) epoch can never execute on mainnet today, so its
  // success depends on fictional epoch state exactly like a
  // tx_context::epoch read. Covers {Epoch: n} and the ValidDuring
  // window shape; {None: true} / absent expiration is clean.
  const expiration = data?.expiration;
  if (expiration && typeof expiration === 'object') {
    if (expiration.Epoch !== undefined && expiration.Epoch !== null) {
      note('epoch', `tx expiration epoch ${expiration.Epoch}`);
    } else if (
      expiration.ValidDuring &&
      typeof expiration.ValidDuring === 'object'
    ) {
      note(
        'epoch',
        `tx expiration ValidDuring ${JSON.stringify(expiration.ValidDuring)}`,
      );
    }
  }

  const commands: any[] = Array.isArray(data?.commands) ? data.commands : [];
  for (const command of commands) {
    const moveCall = command?.$kind === 'MoveCall' ? command.MoveCall : null;
    if (!moveCall) continue;
    const pkg = shortPackageId(moveCall.package);
    const mod = typeof moveCall.module === 'string' ? moveCall.module : '';
    const fn = typeof moveCall.function === 'string' ? moveCall.function : '';
    const target = `${pkg ?? '?'}::${mod}::${fn}`;
    if (pkg === '0x2' && mod === 'random') {
      note('randomness', `move call ${target}`);
    } else if (
      pkg === '0x3' &&
      (mod === 'sui_system' ||
        mod === 'validator' ||
        mod === 'validator_set' ||
        mod === 'staking_pool')
    ) {
      note('validator-read', `move call ${target}`);
    } else if (
      pkg === '0x2' &&
      mod === 'tx_context' &&
      (fn === 'epoch' || fn === 'epoch_timestamp_ms')
    ) {
      note('epoch', `move call ${target}`);
    } else if (
      pkg === '0x2' &&
      (mod === 'authenticator_state' || mod === 'jwk')
    ) {
      note('epoch', `move call ${target}`);
    } else if (
      pkg === '0x2' &&
      (mod === 'deny_list' ||
        mod === 'coin_regulation' ||
        (mod === 'coin' && fn.startsWith('deny_list')))
    ) {
      note('denylist-read', `move call ${target}`);
    } else if (pkg === '0xb' || (pkg === '0x2' && mod === 'bridge')) {
      // Bridge package 0xb (bridge/limiter/committee/treasury/…)
      // and the 0x2::bridge type module.
      note('bridge-read', `move call ${target}`);
    }
  }

  return [...byKind.entries()].map(([kind, evidence]) => ({ kind, evidence }));
}

// ---------------------------------------------------------------------------
// Execution provenance extraction (Wave 7): structured journal fields so
// stamp/report never have to parse prose to know what executed.
// ---------------------------------------------------------------------------

export function provenanceFromTxData(data: any): {
  targets: string[];
  objectInputs: JournalObjectRef[];
} {
  const targets: string[] = [];
  const commands: any[] = Array.isArray(data?.commands) ? data.commands : [];
  for (const command of commands) {
    const mc = command?.$kind === 'MoveCall' ? command.MoveCall : null;
    if (!mc) continue;
    const pkg = typeof mc.package === 'string' ? mc.package : '?';
    targets.push(`${pkg}::${mc.module ?? '?'}::${mc.function ?? '?'}`);
  }
  const objectInputs: JournalObjectRef[] = [];
  const inputs: any[] = Array.isArray(data?.inputs) ? data.inputs : [];
  for (const input of inputs) {
    const o = input?.Object;
    const ref =
      o?.ImmOrOwnedObject ?? o?.SharedObject ?? o?.Receiving ?? input?.UnresolvedObject;
    if (!ref || typeof ref.objectId !== 'string') continue;
    const entry: JournalObjectRef = { id: ref.objectId };
    const v = ref.version ?? ref.initialSharedVersion;
    if (v !== undefined && v !== null) entry.versionBefore = String(v);
    if (typeof ref.digest === 'string') entry.digestBefore = ref.digest;
    objectInputs.push(entry);
  }
  return { targets, objectInputs };
}

export function provenanceFromResult(result: any): {
  objectChanges: JournalObjectRef[];
  balanceChanges: JournalBalanceChange[];
  events: { type: string }[];
  checkpointAfter?: number;
} {
  const objectChanges: JournalObjectRef[] = [];
  const rawChanges: any[] =
    result?.objectChanges ?? result?.effects?.objectChanges ?? result?.effects?.changedObjects ?? [];
  if (Array.isArray(rawChanges)) {
    for (const c of rawChanges) {
      const id = c?.objectId ?? c?.id ?? c?.object_id;
      if (typeof id !== 'string') continue;
      const entry: JournalObjectRef = { id };
      const before = c?.versionBefore ?? c?.inputVersion ?? c?.previousVersion;
      const after = c?.versionAfter ?? c?.outputVersion ?? c?.version;
      if (before !== undefined && before !== null) entry.versionBefore = String(before);
      if (after !== undefined && after !== null) entry.versionAfter = String(after);
      if (typeof c?.digestBefore === 'string') entry.digestBefore = c.digestBefore;
      const dAfter = c?.digestAfter ?? c?.digest;
      if (typeof dAfter === 'string') entry.digestAfter = dAfter;
      const change = c?.change ?? c?.type ?? c?.kind;
      if (typeof change === 'string') entry.change = change;
      objectChanges.push(entry);
    }
  }
  const balanceChanges: JournalBalanceChange[] = [];
  const rawBalances: any[] = result?.balanceChanges ?? result?.balance_changes ?? [];
  if (Array.isArray(rawBalances)) {
    for (const b of rawBalances) {
      const entry: JournalBalanceChange = {};
      const addr = b?.address ?? b?.owner?.AddressOwner ?? b?.owner;
      if (typeof addr === 'string') entry.address = addr;
      const ct = b?.coinType ?? b?.coin_type;
      if (typeof ct === 'string') entry.coinType = ct;
      if (b?.amount !== undefined && b?.amount !== null) entry.amount = String(b.amount);
      if (Object.keys(entry).length > 0) balanceChanges.push(entry);
    }
  }
  const cp = result?.checkpoint ?? result?.effects?.checkpoint;
  const checkpointAfter =
    typeof cp === 'number' && Number.isSafeInteger(cp)
      ? cp
      : typeof cp === 'string' && /^\d+$/.test(cp)
        ? Number(cp)
        : undefined;
  const events = eventTypesFromResult(result).map((type) => ({ type }));
  return { objectChanges, balanceChanges, events, checkpointAfter };
}

/**
 * True when every object input is a shared object (or there are no
 * object inputs): no owned capability object was consumed, so a
 * fresh attacker's entry was reachable without holding a privileged
 * object (permissionless-entry tier). Owned/receiving/unresolved
 * inputs keep the step at fresh-attacker-controlled — the journal
 * alone cannot prove that entry was permissionless.
 */
function hasOnlySharedObjectInputs(data: any): boolean {
  const inputs: any[] = Array.isArray(data?.inputs) ? data.inputs : [];
  for (const input of inputs) {
    const o = input?.Object;
    if (!o) continue; // pure input
    if (o.SharedObject) continue;
    return false;
  }
  return true;
}

// ---------------------------------------------------------------------------
// Actor
// ---------------------------------------------------------------------------

/**
 * Module-private capability token: only SDK-internal call sites can
 * create a genuinely non-impersonated actor (fork.ephemeral) or suppress
 * the impersonated-execute taint entry (deal paths, which log their own
 * 'deal' entry). Without it, `new Actor(fork, whale, false)` would be a
 * forged own-funds actor executing as any mainnet address with zero
 * taint, and `{ _taintExecute: false }` would silence exploit-phase
 * impersonation (Wave 7 Track 5 laundering audit L1/L2).
 */

export type ActorOrigin = 'impersonated' | 'ephemeral' | 'signed';

export class Actor {
  readonly address: string;
  /**
   * True unless created by fork.ephemeral() (fresh address, deal-funded)
   * or fork.signedEphemeral()/signedActor() (real Ed25519 keypair).
   * The constructor's `impersonated` argument is not trusted: passing
   * false directly still yields an impersonated actor, because only
   * ephemeral()/signed paths can prove the address is fresh or the
   * key is held.
   */
  readonly impersonated: boolean;
  /**
   * How sender consent is established (SFR-04): 'impersonated' =
   * asserted sender, empty signatures, consent manufactured;
   * 'ephemeral' = fresh attacker-controlled address, empty
   * signatures but no third-party consent manufactured; 'signed' =
   * real Ed25519 keypair signs the exact tx bytes (highest evidence).
   */
  readonly origin: ActorOrigin;
  /** True for signed actors: execute() submits a real signature. */
  readonly signed: boolean;
  private readonly fork: Fork;
  #keypair: Ed25519Keypair | null = null;

  constructor(
    fork: Fork,
    address: string,
    impersonated: boolean,
    internalToken?: symbol,
    internalOpts?: { origin?: ActorOrigin; keypair?: Ed25519Keypair },
  ) {
    this.fork = fork;
    this.address = normalizeAddress(address);
    this.impersonated = !(impersonated === false && internalToken === INTERNAL);
    // Origin/keypair are internal-only, like the non-impersonated
    // flag: user code constructing an Actor directly always gets an
    // asserted-sender impersonated actor, never a forged signed one.
    const origin =
      internalToken === INTERNAL && !this.impersonated
        ? internalOpts?.origin
        : undefined;
    this.origin =
      origin === 'signed' && internalOpts?.keypair
        ? 'signed'
        : origin === 'ephemeral'
          ? 'ephemeral'
          : this.impersonated
            ? 'impersonated'
            : 'ephemeral';
    if (this.origin === 'signed') this.#keypair = internalOpts!.keypair!;
    this.signed = this.origin === 'signed';
  }

  /**
   * Execute a Transaction as this actor. Impersonated/ephemeral
   * actors submit empty signatures [] (asserted sender / fresh
   * attacker-controlled tiers); signed actors sign the exact tx
   * bytes with their real Ed25519 keypair and submit that signature
   * (real-signed-tx tier, highest evidence — empty-signature
   * impersonation is not used, and sponsored/other-sender bytes are
   * refused rather than downgraded). Sets sender to this actor;
   * auto gas: gasPrice =
   * the fork network's reference gas price (mainnet 100, testnet/devnet
   * 1000; opts.gasPrice overrides),
   * budget default 50_000_000 MIST (capped at the actor's total SUI —
   * coin objects + address balance — when that is smaller), and the
   * fewest/largest SUI coin objects needed as gas payment.
   *
   * Gas model on the current protocol (verified e2e): address balance
   * tops up gas payment, so one small coin object + a rich address
   * balance pays a large budget, and the coin object survives. Merging
   * many coins into gas payment is destructive — the remainder lands in
   * address balance, leaving one small coin — so selection is minimal:
   * enough coins to cover the budget shortfall address balance cannot,
   * or opts.minGasCoinTotal when the tx splits from tx.gas (splitCoins
   * cannot spend address balance). Explicitly preset gas payment /
   * price / budget on the tx are respected. Also accepts pre-built tx
   * bytes (Uint8Array), executed as-is.
   *
   * Resolves with the executed transaction {digest, effects,
   * balanceChanges, events, checkpoint}. Throws TransactionAbortError
   * (result attached) when Move aborts; RPC/validation errors propagate.
   */
  async execute(tx: any, opts?: ExecuteOptions, internalToken?: symbol): Promise<any> {
    const fork = this.fork;
    // Phase is bound at SUBMISSION, before any await and before
    // enqueueing on the fork operation lock. Sampling
    // fork.currentPhase after prepare/RPC — or at lock acquisition,
    // after queueing behind another op — would let a phase flip
    // while the tx is pending/queued downgrade an exploit-phase
    // action to setup (verified stamp weakness), or upgrade a queued
    // setup action to exploit. Internal callers (deal) may bind
    // their own submission phase via _phase + token; the token also
    // grants lock reentrancy (deal/publish/upgrade -> execute runs
    // inline under the outer op's hold). User code cannot forge the
    // token, so a nested execute from a build-plugin callback fails
    // fast instead of interleaving or deadlocking.
    const phase: Phase =
      internalToken === INTERNAL && opts?._phase ? opts._phase : fork.currentPhase;
    return runForkOperation(
      fork,
      () => this.executeLocked(tx, opts, internalToken, phase),
      internalToken === INTERNAL,
    );
  }

  private async executeLocked(
    tx: any,
    opts: ExecuteOptions | undefined,
    internalToken: symbol | undefined,
    phase: Phase,
  ): Promise<any> {
    const fork = this.fork;
    let bytes: Uint8Array;
    let bytesSender: string | undefined;
    let bytesGasOwner: string | undefined;
    let txData: any = null;
    // Effective sender/impersonation for the journal: tx bytes whose
    // sender/gas-owner differ from the actor, and sponsored
    // Transactions, execute as someone else — the journal previously
    // recorded sender=actor, impersonated=actor.impersonated, so an
    // ephemeral actor spending whale bytes journalled as clean.
    let effectiveSender = this.address;
    let sponsored = false;
    let privilegePreLogged = false;
    let sponsoredTaintedOwner: string | undefined;
    if (tx instanceof Uint8Array) {
      bytes = tx;
      try {
        const data: any = Transaction.from(bytes).getData();
        txData = data;
        bytesSender = data?.sender ?? undefined;
        bytesGasOwner = data?.gasData?.owner ?? undefined;
      } catch {
        throw new Error('SuiForge: Actor.execute could not parse tx bytes; refusing untainted execution');
      }
      const norm = (a?: string) => { try { return a ? normalizeAddress(a) : undefined; } catch { return a?.toLowerCase(); } };
      if (typeof bytesSender === 'string' && bytesSender !== '') {
        effectiveSender = norm(bytesSender) ?? bytesSender;
      }
      if (norm(bytesSender) !== norm(this.address)) {
        privilegePreLogged = true;
        fork.logTaint('execute', `impersonated execute as ${bytesSender ?? 'unknown'} (tx bytes sender differs from actor ${this.address})`, { phase, _internal: INTERNAL });
      }
      if (bytesGasOwner && norm(bytesGasOwner) !== norm(bytesSender)) {
        sponsored = true;
        privilegePreLogged = true;
        fork.logTaint('execute', `impersonated execute gas-owner ${bytesGasOwner} (sponsored tx bytes)`, { phase, _internal: INTERNAL });
      }
    } else if (tx && typeof tx.build === 'function') {
      // Sponsored Transaction (preset gas owner != actor):
      // prepareAndBuild taint-logs it; mirror it in the journal.
      try {
        const presetOwner = tx.getData?.()?.gasData?.owner;
        if (typeof presetOwner === 'string' && presetOwner !== '') {
          let ownerNorm: string | undefined;
          try { ownerNorm = normalizeAddress(presetOwner); } catch { ownerNorm = undefined; }
          if (ownerNorm !== this.address) {
            sponsored = true;
            privilegePreLogged = true;
          }
        }
      } catch { /* prepareAndBuild re-checks */ }
      const prepared = await this.prepareAndBuild(tx, opts, phase, internalToken);
      bytes = prepared.bytes;
      sponsoredTaintedOwner = prepared.sponsoredTaintedOwner;
    } else {
      throw new Error(
        'SuiForge: Actor.execute expects a Transaction or Uint8Array tx bytes',
      );
    }

    // The built BYTES are ground truth for what will execute — never
    // tx.getData() (Wave 8 Track 2). A build plugin can mutate
    // sender/gas-owner/inputs after prepareAndBuild's pre-build checks
    // (setSender(actor) included), and a foreign builder can return a
    // clean getData() over bytes that touch 0x8; both executed with
    // zero taint when getData() was trusted. Parse the exact bytes
    // being sent and taint sender/gas-owner mismatches BEFORE sending.
    try {
      txData = Transaction.from(bytes).getData();
    } catch {
      throw new Error(
        'SuiForge: Actor.execute could not parse tx bytes; refusing untainted execution',
      );
    }
    const norm = (a?: string | null) => {
      try { return a ? normalizeAddress(a) : undefined; } catch { return a?.toLowerCase(); }
    };
    const actualSender: string | undefined = txData?.sender ?? undefined;
    const actualGasOwner: string | undefined = txData?.gasData?.owner ?? undefined;
    const senderMismatch = norm(actualSender) !== norm(this.address);
    if (senderMismatch && !privilegePreLogged) {
      fork.logTaint(
        'execute',
        `impersonated execute as ${actualSender ?? 'unknown'} (tx sender differs from actor ${this.address})`,
        { phase, _internal: INTERNAL },
      );
    }
    const gasOwnerMismatch =
      !!actualGasOwner && norm(actualGasOwner) !== norm(actualSender);
    if (gasOwnerMismatch && !privilegePreLogged && norm(actualGasOwner) !== sponsoredTaintedOwner) {
      fork.logTaint(
        'execute',
        `impersonated execute gas-owner ${actualGasOwner} (sponsored tx)`,
        { phase, _internal: INTERNAL },
      );
    }
    const journalSender = actualSender ?? this.address;
    const journalImpersonated =
      this.impersonated || senderMismatch || gasOwnerMismatch;
    if (typeof actualSender === 'string' && actualSender !== '') {
      effectiveSender = norm(actualSender) ?? actualSender;
    }
    sponsored = sponsored || gasOwnerMismatch;
    privilegePreLogged =
      privilegePreLogged || senderMismatch || gasOwnerMismatch;
    const effectiveImpersonated =
      this.impersonated || sponsored || effectiveSender !== this.address;
    // Execution tier (SFR-04). Signed actors never fall back to
    // empty-signature impersonation: bytes whose sender/gas-owner is
    // not the signer would need someone else's consent, so refuse
    // before sending (the mismatch taint above already recorded the
    // attempt in its bound phase).
    if (this.signed && effectiveImpersonated) {
      fork.logJournal(
        'execute-error',
        `sender=${effectiveSender} tier=asserted-sender-impersonation ` +
          'signed actor refused other-sender/sponsored tx bytes ' +
          '(empty-signature impersonation is not used on the signed path)',
        undefined,
        undefined,
        {
          phase,
          sender: effectiveSender,
          impersonated: true,
          executionTier: 'asserted-sender-impersonation',
          signed: false,
          status: 'error',
          ...provenanceFromTxData(txData),
        },
      );
      throw new Error(
        'SuiForge: signed actor cannot execute tx bytes whose sender ' +
          `or gas owner is not the signer ${this.address} (got sender ` +
          `${effectiveSender}); refusing to downgrade a signed execute ` +
          'to empty-signature impersonation. Nothing was submitted.',
      );
    }
    const executionTier: ExecutionTier = effectiveImpersonated
      ? 'asserted-sender-impersonation'
      : this.signed
        ? 'real-signed-tx'
        : hasOnlySharedObjectInputs(txData)
          ? 'permissionless-entry'
          : 'fresh-attacker-controlled';
    const suppressExecuteTaint =
      opts?._taintExecute === false && internalToken === INTERNAL;
    // GAP 11 fidelity auto-taint, journalled BEFORE sending (fail
    // closed: an aborted/RPC-failed attempt still depended on the
    // fictional/frozen state, and catching the error must not launder
    // it into a clean journal). Phase is the fork's current phase, so
    // exploit-phase dependence stamps RED, setup YELLOW.
    const directSignals = detectFidelitySignals(txData);
    for (const signal of directSignals) {
      fork.logTaint(
        signal.kind,
        `${signal.kind}: execute touches ${signal.evidence.join('; ')}`,
        { phase, _internal: INTERNAL },
      );
    }

    const client = clientOfFork(fork);
    // Bound at submission, like phase: evidence from this execute is
    // client-asserted iff a custom client is installed right now.
    const viaCustomClient = fork.customClientActive;
    // Real signature for signed actors, verified locally against the
    // exact bytes before submission: the journal's real-signed-tx
    // tier must mean a signature that would verify on mainnet, not
    // merely a non-empty signatures array. The secret never leaves
    // the keypair and is never journalled.
    let signedSignature: string | null = null;
    if (executionTier === 'real-signed-tx') {
      const keypair = this.#keypair;
      if (!keypair) {
        throw new Error('SuiForge: signed actor has no keypair; refusing unsigned execution');
      }
      const { signature } = await keypair.signTransaction(bytes);
      const verified = await keypair
        .getPublicKey()
        .verifyTransaction(bytes, signature);
      if (!verified || normalizeAddress(keypair.toSuiAddress()) !== this.address) {
        throw new Error(
          'SuiForge: Ed25519 signature did not verify for the tx bytes; ' +
            'refusing to journal a real-signed-tx tier. Nothing was submitted.',
        );
      }
      signedSignature = signature;
    }
    // Definite pre-send refusal (no transport at all): nothing was
    // submitted, so no ambiguous-submission taint below.
    if (
      !client?.transactionExecutionService?.executeTransaction &&
      typeof coreOf(client)?.executeTransaction !== 'function'
    ) {
      throw new Error(
        'SuiForge: client has no transactionExecutionService.executeTransaction',
      );
    }
    let raw: any;
    try {
      if (client?.transactionExecutionService?.executeTransaction) {
        const res = await client.transactionExecutionService.executeTransaction({
          transaction: { bcs: { value: bytes } },
          // Signed tier: one real Ed25519 signature (BCS bytes:
          // flag || signature || public key), same field the stock
          // gRPC client fills. Otherwise empty = asserted sender.
          signatures: signedSignature
            ? [{ bcs: { value: fromBase64(signedSignature) }, signature: { oneofKind: undefined } }]
            : [],
          readMask: {
            paths: [
              'digest',
              'effects',
              'events',
              'balance_changes',
              'checkpoint',
              'timestamp',
            ],
          },
        });
        raw = res?.response ?? res;
      } else if (typeof coreOf(client)?.executeTransaction === 'function') {
        raw = await coreOf(client).executeTransaction({
          transaction: bytes,
          signatures: signedSignature ? [signedSignature] : [],
        });
      }
    } catch (err) {
      // The submission itself failed: the tx may or may not have
      // executed on the fork (connection reset after submit, timeout).
      // Mark it so deal/dealCoin never fall back to a second funding
      // leg, and taint impersonation now — catching this error must
      // not launder a possibly-executed impersonated exploit tx into
      // a clean journal (fail closed, like fidelity taint above).
      if (err !== null && typeof err === 'object') {
        (err as { executedMaybe?: boolean }).executedMaybe = true;
      }
      if (this.impersonated && !(opts?._taintExecute === false && internalToken === INTERNAL)) {
        fork.logTaint(
          'execute',
          `impersonated execute as ${this.address} (submission error, ` +
            `may have executed: ${err instanceof Error ? err.message : String(err)})`,
          { phase, _internal: INTERNAL },
        );
      }
      fork.logJournal(
        'execute-error',
        `sender=${effectiveSender} tier=${executionTier} error=${err instanceof Error ? err.message : String(err)}`,
        undefined,
        undefined,
        {
          phase,
          _internal: INTERNAL,
          sender: effectiveSender,
          impersonated: effectiveImpersonated,
          executionTier,
          signed: signedSignature !== null,
          ...(signedSignature
            ? { signatureScheme: 'ed25519' as const, signer: this.address }
            : {}),
          status: 'error',
          ...(viaCustomClient ? { customClient: true } : {}),
          ...provenanceFromTxData(txData),
        },
      );
      // An impersonated attempt that RPC-errors may have executed:
      // taint it in its bound phase (internal deal suppression kept),
      // or catching the error launders it (Tracks 1+2).
      if (effectiveImpersonated && !privilegePreLogged && !suppressExecuteTaint) {
        fork.logTaint(
          'execute',
          `impersonated execute as ${effectiveSender} (RPC error, execution outcome unknown: ${
            err instanceof Error ? err.message : String(err)
          })`,
          { phase, _internal: INTERNAL },
        );
      }
      throw err;
    }

    const result = raw?.transaction ?? raw;
    const abort = extractAbort(result);
    // Transitive dependence (Wave 10): post-execution evidence
    // (system objects in effects, system-package events) is proof
    // the called package depended on fictional/frozen state in
    // THIS execution — grade like the direct touch, deduped by
    // kind against the pre-send signals. Package-linkage analysis
    // then records dependency provenance on the journal entry;
    // sensitive linkage (0x3/0xb capability, path unproven) taints
    // 'dependency-unknown' (YELLOW), unknown linkage is disclosed
    // by the stamp without capping GREEN on opacity alone. The
    // analysis never throws and never blocks the result: the tx
    // already executed, so a linkage-fetch failure is provenance
    // 'unknown', not an execute failure.
    const directKinds = new Set(directSignals.map((s) => s.kind));
    for (const signal of detectPostExecutionSignals(result)) {
      if (directKinds.has(signal.kind)) continue;
      fork.logTaint(
        signal.kind,
        `${signal.kind}: transitive dependence proven post-execution — ` +
          signal.evidence.join('; '),
        { phase },
      );
    }
    let dependencyProvenance: DependencyProvenance | undefined;
    try {
      dependencyProvenance = await analyzePackageDependencies(
        txData,
        packageLinkageFetcher(client),
      );
    } catch {
      dependencyProvenance = undefined;
    }
    if (dependencyProvenance?.sensitiveDependencies.length) {
      const seen = new Set<string>();
      for (const s of dependencyProvenance.sensitiveDependencies) {
        const key = `${s.calledPackage}:${s.dependency}`;
        if (seen.has(key)) continue;
        seen.add(key);
        fork.logTaint(
          'dependency-unknown',
          `dependency-unknown: called package ${s.calledPackage} linkage ` +
            `reaches ${s.dependency} (${s.kind} capability) — whether this ` +
            'execution took that path is unproven, so the stamp caps at YELLOW',
          { phase },
        );
      }
    }
    fork.logJournal(
      'execute',
      `sender=${effectiveSender} impersonated=${effectiveImpersonated} ` +
        `tier=${executionTier} ` +
        `status=${abort ? 'abort' : 'success'}` +
        (abort?.abortCode !== undefined ? ` abortCode=${abort.abortCode}` : ''),
      result?.digest,
      (() => { const g = result?.effects?.gasUsed; if (!g) return undefined;
        try { return (BigInt(g.computationCost ?? 0) + BigInt(g.storageCost ?? 0) - BigInt(g.storageRebate ?? 0)).toString(); } catch { return undefined; } })(),
      {
        phase,
        _internal: INTERNAL,
        sender: effectiveSender,
        impersonated: effectiveImpersonated,
        executionTier,
        signed: signedSignature !== null,
        ...(signedSignature
          ? { signatureScheme: 'ed25519' as const, signer: this.address }
          : {}),
        status: abort ? 'abort' : 'success',
        ...(viaCustomClient ? { customClient: true } : {}),
        ...provenanceFromTxData(txData),
        ...provenanceFromResult(result),
        ...(dependencyProvenance &&
        dependencyProvenance.status !== 'framework-only'
          ? { dependencyProvenance }
          : {}),
      },
    );
    if (this.impersonated && !suppressExecuteTaint) {
      fork.logTaint(
        'execute',
        `impersonated execute as ${effectiveSender}` +
          (result?.digest ? ` digest=${result.digest}` : ''),
        { phase, _internal: INTERNAL },
      );
    }
    if (abort) throw new TransactionAbortError(result, abort);
    return result;
  }

  private async prepareAndBuild(
    tx: any,
    opts: ExecuteOptions | undefined,
    phase: Phase,
    internalToken?: symbol,
  ): Promise<{ bytes: Uint8Array; sponsoredTaintedOwner?: string }> {
    let data: any = null;
    try {
      data = typeof tx.getData === 'function' ? tx.getData() : null;
    } catch {
      data = null;
    }
    // Preset gas owner != actor is sponsored execution: someone else's
    // consent/funds pay for this tx. The raw-bytes path taints this;
    // the Transaction path must too (laundering audit L3), before build
    // so a later failure cannot launder it.
    const presetGasOwner = data?.gasData?.owner;
    let sponsoredTaintedOwner: string | undefined;
    if (typeof presetGasOwner === 'string' && presetGasOwner !== '') {
      let ownerNorm: string | undefined;
      try { ownerNorm = normalizeAddress(presetGasOwner); } catch { ownerNorm = undefined; }
      if (ownerNorm !== this.address) {
        this.fork.logTaint(
          'execute',
          `impersonated execute gas-owner ${presetGasOwner} (sponsored tx, actor ${this.address})`,
          { phase, _internal: INTERNAL },
        );
        sponsoredTaintedOwner = ownerNorm ?? presetGasOwner.toLowerCase();
      }
    }
    tx.setSender(this.address);

    const presetPrice = data?.gasData?.price;
    if (presetPrice === null || presetPrice === undefined) {
      tx.setGasPrice(
        opts?.gasPrice ?? defaultGasPriceForNetwork(this.fork.network),
      );
    }
    const presetBudget = data?.gasData?.budget;
    const hasPresetBudget = presetBudget !== null && presetBudget !== undefined;
    const presetPayment: any[] = Array.isArray(data?.gasData?.payment)
      ? data.gasData.payment
      : [];

    if (presetPayment.length === 0) {
      // _gasCoins is SDK-internal (deal pre-enumerated the source's
      // coins): honored only with the internal token, like
      // _taintExecute/_phase. User-forged _gasCoins naming someone
      // else's coins are ignored and the actor's own coins enumerated
      // instead (Wave 8 Track 2).
      const allCoins =
        internalToken === INTERNAL && opts?._gasCoins
          ? opts._gasCoins
          : await selectGasCoins(this.fork, this.address);
      // Gas-coin/input collision: an object already used as a PTB input
      // (resolved or bare tx.object(id)) cannot also be gas payment.
      const usedAsInput = inputObjectIds(data);
      const coins = allCoins.filter(
        (c) => !usedAsInput.has(normalizeObjectId(c.objectId)),
      );
      if (coins.length === 0) {
        throw new Error(
          `SuiForge: actor ${this.address} has no SUI coin objects to pay gas ` +
            'with. Enumeration/balances are seed-bounded on the fork (seed ' +
            'the address or its coins at fork start), and an empty gas ' +
            'payment needs a ValidDuring expiration this SDK does not set. ' +
            'Fund the actor via fork.deal() from a seeded whale first.',
        );
      }
      const coinTotal = coins.reduce((sum, c) => sum + c.balance, 0n);
      const allCoinTotal = allCoins.reduce((sum, c) => sum + c.balance, 0n);
      // Address balance (total SUI minus ALL coin objects, incl. any
      // excluded as PTB inputs) tops up gas payment. Best-effort: if
      // the balance read fails, assume none.
      let addressBalance = 0n;
      let totalFunds = coinTotal;
      try {
        const total = await fetchBalance(this.fork, this.address, SUI_COIN_TYPE);
        if (total > allCoinTotal) {
          addressBalance = total - allCoinTotal;
          totalFunds = coinTotal + addressBalance;
        }
      } catch {
        // Seed-bounded / unavailable balance read: coin objects only.
      }
      const explicitBudget =
        opts?.gasBudget !== undefined ? toMist(opts.gasBudget, 'gasBudget') : undefined;
      const budget = hasPresetBudget
        ? BigInt(presetBudget)
        : explicitBudget !== undefined
          ? explicitBudget
          : minBigInt(DEFAULT_GAS_BUDGET, totalFunds);
      if (budget <= 0n) {
        throw new Error(
          `SuiForge: actor ${this.address} holds ${totalFunds} MIST total SUI; ` +
            'cannot set a positive gas budget',
        );
      }
      // Minimal coin selection (see gas model above): cover only the
      // budget shortfall address balance cannot, plus any split-from-gas
      // requirement. At least one coin object is always required.
      let target = budget > addressBalance ? budget - addressBalance : 0n;
      if (opts?.minGasCoinTotal !== undefined) {
        const minTotal = toMist(opts.minGasCoinTotal, 'minGasCoinTotal');
        if (minTotal > target) target = minTotal;
      }
      const selected: GasCoin[] = [];
      let selectedTotal = 0n;
      for (const coin of coins) {
        if (selected.length >= MAX_GAS_COINS) break;
        if (selected.length > 0 && selectedTotal >= target) break;
        selected.push(coin);
        selectedTotal += coin.balance;
      }
      // Split-from-gas impossibility (Wave 8 Track 2): when the tx
      // must split minGasCoinTotal out of the gas coin objects
      // (transferSui/deal), address balance cannot help, so a
      // selected total below it can only abort on the fork after
      // consuming gas and mutating the gas coin. Fail before sending,
      // naming both numbers. (Budget-only shortfalls are NOT
      // pre-checked: the address-balance read is best-effort, so a
      // shortfall estimate could false-throw a payable tx.)
      if (opts?.minGasCoinTotal !== undefined) {
        const minTotal = toMist(opts.minGasCoinTotal, 'minGasCoinTotal');
        if (selectedTotal < minTotal) {
          throw new Error(
            `SuiForge: actor ${this.address} holds ${selectedTotal} MIST in ` +
              `selectable SUI coin objects, less than the ${minTotal} MIST ` +
              'that must sit in gas coin objects (splitCoins cannot spend ' +
              'address balance). Nothing was executed; fund the actor with ' +
              'larger SUI coin objects or transfer less.',
          );
        }
      }
      tx.setGasPayment(
        selected.map((c) => ({
          objectId: c.objectId,
          version: c.version,
          digest: c.digest,
        })),
      );
      if (!hasPresetBudget) tx.setGasBudget(budget);
    } else if (!hasPresetBudget) {
      if (opts?.gasBudget !== undefined) {
        tx.setGasBudget(toMist(opts.gasBudget, 'gasBudget'));
      } else {
        // Preset payment, no budget: cap the default at the payment total
        // when we can price the preset coins, else use the default.
        let budget = DEFAULT_GAS_BUDGET;
        try {
          const coins = await selectGasCoins(this.fork, this.address);
          const byId = new Map(coins.map((c) => [c.objectId, c.balance]));
          let total = 0n;
          let priced = 0;
          for (const payment of presetPayment) {
            const balance = byId.get(payment.objectId);
            if (balance !== undefined) {
              total += balance;
              priced++;
            }
          }
          if (priced === presetPayment.length && total > 0n) {
            budget = minBigInt(DEFAULT_GAS_BUDGET, total);
          }
        } catch {
          // Enumeration failed; fall through with the default budget and
          // let the fork's own validation speak.
        }
        tx.setGasBudget(budget);
      }
    }

    // Bare tx.object(id) inputs resolve against fork state via our
    // build plugin (Gap 3): stock tx resolution is unsupported with
    // the gRPC client (Gate0 S6a), so no {client} is passed. Foreign
    // tx-like builders without addBuildPlugin skip resolution.
    if (opts?.resolveObjects !== false) {
      resolveUnresolvedObjects(this.fork, tx, {
        mutable: opts?.mutableObjects ?? true,
        _phase: phase,
      });
    } else {
      // Opt-out must also disable a plugin registered by an earlier
      // execute/resolveUnresolvedObjects call on this same tx
      // (Wave 8 Track 2); otherwise it resolves anyway.
      const state = resolvePluginStates.get(tx);
      if (state) state.enabled = false;
    }
    return { bytes: await tx.build(), sponsoredTaintedOwner };
  }

  /** Split `amountMist` from the gas coin and transfer it to `to`. */
  async transferSui(to: string, amountMist: bigint | number): Promise<any> {
    const recipient = normalizeAddress(to);
    const amount = toMist(amountMist, 'transferSui amount');
    const tx = new Transaction();
    const [coin] = tx.splitCoins(tx.gas, [amount]);
    tx.transferObjects([coin], recipient);
    // Split amount + gas headroom must sit in gas coin objects:
    // splitCoins cannot spend address balance.
    return this.execute(tx, { minGasCoinTotal: amount + 2_000_000n });
  }
}

/**
 * Failures that provably ran nothing: the binary trust gate refused
 * before exec, or no binary exists to exec. Warp/advance failures of
 * any other shape are ambiguous (the clock/checkpoint may have moved
 * before the error surfaced) and taint fail-closed.
 */
function isDefinitePreExecRefusal(err: unknown): boolean {
  if (err instanceof EngineTrustError) return true;
  const message = err instanceof Error ? err.message : String(err);
  return /need the sui-fork binary/.test(message);
}

// ---------------------------------------------------------------------------
// Fork
// ---------------------------------------------------------------------------

/**
 * Deep-clone plain data (arrays / plain objects / primitives) and
 * freeze every level. Used for nested journal provenance so recorded
 * entries are immutable without freezing caller-owned objects.
 * Non-plain values (class instances, bigint, …) pass through as-is;
 * journal nested fields are plain data by construction.
 */
function cloneFrozen<T>(value: T): T {
  if (Array.isArray(value)) {
    return Object.freeze(value.map((v) => cloneFrozen(v))) as T;
  }
  if (value !== null && typeof value === 'object') {
    const proto = Object.getPrototypeOf(value);
    if (proto === Object.prototype || proto === null) {
      const out: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
        out[k] = cloneFrozen(v);
      }
      return Object.freeze(out) as T;
    }
  }
  return value;
}

export class Fork {
  readonly rpcUrl: string;
  /**
   * The RPC client (Wave 10 SFR-01): #private, with NO public read.
   * `fork.client` used to hand out the live stock client, so a PoC
   * could execute/read entirely outside Actor.execute — invisible to
   * journal, taint and stamp, beside a clean GREEN. Researchers use
   * the instrumented reads (balance/balances/getObject/getObjects/
   * ownedObjects/coins/gasCoins/listDynamicFields/balanceProxy) or
   * Actor.execute; the only raw access left is rawClient(), which
   * journals and caps the stamp at YELLOW. SDK-internal modules
   * resolve the client via the internal.ts WeakMap registry.
   * Assigning `fork.client = x` still installs a disclosed custom
   * client (setter only; reading `fork.client` is undefined).
   */
  #client: any;
  /** Current client is custom (injected/assigned), not stock. */
  #customClientActive = false;
  /** Latch: a custom client was used at any point in this run. Never
   *  clears — restoring the stock client does not retro-verify the
   *  evidence gathered through the custom one. Also latched by
   *  rawClient() so record-level customClientUsed caps the stamp
   *  even when a caller grades without the journal. */
  #customClientUsed = false;
  /** Latch: rawClient() handed out the raw client at least once. */
  #rawClientUsed = false;
  engine: Engine | null;
  /**
   * Frozen snapshot copy of the taint log (fresh array per read;
   * entries frozen). Append-only via logTaint() — mutating the
   * returned array throws in strict mode and never affects the
   * stamp inputs. `declare` + a non-configurable own accessor
   * installed in the constructor (see below) keep the property
   * enumerable (JSON.stringify/Object.keys parity) while making
   * assignment, delete and Object.defineProperty shadowing throw.
   */
  declare readonly taint: readonly TaintEntry[];
  /** Frozen snapshot copy of the journal; see `taint`. Append via logJournal(). */
  declare readonly journal: readonly JournalEntry[];
  readonly whale?: string;
  readonly treasuryCapId?: string;
  /** Current phase, getter-only. Change it with fork.phase(p). */
  declare readonly currentPhase: Phase;
  #taint: TaintEntry[] = [];
  #journal: JournalEntry[] = [];
  #currentPhase: Phase = 'setup';
  /** Seq of the most recent transition INTO each phase (-1 = initial
   *  setup; null = never entered). Stamped as phaseSeq on entries. */
  #lastTransitionSeqByPhase: Record<Phase, number | null> = {
    setup: -1,
    exploit: null,
  };
  #seqCounter = 0;
  readonly network: Network;
  private readonly binaryPath?: string;
  private readonly binarySource?: BinarySource;
  private readonly binarySha256?: string;
  private lastResolved: ResolvedBinary | null = null;
  private closed = false;
  #seedVerification: SeedAddressCheck[] | null = null;
  // STATE_COMPLETENESS tracking (SFR-05/06). #manifestKnown false =
  // attach/unknown: reads are counted as seed-status-unknown, never
  // assumed seeded. Known-seeded sets also collect whale/treasuryCap,
  // checked addresses, verified objects, fresh ephemerals.
  #manifestKnown = false;
  #seedAddresses = new Set<string>();
  #seedObjects = new Set<string>();
  #knownSeededAddresses = new Set<string>();
  #knownSeededObjects = new Set<string>();
  #seededObjectsVerified: boolean | null = null;
  #strictSeeds = false;
  #unseededReads = new Map<string, UnseededReadWarning>();
  #dynamicFieldLimits = new Map<string, DynamicFieldLimitHit>();
  #unknownSeedStatusReads = new Map<string, UnknownSeedStatusRead>();

  constructor(opts: ForkOptions) {
    // Hard safety rail first: never hold a client pointed at non-loopback.
    assertLoopbackRpc(opts.rpcUrl);
    // Provenance read surface: enumerable, getter-only, non-configurable
    // own accessors over the #private storage. No setter, so assignment
    // throws in strict mode (ESM always is); non-configurable, so
    // delete / Object.defineProperty cannot shadow or remove them.
    Object.defineProperties(this, {
      taint: {
        enumerable: true,
        configurable: false,
        get: () => Object.freeze([...this.#taint]),
      },
      journal: {
        enumerable: true,
        configurable: false,
        get: () => Object.freeze([...this.#journal]),
      },
      currentPhase: {
        enumerable: true,
        configurable: false,
        get: () => this.#currentPhase,
      },
    });
    this.rpcUrl = opts.rpcUrl;
    // Canonicalise (numeric host, explicit port, no credentials/query/
    // fragment) so the endpoint checked is byte-identical to the
    // endpoint used — no DNS name ever decides where fork txs go.
    this.rpcUrl = normalizeLoopbackRpcUrl(opts.rpcUrl);
    this.engine = opts.engine ?? null;
    this.network = assertNetwork(opts.network, 'Fork network');
    this.whale = opts.whale ? normalizeAddress(opts.whale) : undefined;
    this.treasuryCapId = opts.treasuryCapId
      ? normalizeAddress(opts.treasuryCapId)
      : undefined;
    this.binaryPath = opts.binaryPath;
    this.binarySource = opts.binarySource;
    this.binarySha256 = opts.binarySha256;
    this.#strictSeeds =
      opts.strictSeeds === true || process.env.SUIFORGE_STRICT_SEEDS === '1';
    if (this.whale) this.#knownSeededAddresses.add(this.whale);
    if (this.treasuryCapId) this.#knownSeededObjects.add(this.treasuryCapId);
    if (opts.seedAddresses !== undefined || opts.seedObjects !== undefined) {
      this.declareSeedManifest({
        seedAddresses: opts.seedAddresses ?? [],
        seedObjects: opts.seedObjects ?? [],
      });
    }
    if (opts.client !== undefined) {
      // Custom client injection (constructor / createFork opts.client):
      // disclosed prominently, never silent. Even a user-built
      // SuiGrpcClient counts — its endpoint/transport was not verified
      // by SuiForge, and any client can fabricate responses.
      this.#client = opts.client;
      this.#customClientActive = true;
      this.#customClientUsed = true;
      this.logJournal(
        'custom-client',
        'CUSTOM RPC CLIENT injected via opts.client — execution/read ' +
          'evidence is client-asserted, not engine-verified; stamp ' +
          'capped at YELLOW (rerun with the stock client for GREEN)',
        undefined,
        undefined,
        { customClient: true },
      );
    } else {
      this.#client = new SuiGrpcClient({
        baseUrl: this.rpcUrl,
        network: this.network,
        // Loopback assert validates the initial URL only; fetch would
        // otherwise follow a 307/308 from a squatted/malicious loopback
        // endpoint and re-POST the tx body to a non-loopback host
        // (mainnet included). A fork RPC never legitimately redirects.
        fetchInit: { redirect: 'error' },
      });
    }
    // SDK-internal client resolution (internal.ts WeakMap): the getter
    // always returns the CURRENT #client, so custom assignment and
    // stock recreation after engine restart are seen by instrumented
    // paths without any public read surface on the Fork.
    registerForkClient(this, () => this.#client);
  }

  /**
   * Install a custom RPC client (`fork.client = x`). WRITE-ONLY
   * (Wave 10 SFR-01): there is deliberately no getter — reading
   * `fork.client` is `undefined`, because handing out the live stock
   * client let PoCs execute/read outside Actor.execute, invisible to
   * journal/taint/stamp beside a clean GREEN. Use the instrumented
   * reads (balance/balances/getObject/getObjects/ownedObjects/coins/
   * gasCoins/listDynamicFields/getDynamicField/balanceProxy/status)
   * and Actor.execute; rawClient() is the disclosed escape hatch.
   *
   * Assignment installs a custom client: journal-logged as
   * 'custom-client', latched in `customClientUsed`, carried into the
   * run record, and the stamp is capped at YELLOW — evidence through
   * a custom client is client-asserted, not engine-verified.
   * Assigning the already-installed client is a no-op; assigning
   * null/undefined throws (it is almost always the removed
   * `fork.client = fork.client` idiom, which must fail loudly rather
   * than silently install a null client).
   */
  set client(next: any) {
    if (next === null || next === undefined) {
      throw new Error(
        'SuiForge: fork.client is write-only and cannot be assigned ' +
          `${next === null ? 'null' : 'undefined'} — reading fork.client ` +
          'no longer returns the RPC client (raw access bypassed the ' +
          'journal/stamp). Use fork.balance()/getObject()/coins() etc. ' +
          'for reads, Actor.execute for execution, or fork.rawClient() ' +
          'for disclosed raw access (journalled, stamp capped YELLOW).',
      );
    }
    if (next === this.#client) return;
    this.#client = next;
    this.#customClientActive = true;
    this.#customClientUsed = true;
    this.logJournal(
      'custom-client',
      'CUSTOM RPC CLIENT installed via fork.client assignment — ' +
        'execution/read evidence is client-asserted, not ' +
        'engine-verified; stamp capped at YELLOW (rerun with the ' +
        'stock client for GREEN)',
      undefined,
      undefined,
      { customClient: true },
    );
  }

  /**
   * Disclosed raw-access escape hatch (Wave 10 SFR-01): returns the
   * live RPC client for the rare read SuiForge does not instrument
   * (e.g. simulate/checkpoint/transaction lookups). NEVER silent:
   * every call is journal-logged as kind 'raw-client' with
   * customClient:true, latched on `rawClientUsed` (and
   * `customClientUsed`, so record-level grading caps too), and the
   * stamp is capped at YELLOW — anything executed or read through
   * the raw client is outside Actor.execute's journal/taint, so the
   * run can no longer claim clean GREEN engine evidence. Prefer the
   * instrumented reads and Actor.execute; rerun without rawClient()
   * for GREEN.
   */
  rawClient(reason?: string): any {
    this.#rawClientUsed = true;
    this.#customClientUsed = true;
    this.logJournal(
      'raw-client',
      'RAW RPC CLIENT handed out via fork.rawClient()' +
        (typeof reason === 'string' && reason.trim() !== ''
          ? ` (${reason.trim()})`
          : '') +
        ' — anything executed/read through it bypasses Actor.execute ' +
        'journal/taint, so this run is not clean GREEN evidence; ' +
        'stamp capped at YELLOW (rerun with instrumented reads / ' +
        'Actor.execute for GREEN)',
      undefined,
      undefined,
      { customClient: true },
    );
    return this.#client;
  }

  /** True once rawClient() has handed out the raw client this run. */
  get rawClientUsed(): boolean {
    return this.#rawClientUsed;
  }

  /** True once any custom client has been injected/assigned, or
   *  rawClient() used, this run (either caps the stamp at YELLOW). */
  get customClientUsed(): boolean {
    return this.#customClientUsed;
  }

  /** True while the currently installed client is a custom one. */
  get customClientActive(): boolean {
    return this.#customClientActive;
  }

  /** Verified engine binary (path/source/sha256/pinned) once resolved. */
  get resolvedBinary(): ResolvedBinary | null {
    return this.engine?.resolvedBinary ?? this.lastResolved;
  }

  logJournal(
    kind: string,
    detail: string,
    digest?: string,
    gasUsed?: string,
    extra?: Partial<JournalEntry> & { _internal?: symbol },
  ): void {
    // Whitelist extra fields, snapshotted once: spreading `extra`
    // let it override kind/detail/at/phase, rewriting the entry's
    // provenance (e.g. a deal journalled as a clean exploit
    // execute). kind/detail/at/seq are authoritative here; phase
    // may be bound by internal callers but must be a real phase.
    const e = (extra ?? {}) as Record<string, unknown>;
    const phaseRaw = e.phase;
    // Wave 10 SFR-02: phase provenance is SDK-bound, not author-
    // asserted. Only fork.phase() may journal a transition, and only
    // internal bound-phase callers (INTERNAL token, unforgeable from
    // outside the package) may record an entry under a phase other
    // than the current one. A public relabel attempt throws instead
    // of silently laundering the entry into setup.
    const internal = e._internal === INTERNAL;
    if (String(kind) === 'phase' && !internal) {
      throw new Error(
        'SuiForge: phase transitions are journalled only by fork.phase() — ' +
          'logJournal(\'phase\', ...) cannot forge a transition',
      );
    }
    if (
      !internal &&
      phaseRaw !== undefined &&
      phaseRaw !== this.#currentPhase
    ) {
      throw new Error(
        `SuiForge: logJournal phase ${JSON.stringify(phaseRaw)} does not match ` +
          `the current phase '${this.#currentPhase}' — entries are recorded ` +
          'under the phase bound at submission; flip with fork.phase() first',
      );
    }
    const entryPhase: Phase =
      phaseRaw === 'setup' || phaseRaw === 'exploit'
        ? phaseRaw
        : this.#currentPhase;
    const entry: JournalEntry = {
      kind: String(kind),
      detail: String(detail),
      at: nowIso(),
      phase: entryPhase,
      seq: this.#seqCounter++,
    };
    const phaseSeq = this.#lastTransitionSeqByPhase[entryPhase];
    if (phaseSeq !== null) entry.phaseSeq = phaseSeq;
    if (internal && String(kind) === 'phase') {
      if (e.phaseFrom === 'setup' || e.phaseFrom === 'exploit') {
        entry.phaseFrom = e.phaseFrom;
      }
      if (e.phaseTo === 'setup' || e.phaseTo === 'exploit') {
        entry.phaseTo = e.phaseTo;
      }
    }
    if (typeof e.sender === 'string') entry.sender = e.sender;
    if (typeof e.impersonated === 'boolean') entry.impersonated = e.impersonated;
    // Execution-tier fields (SFR-04), whitelisted like the rest: a
    // forged tier string is dropped here (stamp then sees legacy),
    // while a well-formed but contradictory tier is graded
    // fail-closed by the stamp, never silently upgraded.
    if (
      e.executionTier === 'asserted-sender-impersonation' ||
      e.executionTier === 'fresh-attacker-controlled' ||
      e.executionTier === 'permissionless-entry' ||
      e.executionTier === 'real-signed-tx'
    ) {
      entry.executionTier = e.executionTier;
    }
    if (typeof e.signed === 'boolean') entry.signed = e.signed;
    if (e.signatureScheme === 'ed25519') entry.signatureScheme = 'ed25519';
    if (typeof e.signer === 'string') entry.signer = e.signer;
    if (typeof e.customClient === 'boolean') entry.customClient = e.customClient;
    if (e.status === 'success' || e.status === 'abort' || e.status === 'error') {
      entry.status = e.status;
    }
    // Nested provenance is cloned AND deep-frozen: a retained
    // reference to entry.targets / objectInputs / … must not let an
    // author splice out a privileged marker (e.g. a 0x5/0x8 target)
    // after the fact, and freezing must not freeze caller-owned
    // objects the SDK may still reuse.
    if (Array.isArray(e.targets)) entry.targets = cloneFrozen(e.targets);
    if (Array.isArray(e.objectInputs)) {
      entry.objectInputs = cloneFrozen(e.objectInputs);
    }
    if (Array.isArray(e.objectChanges)) {
      entry.objectChanges = cloneFrozen(e.objectChanges);
    }
    if (Array.isArray(e.balanceChanges)) {
      entry.balanceChanges = cloneFrozen(e.balanceChanges);
    }
    if (Array.isArray(e.events)) entry.events = cloneFrozen(e.events);
    if (
      e.dependencyProvenance !== null &&
      typeof e.dependencyProvenance === 'object' &&
      !Array.isArray(e.dependencyProvenance)
    ) {
      entry.dependencyProvenance = cloneFrozen(
        e.dependencyProvenance,
      ) as DependencyProvenance;
    }
    if (typeof e.checkpointBefore === 'number') {
      entry.checkpointBefore = e.checkpointBefore;
    }
    if (typeof e.checkpointAfter === 'number') {
      entry.checkpointAfter = e.checkpointAfter;
    }
    if (e.strategy === 'whale-transfer' || e.strategy === 'treasurycap-mint') {
      entry.strategy = e.strategy;
    }
    if (digest) entry.digest = digest;
    if (gasUsed) entry.gasUsed = gasUsed;
    // Entries are frozen once recorded: history cannot be edited
    // in place through a retained reference.
    this.#journal.push(Object.freeze(entry));
  }

  logTaint(
    kind: TaintEntry['kind'],
    detail: string,
    opts?: {
      strategy?: TaintEntry['strategy'];
      phase?: Phase;
      /** Internal bound-phase token; not forgeable by package users. */
      _internal?: symbol;
    },
  ): void {
    const VALID_KINDS = new Set([
      'impersonate', 'warp', 'deal', 'advance', 'snapshot', 'revert',
      'execute', 'epoch', 'randomness', 'validator-read',
      'denylist-read', 'bridge-read', 'dependency-unknown',
    ]);
    if (!VALID_KINDS.has(kind)) {
      throw new Error(
        `SuiForge: unknown taint kind ${JSON.stringify(kind)}; refusing to record unclassifiable taint`,
      );
    }
    if (typeof detail !== 'string') {
      throw new Error('SuiForge: taint detail must be a string');
    }
    const phaseOpt = opts?.phase;
    const strategyOpt = opts?.strategy;
    if (phaseOpt !== undefined && phaseOpt !== 'setup' && phaseOpt !== 'exploit') {
      throw new Error(
        `SuiForge: phase must be 'setup' or 'exploit', got ${JSON.stringify(phaseOpt)}`,
      );
    }
    if (
      strategyOpt !== undefined &&
      strategyOpt !== 'whale-transfer' &&
      strategyOpt !== 'treasurycap-mint'
    ) {
      throw new Error('SuiForge: taint strategy is invalid');
    }
    if (
      opts?._internal !== INTERNAL &&
      phaseOpt !== undefined &&
      phaseOpt !== this.#currentPhase
    ) {
      throw new Error(
        `SuiForge: logTaint phase ${JSON.stringify(phaseOpt)} does not match ` +
          `the current phase '${this.#currentPhase}' — taint is recorded ` +
          'under the phase bound at submission; flip with fork.phase() first',
      );
    }
    const entryPhase = phaseOpt ?? this.#currentPhase;
    const entry: TaintEntry = {
      kind,
      phase: entryPhase,
      detail,
      at: nowIso(),
      seq: this.#seqCounter++,
    };
    const taintPhaseSeq = this.#lastTransitionSeqByPhase[entryPhase];
    if (taintPhaseSeq !== null) entry.phaseSeq = taintPhaseSeq;
    if (strategyOpt) entry.strategy = strategyOpt;
    this.#taint.push(Object.freeze(entry));
  }

  /**
   * Set the phase subsequent entries are recorded under. Every actual
   * transition is journalled immutably as kind 'phase' with
   * phaseFrom/phaseTo (frozen entry, shared seq); a redundant call
   * journals nothing, so transition/flip-flop counts in the stamp
   * and record count real flips only (Wave 10 SFR-02).
   */
  phase(p: Phase): void {
    if (p !== 'setup' && p !== 'exploit') {
      throw new Error(
        `SuiForge: phase must be 'setup' or 'exploit', got ${JSON.stringify(p)}`,
      );
    }
    const from = this.#currentPhase;
    if (from === p) return;
    this.#currentPhase = p;
    const transitionSeq = this.#seqCounter;
    this.logJournal('phase', `phase ${from}->${p}`, undefined, undefined, {
      phase: p,
      phaseFrom: from,
      phaseTo: p,
      _internal: INTERNAL,
    });
    this.#lastTransitionSeqByPhase[p] = transitionSeq;
  }

  /** Impersonate an existing address (empty-signature execution). Taint-logged. */
  as(address: string): Actor {
    const normalized = normalizeAddress(address);
    const already = this.#taint.some(
      (t) =>
        t.kind === 'impersonate' &&
        t.phase === this.#currentPhase &&
        t.detail === `impersonate ${normalized}`,
    );
    if (!already) this.logTaint('impersonate', `impersonate ${normalized}`);
    return new Actor(this, normalized, true);
  }

  /**
   * Fresh random address funded via deal() from the configured whale.
   * Throws a clear error when no whale is configured — there is no magic
   * minting. Default funding is EPHEMERAL_DEFAULT_MIST (0.01 SUI).
   */
  async ephemeral(amountMist: bigint | number = EPHEMERAL_DEFAULT_MIST): Promise<Actor> {
    // Phase bound at submission, before enqueueing (see execute()).
    const phase = this.currentPhase;
    return runForkOperation(this, () => this.ephemeralLocked(amountMist, phase), false);
  }

  private async ephemeralLocked(
    amountMist: bigint | number,
    phase: Phase,
  ): Promise<Actor> {
    if (!this.whale) {
      throw new Error(
        'SuiForge: ephemeral() needs a whale to fund the fresh address. ' +
          'Pass { whale } to createFork (a seeded, funded address) or fund ' +
          'an address explicitly with fork.deal(addr, amount, { from }).' +
          (FAUCET_URLS[this.network]
            ? ` On ${this.network} there is no valuable whale to find: ` +
              `fund an address from the faucet (${FAUCET_URLS[this.network]}), ` +
              'seed it at fork start, and pass it as { whale }' +
              (this.network === 'devnet'
                ? ' — it evaporates at the next devnet reset.'
                : '.')
            : ''),
      );
    }
    const address = `0x${randomBytes(32).toString('hex')}`;
    // Fresh keypair: genuinely empty before funding, and every coin it
    // holds afterwards is a local write — balance reads are complete.
    this.#knownSeededAddresses.add(normalizeAddress(address));
    // Reentrant + bound phase: deal must not re-sample currentPhase
    // (a flip while ephemeral was queued would downgrade/upgrade it).
    await this.deal(address, amountMist, { from: this.whale, _phase: phase }, INTERNAL);
    this.logJournal('ephemeral', `ephemeral ${address} funded from whale ${this.whale}`, undefined, undefined, { phase, _internal: INTERNAL });
    return new Actor(this, address, false, INTERNAL);
    this.logJournal('ephemeral', `ephemeral ${address} funded from whale ${this.whale}`, undefined, undefined, { phase });
    return new Actor(this, address, false, INTERNAL, { origin: 'ephemeral' });
  }

  /**
   * Fresh Ed25519 keypair actor, funded via deal() from the whale
   * (same setup-taint as ephemeral(): funding is arranged, so the
   * run stamps at most YELLOW unless funding itself is proven
   * obtainable). execute() signs the exact tx bytes and submits the
   * real signature — real-signed-tx tier, the highest evidence;
   * empty-signature impersonation is never used for this actor.
   * The generated secret is held only inside the actor and is never
   * journalled or returned; use signedActor(keypair) to supply (and
   * retain) your own key.
   */
  async signedEphemeral(
    amountMist: bigint | number = EPHEMERAL_DEFAULT_MIST,
  ): Promise<Actor> {
    const phase = this.currentPhase;
    return runForkOperation(
      this,
      () => this.signedEphemeralLocked(amountMist, phase),
      false,
    );
  }

  private async signedEphemeralLocked(
    amountMist: bigint | number,
    phase: Phase,
  ): Promise<Actor> {
    if (!this.whale) {
      throw new Error(
        'SuiForge: signedEphemeral() needs a whale to fund the fresh ' +
          'keypair address. Pass { whale } to createFork, or use ' +
          'fork.signedActor(keypair) with an already-funded address.',
      );
    }
    const keypair = Ed25519Keypair.generate();
    const address = normalizeAddress(keypair.toSuiAddress());
    await this.deal(address, amountMist, { from: this.whale, _phase: phase }, INTERNAL);
    this.logJournal(
      'signed-ephemeral',
      `signed-ephemeral ${address} (fresh Ed25519 keypair) funded from whale ${this.whale}`,
      undefined,
      undefined,
      { phase },
    );
    return new Actor(this, address, false, INTERNAL, {
      origin: 'signed',
      keypair,
    });
  }

  /**
   * Actor for a real Ed25519 keypair the author holds (fresh or an
   * existing funded address). No funding, no taint: execute() signs
   * the exact tx bytes and submits the signature (real-signed-tx
   * tier). This is the only path that proves sender consent
   * cryptographically; impersonating the same address via as()
   * remains asserted-sender tier and stamps RED in the exploit.
   * The secret is never journalled. Replay fence: a signed fork tx
   * is replayable on the forked network (no chain-id in Sui txs) —
   * never sign fork bytes with a key holding real mainnet funds
   * unless the tx is exactly one you would submit there.
   */
  signedActor(keypair: Ed25519Keypair): Actor {
    if (
      !keypair ||
      typeof (keypair as any).signTransaction !== 'function' ||
      typeof (keypair as any).getPublicKey !== 'function' ||
      (keypair as any).getKeyScheme?.() !== 'ED25519'
    ) {
      throw new Error(
        'SuiForge: signedActor() needs a real Ed25519Keypair ' +
          '(@mysten/sui/keypairs/ed25519); other schemes are not ' +
          'supported on the signed path.',
      );
    }
    const address = normalizeAddress(keypair.toSuiAddress());
    this.logJournal(
      'signed-actor',
      `signed-actor ${address} (real Ed25519 keypair held by author)`,
    );
    return new Actor(this, address, false, INTERNAL, {
      origin: 'signed',
      keypair,
    });
  }

  /**
   * Transfer SUI to `address` by impersonating `opts.from` (default: the
   * configured whale) and split+transferring from its gas coin. Returns
   * the tx digest. Taint-logged as 'deal'.
   *
   * Limit: only the source's SUI *coin objects* can be spent this way.
   * SUI held as address balance (which getAllBalances includes) is not
   * reachable via splitCoins, so a whale can read rich and still be
   * unable to deal — the pre-check error names both numbers.
   */
  async deal(
    address: string,
    amountMist: bigint | number,
    opts?: { from?: string; _phase?: Phase },
    internalToken?: symbol,
  ): Promise<string> {
    // Phase bound at submission, before enqueueing (see execute()).
    // _phase is honored only with the internal token (ephemeral /
    // dealCoin compositions); user-supplied _phase is ignored.
    const phase: Phase =
      internalToken === INTERNAL && opts?._phase ? opts._phase : this.currentPhase;
    return runForkOperation(
      this,
      () => this.dealLocked(address, amountMist, opts, phase),
      internalToken === INTERNAL,
    );
  }

  private async dealLocked(
    address: string,
    amountMist: bigint | number,
    opts: { from?: string } | undefined,
    phase: Phase,
  ): Promise<string> {
    const recipient = normalizeAddress(address);
    const fromRaw = opts?.from ?? this.whale;
    if (!fromRaw) {
      throw new Error(
        'SuiForge: deal() needs a source: pass { from } or configure ' +
          '{ whale } in createFork. The source must be seeded at fork ' +
          'start and hold SUI coin objects.',
      );
    }
    const from = normalizeAddress(fromRaw);
    if (from === recipient) {
      throw new Error(`SuiForge: deal() source and recipient are both ${from}`);
    }
    const amount = toMist(amountMist, 'deal amount');
    const coins = await selectGasCoins(this, from);
    const total = coins.reduce((sum, c) => sum + c.balance, 0n);
    if (total <= amount) {
      throw new Error(
        `SuiForge: deal() source ${from} holds ${total} MIST in SUI coin ` +
          `objects, cannot deal ${amount} MIST plus gas. (Address-balance ` +
          'SUI is included in getAllBalances but cannot be split/transferred ' +
          'this way; seed a whale holding large SUI coin objects, or deal less.)',
      );
    }
    const tx = new Transaction();
    const [coin] = tx.splitCoins(tx.gas, [amount]);
    tx.transferObjects([coin], recipient);
    const source = new Actor(this, from, true);
    let result: any;
    try {
      result = await source.execute(
        tx,
        {
          // Split amount + gas headroom in coin objects (splitCoins cannot
          // spend address balance; gas itself can be topped up from it).
          minGasCoinTotal: amount + 2_000_000n,
          _gasCoins: coins,
          _taintExecute: false,
          _phase: phase,
        },
        INTERNAL,
      );
    } catch (err) {
      // Ambiguous submission failure: the transfer may have executed.
      // Taint before rethrowing so a catch cannot launder a possibly
      // completed deal (definite pre-send/abort failures stay untainted).
      if ((err as { executedMaybe?: unknown })?.executedMaybe === true) {
        this.logTaint(
          'deal',
          `deal ${amount} MIST ${from} -> ${recipient} digest=unknown ` +
            `(submission error, may have executed: ${
              err instanceof Error ? err.message : String(err)
            })`,
          { strategy: 'whale-transfer', phase, _internal: INTERNAL },
        );
        this.logJournal(
          'deal',
          `deal ${amount} MIST ${from} -> ${recipient} (submission error)`,
          undefined,
          undefined,
          { phase, _internal: INTERNAL },
        );
      }
      throw err;
    }
    const digest = result?.digest;
    // Taint BEFORE the digest check: the transfer executed, so a missing
    // digest must not leave a catchable error over an untainted deal (L5).
    this.logTaint(
      'deal',
      `deal ${amount} MIST ${from} -> ${recipient} digest=${
        typeof digest === 'string' && digest !== '' ? digest : 'unknown'
      }`,
      { strategy: 'whale-transfer', phase, _internal: INTERNAL },
    );
    this.logJournal(
      'deal',
      `deal ${amount} MIST ${from} -> ${recipient}`,
      typeof digest === 'string' && digest !== '' ? digest : undefined,
      undefined,
      { phase, _internal: INTERNAL },
    );
    verifyDealBalanceChanges(result, SUI_COIN_TYPE, recipient, amount);
    if (typeof digest !== 'string' || digest === '') {
      throw new Error('SuiForge: deal() executed but returned no digest');
    }
    return digest;
  }

  /**
   * Fund `address` with `amount` (smallest unit) of an arbitrary coin
   * type. Strategy chain (planner: planDeal): whale-transfer of real
   * Coin<T> objects first, TreasuryCap mint (new supply) as fallback,
   * explicit DealError when neither works — never a faked balance.
   * SUI delegates to deal(). Exactly one 'deal' taint entry, recorded
   * under the CURRENT phase: setup ⇒ YELLOW stamp, exploit ⇒ RED.
   * (recordStrategy defaults phase to 'setup'; passing currentPhase
   * explicitly is what prevents an exploit-phase deal laundering to
   * YELLOW.) Definite pre-send/abort failures add no taint; an
   * ambiguous submission failure (may have executed) taints and
   * stops the strategy chain — no fallback double-fund.
   */
  async dealCoin(
    address: string,
    coinType: string,
    amount: bigint | number,
    opts?: DealCoinOptions,
  ): Promise<DealCoinResult> {
    // Phase bound at submission, before enqueueing (see execute()).
    const phase = this.currentPhase;
    return runForkOperation(
      this,
      () => this.dealCoinLocked(address, coinType, amount, opts, phase),
      false,
    );
  }

  private async dealCoinLocked(
    address: string,
    coinType: string,
    amount: bigint | number,
    opts: DealCoinOptions | undefined,
    phase: Phase,
  ): Promise<DealCoinResult> {
    const recipient = normalizeAddress(address);
    const strategyOpt = opts?.strategy ?? 'auto';
    if (
      strategyOpt !== 'auto' &&
      strategyOpt !== 'whale-transfer' &&
      strategyOpt !== 'treasurycap-mint'
    ) {
      throw new DealError(
        `SuiForge: dealCoin strategy must be 'auto', 'whale-transfer' or ` +
          `'treasurycap-mint', got ${JSON.stringify(opts?.strategy)}`,
        'invalid-strategy',
      );
    }
    // SUI fast path (forced mint falls through to the planner, which
    // produces the canonical SUI-cannot-mint DealError).
    if (strategyOpt !== 'treasurycap-mint' && isSuiDealCoinType(coinType)) {
      const from = opts?.from ?? opts?.whale;
      const digest = await this.deal(recipient, amount, { from, _phase: phase }, INTERNAL);
      return {
        digest,
        strategy: 'whale-transfer',
        coinType: SUI_COIN_TYPE,
        amount: toMist(amount, 'dealCoin amount'),
        recipient,
      };
    }

    const whaleRaw = opts?.from ?? opts?.whale ?? this.whale;
    const treasuryCapId = opts?.treasuryCapId ?? this.treasuryCapId;
    // Enumerate whale coins first so the planner sees the real
    // spendable balance and can rule the whale out up front. A failed
    // enumeration leaves whaleBalance unknown (planner stays viable;
    // the attempt itself will surface the error).
    let whaleCoins: GasCoin[] | undefined;
    let whaleBalance: bigint | undefined;
    if (whaleRaw !== undefined && strategyOpt !== 'treasurycap-mint') {
      try {
        whaleCoins = await selectCoinObjects(
          this,
          normalizeAddress(whaleRaw),
          coinType,
        );
        whaleBalance = whaleCoins.reduce((sum, c) => sum + c.balance, 0n);
      } catch {
        whaleCoins = undefined;
        whaleBalance = undefined;
      }
    }
    const plan = planDeal({
      coinType,
      amount,
      whale: whaleRaw,
      treasuryCapId,
      treasuryCapOwner: opts?.treasuryCapOwner,
      recipient,
      whaleBalance,
    });
    const normalizedType = (plan[0] as DealStrategy).coinType;
    const amountBig = (plan[0] as DealStrategy).amount;
    const attempts = plan.filter(
      (s) =>
        s.kind !== 'explicit-failure' &&
        s.available &&
        (strategyOpt === 'auto' || s.kind === strategyOpt),
    );
    if (attempts.length === 0) {
      if (strategyOpt !== 'auto') {
        const forced = plan.find((s) => s.kind === strategyOpt);
        throw new DealError(
          `SuiForge: dealCoin strategy ${strategyOpt} is not available: ` +
            `${forced?.reason ?? 'unknown'} ` +
            '(SuiForge never fakes a balance.)',
          'no-viable-strategy',
          plan,
        );
      }
      throw noViableStrategyError(plan);
    }

    const failures: string[] = [];
    for (const strategy of attempts) {
      let digest: string;
      try {
        digest =
          strategy.kind === 'whale-transfer'
            ? await this.dealCoinFromWhale(strategy, recipient, whaleCoins, opts, phase)
            : await this.dealCoinByMint(strategy, recipient, opts, phase);
      } catch (err) {
        // Executed-but-unrecordable (no digest in result): funds already
        // moved. Taint it and stop — falling through to the next
        // strategy would double-fund with the first leg untainted (L4).
        if (
          (err as { executedWithoutDigest?: unknown })?.executedWithoutDigest === true ||
          (err as { executedMaybe?: unknown })?.executedMaybe === true
        ) {
          this.logTaint(
            'deal',
            `deal ${amountBig} ${normalizedType} via ${strategy.kind} -> ${recipient} digest=unknown`,
            { strategy: strategy.kind as 'whale-transfer' | 'treasurycap-mint', phase, _internal: INTERNAL },
          );
          this.logJournal(
            'deal',
            `deal ${amountBig} ${normalizedType} via ${strategy.kind} -> ${recipient}`,
            undefined,
            undefined,
            { phase, _internal: INTERNAL },
          );
          throw new DealError(
            `SuiForge: dealCoin ${strategy.kind} may have executed but ` +
              'returned no digest (submission error or missing digest); ' +
              'the transfer is taint-logged and no fallback strategy ' +
              'was attempted (it would double-fund the recipient). ' +
              `Cause: ${err instanceof Error ? err.message : String(err)}`, 
            'execution-failed',
            plan,
          );
        }
        failures.push(
          `${strategy.kind}: ${err instanceof Error ? err.message : String(err)}`,
        );
        continue;
      }
      // Execution succeeded: recording failure must never trigger a
      // second strategy. Fall back to a plain deal taint entry (L4).
      try {
        // recordStrategy validates/builds the entry against a scratch
        // log; the real append goes through logTaint (the only taint
        // append path), which stamps the shared seq + timestamp.
        // fork.taint is a frozen snapshot copy, so it can no longer
        // be handed to recordStrategy as a mutable log.
        const built = recordStrategy([], strategy, {
          phase,
          recipient,
          digest,
        });
        this.logTaint('deal', built.detail, {
          strategy: built.strategy,
          phase: built.phase,
          _internal: INTERNAL,
        });
      } catch (recordErr) {
        this.logTaint(
          'deal',
          `deal ${amountBig} ${normalizedType} via ${strategy.kind} -> ${recipient} ` +
            `digest=${digest} (recordStrategy failed: ${
              recordErr instanceof Error ? recordErr.message : String(recordErr)
            })`,
          { strategy: strategy.kind as 'whale-transfer' | 'treasurycap-mint', phase, _internal: INTERNAL },
        );
      }
      this.logJournal(
        'deal',
        `deal ${amountBig} ${normalizedType} via ${strategy.kind} -> ${recipient}`,
        digest,
        undefined,
        { phase, _internal: INTERNAL },
      );
      return {
        digest,
        strategy: strategy.kind as DealCoinResult['strategy'],
        coinType: normalizedType,
        amount: amountBig,
        recipient,
      };
    }
    throw new DealError(
      `SuiForge: cannot deal ${amountBig} of ${normalizedType} to ` +
        `${recipient}: every viable strategy failed at execution. ` +
        `${failures.join('; ')}. SuiForge never fakes a balance.`,
      'execution-failed',
      plan,
    );
  }

  private async dealCoinFromWhale(
    strategy: DealStrategy,
    recipient: string,
    enumerated: GasCoin[] | undefined,
    opts: DealCoinOptions | undefined,
    phase: Phase,
  ): Promise<string> {
    const whale = strategy.whale as string;
    const coins =
      enumerated ??
      (await selectCoinObjects(this, whale, strategy.coinType));
    const total = coins.reduce((sum, c) => sum + c.balance, 0n);
    if (total < strategy.amount) {
      throw new Error(
        `whale ${whale} holds ${total} of ${strategy.coinType} in ` +
          `enumerated coin objects (${coins.length} object(s), ` +
          'seed-bounded; enumeration capped at 1000), less than the ' +
          `${strategy.amount} requested. Address-balance funds of this ` +
          'coin are not spendable coin objects; seed the whale / its ' +
          'coins at fork start.',
      );
    }
    // Largest-first prefix covering the amount; single-coin split
    // preferred, merge only when no single coin covers it (merging
    // rewrites the whale's coin-object structure on the fork).
    const prefix: GasCoin[] = [];
    let prefixTotal = 0n;
    for (const coin of coins) {
      if (prefixTotal >= strategy.amount) break;
      prefix.push(coin);
      prefixTotal += coin.balance;
    }
    if (prefix.length > 64) {
      throw new Error(
        `whale ${whale} coin objects are too fragmented: covering ` +
          `${strategy.amount} needs ${prefix.length} Coin objects ` +
          '(cap 64). Consolidate the whale or deal less.',
      );
    }
    const tx = new Transaction();
    const refOf = (c: GasCoin) =>
      tx.objectRef({ objectId: c.objectId, version: c.version, digest: c.digest });
    let coinArg: any;
    if (prefix.length === 1 && (prefix[0] as GasCoin).balance === strategy.amount) {
      coinArg = refOf(prefix[0] as GasCoin);
    } else if (prefix.length === 1) {
      [coinArg] = tx.splitCoins(refOf(prefix[0] as GasCoin), [strategy.amount]);
    } else {
      const primary = refOf(prefix[0] as GasCoin);
      tx.mergeCoins(primary, prefix.slice(1).map(refOf));
      [coinArg] = tx.splitCoins(primary, [strategy.amount]);
      this.logJournal(
        'deal-merge',
        `dealCoin merged ${prefix.length} whale coin objects: ` +
          prefix.map((c) => c.objectId).join(', '),
        undefined,
        undefined,
        { phase, _internal: INTERNAL },
      );
    }
    tx.transferObjects([coinArg], recipient);
    const source = new Actor(this, whale, true);
    const result = await source.execute(
      tx,
      { gasBudget: opts?.gasBudget, _taintExecute: false, _phase: phase },
      INTERNAL,
    );
    verifyDealBalanceChanges(
      result, strategy.coinType, recipient, strategy.amount, whale,
    );
    const digest = result?.digest;
    if (typeof digest !== 'string' || digest === '') {
      const err = new Error('whale-transfer executed but returned no digest');
      (err as { executedWithoutDigest?: boolean }).executedWithoutDigest = true;
      throw err;
    }
    return digest;
  }

  private async dealCoinByMint(
    strategy: DealStrategy,
    recipient: string,
    opts: DealCoinOptions | undefined,
    phase: Phase,
  ): Promise<string> {
    const capId = strategy.treasuryCapId as string;
    const { objects, missing } = await fetchObjects(this, [capId]);
    const cap = objects.get(capId);
    if (!cap) {
      throw new Error(
        `TreasuryCap ${capId} not found on fork` +
          (missing[0]?.error ? `: ${missing[0].error}` : '') +
          ' (seed it at fork start)',
      );
    }
    const expectedType =
      '0x0000000000000000000000000000000000000000000000000000000000000002' +
      `::coin::TreasuryCap<${strategy.coinType}>`;
    let capType: string | null = null;
    try { capType = cap.type ? normalizeCoinType(cap.type) : null; } catch { capType = null; }
    if (capType !== expectedType) {
      throw new Error(
        `object ${capId} is ${cap.type ?? 'of unknown type'}, not exactly ` +
          `${expectedType}; refusing to mint through a wrong-type cap`,
      );
    }
    if (cap.owner.kind !== 'address') {
      throw new Error(
        `TreasuryCap ${capId} owner kind is ${cap.owner.kind}, not ` +
          'address-owned; mint requires impersonating an address owner ' +
          '(shared/frozen caps cannot be spent as owned inputs)',
      );
    }
    const owner = cap.owner.address;
    if (
      strategy.treasuryCapOwner !== undefined &&
      normalizeAddress(strategy.treasuryCapOwner) !== owner
    ) {
      throw new Error(
        `TreasuryCap ${capId} is owned by ${owner}, not the configured ` +
          `treasuryCapOwner ${strategy.treasuryCapOwner}; refusing to ` +
          'impersonate a different owner than configured',
      );
    }
    const supply = await coinObjectBalance(cap.raw, cap.objectId);
    const MAX_U64 = (1n << 64n) - 1n;
    if (supply > 0n && supply + strategy.amount > MAX_U64) {
      throw new Error(
        `minting ${strategy.amount} would overflow u64 total supply ` +
          `(current supply ${supply})`,
      );
    }
    const tx = new Transaction();
    const [coin] = tx.moveCall({
      target: '0x2::coin::mint',
      typeArguments: [strategy.coinType],
      arguments: [
        tx.objectRef({
          objectId: cap.objectId,
          version: cap.version,
          digest: cap.digest,
        }),
        tx.pure.u64(strategy.amount),
      ],
    });
    tx.transferObjects([coin as any], recipient);
    const source = new Actor(this, owner, true);
    const result = await source.execute(
      tx,
      { gasBudget: opts?.gasBudget, _taintExecute: false, _phase: phase },
      INTERNAL,
    );
    verifyDealBalanceChanges(result, strategy.coinType, recipient, strategy.amount);
    const digest = result?.digest;
    if (typeof digest !== 'string' || digest === '') {
      const err = new Error('treasurycap-mint executed but returned no digest');
      (err as { executedWithoutDigest?: boolean }).executedWithoutDigest = true;
      throw err;
    }
    return digest;
  }

  /**
   * Advance the fork Clock by `seconds`. Clock only: epoch, validators,
   * rewards and reference gas price do NOT move. Taint-logged as 'warp'.
   */
  async warp(seconds: number): Promise<void> {
    // Phase bound at submission, before enqueueing (see execute()).
    const phase = this.currentPhase;
    return runForkOperation(this, () => this.warpLocked(seconds, phase), false);
  }

  private async warpLocked(seconds: number, phase: Phase): Promise<void> {
    if (!Number.isFinite(seconds) || seconds <= 0) {
      throw new Error(
        `SuiForge: warp seconds must be a positive number, got ${JSON.stringify(seconds)}`,
      );
    }
    let detail = `warp +${seconds}s`;
    try {
    if (this.engine) {
      const res = await this.engine.warp(seconds);
      if (res.digest) detail += ` digest=${res.digest}`;
      detail += ` timestampMs=${res.status.timestampMs} checkpoint=${res.status.checkpoint}`;
      this.logJournal('warp', detail, res.digest, undefined, { phase, _internal: INTERNAL });
    } else {
      const durationMs = Math.max(1, Math.round(seconds * 1000));
      const stdout = await this.runBinaryCli([
        '--json',
        'advance-clock',
        '--rpc-addr',
        this.rpcAddr(),
        '--duration-ms',
        String(durationMs),
      ]);
      const digest = parseDigest(stdout);
      if (digest) detail += ` digest=${digest}`;
      this.logJournal('warp', detail, digest, undefined, { phase, _internal: INTERNAL });
    }
    } catch (err) {
      // The clock may have advanced before the failure surfaced
      // (CLI timeout, status read after advance). Taint fail-closed
      // so catching cannot launder a possibly-moved clock; definite
      // pre-execution refusals (trust gate, missing binary) ran
      // nothing and stay untainted.
      if (!isDefinitePreExecRefusal(err)) {
        this.logTaint(
          'warp',
          `${detail} (failed, clock may have advanced: ${
            err instanceof Error ? err.message : String(err)
          })`,
          { phase, _internal: INTERNAL },
        );
        this.logJournal('warp', `${detail} (failed)`, undefined, undefined, { phase, _internal: INTERNAL });
      }
      throw err;
    }
    this.logTaint('warp', detail, { phase, _internal: INTERNAL });
  }

  /** Seal a new local checkpoint without advancing the Clock. Taint-logged. */
  async advanceCheckpoint(): Promise<void> {
    // Phase bound at submission, before enqueueing (see execute()).
    const phase = this.currentPhase;
    return runForkOperation(this, () => this.advanceCheckpointLocked(phase), false);
  }

  private async advanceCheckpointLocked(phase: Phase): Promise<void> {
    try {
    if (this.engine) {
      const status = await this.engine.advanceCheckpoint();
      this.logJournal(
        'advance',
        `advanceCheckpoint checkpoint=${status.checkpoint} timestampMs=${status.timestampMs}`,
        undefined,
        undefined,
        { phase, _internal: INTERNAL },
      );
    } else {
      await this.runBinaryCli([
        '--json',
        'advance-checkpoint',
        '--rpc-addr',
        this.rpcAddr(),
      ]);
      this.logJournal('advance', 'advanceCheckpoint', undefined, undefined, { phase, _internal: INTERNAL });
    }
    } catch (err) {
      // As warp(): a checkpoint may have sealed before the failure
      // surfaced; taint fail-closed except definite pre-exec refusals.
      if (!isDefinitePreExecRefusal(err)) {
        this.logTaint(
          'advance',
          `advanceCheckpoint (failed, checkpoint may have sealed: ${
            err instanceof Error ? err.message : String(err)
          })`,
          { phase, _internal: INTERNAL },
        );
        this.logJournal('advance', 'advanceCheckpoint (failed)', undefined, undefined, { phase, _internal: INTERNAL });
      }
      throw err;
    }
    this.logTaint('advance', 'advanceCheckpoint', { phase, _internal: INTERNAL });
  }

  async status(): Promise<ForkStatus> {
    if (this.engine) return this.engine.status();
    const stdout = await this.runBinaryCli([
      '--json',
      'status',
      '--rpc-addr',
      this.rpcAddr(),
    ]);
    return parseStatus(stdout, this.rpcUrl);
  }

  /**
   * Verify seeded objects against actual fork state (presence +
   * well-formed version/digest, plus expected pin refs when given).
   * Throws SeedIntegrityError listing every problem. Pure read.
   */
  async verifySeedObjects(
    seedObjects: readonly string[],
    expected?: Readonly<Record<string, ExpectedSeedObjectRef>>,
  ): Promise<VerifiedSeedObject[]> {
    for (const id of seedObjects) {
      try { this.#knownSeededObjects.add(normalizeAddress(id)); } catch { /* verify throws */ }
    }
    try {
      const verified = await verifySeededObjects(this, seedObjects, expected);
      if (seedObjects.length > 0) this.#seededObjectsVerified = true;
      return verified;
    } catch (err) {
      if (seedObjects.length > 0) this.#seededObjectsVerified = false;
      throw err;
    }
  }

  /** Last seeded-address enumeration outcome (null = never checked). */
  get seedVerification(): readonly SeedAddressCheck[] | null {
    return this.#seedVerification
      ? Object.freeze(this.#seedVerification.map((c) => Object.freeze({ ...c })))
      : null;
  }

  /** True when strict-seeds mode is on (opts/env): balance assertions
   *  on unseeded/unknown addresses throw instead of warning. */
  get strictSeeds(): boolean {
    return this.#strictSeeds || process.env.SUIFORGE_STRICT_SEEDS === '1';
  }

  /**
   * Declare the COMPLETE boot seed manifest for this fork (attach mode:
   * the verified actual manifest; owned mode sets it automatically).
   * This seeds nothing — seeds are boot-time — it enables unseeded-read
   * tracking: reads of ids absent from the manifest are recorded in
   * stateCompleteness and warned. Declaring a partial manifest will
   * flag genuinely-seeded ids as unseeded; declare the whole manifest.
   */
  declareSeedManifest(manifest: {
    seedAddresses?: readonly string[];
    seedObjects?: readonly string[];
  }): void {
    for (const a of manifest.seedAddresses ?? []) {
      const n = normalizeAddress(a);
      this.#seedAddresses.add(n);
      this.#knownSeededAddresses.add(n);
    }
    for (const o of manifest.seedObjects ?? []) {
      const n = normalizeAddress(o);
      this.#seedObjects.add(n);
      this.#knownSeededObjects.add(n);
    }
    this.#manifestKnown = true;
  }

  /** Mark the manifest unknown again (e.g. engine resumed a fork
   *  seeded by an earlier boot with a possibly different manifest). */
  markSeedManifestUnknown(): void {
    this.#manifestKnown = false;
    this.#seedAddresses.clear();
    this.#seedObjects.clear();
  }

  /** Seeded-ness of an address: true = seeded/known-local, false =
   *  manifest known and absent (unseeded), null = manifest unknown. */
  isSeededAddress(address: string): boolean | null {
    const n = normalizeAddress(address);
    if (this.#knownSeededAddresses.has(n)) return true;
    return this.#manifestKnown ? false : null;
  }

  /** Seeded-ness of an object id; see isSeededAddress. */
  isSeededObject(objectId: string): boolean | null {
    const n = normalizeAddress(objectId);
    if (this.#knownSeededObjects.has(n)) return true;
    return this.#manifestKnown ? false : null;
  }

  /**
   * STATE_COMPLETENESS snapshot: manifest known?, seeded addresses
   * enumerated non-empty?, seeded objects verified?, unseeded-read
   * warnings and dynamic-field limits tracked during the run. Frozen
   * copy; carried into every run record/report by the CLI/report layer.
   * 'seeded-enumerated' never claims protocol completeness (dynamic-
   * field children of seeded parents do not enumerate — N8).
   */
  get stateCompleteness(): StateCompleteness {
    const snap = deriveStateCompleteness({
      seedAddresses: this.#manifestKnown ? [...this.#seedAddresses] : null,
      seedObjects: this.#manifestKnown ? [...this.#seedObjects] : null,
      manifestKnown: this.#manifestKnown,
      seedVerification: this.#seedVerification
        ? this.#seedVerification.map((c) => ({ ...c }))
        : null,
      seededObjectsVerified: this.#seededObjectsVerified,
      unseededReads: [...this.#unseededReads.values()].map((w) => ({ ...w })),
      dynamicFieldLimits: [...this.#dynamicFieldLimits.values()].map((w) => ({ ...w })),
      unknownSeedStatusReads: [...this.#unknownSeedStatusReads.values()].map((w) => ({ ...w })),
    });
    return Object.freeze({
      ...snap,
      seedAddresses: snap.seedAddresses ? Object.freeze([...snap.seedAddresses]) as string[] : null,
      seedObjects: snap.seedObjects ? Object.freeze([...snap.seedObjects]) as string[] : null,
      seedVerification: snap.seedVerification
        ? Object.freeze(snap.seedVerification.map((c) => Object.freeze({ ...c }))) as StateCompleteness['seedVerification']
        : null,
      unseededReads: Object.freeze(snap.unseededReads.map((w) => Object.freeze({ ...w }))) as UnseededReadWarning[],
      dynamicFieldLimits: Object.freeze(snap.dynamicFieldLimits.map((w) => Object.freeze({ ...w }))) as DynamicFieldLimitHit[],
      unknownSeedStatusReads: Object.freeze(snap.unknownSeedStatusReads.map((w) => Object.freeze({ ...w }))) as UnknownSeedStatusRead[],
      warnings: Object.freeze([...snap.warnings]) as string[],
    });
  }

  #recordUnseededRead(
    kind: string,
    id: { address?: string; objectId?: string },
    seedStatus: 'unseeded' | 'unknown',
    detail: string,
    warn: boolean,
  ): void {
    const key = `${kind}|${id.address ?? ''}|${id.objectId ?? ''}|${seedStatus}`;
    const prior = this.#unseededReads.get(key);
    if (prior) {
      prior.count += 1;
      return;
    }
    this.#unseededReads.set(key, {
      kind,
      ...id,
      seedStatus,
      detail,
      at: nowIso(),
      count: 1,
    });
    // Journal + stderr once per target (deduped): the journal entry is
    // what lets report derivation downgrade even a forged snapshot.
    const line =
      `unseeded-read kind=${kind} ` +
      `${id.address ? `address=${id.address} ` : ''}` +
      `${id.objectId ? `objectId=${id.objectId} ` : ''}` +
      `seedStatus=${seedStatus} — ${detail}`;
    this.logJournal('unseeded-read', line);
    if (warn) process.stderr.write(`WARNING: STATE_COMPLETENESS ${line}\n`);
  }

  #recordUnknownRead(kind: string, id: { address?: string; objectId?: string }): void {
    const key = `${kind}|${id.address ?? ''}|${id.objectId ?? ''}`;
    const prior = this.#unknownSeedStatusReads.get(key);
    if (prior) prior.count += 1;
    else this.#unknownSeedStatusReads.set(key, { kind, ...id, count: 1 });
  }

  /** Instrumentation hook (fetchBalance): plain balance read. Warns
   *  when provably unseeded; counted silently when manifest unknown. */
  noteBalanceRead(address: string): void {
    const n = normalizeAddress(address);
    const seeded = this.isSeededAddress(n);
    if (seeded === true) return;
    if (seeded === null) return this.#recordUnknownRead('balance', { address: n });
    this.#recordUnseededRead(
      'balance', { address: n }, 'unseeded',
      'balance read of unseeded address is seed-bounded: 0/empty does not prove the account holds nothing at the pin (false-zero risk)',
      true,
    );
  }

  /** Instrumentation hook (expectBalance / runner fallback): balance
   *  ASSERTION. Warns by default on unseeded/unknown; throws
   *  UnseededBalanceAssertionError in strict mode. */
  noteBalanceAssertion(address: string, opts?: ExpectBalanceOptions): void {
    const n = normalizeAddress(address);
    const seeded = this.isSeededAddress(n);
    if (seeded === true) return;
    const seedStatus = seeded === false ? 'unseeded' : 'unknown';
    this.#recordUnseededRead(
      'balance-assertion', { address: n }, seedStatus,
      `balance assertion on ${seedStatus === 'unseeded' ? 'unseeded' : 'seed-status-unknown'} address: ` +
        'seed-bounded read — a passing 0 is a false-zero, not proof of empty/drained' +
        (opts?.allowUnseeded ? ' (acknowledged via allowUnseeded)' : ''),
      !opts?.allowUnseeded,
    );
    const strict = opts?.strict ?? this.strictSeeds;
    if (strict && !opts?.allowUnseeded) {
      throw new UnseededBalanceAssertionError(n, seedStatus);
    }
  }

  /** Instrumentation hook (selectCoinObjects): owned-object enumeration. */
  noteOwnedObjectsRead(address: string, _count?: number): void {
    const n = normalizeAddress(address);
    const seeded = this.isSeededAddress(n);
    if (seeded === true) return;
    if (seeded === null) return this.#recordUnknownRead('owned-objects', { address: n });
    this.#recordUnseededRead(
      'owned-objects', { address: n }, 'unseeded',
      'owned-object enumeration of unseeded address is partial (local writes only): empty/short does not prove it holds nothing at the pin',
      true,
    );
  }

  /** Instrumentation hook (fetchObjects / runner expectObject): an
   *  object read that came back missing. Present objects are lazy-
   *  fetched and authoritative, so only missing reads are tracked. */
  noteObjectReadMissing(objectId: string): void {
    let n: string;
    try { n = normalizeAddress(objectId); } catch { return; }
    const seeded = this.isSeededObject(n);
    if (seeded === true) return;
    if (seeded === null) return this.#recordUnknownRead('object', { objectId: n });
    this.#recordUnseededRead(
      'object', { objectId: n }, 'unseeded',
      'object read of unseeded id returned missing: indistinguishable from nonexistent — seed it (seed_objects) to prove absence',
      true,
    );
  }

  /** Instrumentation hook (listDynamicFields): empty enumeration. */
  noteDynamicFieldRead(parentId: string, count: number): void {
    if (count > 0) return;
    let n: string;
    try { n = normalizeAddress(parentId); } catch { return; }
    const seeded = this.isSeededObject(n);
    if (seeded === true) return;
    if (seeded === null) return this.#recordUnknownRead('dynamic-fields', { objectId: n });
    this.#recordUnseededRead(
      'dynamic-fields', { objectId: n }, 'unseeded',
      'dynamic-field enumeration of unseeded parent returned empty: local-writes-only, does not prove the parent holds no fields',
      true,
    );
  }

  /** Instrumentation hook: a dynamic-field walk hit a limit/cap. */
  noteDynamicFieldLimit(kind: string, parentId: string | undefined, detail: string): void {
    let parent: string | undefined;
    try { parent = parentId ? normalizeAddress(parentId) : undefined; } catch { parent = undefined; }
    const key = `${kind}|${parent ?? ''}`;
    const prior = this.#dynamicFieldLimits.get(key);
    if (prior) { prior.count += 1; return; }
    this.#dynamicFieldLimits.set(key, {
      kind, ...(parent ? { parentId: parent } : {}), detail, at: nowIso(), count: 1,
    });
    const line =
      `dynamic-field-limit kind=${kind} ${parent ? `parent=${parent} ` : ''}— ${detail}`;
    this.logJournal('dynamic-field-limit', line);
    process.stderr.write(`WARNING: STATE_COMPLETENESS ${line}\n`);
  }

  /**
   * Enumerate seeded addresses against actual fork state. Empty =
   * no owned objects and no balance entries. Warns prominently
   * (stderr + journal) for every empty/unverifiable seed; with
   * strict, throws SeedIntegrityError listing them. Pure read apart
   * from the journal disclosure.
   */
  async checkSeededAddresses(
    seedAddresses: readonly string[],
    opts?: { strict?: boolean },
  ): Promise<SeedAddressCheck[]> {
    const core = coreOf(this.#client);
    const checks: SeedAddressCheck[] = [];
    for (const raw of seedAddresses) {
      const address = normalizeAddress(raw);
      let objects: number | null = null;
      let balances: number | null = null;
      let error: string | undefined;
      try {
        const ownedRes: any = await ownedObjectsPage(core, address, {
          limit: 1,
          cursor: null,
        });
        if (ownedRes !== null) {
          objects = Array.isArray(ownedRes?.objects)
            ? ownedRes.objects.length
            : null;
          if (ownedRes?.hasNextPage) objects = Math.max(objects ?? 0, 1);
        }
        const getAll =
          core?.listBalances ??
          this.#client?.listBalances ??
          core?.getAllBalances ??
          this.#client?.getAllBalances;
        if (typeof getAll === 'function') {
          const res: any = await getAll.call(core ?? this.#client, { address, owner: address, limit: 50, cursor: null });
          balances = Array.isArray(res?.balances)
            ? res.balances.filter((b: any) => { try { return BigInt(b?.balance ?? 0) > 0n; } catch { return true; } }).length
            : null;
        }
      } catch (err) {
        error = err instanceof Error ? err.message : String(err);
      }
      const empty = error === undefined && (objects ?? 0) === 0 && (balances ?? 0) === 0 &&
        (objects !== null || balances !== null);
      const unverifiable = error !== undefined || (objects === null && balances === null);
      checks.push({ address, empty, unverifiable, objects, balances, ...(error ? { error } : {}) });
    }
    this.#seedVerification = checks;
    for (const c of checks) this.#knownSeededAddresses.add(c.address);
    const bad = checks.filter((c) => c.empty || c.unverifiable);
    for (const c of bad) {
      const detail =
        `seed-check: seeded address ${c.address} enumerates ` +
        (c.unverifiable ? `UNVERIFIABLE (${c.error ?? 'no enumeration API'})` : 'EMPTY (no owned objects, no balances)') +
        ' — the pin may have aged out of the archive consistent range, ' +
        'the address may be wrong/unseeded, or it may legitimately hold ' +
        'nothing; seed-bounded reads of it prove nothing';
      this.logJournal('seed-check', detail);
      process.stderr.write(`WARNING: ${detail}\n`);
    }
    if (bad.length === 0 && checks.length > 0) {
      this.logJournal('seed-check', `seed-check: ${checks.length} seeded address(es) enumerated non-empty`);
    }
    if (opts?.strict && bad.length > 0) {
      throw new SeedIntegrityError(
        bad.map((c) => ({
          objectId: c.address,
          problem: c.unverifiable ? 'seeded address unverifiable' : 'seeded address enumerates empty (strictSeeds)',
        })),
      );
    }
    return checks;
  }

  /** Balance helper (getAllBalances path; see fetchBalance). Pure
   *  instrumented read: no journal/taint, no stamp effect. */
  /** Balance helper (getAllBalances path; see fetchBalance).
   *  Unseeded reads are tracked in stateCompleteness and warned. */
  async balance(
    address: string,
    coinType: string = SUI_COIN_TYPE,
  ): Promise<bigint> {
    return fetchBalance(this, address, coinType);
  }

  /** Assert an exact balance; see standalone expectBalance for the
   *  unseeded warn-by-default / throw-in-strict semantics. */
  async expectBalance(
    address: string,
    coinType: string,
    expected: bigint,
    opts?: ExpectBalanceOptions,
  ): Promise<void> {
    return expectBalance(this, address, coinType, expected, opts);
  }

  /**
   * All balance entries for an address (instrumented replacement for
   * `fork.client.core.listBalances/getAllBalances`). Same strict
   * duplicate/pagination semantics as balance(); seed-bounded.
   */
  async balances(
    address: string,
  ): Promise<{ coinType: string; balance: bigint }[]> {
    return fetchAllBalances(this, address);
  }

  /**
   * Fetch objects by id (instrumented replacement for
   * `fork.client.core.getObjects`): validated identity/version/
   * digest, missing ids reported, never silently dropped.
   * See fetchObjects.
   */
  async getObjects(objectIds: string[]): Promise<FetchObjectsResult> {
    return fetchObjects(this, objectIds);
  }

  /**
   * Fetch one object by id; throws when it is missing/unusable on
   * the fork. Returns the FetchedObject ({objectId, version, digest,
   * type, owner, raw}); `raw` is the client-shaped object (content
   * bytes etc.) for BCS decoding.
   */
  async getObject(objectId: string): Promise<FetchedObject> {
    const id = normalizeObjectId(objectId);
    const { objects, missing } = await fetchObjects(this, [id]);
    const obj = objects.get(id);
    if (!obj) {
      throw new Error(
        `SuiForge: object ${id} not found on fork` +
          (missing[0]?.error ? `: ${missing[0].error}` : '') +
          ' (reads are seed-bounded: an unseeded object reads missing)',
      );
    }
    return obj;
  }

  /**
   * One page of owned objects (instrumented replacement for
   * `fork.client.core.getOwnedObjects`). Seed-bounded enumeration:
   * empty/short means "not seeded (or capped)", not "holds nothing".
   */
  async ownedObjects(
    address: string,
    opts?: { type?: string; limit?: number; cursor?: string | null },
  ): Promise<any> {
    const owner = normalizeAddress(address);
    if (
      opts?.limit !== undefined &&
      (!Number.isSafeInteger(opts.limit) || opts.limit <= 0)
    ) {
      throw new Error(
        `SuiForge: ownedObjects limit must be a positive integer, got ${JSON.stringify(opts.limit)}`,
      );
    }
    const core = coreOf(this.#client);
    const res: any = await ownedObjectsPage(core, owner, {
      ...(opts?.type !== undefined ? { type: opts.type } : {}),
      limit: opts?.limit ?? 50,
      cursor: opts?.cursor ?? null,
    });
    if (res === null) {
      throw new Error(
        'SuiForge: client.core.listOwnedObjects/getOwnedObjects is unavailable',
      );
    }
    if (!res || !Array.isArray(res.objects)) {
      throw new Error(
        'SuiForge: client.core.listOwnedObjects/getOwnedObjects returned no objects array; ' +
          'refusing to treat a malformed page as empty',
      );
    }
    return res;
  }

  /** Coin<T> objects for an address, largest-first (see
   *  selectCoinObjects; instrumented replacement for passing
   *  `fork.client` to it). */
  async coins(
    address: string,
    coinType: string,
    opts?: { limit?: number },
  ): Promise<GasCoin[]> {
    return selectCoinObjects(this, address, coinType, opts);
  }

  /** SUI coin objects for an address, largest-first (see
   *  selectGasCoins). */
  async gasCoins(
    address: string,
    opts?: { limit?: number },
  ): Promise<GasCoin[]> {
    return selectGasCoins(this, address, opts);
  }

  /**
   * Seed-guarded BalanceProxy over this fork's current client
   * (instrumented replacement for `new BalanceProxy(fork.client)`).
   * Captures the client installed at call time — create it after any
   * custom-client assignment. Pure reads; the proxy itself refuses
   * unseeded addresses.
   */
  balanceProxy(
    opts?: BalanceProxyOptions | Iterable<string>,
  ): BalanceProxy {
    return new BalanceProxy(this.#client, opts);
  }

  /**
   * List a parent's dynamic fields (Gap 2). Seed-bounded: empty means
   * not seeded/visible, not empty — see result warnings. Pure read:
   * no taint, no stamp effect.
   */
  async listDynamicFields(
    parentId: string,
    opts?: { limit?: number; cursor?: string | null },
): Promise<ListDynamicFieldsResult> {
    return listDynamicFieldsImpl(this, parentId, opts);
  }

  /** Read one dynamic field by name {type, bcs}. Pure read, no taint. */
  async getDynamicField(
    parentId: string,
    name: DynamicFieldNameInput,
  ): Promise<GetDynamicFieldResult> {
    return getDynamicFieldImpl(this, parentId, name);
  }

  /**
   * BFS dynamic-field closure from root ids; `seedObjects` in the
   * result feeds a re-boot's createFork({seedObjects}). Truncation is
   * explicit, enumeration is a lower bound (seed-bounded). Journalled,
   * never tainted.
   */
  async dynamicFieldClosure(
    rootIds: string[],
    opts?: { maxDepth?: number; maxObjects?: number },
  ): Promise<DynamicFieldClosureResult> {
    const phase = this.currentPhase; // bound at submission, pre-await
    const result = await dynamicFieldClosureImpl(this, rootIds, opts);
    // Truncation limit recorded by dynamicFieldClosureImpl hook.
    this.logJournal(
      'dynamic-field-closure',
      `roots=${rootIds.length} fields=${result.fields.length} ` +
        `seedObjects=${result.seedObjects.length} truncated=${result.truncated}`,
      undefined,
      undefined,
      { phase, _internal: INTERNAL },
    );
    return result;
  }

  /**
   * Snapshot the owned fork's dataDir: stop engine, copy dataDir to
   * `<dataDir>.snapshots/<id>`, restart. Owned engine only — in attach
   * mode SuiForge does not own the process or its data, so this throws.
   * Returns the snapshot id for revert().
   *
   * GAP 6: dataDir and snapRoot must be real directories (a planted
   * `<dataDir>.snapshots` link must not redirect the copy), and the
   * data tree must contain no symlinks (`cp` would copy them as links
   * for a later revert to re-plant). Validation runs before the engine
   * stops, so a refused snapshot leaves the fork running. The copy
   * lands in a staging sibling and is renamed into place, so a failed
   * copy never leaves a partial snapshot under a real id.
   */
  async snapshot(): Promise<string> {
    // Phase bound at submission, before enqueueing (see execute()):
    // a snapshot queued behind a pending execute waits for it to
    // finish before stopping the engine, in its submission phase.
    const phase = this.currentPhase;
    return runForkOperation(this, () => this.snapshotLocked(phase), false);
  }

  private async snapshotLocked(phase: Phase): Promise<string> {
    // Hold the cross-process lifecycle lock across stop -> copy ->
    // restart (Wave 10): previously the lock was released between
    // stop and the copy, so another process could start an engine
    // on this dataDir mid-snapshot and tear the copy (or be stopped
    // by our restart). Inner stop/start reenter the hold.
    const engine = this.engine as Engine | null;
    if (engine && typeof engine.runExclusive === 'function') {
      return engine.runExclusive(() => this.snapshotLockedInner(phase));
    }
    return this.snapshotLockedInner(phase);
  }

  private async snapshotLockedInner(phase: Phase): Promise<string> {
    if (this.closed) {
      // Snapshot restarts the engine: on a closed fork that would
      // resurrect a fork the caller already shut down (Wave 9 c14).
      throw new Error(
        'SuiForge: snapshot() on a closed fork; the engine was ' +
          'stopped by close() and snapshot would restart it',
      );
    }
    const { dataDir, snapRoot } = this.snapshotPaths();
    const id = `snap-${Date.now()}-${randomBytes(4).toString('hex')}`;
    const dest = join(snapRoot, id);
    const staging = join(
      snapRoot,
      `.staging-${id}-${randomBytes(4).toString('hex')}`,
    );
    assertSafeDir(dataDir);
    await assertSafeTree(dataDir);
    assertSafeDir(snapRoot, { allowMissing: true });
    const engine = this.engine as Engine;
    await engine.stop();
    try {
      // Re-validate quiescent: the tree could have changed under the
      // running engine between the pre-stop check and now.
      assertSafeDir(dataDir);
      await assertSafeTree(dataDir);
      ensureSafeDir(snapRoot);
      // Id reuse / planted dest: rename onto an existing empty dir
      // would silently replace it; a snapshot id must be fresh.
      const destExists = await lstat(dest).then(
        () => true,
        () => false,
      );
      if (destExists) {
        throw new Error(
          `snapshot destination ${dest} already exists; refusing to reuse snapshot id ${id}`,
        );
      }
      await cp(dataDir, staging, {
        recursive: true,
        dereference: false,
        errorOnExist: true,
        force: false,
      });
      await assertSafeTree(staging);
      await rename(staging, dest);
    } catch (err) {
      await rm(staging, { recursive: true, force: true }).catch(() => undefined);
      await this.restartEngine().catch(() => undefined);
      throw new Error(
        `SuiForge: snapshot copy ${dataDir} -> ${dest} failed: ` +
          `${err instanceof Error ? err.message : String(err)} ` +
          '(engine restart attempted)',
      );
    }
    // Taint before restart: the snapshot exists on disk even if the
    // engine fails to come back, and a catch must not launder it (L5).
    this.logTaint('snapshot', `snapshot ${id}`, { phase, _internal: INTERNAL });
    this.logJournal('snapshot', `snapshot ${id} dataDir=${dataDir}`, undefined, undefined, { phase, _internal: INTERNAL });
    try {
      await this.restartEngine();
    } catch (err) {
      // The snapshot landed but its id would otherwise be lost with
      // the throw: name it so the caller can revert after fixing
      // the engine.
      throw new Error(
        `SuiForge: snapshot ${id} was taken (${dest}) but the engine ` +
          `failed to restart: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
    return id;
  }

  /**
   * Revert the owned fork to a snapshot: stop engine, replace dataDir
   * with the snapshot copy, restart. The snapshot is kept, so reverting
   * again to the same id works. Owned engine only.
   *
   * GAP 6: the snapshot source is lstat-checked (a planted
   * `<snapRoot>/<id>` symlink to any directory is refused — the old
   * stat() check accepted it, rm'd the real dataDir, and installed
   * the link as the new dataDir for the engine to write through),
   * both trees must be symlink-free, and all validation runs before
   * the engine stops, so a refused revert leaves dataDir intact and
   * the fork running. Replacement is a staging-swap: copy to a staging
   * sibling, rename dataDir aside, rename staging in, delete the old
   * tree — a copy failure never destroys the current dataDir.
   */
  async revert(id: string): Promise<void> {
    // Phase bound at submission, before enqueueing (see execute()).
    const phase = this.currentPhase;
    return runForkOperation(this, () => this.revertLocked(id, phase), false);
  }

  private async revertLocked(id: string, phase: Phase): Promise<void> {
    // Same lifecycle-lock hold as snapshot: stop -> staging-swap ->
    // restart must be atomic against another process starting an
    // engine on this dataDir mid-swap.
    const engine = this.engine as Engine | null;
    if (engine && typeof engine.runExclusive === 'function') {
      return engine.runExclusive(() => this.revertLockedInner(id, phase));
    }
    return this.revertLockedInner(id, phase);
  }

  private async revertLockedInner(id: string, phase: Phase): Promise<void> {
    if (this.closed) {
      throw new Error(
        'SuiForge: revert() on a closed fork; the engine was ' +
          'stopped by close() and revert would restart it',
      );
    }
    const { dataDir, snapRoot } = this.snapshotPaths();
    if (!/^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(id) || id.includes('..')) {
      throw new Error(`SuiForge: invalid snapshot id ${JSON.stringify(id)}`);
    }
    const src = join(snapRoot, id);
    if (dirname(src) !== snapRoot) {
      throw new Error(`SuiForge: invalid snapshot id ${JSON.stringify(id)}`);
    }
    let srcStat;
    try {
      srcStat = await lstat(src);
    } catch {
      throw new Error(
        `SuiForge: snapshot ${JSON.stringify(id)} not found under ${snapRoot}`,
      );
    }
    if (srcStat.isSymbolicLink() || !srcStat.isDirectory()) {
      throw new Error(
        `SuiForge: refusing revert to snapshot ${JSON.stringify(id)}: ` +
          `${src} is ${srcStat.isSymbolicLink() ? 'a symlink' : 'not a directory'}, ` +
          'not a real snapshot directory. Remove the planted entry and retry; ' +
          'dataDir and the running fork are untouched.',
      );
    }
    assertSafeDir(snapRoot);
    await assertSafeTree(src);
    assertSafeDir(dataDir, { allowMissing: true });
    // A missing dataDir is fine (staging-swap recreates it); a
    // symlink-bearing one refuses before the engine stops.
    const dataDirExists = await lstat(dataDir).then(
      () => true,
      () => false,
    );
    if (dataDirExists) await assertSafeTree(dataDir);
    const engine = this.engine as Engine;
    await engine.stop();
    const staging = `${dataDir}.revert-staging-${randomBytes(6).toString('hex')}`;
    const oldDir = `${dataDir}.old-${randomBytes(6).toString('hex')}`;
    try {
      // Re-validate quiescent before copying anything.
      assertSafeDir(snapRoot);
      await assertSafeTree(src);
      assertSafeDir(dataDir, { allowMissing: true });
      await cp(src, staging, {
        recursive: true,
        dereference: false,
        errorOnExist: true,
        force: false,
      });
      await assertSafeTree(staging);
      let movedAside = false;
      try {
        await rename(dataDir, oldDir);
        movedAside = true;
      } catch (err) {
        if ((err as { code?: string })?.code !== 'ENOENT') throw err;
      }
      try {
        await rename(staging, dataDir);
      } catch (err) {
        // Put the original dataDir back before reporting failure.
        if (movedAside) await rename(oldDir, dataDir).catch(() => undefined);
        throw err;
      }
      if (movedAside) {
        // The swap already landed; a leftover old tree is clutter,
        // not a failed revert. Best-effort delete.
        await rm(oldDir, { recursive: true, force: true }).catch(() => undefined);
      }
    } catch (err) {
      await rm(staging, { recursive: true, force: true }).catch(() => undefined);
      // dataDir is intact (staging-swap), so bring the fork back up
      // rather than leaving it stopped on a failed revert.
      const restarted = await this.restartEngine()
        .then(() => true)
        .catch(() => false);
      throw new Error(
        `SuiForge: revert to snapshot ${id} failed while replacing ` +
          `${dataDir}: ${err instanceof Error ? err.message : String(err)}. ` +
          `Snapshot preserved at ${src}; original dataDir preserved; ` +
          (restarted ? 'engine restarted.' : 'engine restart also failed.'),
      );
    }
    // Taint before restart: state already reverted even if the engine
    // fails to come back (L5). Taint/journal themselves are in-memory
    // and are never reverted — history survives across reverts.
    this.logTaint('revert', `revert ${id}`, { phase, _internal: INTERNAL });
    this.logJournal('revert', `revert ${id} dataDir=${dataDir}`, undefined, undefined, { phase, _internal: INTERNAL });
    await this.restartEngine();
  }

  /**
   * Close the fork. Owned mode stops the engine; attach mode is a no-op
   * (SuiForge never kills a fork it did not start). Idempotent.
   */
  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    this.logJournal(
      'close',
      this.engine ? 'close (stopping owned engine)' : 'close (attach mode, fork left running)',
    );
    if (this.engine) await this.engine.stop();
  }

  // -- internals ------------------------------------------------------------

  /**
   * Restart the owned engine on its existing dataDir (snapshot/revert).
   * sui-fork refuses `start` with --address/--object seed args when a
   * seed_manifest.json already exists in the dataDir ("To fork the same
   * checkpoint with different seeds, use a different --data-dir") — even
   * for identical seeds. Resuming without seed args works and the
   * manifest in the dataDir carries the seed scope (verified e2e:
   * checkpoint/state preserved across stop -> copy -> resume). So when
   * the engine was configured with seeds, swap in a seedless Engine on
   * the same dataDir/port for the restart. Side effect: state.json's
   * seed lists are rewritten empty by the resumed engine.
   */
  private async restartEngine(): Promise<void> {
    const engine = this.engine as Engine;
    const cfg = engine.config;
    if (cfg.seedAddresses?.length || cfg.seedObjects?.length) {
      this.engine = new Engine({
        ...cfg,
        seedAddresses: undefined,
        seedObjects: undefined,
      });
      // Snapshot/revert may hold the lifecycle lock across this
      // restart; the replacement engine reenters that hold.
      this.engine.inheritLifecycleHoldFrom(engine);
    }
    await (this.engine as Engine).start();
    this.recreateClient();
  }

  private recreateClient(): void {
    // Fresh transport after an engine restart on the same rpcUrl. Only
    // when the client is ours (stock, never custom — a user-assigned
    // SuiGrpcClient is custom and left alone); writes the backing
    // field directly so the stock replacement is not itself logged
    // as a custom-client assignment.
    if (!this.#customClientActive && this.#client instanceof SuiGrpcClient) {
      this.#client = new SuiGrpcClient({
        baseUrl: this.rpcUrl,
        network: this.network,
        // See constructor: never follow redirects off loopback.
        fetchInit: { redirect: 'error' },
      });
    }
  }

  private snapshotPaths(): { dataDir: string; snapRoot: string } {
    if (!this.engine) {
      throw new Error(
        'SuiForge: snapshot()/revert() require an owned engine ' +
          '(createFork without rpcUrl). In attach mode SuiForge does not ' +
          'own the fork process or its dataDir.',
      );
    }
    const dataDir = resolve(this.engine.config.dataDir);
    // Refuse to rm/cp anything that looks like a root/home directory.
    // Segment count via path.parse/sep (the old split('/') always
    // refused on Windows backslash paths, and passed /home/<user>).
    const { root } = parse(dataDir);
    const segments = dataDir
      .slice(root.length)
      .split(sep)
      .filter((part) => part.length > 0);
    const home = resolve(homedir());
    const samePath = (a: string, b: string) =>
      process.platform === 'win32'
        ? a.toLowerCase() === b.toLowerCase()
        : a === b;
    if (
      dataDir === root ||
      basename(dataDir) === '' ||
      segments.length < 2 ||
      samePath(dataDir, home)
    ) {
      throw new Error(
        `SuiForge: refusing snapshot/revert on suspicious dataDir ${dataDir}`,
      );
    }
    return { dataDir, snapRoot: `${dataDir}.snapshots` };
  }

  private rpcAddr(): string {
    const url = new URL(this.rpcUrl);
    const host = url.hostname.replace(/^\[(.*)\]$/, '$1');
    const port = url.port || (url.protocol === 'https:' ? '443' : '80');
    return host === '::1' ? `[::1]:${port}` : `${host}:${port}`;
  }

  /** Attach-mode warp/advance/status go through the sui-fork CLI. */
  private async runBinaryCli(args: string[]): Promise<string> {
    // Trust gate (GAP 5): ambient binaries are digest-checked before
    // this probe executes them; a refusal rejects, never executes.
    const binary = resolveBinary(this.binaryPath, {
      source: this.binarySource,
      expectedSha256: this.binarySha256,
    });
    if (!binary) {
      throw new Error(
        'SuiForge: attach-mode warp/advanceCheckpoint/status need the ' +
          'sui-fork binary. Run `suiforge engine pull`, set SUIFORGE_ENGINE, ' +
          'pass { binaryPath } to createFork, or use owned mode ' +
          '(createFork without rpcUrl).',
      );
    }
    this.lastResolved = binary;
    try {
      // Re-verified from the executed fd immediately pre-exec (Wave 9
      // TOCTOU): a swap after resolveBinary is refused, never run.
      const { stdout } = await execVerifiedBinary(binary, args, {
        timeoutMs: 60_000,
      });
      return stdout;
    } catch (err) {
      if (err instanceof EngineTrustError) throw err;
      const e = err as Error & { stdout?: string; stderr?: string };
      throw new Error(
        `SuiForge: \`sui-fork ${args.join(' ')}\` failed: ` +
          `${(e.stderr || e.stdout || e.message).trim()}`,
      );
    }
  }
}

function parseJsonObject(text: string): Record<string, unknown> | null {
  const trimmed = text.trim();
  try {
    const parsed: unknown = JSON.parse(trimmed);
    return parsed !== null && typeof parsed === 'object'
      ? (parsed as Record<string, unknown>)
      : null;
  } catch {
    const start = trimmed.indexOf('{');
    const end = trimmed.lastIndexOf('}');
    if (start >= 0 && end > start) {
      try {
        const parsed: unknown = JSON.parse(trimmed.slice(start, end + 1));
        return parsed !== null && typeof parsed === 'object'
          ? (parsed as Record<string, unknown>)
          : null;
      } catch {
        return null;
      }
    }
    return null;
  }
}

function parseDigest(stdout: string): string | undefined {
  const raw = parseJsonObject(stdout);
  if (raw) {
    for (const key of ['tx_digest', 'digest', 'transaction_digest', 'txDigest']) {
      const v = raw[key];
      if (typeof v === 'string' && v !== '') return v;
    }
  }
  const match =
    /(?:tx_digest|digest)["']?\s*[:=]\s*["']?([A-Za-z0-9+/=_-]{20,})/.exec(stdout);
  return match?.[1];
}

function parseStatus(stdout: string, rpcUrl: string): ForkStatus {
  const raw = parseJsonObject(stdout);
  if (!raw) {
    throw new Error(
      `SuiForge: could not parse sui-fork status output: ${stdout.trim().slice(0, 500)}`,
    );
  }
  const num = (...keys: string[]): number => {
    for (const key of keys) {
      const v = raw[key];
      if (typeof v === 'number' && Number.isFinite(v)) return v;
      if (typeof v === 'string' && /^\d+$/.test(v.trim())) {
        return Number(v.trim());
      }
    }
    return NaN;
  };
  const status: ForkStatus = {
    epoch: num('epoch'),
    checkpoint: num('checkpoint_sequence_number', 'checkpoint', 'checkpointSequenceNumber'),
    timestampMs: num('timestamp_ms', 'timestampMs'),
    forkedAtCheckpoint: num('forked_at_checkpoint', 'forkedAtCheckpoint'),
    rpcUrl,
  };
  if (
    !Number.isSafeInteger(status.epoch) ||
    status.epoch < 0 ||
    !Number.isSafeInteger(status.checkpoint) ||
    !Number.isSafeInteger(status.forkedAtCheckpoint) ||
    status.forkedAtCheckpoint <= 0 ||
    status.checkpoint < status.forkedAtCheckpoint
  ) {
    throw new Error(
      `SuiForge: unexpected sui-fork status shape: ${stdout.trim().slice(0, 500)}`,
    );
  }
  if (!Number.isFinite(status.timestampMs)) {
    const ts = typeof raw.timestamp === 'string' ? Date.parse(raw.timestamp) : NaN;
    status.timestampMs = Number.isFinite(ts) ? ts : 0;
  }
  return status;
}

// ---------------------------------------------------------------------------
// createFork
// ---------------------------------------------------------------------------

/**
 * Create a Fork.
 *
 * Attach mode (`rpcUrl` given): assertLoopbackRpc runs FIRST — a mainnet
 * (or any non-loopback) endpoint is refused with MainnetRefusalError
 * before a client exists and before any transaction could be sent.
 *
 * Owned mode (no rpcUrl): constructs an Engine (dataDir default
 * '.suiforge/data') and starts it unless `start: false`.
 */
export async function createFork(opts: CreateForkOptions = {}): Promise<Fork> {
  // Network enum first: a typo'd network must fail before a client or
  // engine exists, never boot/report as some other chain.
  const network = assertNetwork(opts.network, 'createFork network');
  // Checkpoint 0 is not a pin (GAP 8) — reject in attach mode too, where
  // the option would otherwise be silently ignored.
  if (
    opts.checkpoint !== undefined &&
    (!Number.isInteger(opts.checkpoint) || opts.checkpoint <= 0)
  ) {
    throw new Error(
      `SuiForge: invalid checkpoint ${JSON.stringify(opts.checkpoint)} ` +
        '(checkpoint must be positive (> 0); omit it to fork the latest checkpoint)',
    );
  }
  if (opts.rpcUrl !== undefined) {
    assertLoopbackRpc(opts.rpcUrl);
    // Attach cannot change a running fork's seed manifest (seeds are a
    // boot-time property). Silently ignoring requested seeds made
    // reports claim a manifest the fork never had — refuse loudly.
    const requestedSeeds =
      (opts.seedAddresses?.length ?? 0) +
      (opts.seedObjects?.length ?? 0) +
      Object.keys(opts.expectedSeedObjects ?? {}).length;
    if (requestedSeeds > 0) {
      throw new Error(
        'SuiForge: seedAddresses/seedObjects cannot be applied when ' +
          'attaching to a running fork (rpcUrl set) — seeds are fixed at ' +
          'fork start. Restart the fork with those seeds, or omit them ' +
          'to attach with the running fork\'s actual manifest.',
      );
    }
    const fork = new Fork({
      rpcUrl: opts.rpcUrl,
      client: opts.client,
      whale: opts.whale,
      treasuryCapId: opts.treasuryCapId,
      strictSeeds: opts.strictSeeds,
      network,
      binaryPath: opts.binaryPath,
      binarySource: opts.binarySource,
      binarySha256: opts.binarySha256,
    });
    fork.logJournal('attach', `attach rpcUrl=${opts.rpcUrl} network=${network}`);
    fork.logJournal('attach', `attach rpcUrl=${fork.rpcUrl}`);
    return fork;
  }

  const engine = new Engine({
    network,
    checkpoint: opts.checkpoint,
    port: opts.port,
    dataDir: opts.dataDir ?? '.suiforge/data',
    seedAddresses: opts.seedAddresses,
    seedObjects: opts.seedObjects,
    binaryPath: opts.binaryPath,
    binarySource: opts.binarySource,
    binarySha256: opts.binarySha256,
  });
  assertLoopbackRpc(engine.rpcUrl);
  const fork = new Fork({
    rpcUrl: engine.rpcUrl,
    client: opts.client,
    engine,
    whale: opts.whale,
    treasuryCapId: opts.treasuryCapId,
    // Owned boot: the requested manifest IS the boot manifest (engine
    // seeds exactly these), so unseeded-read tracking is exact.
    seedAddresses: opts.seedAddresses ?? [],
    seedObjects: opts.seedObjects ?? [],
    strictSeeds: opts.strictSeeds,
    network,
    binaryPath: opts.binaryPath,
    binarySource: opts.binarySource,
    binarySha256: opts.binarySha256,
  });
  if (opts.start !== false) {
    const status = await engine.start();
    if (status.resumed === true) fork.markSeedManifestUnknown();
    // Seed integrity (Wave 9): the manifest is a claim, not proof.
    // Every seeded object must actually be present in fork state with
    // a well-formed ref (and the expected pin ref when supplied)
    // before this fork is handed out; partial protocol state must
    // fail the boot loudly, not surface as a silent empty read later.
    // Seeded addresses are enumeration-checked below (warn/strict).
    if (
      status.resumed !== true &&
      ((opts.seedObjects?.length ?? 0) > 0 || opts.expectedSeedObjects)
    ) {
      try {
        await fork.verifySeedObjects(
          opts.seedObjects ?? [],
          opts.expectedSeedObjects,
        );
      } catch (err) {
        await engine.stop().catch(() => undefined);
        throw err;
      }
    }
    if (status.resumed !== true && (opts.seedAddresses?.length ?? 0) > 0) {
      try {
        await fork.checkSeededAddresses(opts.seedAddresses ?? [], {
          strict: opts.strictSeeds === true || process.env.SUIFORGE_STRICT_SEEDS === '1',
        });
      } catch (err) {
        await engine.stop().catch(() => undefined);
        throw err;
      }
    }
    fork.logJournal(
      'create',
      `create rpcUrl=${engine.rpcUrl} network=${network} checkpoint=${status.checkpoint} ` +
        `forkedAtCheckpoint=${status.forkedAtCheckpoint} epoch=${status.epoch}`,
    );
  } else {
    fork.logJournal('create', `create rpcUrl=${engine.rpcUrl} network=${network} (engine not started)`);
  }
  return fork;
}

export { balanceDelta, expectDrain, expectBricked, expectFrozen, expectWorks, measureDelta, expectDrainBy, toBalance, toSignedDelta, drainedPct, expectBalanceDelta, expectBalanceGain, expectBalanceLoss, expectBalanceDeltaBy, expectBalanceGainBy, expectBalanceLossBy, ImpactAssertionError } from './impact.js';
export type { BalanceLike, SignedDeltaLike, DrainOptions, DrainResult, FrozenResult, FrozenOptions, BrickedOptions, ImpactOptions, MeasureDeltaResult, ImpactKind } from './impact.js';
export { planDeal, firstViableStrategy, noViableStrategyError, isSuiDealCoinType, recordStrategy, DealError, DEAL_STRATEGY_ORDER } from './deal-strategies.js';
export type { DealPlanInput, DealStrategy, DealStrategyKind, DealErrorCode, RecordStrategyOptions, DealPhase, DealTaintEntry, DealTaintLog } from './deal-strategies.js';
export { fetchObjects, parseObjectOwner, normalizeObjectId, objectContentBytes, contentUidOffset, verifySeededObjects, SeedIntegrityError } from './objects.js';
export type { FetchedObject, FetchObjectsResult, ObjectOwnerInfo, ExpectedSeedObjectRef, VerifiedSeedObject, SeedIntegrityProblem } from './objects.js';
export { listDynamicFields, getDynamicField, dynamicFieldClosure, DYNAMIC_FIELD_SEED_WARNING } from './dynamic-fields.js';
export type { DynamicFieldEntry, DynamicFieldNameInput, ListDynamicFieldsResult, GetDynamicFieldResult, DynamicFieldClosureResult } from './dynamic-fields.js';
export { TaintJournal } from './taint.js';
