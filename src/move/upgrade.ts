/**
 * SuiForge package upgrade-on-fork .
 *
 * Upgrades a package previously published on the fork (see publishPackage
 * in ./index.ts) to a new version built from a local Move directory, in
 * ONE PTB with the canonical 3 commands (Sui docs, custom-policies):
 *
 *   1. 0x2::package::authorize_upgrade(cap, policy, digest) -> ticket
 *   2. tx.upgrade({ modules, dependencies, package: latestId, ticket })
 *      -> receipt        (built-in Upgrade command)
 *   3. 0x2::package::commit_upgrade(cap, receipt)
 *
 * The Upgrade command's `package` is the CURRENT latest package ID:
 * authorize_upgrade takes it from cap.package, and commit_upgrade
 * rewrites cap.package to the new package and bumps cap.version. Only
 * the latest version can be upgraded (linear history).
 *
 * ID discipline — the bug this module exists to prevent:
 *   - Move CALLS must target latestId (calling a superseded ID runs the
 *     OLD code, silently — old package objects stay callable on Sui).
 *   - TYPE identity stays at originalId forever: an object created by v1
 *     has type `0xORIGINAL::counter::Counter` even after v5. Building a
 *     type string from latestId matches nothing.
 * PackageHandle tracks both; assertLatest() guards call targets,
 * typeId() builds type strings from originalId.
 *
 * Safety: compilation goes through buildPackage() from ./index.ts
 * (compiler-only `sui move build`, Published.toml hash-guarded; NEVER
 * `sui client upgrade`). Builds are not network-free when Move.toml
 * declares git dependencies: upgradePackage scans pre-build (also
 * before an injected builder), warns + journals, and refuses under
 * SUIFORGE_OFFLINE=1 (see ./git-deps.ts). Execution is actor.execute() on the fork
 * (empty signatures). The upgraded package exists only on the fork.
 * Hardening (engineer 25/30): UpgradeCap preflight (owner / cap.package
 * vs handle.latestId / locked policy vs requested policy / version),
 * classified compatibility + cap errors (UpgradeError, original message
 * preserved), strict built-package validation (32-byte digest, base64
 * modules, dependency IDs), failed-effects detection, and record-write
 * failures demoted to warnings (the upgrade already executed by then —
 * throwing would invite a blind double-upgrade retry).
 *
 * buildPackage is loaded by dynamic import so this module has no
 * static cycle if ./index.ts later re-exports it, and so a missing /
 * renamed builder-F export fails with a clear, actionable error.
 */
import { basename, join, resolve } from 'node:path';
import { Transaction } from '@mysten/sui/transactions';
import type {
  BuildPackageOptions,
  BuiltPackage,
  MoveActor,
  MoveFork,
} from './index.js';
import {
  SUI_COIN_TYPE,
  fetchBalance,
  parseObjectOwner,
  selectGasCoins,
} from '../sdk/index.js';
import {
  boundPhaseOf,
  clientOfFork,
  executeAtBoundPhase,
  runForkOperation,
} from '../sdk/internal.js';
import { INTERNAL } from '../sdk/internal.js';
import {
  guardGitDependencies,
  hasMoveToml,
  type GitDependency,
} from './git-deps.js';
import {
  assertNotPublishedToml,
  assertSafeLeaf,
  assertSafeManagedPath,
  safeAppendFile,
} from '../fs/safe-write.js';

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

/**
 * Tracks one package family on the fork across upgrades.
 * `originalId` never changes (type identity); `latestId` moves on every
 * upgrade (call target); `upgradeCapId` is the 0x2::package::UpgradeCap
 * object the actor must own. `history` holds superseded IDs, oldest
 * first (excluding originalId/latestId duplicates is not guaranteed —
 * check membership, not position, beyond ordering).
 */
export interface PackageHandle {
  originalId: string;
  latestId: string;
  upgradeCapId: string;
  /** UpgradeCap version if known (1 at publish, +1 per upgrade). */
  version?: number;
  /** Superseded package IDs in the order they were replaced. */
  history?: string[];
}

/** Structural subset of BuiltPackage this module needs (fakes welcome). */
export interface BuiltLike {
  modules: string[];
  dependencies: string[];
  /** Package digest: byte array (compiler output), Uint8Array, or hex. */
  digest: number[] | Uint8Array | string;
  digestHex?: string;
  dir?: string;
  /** Probed compiler version from buildPackage (GAP 10); absent/null
   *  for injected fakes — recorded as `unknown`. */
  suiVersion?: string | null;
  usedBuildEnv?: boolean;
  /** Git dependencies found by the pre-build Move.toml scan
   *  (buildPackage always sets it; absent for injected fakes). */
  gitDependencies?: GitDependency[];
}

export type UpgradePolicyName = 'compatible' | 'additive' | 'dep-only';

/**
 * sui::package policy bytes. Higher = more restrictive; authorize_upgrade
 * asserts policy >= cap.policy, so requesting a policy looser than the
 * cap's locked policy aborts on-chain (ETooPermissive).
 */
export const UPGRADE_POLICY = {
  COMPATIBLE: 0,
  ADDITIVE: 128,
  DEP_ONLY: 192,
} as const;

export interface UpgradeOptions extends BuildPackageOptions {
  /** Pre-built package (skip compilation). */
  built?: BuiltLike;
  /**
   * Build function override (tests / alternative compilers). Default:
   * buildPackage dynamically imported from ./index.js.
   */
  buildPackage?: (dir: string, opts?: BuildPackageOptions) => Promise<BuiltLike>;
  /** Default 'compatible' (0), matching a freshly published cap. */
  policy?: UpgradePolicyName | number;
  /** Where to append the [[upgrade]] record. Default
   *  <cwd>/.suiforge/Pub.fork.toml; null skips recording. */
  recordPath?: string | null;
  /** Gas budget forwarded to actor.execute. Default 2 SUI request. */
  gasBudget?: bigint | number;
  /**
   * UpgradeCap preflight against the fork's client when one is present.
   * Default true: a positively-read mismatch (wrong owner, cap.package
   * != handle.latestId i.e. stale/superseded handle, requested policy
   * looser than the cap's locked policy, cap is not an UpgradeCap)
   * throws BEFORE gas is spent; an unreadable cap (seed-bounded fork
   * reads can miss objects) only warns and execution proceeds.
   * 'strict' also throws when the cap cannot be read. false skips.
   */
  preflight?: boolean | 'strict';
  /** Receives non-fatal warnings (preflight unreadable, record write). */
  onWarn?: (message: string) => void;
}

export interface UpgradeResult {
  /** The SAME handle object passed in, updated in place (see below). */
  handle: PackageHandle;
  originalId: string;
  previousLatestId: string;
  /** New package ID; also handle.latestId after the call. */
  packageId: string;
  upgradeCapId: string;
  digest?: string;
  effects: any;
  result: any;
  built: BuiltLike;
  recordPath?: string;
  /** UpgradeCap state read by preflight, when it could be read. */
  cap?: UpgradeCapInfo;
  /** Non-fatal warnings (unreadable cap, record-write failure, ...). */
  warnings: string[];
}

/**
 * Upgrade budget request: 2 SUI, mirroring publish. Wave 7 live e2e:
 * the previous 500M default aborted InsufficientGas upgrading the
 * 1-module move-counter on the fork @354795672 (publish computation
 * alone measured 1,030,100,000 MIST at gas price 100). Unused budget
 * is not spent; capped at actor total balance when readable.
 */
export const DEFAULT_UPGRADE_GAS_BUDGET = 2_000_000_000n;

// ---------------------------------------------------------------------------
// ID helpers
// ---------------------------------------------------------------------------

/** Lowercase, 0x-prefixed, zero-padded to 32 bytes. Throws on non-hex. */
export function normalizePackageId(id: string): string {
  if (typeof id !== 'string') {
    throw new Error(`SuiForge upgrade: package id must be a string, got ${typeof id}`);
  }
  const hex = id.trim().replace(/^0x/i, '').toLowerCase();
  if (!/^[0-9a-f]{1,64}$/.test(hex)) {
    throw new Error(`SuiForge upgrade: invalid package/object id ${JSON.stringify(id)}`);
  }
  return `0x${hex.padStart(64, '0')}`;
}

const ZERO_ID = `0x${'0'.repeat(64)}`;
const MOVE_IDENT = /^[A-Za-z_][A-Za-z0-9_]*$/;

function validateIdent(kind: string, value: string): string {
  if (typeof value !== 'string' || !MOVE_IDENT.test(value)) {
    throw new Error(
      `SuiForge upgrade: invalid Move ${kind} ${JSON.stringify(value)} ` +
        `(expected a plain identifier, no '::', spaces or generics).`,
    );
  }
  return value;
}

function validateHandle(handle: PackageHandle): PackageHandle {
  if (!handle || typeof handle !== 'object') {
    throw new Error(
      'SuiForge upgrade: handle must be a PackageHandle ' +
        '{ originalId, latestId, upgradeCapId } (see handleFromPublish).',
    );
  }
  for (const field of ['originalId', 'latestId', 'upgradeCapId'] as const) {
    if (!handle[field]) {
      throw new Error(
        `SuiForge upgrade: handle.${field} is required` +
          (field === 'upgradeCapId'
            ? ' — without the UpgradeCap the package cannot be upgraded ' +
              '(publishPackage returns it; an immutable package has none).'
            : '.'),
      );
    }
    if (normalizePackageId(handle[field]) === ZERO_ID) {
      throw new Error(`SuiForge upgrade: handle.${field} must not be the zero id.`);
    }
  }
  if (
    normalizePackageId(handle.upgradeCapId) ===
      normalizePackageId(handle.originalId) ||
    normalizePackageId(handle.upgradeCapId) ===
      normalizePackageId(handle.latestId)
  ) {
    throw new Error(
      'SuiForge upgrade: handle.upgradeCapId equals a package id — the cap ' +
        'is a separate 0x2::package::UpgradeCap object, not the package.',
    );
  }
  if (
    handle.version !== undefined &&
    (!Number.isInteger(handle.version) || handle.version < 1)
  ) {
    throw new Error(
      `SuiForge upgrade: handle.version must be a positive integer, got ${handle.version}.`,
    );
  }
  if (handle.history !== undefined) {
    if (!Array.isArray(handle.history)) {
      throw new Error('SuiForge upgrade: handle.history must be an array of package ids.');
    }
    for (const h of handle.history) normalizePackageId(h);
  }
  return handle;
}

/** Build a handle from explicit IDs (latest defaults to original). */
export function createPackageHandle(
  originalId: string,
  upgradeCapId: string,
  latestId: string = originalId,
  version?: number,
): PackageHandle {
  const handle = validateHandle({
    originalId,
    latestId,
    upgradeCapId,
    version,
    history: [],
  });
  handle.originalId = normalizePackageId(originalId);
  handle.latestId = normalizePackageId(latestId);
  handle.upgradeCapId = normalizePackageId(upgradeCapId);
  return handle;
}

/**
 * Handle from a publishPackage() result ({ packageId, upgradeCapId }).
 * At publish, original == latest and cap version is 1.
 */
export function handleFromPublish(publishResult: {
  packageId: string;
  upgradeCapId?: string;
}): PackageHandle {
  if (!publishResult?.packageId) {
    throw new Error('SuiForge upgrade: handleFromPublish needs publishResult.packageId.');
  }
  if (!publishResult.upgradeCapId) {
    throw new Error(
      'SuiForge upgrade: publish result has no upgradeCapId — the package ' +
        'cannot be upgraded (cap not found in effects, or already immutable).',
    );
  }
  return createPackageHandle(
    publishResult.packageId,
    publishResult.upgradeCapId,
    publishResult.packageId,
    1,
  );
}

/**
 * Canonical type string for a struct in this package family. Uses
 * originalId ALWAYS — type identity does not move on upgrade.
 *   typeId(handle, 'counter', 'Counter') -> '0xORIGINAL::counter::Counter'
 */
export function typeId(handle: PackageHandle, module: string, name: string): string {
  validateHandle(handle);
  return `${normalizePackageId(handle.originalId)}::${validateIdent('module', module)}::${validateIdent('struct name', name)}`;
}

/**
 * Canonical Move-call target for the CURRENT code. Uses latestId ALWAYS
 * (the mirror image of typeId): calling originalId/a history id after an
 * upgrade silently runs superseded code.
 *   callTarget(handle, 'counter', 'increment') -> '0xLATEST::counter::increment'
 */
export function callTarget(handle: PackageHandle, module: string, fn: string): string {
  validateHandle(handle);
  return `${normalizePackageId(handle.latestId)}::${validateIdent('module', module)}::${validateIdent('function name', fn)}`;
}

// ---------------------------------------------------------------------------
// Superseded-ID guard
// ---------------------------------------------------------------------------

export class SupersededPackageError extends Error {
  readonly id: string;
  readonly latestId: string;
  readonly originalId: string;
  /** True when id is a known older version; false when it is unknown. */
  readonly superseded: boolean;
  constructor(message: string, handle: PackageHandle, id: string, superseded: boolean) {
    super(message);
    this.name = 'SupersededPackageError';
    this.id = id;
    this.latestId = normalizePackageId(handle.latestId);
    this.originalId = normalizePackageId(handle.originalId);
    this.superseded = superseded;
  }
}

export interface AssertLatestOptions {
  /**
   * 'call' (default): id is a Move-call package target — must be latest.
   * 'type': id (or its package part, for '0x..::m::T') is a type's
   * package — must be original, which is correct forever.
   */
  context?: 'call' | 'type';
  /** Warn (onWarn / console.warn) and return false instead of throwing. */
  warnOnly?: boolean;
  onWarn?: (message: string) => void;
}

/**
 * Guard against silently calling superseded package code.
 *
 *   assertLatest(handle, pkgIdUsedInMoveCall);            // throws if stale
 *   assertLatest(handle, oldId, { warnOnly: true });      // warns, -> false
 *   assertLatest(handle, '0xORIG::counter::Counter', { context: 'type' });
 *
 * Returns true when the ID is correct for the context. Note the
 * asymmetry: for calls, originalId is WRONG once upgraded; for types,
 * latestId is wrong once upgraded. Both mistakes are silent on Sui.
 */
export function assertLatest(
  handle: PackageHandle,
  id: string,
  opts: AssertLatestOptions = {},
): boolean {
  validateHandle(handle);
  const context = opts.context ?? 'call';
  if (context !== 'call' && context !== 'type') {
    throw new Error(
      `SuiForge upgrade: assertLatest context must be 'call' or 'type', got ${JSON.stringify(opts.context)}.`,
    );
  }
  // Accept a full type string; judge its package part.
  const pkgPart = typeof id === 'string' && id.includes('::') ? id.split('::')[0] : id;
  const norm = normalizePackageId(pkgPart);
  const original = normalizePackageId(handle.originalId);
  const latest = normalizePackageId(handle.latestId);
  const history = (handle.history ?? []).map((h) => normalizePackageId(h));
  const knownOld = norm === original || history.includes(norm);

  const fail = (message: string, superseded: boolean): boolean => {
    if (opts.warnOnly) {
      (opts.onWarn ?? ((m: string) => console.warn(m)))(message);
      return false;
    }
    throw new SupersededPackageError(message, handle, norm, superseded);
  };

  if (context === 'type') {
    if (norm === original) return true;
    if (norm === latest || history.includes(norm)) {
      return fail(
        `SuiForge upgrade: type package ${norm} is a later version; type ` +
          `identity stays at originalId ${original} across upgrades — ` +
          `build type strings with typeId(handle, module, name).`,
        true,
      );
    }
    return fail(
      `SuiForge upgrade: type package ${norm} is not in this package family ` +
        `(originalId ${original}, latestId ${latest}).`,
      false,
    );
  }

  if (norm === latest) return true;
  // A history entry is superseded even if latest rolled back to original
  // in a hand-built handle; original itself is only superseded once
  // latest has moved away from it.
  if (history.includes(norm) || (knownOld && latest !== original)) {
    return fail(
      `SuiForge upgrade: ${norm} is SUPERSEDED — calling it runs old code. ` +
        `Use latestId ${latest} for Move calls (originalId ${original} ` +
        `remains correct only inside type strings).`,
      true,
    );
  }
  return fail(
    `SuiForge upgrade: ${norm} is not the latest package in this family ` +
      `(latestId ${latest}, originalId ${original}). Refusing to guess ` +
      `which package you meant.`,
    false,
  );
}

export type PackageIdStatus = 'latest' | 'original' | 'superseded' | 'unknown';

/**
 * Non-throwing classification of an id against a handle, for warning
 * surfaces (UIs, journals, report stamps) that must not throw:
 * 'latest' (safe call target), 'original' (safe only inside type
 * strings; superseded as a call target once latest moved),
 * 'superseded' (known older version), 'unknown' (not in this family).
 */
export function checkPackageId(
  handle: PackageHandle,
  id: string,
): { status: PackageIdStatus; id: string; latestId: string; originalId: string; message: string } {
  validateHandle(handle);
  const pkgPart = typeof id === 'string' && id.includes('::') ? id.split('::')[0] : id;
  const norm = normalizePackageId(pkgPart);
  const original = normalizePackageId(handle.originalId);
  const latest = normalizePackageId(handle.latestId);
  const history = (handle.history ?? []).map((h) => normalizePackageId(h));
  const base = { id: norm, latestId: latest, originalId: original };
  if (norm === latest) {
    return { ...base, status: 'latest', message: `${norm} is the latest package (safe Move-call target).` };
  }
  if (norm === original) {
    return {
      ...base,
      status: 'original',
      message:
        `${norm} is the original package: correct inside type strings forever, ` +
        `but SUPERSEDED as a Move-call target — use latestId ${latest} for calls.`,
    };
  }
  if (history.includes(norm)) {
    return {
      ...base,
      status: 'superseded',
      message: `${norm} is a SUPERSEDED package version — calling it runs old code. Use latestId ${latest}.`,
    };
  }
  return {
    ...base,
    status: 'unknown',
    message: `${norm} is not in this package family (originalId ${original}, latestId ${latest}).`,
  };
}

/** Warn (never throw) if `id` is not a safe call target. Returns ok?. */
export function warnIfSuperseded(
  handle: PackageHandle,
  id: string,
  onWarn: (message: string) => void = (m) => console.warn(m),
): boolean {
  return assertLatest(handle, id, { warnOnly: true, onWarn });
}

/** Non-throwing predicate form of assertLatest (call context). */
export function isLatest(handle: PackageHandle, id: string): boolean {
  try {
    return assertLatest(handle, id);
  } catch {
    return false;
  }
}


// ---------------------------------------------------------------------------
// Upgrade errors: compatibility / cap / linkage classification
// ---------------------------------------------------------------------------

export type UpgradeErrorCode =
  | 'too-permissive' // requested policy looser than cap's locked policy
  | 'incompatible' // new bytecode breaks the policy's compatibility rules
  | 'digest-mismatch' // authorize ticket digest != modules digest
  | 'cap-not-owned' // actor does not own the UpgradeCap
  | 'cap-not-found' // cap object missing (deleted / made immutable / unseeded)
  | 'cap-mismatch' // cap.package != handle.latestId (stale/superseded handle)
  | 'not-upgrade-cap' // object at upgradeCapId is some other type
  | 'linkage' // dependency package missing / wrong version on the fork
  | 'gas'
  | 'effects-unparseable' // executed, but new package id not in effects
  | 'execution'; // anything else; original message preserved verbatim

/**
 * An upgrade failure with a machine-readable `code` and a human `hint`
 * naming the fix. The original error is preserved as `cause` and its
 * message is included verbatim — classification never swallows detail.
 * When thrown by upgradePackage the handle is untouched, EXCEPT code
 * 'effects-unparseable', where execution already succeeded on the fork.
 */
export class UpgradeError extends Error {
  readonly code: UpgradeErrorCode;
  readonly hint: string;
  constructor(code: UpgradeErrorCode, message: string, hint: string, cause?: unknown) {
    super(message);
    this.name = 'UpgradeError';
    this.code = code;
    this.hint = hint;
    if (cause !== undefined) (this as any).cause = cause;
  }
}

export interface UpgradeErrorContext {
  handle?: PackageHandle;
  /** Requested policy byte, when known. */
  policy?: number;
  /** Cap policy byte read by preflight, when known. */
  capPolicy?: number;
  actorAddress?: string;
}

const COMPAT_HINT =
  'The new bytecode is not a legal upgrade under the requested policy. ' +
  'Under compatible (0): no struct/enum layout changes, no removed or ' +
  're-signatured public/entry functions, no ability changes; function ' +
  'bodies may change and new items may be added. Additive (128) is ' +
  'stricter: existing modules may not be modified at all, only new ' +
  'modules added. ' +
  'Dep-only (192) allows only dependency-address changes. Fix the ' +
  'source to satisfy the policy, or (fork-only) publish fresh instead ' +
  'of upgrading — a cap policy can be restricted, never loosened.';

/**
 * Classify a raw upgrade execution/preflight failure. Pattern-based on
 * the framework/VM messages (0x2::package aborts, Upgrade-command
 * compatibility errors, object-owner/not-found errors); unknown errors
 * pass through as code 'execution' with the message intact.
 */
export function classifyUpgradeError(
  err: unknown,
  ctx: UpgradeErrorContext = {},
): UpgradeError {
  if (err instanceof UpgradeError) return err;
  const raw = err instanceof Error ? err.message : String(err);
  const msg = `SuiForge upgrade failed: ${raw}`;
  const has = (re: RegExp) => re.test(raw);
  const capId = ctx.handle ? normalizePackageId(ctx.handle.upgradeCapId) : undefined;

  if (has(/ETooPermissive|too permissive|policy.*(looser|less restrictive|below)/i)) {
    const want =
      ctx.capPolicy !== undefined
        ? ` The cap's locked policy is ${ctx.capPolicy} (${policyName(ctx.capPolicy)}); ` +
          `retry with policy: '${policyName(ctx.capPolicy)}'.`
        : ` Retry with a more restrictive policy ('additive' or 'dep-only').`;
    return new UpgradeError(
      'too-permissive',
      msg,
      'authorize_upgrade requires requested policy >= cap.policy; the cap ' +
        'was restricted (restrict_upgrade_policy) and cannot be loosened.' +
        want,
      err,
    );
  }
  if (has(/digest/i) && has(/mismatch|does not match|ticket|authorize/i)) {
    return new UpgradeError(
      'digest-mismatch',
      msg,
      'The digest passed to authorize_upgrade does not match the modules ' +
        'in the Upgrade command. Rebuild (stale built output / modules ' +
        'edited after build) so built.digest and built.modules come from ' +
        'the same compiler run.',
      err,
    );
  }
  if (
    has(/incompatib|compatibility|layout|signature.*(changed|mismatch)|function.*(removed|missing)|struct.*(changed|removed)|ability/i) &&
    has(/upgrade|package|module|struct|function|layout|incompatib/i)
  ) {
    return new UpgradeError('incompatible', msg, COMPAT_HINT, err);
  }
  if (has(/linkage|dependency.*(not found|missing|unknown)|missing.*dependenc|unresolved/i)) {
    return new UpgradeError(
      'linkage',
      msg,
      'A dependency package in built.dependencies is not present (or not ' +
        'at the linked version) on the fork. Seed the dependency package ' +
        'object / its owner when starting the fork, or rebuild against ' +
        'the versions actually on mainnet at the pinned checkpoint.',
      err,
    );
  }
  if (has(/not owned|owner.*mismatch|owned by|InvalidObjectOwner|object.*not.*owner/i)) {
    return new UpgradeError(
      'cap-not-owned',
      msg,
      `The actor${ctx.actorAddress ? ` ${ctx.actorAddress}` : ''} does not own ` +
        `the UpgradeCap${capId ? ` ${capId}` : ''}. Execute as the cap owner ` +
        '(on a fork: fork.as(capOwner) impersonation, taint-logged), or ' +
        'transfer the cap to the actor first.',
      err,
    );
  }
  if (has(/object.*not found|not found.*object|deleted|does not exist|ObjectNotFound/i)) {
    return new UpgradeError(
      'cap-not-found',
      msg,
      `The UpgradeCap${capId ? ` ${capId}` : ''} could not be read on the fork: ` +
        'it may be unseeded (seed the cap object/owner at fork start), ' +
        'already consumed by make_immutable (package is immutable — no ' +
        'upgrade is possible, publish fresh on the fork), or the id is wrong.',
      err,
    );
  }
  if (has(/insufficient.*gas|gas.*insufficient|InsufficientGas|out of gas/i)) {
    return new UpgradeError(
      'gas',
      msg,
      'Raise opts.gasBudget and/or fund the actor (fork.deal in setup; ' +
        'that taint belongs in setup, not the exploit phase).',
      err,
    );
  }
  return new UpgradeError(
    'execution',
    msg,
    'Unclassified upgrade failure — see the original message above. ' +
      'Common causes: incompatible bytecode under the policy, cap owned ' +
      'by another address, stale handle (cap.package moved), unseeded cap.',
    err,
  );
}

// ---------------------------------------------------------------------------
// UpgradeCap inspection / preflight
// ---------------------------------------------------------------------------

export interface UpgradeCapInfo {
  capId: string;
  /** Object type as read, when present. */
  type?: string;
  owner?: string;
  /** Owner kind as read ('address' | 'shared' | …), when declared. */
  ownerKind?: string;
  /** cap.package — the CURRENT latest package id according to the cap. */
  packageId?: string;
  /** cap.version (1 at publish, +1 per committed upgrade). */
  version?: number;
  /** cap.policy byte (0/128/192). */
  policy?: number;
}

function ownerAddressOfAny(owner: any): string | undefined {
  const parsed = parseObjectOwner(owner);
  return parsed.kind === 'address' || parsed.kind === 'consensus'
    ? parsed.address
    : undefined;
}

/**
 * Parse an UpgradeCap object in any shape the fork clients return:
 * gRPC core getObjects ({id,type,owner,content:Promise<Uint8Array BCS>}),
 * JSON-RPC ({data:{objectId,type,owner,content:{fields}}}), or a plain
 * fields object. BCS layout of 0x2::package::UpgradeCap:
 * id: UID(32) || package: ID(32) || version: u64 LE || policy: u8.
 * NOTE: gRPC content prefixes type/owner metadata before the fields;
 * the parser anchors on the cap UID, never on offset 0.
 */
export async function parseUpgradeCapObject(
  obj: any,
  capId: string,
): Promise<UpgradeCapInfo> {
  const info: UpgradeCapInfo = { capId: normalizePackageId(capId) };
  const o = obj?.object ?? obj?.data ?? obj;
  if (!o || typeof o !== 'object') return info;
  // Identity (Wave 9 c14): an entry naming a different object must
  // not donate its type/owner/package to this cap — preflight would
  // pass against another cap's truth.
  const declared = [o.id, o.objectId].filter(
    (v) => v !== undefined && v !== null,
  );
  if (
    declared.some(
      (v) => typeof v !== 'string' || normalizePackageId(v) !== info.capId,
    )
  ) {
    return info;
  }
  const typeAliases = [o.type, o.objectType, o.content?.type].filter(
    (v) => typeof v === 'string' && v !== '',
  );
  if (new Set(typeAliases).size === 1) info.type = typeAliases[0];
  const parsedOwner = parseObjectOwner(o.owner);
  if (o.owner !== undefined && o.owner !== null) {
    info.ownerKind = parsedOwner.kind;
  }
  info.owner = ownerAddressOfAny(o.owner);
  const fields = o.content?.fields ?? o.fields ?? o.json ?? o.content?.json;
  if (fields && typeof fields === 'object') {
    const pkgAliases = [fields.package, fields.package_id, fields.packageId]
      .filter((v) => v !== undefined && v !== null);
    const pkgSet = new Set(
      pkgAliases.map((v) =>
        typeof v === 'string' ? normalizePackageId(v) : 'invalid',
      ),
    );
    if (pkgSet.size === 1 && !pkgSet.has('invalid')) {
      info.packageId = [...pkgSet][0];
    }
    // NaN/garbage version/policy previously flowed into preflight
    // comparisons (always false) and handle.version = NaN after a
    // successful upgrade. Unreadable stays undefined.
    const version = Number(fields.version);
    if (
      fields.version !== undefined &&
      Number.isSafeInteger(version) &&
      version >= 1 &&
      version <= 1_000_000
    ) info.version = version;
    const policy = Number(fields.policy);
    if (fields.policy !== undefined && [0, 128, 192].includes(policy)) {
      info.policy = policy;
    }
  }
  if (
    (info.packageId === undefined ||
      info.version === undefined ||
      info.policy === undefined) &&
    o.content !== undefined
  ) {
    try {
      const raw: any =
        o.content instanceof Uint8Array ? o.content : await o.content;
      const bytes: Uint8Array | undefined =
        raw instanceof Uint8Array ? raw : raw?.value;
      if (bytes instanceof Uint8Array && bytes.length >= 73) {
        // Wave 7 live-e2e find: core.getObjects content is the FULL
        // serialized object — type/owner metadata precedes the struct
        // fields, so bare-offset BCS reads the type string as
        // cap.package (garbage containing "package::UpgradeCap") and
        // preflight then refuses every real upgrade as 'cap-mismatch'.
        // Locate the cap's own UID bytes; fields follow it. Bare BCS
        // (UID at offset 0, unit-test shape) is the same rule.
        const uid = Buffer.from(info.capId.slice(2), 'hex');
        const at = Buffer.from(bytes).indexOf(uid);
        const f = at >= 0 ? at + 32 : -1;
        if (f > 0 && bytes.length >= f + 41) {
          const version = Number(
            Buffer.from(bytes.slice(f + 32, f + 40)).readBigUInt64LE(0),
          );
          const policy = bytes[f + 40];
          // Sanity-gate: an implausible version/policy means this was
          // not the field layout — leave packageId unset (unreadable)
          // rather than preflighting against garbage.
          if (version >= 1 && version <= 1_000_000 && [0, 128, 192].includes(policy)) {
            const bcsPackage =
              `0x${Buffer.from(bytes.slice(f, f + 32)).toString('hex')}`;
            // Fields vs BCS disagreement: trust neither package id.
            if (info.packageId !== undefined && info.packageId !== bcsPackage) {
              info.packageId = undefined;
            } else {
              info.packageId = bcsPackage;
              info.version ??= version;
              info.policy ??= policy;
            }
          }
        }
      }
    } catch {
      // Content unreadable: type/owner alone still preflight-useful.
    }
  }
  return info;
}

/**
 * Read the UpgradeCap from the fork client (core.getObjects /
 * getObject / JSON-RPC getObject). Returns null when there is no
 * client or the read fails/returns nothing — fork reads are
 * seed-bounded, so "unreadable" is NOT proof the cap is absent.
 */
export async function inspectUpgradeCap(
  fork: MoveFork | null | undefined,
  capId: string,
): Promise<UpgradeCapInfo | null> {
  const client: any = clientOfFork(fork) ?? fork;
  const core = client?.core ?? client;
  if (!core || typeof core !== 'object') return null;
  const id = normalizePackageId(capId);
  try {
    if (typeof core.getObjects === 'function') {
      const res = await core.getObjects({ objectIds: [id], include: { content: true } });
      const obj = (res?.objects ?? [])[0];
      if (!obj || obj instanceof Error || obj.error) return null;
      const info = await parseUpgradeCapObject(obj, id);
      // Wave 8: an object carrying no type/owner/fields proved nothing;
      // returning it made preflight pass silently instead of warning
      // "unreadable" (or throwing under preflight:'strict').
      return info.type || info.owner || info.packageId ? info : null;
    }
    if (typeof core.getObject === 'function') {
      const res = await core.getObject({ objectId: id, include: { content: true } });
      const obj = res?.object ?? res?.data ?? res;
      if (!obj || obj instanceof Error || obj.error) return null;
      const info = await parseUpgradeCapObject(obj, id);
      return info.type || info.owner || info.packageId ? info : null;
    }
  } catch {
    return null;
  }
  return null;
}

/**
 * Sync a stale handle from cap truth: cap.package is the latest id.
 * The displaced latestId is recorded in history (superseded). Returns
 * true if the handle moved. Use after a 'cap-mismatch' preflight error
 * when the cap legitimately advanced (e.g. upgraded in another test).
 */
export function syncHandleFromCap(
  handle: PackageHandle,
  cap: UpgradeCapInfo,
): boolean {
  validateHandle(handle);
  if (!cap.packageId) return false;
  const capPkg = normalizePackageId(cap.packageId);
  // A cap pointing at zero/itself/the cap id is corrupt truth, not a
  // sync target: previously handle.latestId could become the cap id
  // (or zero) with version NaN (Wave 9 c14).
  if (
    capPkg === ZERO_ID ||
    capPkg === normalizePackageId(handle.upgradeCapId) ||
    (cap.capId !== undefined && capPkg === normalizePackageId(cap.capId))
  ) {
    throw new Error(
      `SuiForge upgrade: cap.package ${capPkg} is not a package id ` +
        '(zero or the UpgradeCap itself); refusing to sync the handle to it',
    );
  }
  const capVersion =
    cap.version !== undefined &&
    Number.isSafeInteger(cap.version) &&
    cap.version >= 1
      ? cap.version
      : undefined;
  const latest = normalizePackageId(handle.latestId);
  if (capPkg === latest) {
    if (capVersion !== undefined) handle.version = capVersion;
    return false;
  }
  const history = (handle.history ?? []).map((h) => normalizePackageId(h));
  handle.history = [...new Set(history)];
  if (
    latest !== normalizePackageId(handle.originalId) &&
    !handle.history.includes(latest)
  ) {
    handle.history.push(latest);
  }
  handle.latestId = capPkg;
  if (capVersion !== undefined) handle.version = capVersion;
  return true;
}

// ---------------------------------------------------------------------------
// PTB construction
// ---------------------------------------------------------------------------

function resolvePolicy(policy: UpgradeOptions['policy']): number {
  if (policy === undefined) return UPGRADE_POLICY.COMPATIBLE;
  if (typeof policy === 'string') {
    const map: Record<string, number> = {
      compatible: UPGRADE_POLICY.COMPATIBLE,
      additive: UPGRADE_POLICY.ADDITIVE,
      'dep-only': UPGRADE_POLICY.DEP_ONLY,
      dep_only: UPGRADE_POLICY.DEP_ONLY,
    };
    const value = map[policy.toLowerCase()];
    if (value === undefined) {
      throw new Error(
        `SuiForge upgrade: unknown policy ${JSON.stringify(policy)} — ` +
          `use 'compatible' | 'additive' | 'dep-only' or a policy byte.`,
      );
    }
    return value;
  }
  const known: number[] = [
    UPGRADE_POLICY.COMPATIBLE,
    UPGRADE_POLICY.ADDITIVE,
    UPGRADE_POLICY.DEP_ONLY,
  ];
  if (!known.includes(policy)) {
    throw new Error(
      `SuiForge upgrade: policy byte must be 0 (compatible), 128 (additive) ` +
        `or 192 (dep-only), got ${policy} — any other byte aborts in ` +
        `authorize_upgrade. Note a cap's policy can only be restricted ` +
        `further (restrict_upgrade_policy), never loosened.`,
    );
  }
  return policy;
}

/** Human name for a policy byte ('compatible' | 'additive' | 'dep-only'). */
export function policyName(policy: number): string {
  switch (policy) {
    case UPGRADE_POLICY.COMPATIBLE:
      return 'compatible';
    case UPGRADE_POLICY.ADDITIVE:
      return 'additive';
    case UPGRADE_POLICY.DEP_ONLY:
      return 'dep-only';
    default:
      return `unknown(${policy})`;
  }
}

function digestBytes(built: BuiltLike): number[] {
  const d = built?.digest;
  let bytes: number[];
  if (Array.isArray(d)) bytes = d.map((b) => Number(b));
  else if (d instanceof Uint8Array) bytes = Array.from(d);
  else if (typeof d === 'string' && d.length > 0) {
    const hex = d.trim().replace(/^0x/i, '');
    // Buffer.from(hex) silently truncates at the first non-hex pair;
    // a truncated digest would only fail later as an opaque on-chain
    // ticket/digest mismatch, so reject malformed hex here.
    if (!/^[0-9a-fA-F]+$/.test(hex) || hex.length % 2 !== 0) {
      throw new Error(
        `SuiForge upgrade: built.digest hex string is malformed: ${JSON.stringify(d)}`,
      );
    }
    bytes = Array.from(Buffer.from(hex, 'hex'));
  } else bytes = [];
  if (
    bytes.length !== 32 ||
    !bytes.every((b) => Number.isInteger(b) && b >= 0 && b <= 255)
  ) {
    throw new Error(
      'SuiForge upgrade: built package has no valid digest — authorize_upgrade ' +
        'needs the 32-byte compiler digest (`sui move build ' +
        '--dump-bytecode-as-base64` emits it; buildPackage returns it as ' +
        `built.digest; got ${bytes.length} byte(s)). A digest that does not ` +
        'match the modules aborts the Upgrade command on-chain.',
    );
  }
  return bytes;
}

function validateBuilt(built: BuiltLike, handle?: PackageHandle): BuiltLike {
  if (!built || !Array.isArray(built.modules) || built.modules.length === 0) {
    throw new Error('SuiForge upgrade: built package has no modules.');
  }
  for (const [i, m] of built.modules.entries()) {
    if (
      typeof m !== 'string' ||
      m.length === 0 ||
      !/^[A-Za-z0-9+/]+={0,2}$/.test(m) ||
      Buffer.from(m, 'base64').length === 0
    ) {
      throw new Error(
        `SuiForge upgrade: built.modules[${i}] is not non-empty base64 bytecode ` +
          `(compiler output of --dump-bytecode-as-base64 expected).`,
      );
    }
  }
  if (!Array.isArray(built.dependencies)) {
    throw new Error('SuiForge upgrade: built package dependencies must be an array.');
  }
  const deps = built.dependencies.map((d) => normalizePackageId(d));
  if (deps.includes(ZERO_ID)) {
    throw new Error('SuiForge upgrade: built.dependencies contains the zero id.');
  }
  if (handle) {
    const self = new Set([
      normalizePackageId(handle.originalId),
      normalizePackageId(handle.latestId),
    ]);
    const selfDep = deps.find((d) => self.has(d));
    if (selfDep) {
      throw new Error(
        `SuiForge upgrade: built.dependencies contains this package itself ` +
          `(${selfDep}) — compiler linkage lists dependencies, not self; ` +
          `this usually means stale build output from another package.`,
      );
    }
  }
  digestBytes(built); // throws if absent/invalid
  return built;
}

/** Dependencies normalized (padded/lowercase) and de-duplicated. */
function normalizedDeps(built: BuiltLike): string[] {
  return [...new Set(built.dependencies.map((d) => normalizePackageId(d)))];
}

/**
 * Build (do not execute) the 3-command upgrade PTB. Exported so callers
 * can compose/inspect; upgradePackage() is the normal entry point.
 */
export function buildUpgradeTx(
  handle: PackageHandle,
  built: BuiltLike,
  opts: { policy?: UpgradeOptions['policy'] } = {},
  tx: Transaction = new Transaction(),
): Transaction {
  validateHandle(handle);
  validateBuilt(built, handle);
  const capId = normalizePackageId(handle.upgradeCapId);
  const ticket = tx.moveCall({
    target: '0x2::package::authorize_upgrade',
    arguments: [
      tx.object(capId),
      tx.pure.u8(resolvePolicy(opts.policy)),
      tx.pure.vector('u8', digestBytes(built)),
    ],
  });
  const receipt = tx.upgrade({
    modules: built.modules,
    dependencies: normalizedDeps(built),
    package: normalizePackageId(handle.latestId),
    ticket,
  });
  tx.moveCall({
    target: '0x2::package::commit_upgrade',
    arguments: [tx.object(capId), receipt],
  });
  return tx;
}

// ---------------------------------------------------------------------------
// Effects parsing (new package ID discovery)
// ---------------------------------------------------------------------------

// gRPC enums (sui.rpc.v2): OutputObjectState.PACKAGE_WRITE = 3,
// OwnerKind.IMMUTABLE = 4, IdOperation.CREATED = 2. String forms appear
// in JSON-RPC-shaped effects. Same conventions as ./index.ts.
function changedObjectsOf(result: any): any[] {
  // Merge every known bucket (dedup by object id + shape): a non-empty
  // changedObjects without the package must not hide objectChanges.
  const out: any[] = [];
  const seen = new Set<string>();
  for (const bucket of [
    result?.effects?.changedObjects,
    result?.effects?.created,
    result?.changedObjects,
    result?.objectChanges,
    result?.effects?.objectChanges,
  ]) {
    if (!Array.isArray(bucket)) continue;
    for (const entry of bucket) {
      const key = JSON.stringify(entry, (_k, v) =>
        typeof v === 'bigint' ? v.toString() : v,
      );
      if (seen.has(key)) continue;
      seen.add(key);
      out.push(entry);
    }
  }
  return out;
}

/**
 * Failure embedded in a returned (non-throwing) execute result, if any:
 * gRPC effects.status {success:false,error}, JSON-RPC
 * effects.status {status:'failure',error}, or a top-level error.
 * Returns a message string, or undefined when the tx succeeded / the
 * shape carries no status. A failed upgrade must never be parsed for a
 * "new package" — its changed objects are gas/cap mutations only.
 */
export function upgradeEffectsFailure(result: any): string | undefined {
  const status = result?.effects?.status ?? result?.status;
  if (status && typeof status === 'object') {
    if (status.success === false || status.status === 'failure') {
      const err = status.error;
      return typeof err === 'string'
        ? err
        : err
          ? JSON.stringify(err, (_k, v) => (typeof v === 'bigint' ? v.toString() : v))
          : 'transaction effects report failure';
    }
  }
  if (typeof result?.error === 'string' && result.error) return result.error;
  return undefined;
}

/**
 * Extract the NEW package ID from an executed upgrade result.
 * Strong signals: PACKAGE_WRITE output state, type 'package', or a
 * JSON-RPC {type:'published', packageId} entry (note: packageId, not
 * objectId, in that shape). Immutable-owner alone is a WEAK signal
 * (any frozen object qualifies) and is used only when it is the sole
 * candidate. The previous latest, the original and the UpgradeCap are
 * excluded. Multiple distinct strong candidates are reported as
 * `candidates` with no packageId — guessing would corrupt the handle.
 */
export function parseUpgradeEffects(
  result: any,
  handle?: PackageHandle,
): { packageId?: string; candidates?: string[] } {
  const exclude = new Set<string>();
  if (handle) {
    for (const id of [handle.originalId, handle.latestId, handle.upgradeCapId]) {
      try {
        exclude.add(normalizePackageId(id));
      } catch {
        /* ignore malformed exclusions */
      }
    }
  }
  const strong: string[] = [];
  const weak: string[] = [];
  for (const entry of changedObjectsOf(result)) {
    const rawId =
      entry?.type === 'published'
        ? (entry?.packageId ?? entry?.objectId ?? entry?.id)
        : (entry?.objectId ?? entry?.id ?? entry?.object_id);
    if (typeof rawId !== 'string' || !rawId.startsWith('0x')) continue;
    let id: string;
    try {
      id = normalizePackageId(rawId);
    } catch {
      continue;
    }
    if (exclude.has(id)) continue;
    // Positively pre-existing entries are not the new package.
    if (
      entry?.type !== 'published' &&
      ((entry?.idOperation !== undefined &&
        entry.idOperation !== 2 &&
        entry.idOperation !== 'CREATED') ||
        (entry?.inputState !== undefined &&
          entry.inputState !== 1 &&
          entry.inputState !== 'DOES_NOT_EXIST') ||
        ['mutated', 'deleted', 'wrapped', 'transferred'].includes(entry?.type))
    ) continue;
    const owner = entry?.outputOwner ?? entry?.owner;
    const type = String(entry?.objectType ?? entry?.type ?? '');
    const isStrong =
      entry?.outputState === 3 ||
      entry?.outputState === 'PACKAGE_WRITE' ||
      type === 'package' ||
      entry?.type === 'published';
    const isWeak =
      owner?.kind === 4 ||
      owner?.kind === 'IMMUTABLE' ||
      owner === 'Immutable' ||
      owner?.$kind === 'Immutable';
    if (isStrong && !strong.includes(id)) strong.push(id);
    else if (isWeak && !weak.includes(id)) weak.push(id);
  }
  if (strong.length === 1) return { packageId: strong[0] };
  if (strong.length > 1) return { candidates: strong };
  if (weak.length === 1) return { packageId: weak[0] };
  if (weak.length > 1) return { candidates: weak };
  return {};
}

// ---------------------------------------------------------------------------
// upgradePackage
// ---------------------------------------------------------------------------

async function resolveBuildPackage(
  opts: UpgradeOptions,
): Promise<(dir: string, o?: BuildPackageOptions) => Promise<BuiltLike>> {
  if (opts.buildPackage) return opts.buildPackage;
  let mod: any;
  try {
    mod = await import('./index.js');
  } catch (err) {
    throw new Error(
      'SuiForge upgradePackage: could not load buildPackage from ' +
        './index.js (src/move/index.ts, builder F). Build the project ' +
        '(`npx tsc`) or pass { built } / { buildPackage }. Cause: ' +
        (err instanceof Error ? err.message : String(err)),
    );
  }
  if (typeof mod?.buildPackage !== 'function') {
    throw new Error(
      'SuiForge upgradePackage: ./index.js does not export buildPackage — ' +
        'the Move builder (src/move/index.ts) is missing or renamed its ' +
        'export. Pass { built } (pre-built modules/dependencies/digest) ' +
        'or { buildPackage } to upgrade without it.',
    );
  }
  return mod.buildPackage as (dir: string, o?: BuildPackageOptions) => Promise<BuiltPackage>;
}

function journal(
  fork: MoveFork | null | undefined,
  detail: string,
  digest?: string,
  phase?: 'setup' | 'exploit',
  kind: string = 'move-upgrade',
): void {
  try {
    fork?.logJournal?.(
      kind,
      detail,
      digest,
      undefined,
      phase ? { phase, _internal: INTERNAL } : undefined,
    );
  } catch {
    // Journaling must never fail an upgrade that already executed.
  }
}

/** Exact framework UpgradeCap type (Wave 8: a user module named
 *  `package` with struct `UpgradeCap` must not pass preflight). */
function isUpgradeCapType(type: string): boolean {
  const m = /^(0x[0-9a-fA-F]{1,64})::package::UpgradeCap$/.exec(type.trim());
  return m !== null && normalizePackageId(m[1]) === normalizePackageId('0x2');
}

/**
 * Upgrade the package family tracked by `handle` to the code in `dir`,
 * on the fork, as `actor` (who must own handle.upgradeCapId — on a fork
 * that can be an impersonated mainnet cap owner; that taint is logged
 * by Actor.execute itself).
 *
 *   const handle = handleFromPublish(await publishPackage(fork, actor, dir));
 *   // ... edit sources ...
 *   const { packageId } = await upgradePackage(fork, actor, dir, handle);
 *   assertLatest(handle, packageId); // handle now points at the new code
 *
 * The handle is updated IN PLACE on success (latestId, history, version)
 * and also returned, so every holder of the handle sees the new latest.
 * On failure the handle is untouched. If execution succeeded but the new
 * package ID cannot be found in effects, this throws naming the digest:
 * the cap on-chain already points at the new package, so re-derive the
 * handle from the UpgradeCap object before retrying (do NOT re-run the
 * upgrade blindly).
 */
export async function upgradePackage(
  fork: MoveFork | null,
  actor: MoveActor,
  dir: string,
  handle: PackageHandle,
  opts: UpgradeOptions = {},
): Promise<UpgradeResult> {
  // Phase bound at submission, before enqueueing on the fork
  // operation lock and before compilation/preflight/gas awaits (see
  // publishPackage): a flip while queued/pending must not downgrade
  // an exploit-phase upgrade to setup, nor upgrade a queued setup
  // upgrade. The whole upgrade serializes against other fork
  // operations; its execute reenters via the internal token. A null
  // fork has no lock to take here — an SDK actor's execute still
  // serializes on its own Fork.
  const phase = boundPhaseOf(fork);
  return runForkOperation(
    fork,
    () => upgradePackageLocked(fork, actor, dir, handle, opts, phase),
    false,
  );
}

async function upgradePackageLocked(
  fork: MoveFork | null,
  actor: MoveActor,
  dir: string,
  handle: PackageHandle,
  opts: UpgradeOptions,
  phase: 'setup' | 'exploit' | undefined,
): Promise<UpgradeResult> {
  validateHandle(handle);
  const boundPhase = phase;
  if (!actor || typeof actor.execute !== 'function' || !actor.address) {
    throw new Error(
      'SuiForge upgradePackage: actor must be an SDK Actor ' +
        '(fork.as(address) / fork.ephemeral()) with address + execute(). ' +
        'The actor must own the UpgradeCap.',
    );
  }
  if (!opts.built && !dir) {
    throw new Error('SuiForge upgradePackage: pass the Move package dir (or { built }).');
  }
  normalizePackageId(actor.address); // throws naming a malformed address
  if (
    opts.gasBudget !== undefined &&
    !(typeof opts.gasBudget === 'bigint'
      ? opts.gasBudget > 0n
      : Number.isInteger(opts.gasBudget) && opts.gasBudget > 0)
  ) {
    throw new Error(
      `SuiForge upgradePackage: gasBudget must be a positive integer, got ${opts.gasBudget}.`,
    );
  }
  const policy = resolvePolicy(opts.policy);
  const previousLatestId = normalizePackageId(handle.latestId);
  const originalId = normalizePackageId(handle.originalId);
  const upgradeCapId = normalizePackageId(handle.upgradeCapId);

  // GAP 9 preflight, before compilation (opts.built / injected
  // buildPackage included) and before execute: a record target that
  // is / resolves to / hardlinks Published.toml, a leaf-symlink
  // record target, or a planted `.suiforge` link on the default path
  // THROWS here. (Warn-only below stays for post-execute IO failures
  // only — a refusal must never look like upgrade failure after the
  // upgrade has executed.)
  let recordTarget: { recordPath: string; anchor?: string } | undefined;
  if (opts.recordPath !== null) {
    const isDefault = opts.recordPath === undefined;
    const recordPath = resolve(
      opts.recordPath ?? join(process.cwd(), '.suiforge', 'Pub.fork.toml'),
    );
    assertNotPublishedToml(recordPath, dir ? resolve(dir) : opts.built?.dir);
    if (opts.built?.dir) assertNotPublishedToml(recordPath, opts.built.dir);
    if (isDefault) {
      assertSafeManagedPath(recordPath, process.cwd());
      recordTarget = { recordPath, anchor: process.cwd() };
    } else {
      assertSafeLeaf(recordPath);
      recordTarget = { recordPath };
    }
  }

  const warnings: string[] = [];
  const warn = (m: string) => {
    warnings.push(m);
    try {
      (opts.onWarn ?? ((x: string) => console.warn(x)))(m);
    } catch {
      /* a broken warn sink must not fail the upgrade */
    }
  };

  // Pre-build git-dependency guard (skipped for opts.built: no
  // compilation, nothing can fetch; skipped when dir has no Move.toml
  // so the builder produces its own missing-manifest error — an
  // injected builder may not compile dir at all). Runs before an
  // injected builder too, since that builder may fetch. Warns via
  // warn() (warnings + stderr) and journals; SUIFORGE_OFFLINE=1
  // refuses before compile/execute, handle untouched.
  if (!opts.built && dir && hasMoveToml(dir)) {
    await guardGitDependencies(dir, {
      offline: opts.offline,
      env: opts.env,
      onWarn: warn,
      context: 'upgradePackage',
      journal: (detail) => journal(fork, detail, undefined, phase, 'move-build'),
    });
  }

  const built = validateBuilt(
    opts.built ??
      (await (await resolveBuildPackage(opts))(dir, {
        suiBin: opts.suiBin,
        buildEnv:
          opts.buildEnv ??
          ((fork as { network?: string } | null)?.network === 'testnet' ||
          (fork as { network?: string } | null)?.network === 'devnet'
            ? (fork as { network?: string }).network
            : 'mainnet'),
        timeoutMs: opts.timeoutMs,
        expectedSuiVersion: opts.expectedSuiVersion,
        offline: opts.offline,
        env: opts.env,
        onWarn: opts.onWarn,
        // Already warned/journaled above; the builder still re-scans
        // and still refuses offline if the manifest changed under us.
        warnGitDependencies: false,
      })),
    handle,
  );

  // --- UpgradeCap preflight (before gas): positively-read mismatches
  // throw; an unreadable cap only warns (seed-bounded fork reads). ---
  let cap: UpgradeCapInfo | undefined;
  if (opts.preflight !== false && clientOfFork(fork)) {
    cap = (await inspectUpgradeCap(fork, upgradeCapId)) ?? undefined;
    if (!cap) {
      const m =
        `SuiForge upgrade: UpgradeCap ${upgradeCapId} could not be read via ` +
        `the fork client (unseeded cap, consumed by make_immutable, or ` +
        `wrong id) — proceeding; execution will surface the real error. ` +
        `Seed the cap object/owner at fork start to enable preflight.`;
      if (opts.preflight === 'strict') {
        throw new UpgradeError('cap-not-found', m, 'Seed the cap or fix upgradeCapId.');
      }
      warn(m);
    } else {
      if (cap.type && !isUpgradeCapType(cap.type)) {
        throw new UpgradeError(
          'not-upgrade-cap',
          `SuiForge upgrade: object ${upgradeCapId} is ${cap.type}, not ` +
            `0x2::package::UpgradeCap — handle.upgradeCapId is wrong.`,
          'Use the UpgradeCap id returned by publishPackage (handleFromPublish).',
        );
      }
      if (
        cap.ownerKind !== undefined &&
        cap.ownerKind !== 'address' &&
        cap.ownerKind !== 'consensus'
      ) {
        // Shared/frozen/object-owned/unknown-owner cap: no actor can
        // spend it as the owned authorize_upgrade input. Previously
        // owner was simply undefined and preflight passed silently.
        throw new UpgradeError(
          'cap-not-owned',
          `SuiForge upgrade: UpgradeCap ${upgradeCapId} owner kind is ` +
            `${cap.ownerKind}, not address-owned; the actor cannot ` +
            'spend it as an owned input.',
          'Use a cap owned by the actor (publishPackage transfers it there).',
        );
      }
      if (cap.ownerKind === undefined) {
        warn(
          `SuiForge upgrade: UpgradeCap ${upgradeCapId} owner could not ` +
            'be read; proceeding without owner preflight.',
        );
      }
      if (cap.owner && cap.owner !== normalizePackageId(actor.address)) {
        throw new UpgradeError(
          'cap-not-owned',
          `SuiForge upgrade: UpgradeCap ${upgradeCapId} is owned by ` +
            `${cap.owner}, not by actor ${normalizePackageId(actor.address)}.`,
          'Execute as the cap owner (fork.as(owner), taint-logged) or ' +
            'transfer the cap to the actor first.',
        );
      }
      if (cap.packageId && cap.packageId !== previousLatestId) {
        throw new UpgradeError(
          'cap-mismatch',
          `SuiForge upgrade: stale handle — cap.package is ${cap.packageId} ` +
            `but handle.latestId is ${previousLatestId} (superseded). ` +
            `Upgrading from ${previousLatestId} would abort / target old code.`,
          'inspectUpgradeCap(fork, capId) then syncHandleFromCap(handle, cap), ' +
            'or rebuild the handle, then retry.',
        );
      }
      if (cap.policy !== undefined && policy < cap.policy) {
        throw classifyUpgradeError(
          new Error(
            `ETooPermissive: requested policy ${policy} (${policyName(policy)}) ` +
              `is looser than cap policy ${cap.policy} (${policyName(cap.policy)})`,
          ),
          { handle, policy, capPolicy: cap.policy, actorAddress: actor.address },
        );
      }
      if (
        cap.version !== undefined &&
        handle.version !== undefined &&
        cap.version !== handle.version
      ) {
        warn(
          `SuiForge upgrade: handle.version ${handle.version} != cap.version ` +
            `${cap.version}; trusting the cap.`,
        );
      }
    }
  }

  const tx = buildUpgradeTx(handle, built, { policy });
  // Preset gas payment + budget backed by coin objects + address
  // balance, mirroring publishPackage: a seeded mainnet actor may hold
  // almost all SUI as address balance, and Actor.execute otherwise
  // caps the budget at gas-coin total (live InsufficientGas, Wave 7).
  if (clientOfFork(fork)) {
    try {
      const coins = await selectGasCoins(fork, actor.address);
      if (coins.length > 0) {
        const desired =
          opts.gasBudget !== undefined
            ? BigInt(opts.gasBudget)
            : DEFAULT_UPGRADE_GAS_BUDGET;
        let available = coins.reduce((sum, c) => sum + c.balance, 0n);
        try {
          const total = await fetchBalance(
            fork as any,
            actor.address,
            SUI_COIN_TYPE,
          );
          if (total > available) available = total;
        } catch {
          // Balance read is seed-bounded/best-effort; coin total stands.
        }
        tx.setGasPayment(
          coins.slice(0, 256).map((c) => ({
            objectId: c.objectId,
            version: c.version,
            digest: c.digest,
          })),
        );
        tx.setGasPrice(100);
        tx.setGasBudget(
          available > 0n && available < desired ? available : desired,
        );
      }
    } catch {
      // Gas pre-selection is best-effort; Actor.execute will select and
      // surface its own clear error if the actor cannot pay.
    }
  }
  journal(
    fork,
    `upgrading ${built.dir ? basename(built.dir) : basename(resolve(dir || '.'))} ` +
      `${previousLatestId} (original ${originalId}, cap ${upgradeCapId}, ` +
      `policy ${policy}, ${built.modules.length} module(s), ` +
      `compiler sui ${built.suiVersion ?? 'unknown'}) as ${actor.address}`,
    undefined,
    phase,
  );

  // Foreign-actor phase-flip guard: SDK Actors taint under the bound
  // phase via executeAtBoundPhase; a foreign MoveActor may not, so if
  // phase flipped exploit->setup during preparation and the actor
  // does not declare impersonation state, record the taint ourselves.
  if (
    boundPhase === 'exploit' &&
    (fork as any)?.currentPhase === 'setup' &&
    (actor as any).impersonated === undefined
  ) {
    if (typeof fork?.logTaint !== 'function') {
      throw new Error(
        'SuiForge upgradePackage: phase flipped exploit -> setup while the ' +
          'transaction was being prepared and this fork cannot record ' +
          'taint under the bound phase; refusing an execute that would ' +
          'stamp as setup. Re-run in a single phase.',
      );
    }
    fork.logTaint(
      'execute',
      `impersonated execute as ${actor.address} (upgradePackage submitted in ` +
        'exploit phase; phase flipped to setup during preparation)',
      { phase: 'exploit', _internal: INTERNAL },
    );
  }
  let result: any;
  try {
    result = await executeAtBoundPhase(
      actor,
      tx,
      { gasBudget: opts.gasBudget ?? DEFAULT_UPGRADE_GAS_BUDGET },
      phase,
    );
  } catch (err) {
    // Handle untouched: classify (compatibility / cap / linkage / ...)
    // with the original message preserved verbatim.
    throw classifyUpgradeError(err, {
      handle,
      policy,
      capPolicy: cap?.policy,
      actorAddress: actor.address,
    });
  }
  const failure = upgradeEffectsFailure(result);
  if (failure !== undefined) {
    throw classifyUpgradeError(new Error(failure), {
      handle,
      policy,
      capPolicy: cap?.policy,
      actorAddress: actor.address,
    });
  }
  const digest: string | undefined =
    typeof result?.digest === 'string' ? result.digest : undefined;
  const effects = result?.effects ?? result;

  const { packageId, candidates } = parseUpgradeEffects(result, handle);
  if (!packageId) {
    throw new UpgradeError(
      'effects-unparseable',
      'SuiForge upgradePackage: upgrade executed' +
        (digest ? ` (digest ${digest})` : '') +
        (candidates?.length
          ? ` but effects contain ${candidates.length} candidate package ` +
            `objects (${candidates.join(', ')}) and guessing would corrupt ` +
            'the handle. '
          : ' but no new package object (PACKAGE_WRITE / Immutable owner) was ' +
            'found in effects.changedObjects. ') +
        'The UpgradeCap on the fork now points at the new package — ' +
        're-derive latestId from the cap ' +
        `(${upgradeCapId}) before retrying; do not re-run blindly. ` +
        'Effects head: ' +
        JSON.stringify(effects, (_k, v) =>
          typeof v === 'bigint' ? v.toString() : v,
        )?.slice(0, 800),
      'inspectUpgradeCap(fork, capId) then syncHandleFromCap(handle, cap).',
    );
  }

  // Success: move the handle. Previous latest becomes history (unless it
  // is the original, which is already tracked as originalId — keep it in
  // history anyway only if it is not the original, to avoid duplicates).
  handle.history = [...(handle.history ?? [])];
  if (previousLatestId !== originalId && !handle.history.includes(previousLatestId)) {
    handle.history.push(previousLatestId);
  }
  handle.originalId = originalId;
  handle.latestId = packageId;
  handle.upgradeCapId = upgradeCapId;
  // Cap version is truth when preflight read it; else bump the handle's.
  if (cap?.version !== undefined) handle.version = cap.version + 1;
  else if (typeof handle.version === 'number') handle.version += 1;

  journal(
    fork,
    `upgraded original=${originalId} ${previousLatestId} -> ${packageId} ` +
      `cap=${upgradeCapId} upgrader=${actor.address}`,
    digest,
    phase,
  );

  let recordPath: string | undefined;
  if (recordTarget) {
    recordPath = recordTarget.recordPath;
    let checkpoint: string | undefined;
    try {
      const status = await fork?.status?.();
      if (status?.forkedAtCheckpoint !== undefined) {
        checkpoint = String(status.forkedAtCheckpoint);
      }
    } catch {
      // Record without checkpoint rather than failing the upgrade.
    }
    const fields: Record<string, string | undefined> = {
      package: built.dir ? basename(built.dir) : dir ? basename(resolve(dir)) : undefined,
      package_dir: built.dir ?? (dir ? resolve(dir) : undefined),
      original_id: originalId,
      previous_package_id: previousLatestId,
      package_id: packageId,
      upgrade_cap_id: upgradeCapId,
      policy: String(policy),
      upgrader: actor.address,
      digest,
      // Recomputed: caller-supplied digestHex lands in the record and
      // must not be forgeable independently of the digest bytes.
      build_digest: `0x${Buffer.from(digestBytes(built)).toString('hex')}`,
      compiler_version: built.suiVersion ?? 'unknown',
      compiler_build_env:
        built.usedBuildEnv === undefined
          ? 'unknown'
          : built.usedBuildEnv
            ? ((built as { buildEnv?: string | null }).buildEnv ?? 'mainnet')
            : 'none',
      fork_network: (fork as { network?: string } | null)?.network,
      fork_rpc: fork?.rpcUrl,
      forked_at_checkpoint: checkpoint,
      upgraded_at: new Date().toISOString(),
      note: `fork-local upgrade; not a ${(fork as { network?: string } | null)?.network ?? 'mainnet'} deployment`,
    };
    try {
      const lines = ['[[upgrade]]'];
      for (const [key, value] of Object.entries(fields)) {
        if (value !== undefined) lines.push(`${key} = ${JSON.stringify(value)}`);
      }
      lines.push('');
      // Belt-and-braces re-check at append time; never follows a leaf
      // link, and the managed default refuses a linked `.suiforge`.
      await safeAppendFile(recordPath, lines.join('\n'), {
        anchor: recordTarget.anchor,
        forbidPublishedToml: built.dir ?? (dir ? resolve(dir) : undefined),
      });
    } catch (err) {
      // The upgrade EXECUTED and the handle already moved. Throwing here
      // would look like upgrade failure and invite a double-upgrade
      // retry, so this is a warning, not an error.
      warn(
        `SuiForge upgrade: upgraded to ${packageId} but writing the record ` +
          `to ${recordPath} failed: ${err instanceof Error ? err.message : String(err)}`,
      );
      recordPath = undefined;
    }
  }

  return {
    handle,
    originalId,
    previousLatestId,
    packageId,
    upgradeCapId,
    digest,
    effects,
    result,
    built,
    recordPath,
    cap,
    warnings,
  };
}
