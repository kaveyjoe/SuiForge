/**
 * ForkSUI package upgrade-on-fork (engineer #16; CONTRACTS §F companion).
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
 * `sui client upgrade`). Execution is actor.execute() on the fork
 * (empty signatures). The upgraded package exists only on the fork.
 * buildPackage is loaded by dynamic import so this module has no
 * static cycle if ./index.ts later re-exports it, and so a missing /
 * renamed builder-F export fails with a clear, actionable error.
 */
import { appendFile, mkdir } from 'node:fs/promises';
import { basename, dirname, join, resolve } from 'node:path';
import { Transaction } from '@mysten/sui/transactions';
import type {
  BuildPackageOptions,
  BuiltPackage,
  MoveActor,
  MoveFork,
} from './index.js';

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
   *  <cwd>/.forksui/Pub.fork.toml; null skips recording. */
  recordPath?: string | null;
  /** Gas budget forwarded to actor.execute. Default 0.5 SUI request. */
  gasBudget?: bigint | number;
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
}

export const DEFAULT_UPGRADE_GAS_BUDGET = 500_000_000n;

// ---------------------------------------------------------------------------
// ID helpers
// ---------------------------------------------------------------------------

/** Lowercase, 0x-prefixed, zero-padded to 32 bytes. Throws on non-hex. */
export function normalizePackageId(id: string): string {
  if (typeof id !== 'string') {
    throw new Error(`ForkSUI upgrade: package id must be a string, got ${typeof id}`);
  }
  const hex = id.trim().replace(/^0x/i, '').toLowerCase();
  if (!/^[0-9a-f]{1,64}$/.test(hex)) {
    throw new Error(`ForkSUI upgrade: invalid package/object id ${JSON.stringify(id)}`);
  }
  return `0x${hex.padStart(64, '0')}`;
}

function validateHandle(handle: PackageHandle): PackageHandle {
  if (!handle || typeof handle !== 'object') {
    throw new Error(
      'ForkSUI upgrade: handle must be a PackageHandle ' +
        '{ originalId, latestId, upgradeCapId } (see handleFromPublish).',
    );
  }
  for (const field of ['originalId', 'latestId', 'upgradeCapId'] as const) {
    if (!handle[field]) {
      throw new Error(
        `ForkSUI upgrade: handle.${field} is required` +
          (field === 'upgradeCapId'
            ? ' — without the UpgradeCap the package cannot be upgraded ' +
              '(publishPackage returns it; an immutable package has none).'
            : '.'),
      );
    }
    normalizePackageId(handle[field]); // throws with the bad value named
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
    throw new Error('ForkSUI upgrade: handleFromPublish needs publishResult.packageId.');
  }
  if (!publishResult.upgradeCapId) {
    throw new Error(
      'ForkSUI upgrade: publish result has no upgradeCapId — the package ' +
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
  if (!module || !name) {
    throw new Error('ForkSUI upgrade: typeId needs module and struct name.');
  }
  return `${normalizePackageId(handle.originalId)}::${module}::${name}`;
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
        `ForkSUI upgrade: type package ${norm} is a later version; type ` +
          `identity stays at originalId ${original} across upgrades — ` +
          `build type strings with typeId(handle, module, name).`,
        true,
      );
    }
    return fail(
      `ForkSUI upgrade: type package ${norm} is not in this package family ` +
        `(originalId ${original}, latestId ${latest}).`,
      false,
    );
  }

  if (norm === latest) return true;
  if (knownOld && latest !== original) {
    return fail(
      `ForkSUI upgrade: ${norm} is SUPERSEDED — calling it runs old code. ` +
        `Use latestId ${latest} for Move calls (originalId ${original} ` +
        `remains correct only inside type strings).`,
      true,
    );
  }
  return fail(
    `ForkSUI upgrade: ${norm} is not the latest package in this family ` +
      `(latestId ${latest}, originalId ${original}). Refusing to guess ` +
      `which package you meant.`,
    false,
  );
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
        `ForkSUI upgrade: unknown policy ${JSON.stringify(policy)} — ` +
          `use 'compatible' | 'additive' | 'dep-only' or a policy byte.`,
      );
    }
    return value;
  }
  if (!Number.isInteger(policy) || policy < 0 || policy > 255) {
    throw new Error(`ForkSUI upgrade: policy byte must be an integer 0-255, got ${policy}`);
  }
  return policy;
}

function digestBytes(built: BuiltLike): number[] {
  const d = built?.digest;
  let bytes: number[];
  if (Array.isArray(d)) bytes = d.map((b) => Number(b));
  else if (d instanceof Uint8Array) bytes = Array.from(d);
  else if (typeof d === 'string' && d.length > 0) {
    bytes = Array.from(Buffer.from(d.replace(/^0x/i, ''), 'hex'));
  } else bytes = [];
  if (bytes.length === 0 || !bytes.every((b) => Number.isInteger(b) && b >= 0 && b <= 255)) {
    throw new Error(
      'ForkSUI upgrade: built package has no valid digest — authorize_upgrade ' +
        'needs the compiler digest (`sui move build --dump-bytecode-as-base64` ' +
        'emits it; buildPackage returns it as built.digest).',
    );
  }
  return bytes;
}

function validateBuilt(built: BuiltLike): BuiltLike {
  if (!built || !Array.isArray(built.modules) || built.modules.length === 0) {
    throw new Error('ForkSUI upgrade: built package has no modules.');
  }
  if (!Array.isArray(built.dependencies)) {
    throw new Error('ForkSUI upgrade: built package dependencies must be an array.');
  }
  digestBytes(built); // throws if absent/invalid
  return built;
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
  validateBuilt(built);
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
    dependencies: built.dependencies,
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
  for (const bucket of [
    result?.effects?.changedObjects,
    result?.effects?.created,
    result?.changedObjects,
    result?.objectChanges,
  ]) {
    if (Array.isArray(bucket) && bucket.length > 0) return bucket;
  }
  return [];
}

/**
 * Extract the NEW package ID from an executed upgrade result: the
 * created PACKAGE_WRITE / Immutable-owner / type-'package' object that
 * is not the previous latest, the original, or the UpgradeCap.
 * Exported for tests and custom PTB composition.
 */
export function parseUpgradeEffects(
  result: any,
  handle?: PackageHandle,
): { packageId?: string } {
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
  for (const entry of changedObjectsOf(result)) {
    const rawId = entry?.objectId ?? entry?.id ?? entry?.object_id;
    if (typeof rawId !== 'string' || !rawId.startsWith('0x')) continue;
    let id: string;
    try {
      id = normalizePackageId(rawId);
    } catch {
      continue;
    }
    if (exclude.has(id)) continue;
    const owner = entry?.outputOwner ?? entry?.owner;
    const type = String(entry?.objectType ?? entry?.type ?? '');
    const isPackage =
      entry?.outputState === 3 ||
      entry?.outputState === 'PACKAGE_WRITE' ||
      owner?.kind === 4 ||
      owner?.kind === 'IMMUTABLE' ||
      owner === 'Immutable' ||
      owner?.$kind === 'Immutable' ||
      type === 'package' ||
      entry?.type === 'published';
    if (isPackage) return { packageId: id };
  }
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
      'ForkSUI upgradePackage: could not load buildPackage from ' +
        './index.js (src/move/index.ts, builder F). Build the project ' +
        '(`npx tsc`) or pass { built } / { buildPackage }. Cause: ' +
        (err instanceof Error ? err.message : String(err)),
    );
  }
  if (typeof mod?.buildPackage !== 'function') {
    throw new Error(
      'ForkSUI upgradePackage: ./index.js does not export buildPackage — ' +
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
): void {
  try {
    fork?.logJournal?.('move-upgrade', detail, digest);
  } catch {
    // Journaling must never fail an upgrade that already executed.
  }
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
  validateHandle(handle);
  if (!actor || typeof actor.execute !== 'function' || !actor.address) {
    throw new Error(
      'ForkSUI upgradePackage: actor must be an SDK Actor ' +
        '(fork.as(address) / fork.ephemeral()) with address + execute(). ' +
        'The actor must own the UpgradeCap.',
    );
  }
  if (!opts.built && !dir) {
    throw new Error('ForkSUI upgradePackage: pass the Move package dir (or { built }).');
  }
  const policy = resolvePolicy(opts.policy);
  const previousLatestId = normalizePackageId(handle.latestId);
  const originalId = normalizePackageId(handle.originalId);
  const upgradeCapId = normalizePackageId(handle.upgradeCapId);

  const built = validateBuilt(
    opts.built ??
      (await (await resolveBuildPackage(opts))(dir, {
        suiBin: opts.suiBin,
        buildEnv: opts.buildEnv,
        timeoutMs: opts.timeoutMs,
      })),
  );

  const tx = buildUpgradeTx(handle, built, { policy });
  journal(
    fork,
    `upgrading ${built.dir ? basename(built.dir) : basename(resolve(dir || '.'))} ` +
      `${previousLatestId} (original ${originalId}, cap ${upgradeCapId}, ` +
      `policy ${policy}, ${built.modules.length} module(s)) as ${actor.address}`,
  );
  const result = await actor.execute(tx, {
    gasBudget: opts.gasBudget ?? DEFAULT_UPGRADE_GAS_BUDGET,
  });
  const digest: string | undefined =
    typeof result?.digest === 'string' ? result.digest : undefined;
  const effects = result?.effects ?? result;

  const { packageId } = parseUpgradeEffects(result, handle);
  if (!packageId) {
    throw new Error(
      'ForkSUI upgradePackage: upgrade executed' +
        (digest ? ` (digest ${digest})` : '') +
        ' but no new package object (PACKAGE_WRITE / Immutable owner) was ' +
        'found in effects.changedObjects. The UpgradeCap on the fork now ' +
        'points at the new package — re-derive latestId from the cap ' +
        `(${upgradeCapId}) before retrying; do not re-run blindly. ` +
        'Effects head: ' +
        JSON.stringify(effects, (_k, v) =>
          typeof v === 'bigint' ? v.toString() : v,
        )?.slice(0, 800),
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
  if (typeof handle.version === 'number') handle.version += 1;

  journal(
    fork,
    `upgraded original=${originalId} ${previousLatestId} -> ${packageId} ` +
      `cap=${upgradeCapId} upgrader=${actor.address}`,
    digest,
  );

  let recordPath: string | undefined;
  if (opts.recordPath !== null) {
    recordPath = resolve(
      opts.recordPath ?? join(process.cwd(), '.forksui', 'Pub.fork.toml'),
    );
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
      build_digest:
        built.digestHex ?? `0x${Buffer.from(digestBytes(built)).toString('hex')}`,
      fork_rpc: fork?.rpcUrl,
      forked_at_checkpoint: checkpoint,
      upgraded_at: new Date().toISOString(),
      note: 'fork-local upgrade; not a mainnet deployment',
    };
    await mkdir(dirname(recordPath), { recursive: true });
    const lines = ['[[upgrade]]'];
    for (const [key, value] of Object.entries(fields)) {
      if (value !== undefined) lines.push(`${key} = ${JSON.stringify(value)}`);
    }
    lines.push('');
    await appendFile(recordPath, lines.join('\n'), 'utf8');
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
  };
}
