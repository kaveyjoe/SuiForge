/**
 * ForkSUI Move publish + call subsystem (DECISION §1.8, CONTRACTS §F).
 *
 * Move testing on a mainnet fork is a core ForkSUI surface: publish a new
 * (attacker/test) package onto forked mainnet state, then call it against
 * real mainnet objects (Clock 0x6, real coins, real protocol packages) in
 * multi-transaction sequences.
 *
 * Safety model — read before touching this file:
 *  - The Sui CLI is used as a COMPILER ONLY: `sui move build
 *    --dump-bytecode-as-base64`. We NEVER run `sui client publish` /
 *    `sui client upgrade`. A fork keeps mainnet chain identity, so the CLI
 *    believes the fork IS mainnet and a client publish would overwrite the
 *    user's real Published.toml [mainnet] entry (DECISION §1.8). The
 *    Publish PTB is built and submitted by ForkSUI itself, over the fork's
 *    loopback gRPC endpoint, via Actor.execute (empty signatures).
 *  - Publish records go to `.forksui/Pub.fork.toml` ONLY. Nothing in this
 *    module reads or writes Published.toml; buildPackage() hash-guards it
 *    (before/after) and throws if the compiler touched it.
 *  - `--no-tree-shaking` is passed to the compiler: by default tree-shaking
 *    "makes calls to the RPC" (sui CLI help) — a compiler invocation from
 *    ForkSUI must never talk to a network endpoint, let alone mainnet.
 *    Keeping all dependencies in the output is also what a publish PTB
 *    wants (framework linkage 0x1/0x2 included).
 *  - `--build-env mainnet` is tried first (linkage against mainnet
 *    addresses is the whole point on a mainnet fork); older CLIs that do
 *    not support the flag are retried without it.
 *
 * Exact state, exact execution — not exact network, time, randomness, or
 * economics. A package published here exists only on the fork; its ID,
 * versions and digests are fork-local artifacts.
 */
import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import { accessSync, constants as fsConstants, existsSync } from 'node:fs';
import { appendFile, mkdir, readFile } from 'node:fs/promises';
import { homedir } from 'node:os';
import { basename, dirname, join, resolve } from 'node:path';
import { Transaction } from '@mysten/sui/transactions';
import { SUI_COIN_TYPE, fetchBalance, selectGasCoins } from '../sdk/index.js';

// ---------------------------------------------------------------------------
// Types (structural: SDK Actor/Fork are built in parallel; code to shape)
// ---------------------------------------------------------------------------

/** Minimal Actor shape (src/sdk Actor satisfies this). */
export interface MoveActor {
  address: string;
  execute(tx: any, opts?: any): Promise<any>;
}

/** Minimal Fork shape (src/sdk Fork satisfies this). All fields optional
 *  so publishPackage also works with a bare { client } / journal-less fork. */
export interface MoveFork {
  client?: any;
  rpcUrl?: string;
  journal?: unknown[];
  taint?: unknown[];
  currentPhase?: string;
  logJournal?: (kind: string, detail: string, digest?: string) => void;
  logTaint?: (kind: any, detail: string) => void;
  status?: () => Promise<any>;
}

export interface BuildPackageOptions {
  /** Explicit sui CLI path. Default discovery: $FORKSUI_SUI, PATH `sui`,
   *  then the documented dev fallback (see findSuiBinary). */
  suiBin?: string;
  /** Build environment passed as --build-env. Default 'mainnet'.
   *  Pass null to never pass the flag. */
  buildEnv?: string | null;
  /** Compiler timeout. Default 300_000 ms (first build fetches/compiles
   *  framework dependencies on some setups). */
  timeoutMs?: number;
}

export interface BuiltPackage {
  /** Base64 module bytecode, exactly as the compiler emitted it.
   *  tx.publish({ modules }) accepts these strings directly. */
  modules: string[];
  /** Dependency package IDs (padded 0x…), e.g. MoveStdlib 0x1, Sui 0x2. */
  dependencies: string[];
  /** Package digest bytes exactly as emitted by the compiler. */
  digest: number[];
  /** digest as 0x-prefixed hex, for records/logs. */
  digestHex: string;
  /** Absolute package directory that was built. */
  dir: string;
  /** sui binary that was used. */
  suiBin: string;
  /** True when --build-env was accepted; false on the fallback retry. */
  usedBuildEnv: boolean;
  /** Compiler stderr (INCLUDING DEPENDENCY … / BUILDING … lines). */
  stderr: string;
}

export interface PublishOptions extends BuildPackageOptions {
  /** Pre-built package (skip compilation). */
  built?: BuiltPackage;
  /** Where to append the publish record. Default:
   *  <cwd>/.forksui/Pub.fork.toml. Pass null to skip recording. */
  recordPath?: string | null;
  /** Gas budget for the publish PTB. When unset, DEFAULT_PUBLISH_GAS_BUDGET
   *  is preset on the transaction together with the actor's gas coins
   *  (see publishPackage: publish computation alone measured
   *  1,030,100,000 MIST at gas price 100 for the move-counter example on
   *  the fork @354795672, charged largely against address balance). */
  gasBudget?: bigint | number;
}

export interface PublishResult {
  packageId: string;
  upgradeCapId?: string;
  digest?: string;
  effects: any;
  /** Full execute() result (digest, effects, events, balanceChanges…). */
  result: any;
  built: BuiltPackage;
  /** Path of the .forksui/Pub.fork.toml record, if written. */
  recordPath?: string;
}

export interface MoveCallSpec {
  packageId: string;
  module: string;
  /** Entry/public function name. `function` is the contract spelling;
   *  `fn` is accepted as an alias. */
  function?: string;
  fn?: string;
  typeArguments?: string[];
  /**
   * Build the argument list. Receives the Transaction so callers can use
   * tx.object(id), tx.pure.u64(n), tx.splitCoins(tx.gas, [n]), … and
   * return the argument array. May also be a ready-made array.
   */
  args?: ((tx: Transaction) => any[]) | any[];
  /** Alias for `args` (CONTRACTS §F spelling). */
  arguments?: ((tx: Transaction) => any[]) | any[];
}

/**
 * Publish budget request: 2 SUI. Measured on the fork @354795672
 * publishing examples/move-counter (1 module, ~1.2 KB bytecode):
 * computationCost 1,030,100,000 MIST at gas price 100, storageCost
 * 15,633,200 MIST. A 500M budget aborts InsufficientGas. Unused budget
 * is not spent; the budget is capped at the actor's total SUI balance
 * (coin objects + address balance) when that can be read.
 */
export const DEFAULT_PUBLISH_GAS_BUDGET = 2_000_000_000n;

/** The real mainnet Clock shared object. */
export const CLOCK_OBJECT_ID =
  '0x0000000000000000000000000000000000000000000000000000000000000006';

// ---------------------------------------------------------------------------
// sui binary discovery
// ---------------------------------------------------------------------------

/**
 * Dev fallback, documented per task spec: the toolchain binary used by
 * this repo's own e2e in the dev VM. It is only used when $FORKSUI_SUI is
 * unset and no `sui` is on PATH, and only if the file actually exists —
 * on a user machine this path simply won't be there.
 */
const DEV_FALLBACK_SUI = join(
  homedir(),
  'workspace/bug-bounty/cetus/toolchain/sui',
);

function isExecutable(path: string): boolean {
  try {
    accessSync(path, fsConstants.X_OK);
    return true;
  } catch {
    return false;
  }
}

function onPath(name: string): string | null {
  for (const dir of (process.env.PATH ?? '').split(':')) {
    if (!dir) continue;
    const candidate = join(dir, name);
    if (isExecutable(candidate)) return candidate;
  }
  return null;
}

/**
 * Discover the sui CLI used as compiler. Order:
 *   1. explicit argument, 2. $FORKSUI_SUI, 3. `sui` on PATH,
 *   4. documented dev fallback ~/workspace/bug-bounty/cetus/toolchain/sui
 *      (only if it exists; never on end-user machines).
 * Returns null when nothing is found — buildPackage turns that into an
 * actionable error. The binary is only ever invoked as `sui move build`;
 * see the module header for why `sui client …` is never run.
 */
export function findSuiBinary(explicit?: string): string | null {
  if (explicit) return explicit;
  const env = process.env.FORKSUI_SUI;
  if (env) return env;
  const pathHit = onPath('sui');
  if (pathHit) return pathHit;
  if (existsSync(DEV_FALLBACK_SUI) && isExecutable(DEV_FALLBACK_SUI)) {
    return DEV_FALLBACK_SUI;
  }
  return null;
}

// ---------------------------------------------------------------------------
// buildPackage
// ---------------------------------------------------------------------------

function runCompiler(
  suiBin: string,
  args: string[],
  timeoutMs: number,
): Promise<{ stdout: string; stderr: string }> {
  return new Promise((resolvePromise, reject) => {
    execFile(
      suiBin,
      args,
      { timeout: timeoutMs, maxBuffer: 64 * 1024 * 1024 },
      (err: any, stdout: string, stderr: string) => {
        if (err) {
          err.stdout = stdout;
          err.stderr = stderr;
          reject(err);
        } else {
          resolvePromise({ stdout, stderr });
        }
      },
    );
  });
}

/** sha256 of a file, or null when it does not exist. */
export async function hashFileIfExists(path: string): Promise<string | null> {
  try {
    const bytes = await readFile(path);
    return createHash('sha256').update(bytes).digest('hex');
  } catch (err: any) {
    if (err?.code === 'ENOENT') return null;
    throw err;
  }
}

function looksLikeUnsupportedBuildEnv(err: any): boolean {
  const text = `${err?.stderr ?? ''}\n${err?.stdout ?? ''}\n${err?.message ?? ''}`;
  return /build-env|build_env|unexpected argument|unrecognized|unknown argument/i.test(
    text,
  );
}

function parseBuildOutput(stdout: string, dir: string): {
  modules: string[];
  dependencies: string[];
  digest: number[];
} {
  // The compiler prints the JSON object on stdout; be tolerant of any
  // leading/trailing noise by extracting the outermost { … }.
  const start = stdout.indexOf('{');
  const end = stdout.lastIndexOf('}');
  if (start < 0 || end <= start) {
    throw new Error(
      `ForkSUI buildPackage: sui move build produced no JSON for ${dir}. ` +
        `stdout head: ${JSON.stringify(stdout.slice(0, 400))}`,
    );
  }
  let parsed: any;
  try {
    parsed = JSON.parse(stdout.slice(start, end + 1));
  } catch (err) {
    throw new Error(
      `ForkSUI buildPackage: could not parse sui move build JSON for ${dir}: ` +
        `${err instanceof Error ? err.message : String(err)}`,
    );
  }
  const modules = parsed?.modules;
  const dependencies = parsed?.dependencies;
  const digest = parsed?.digest;
  if (
    !Array.isArray(modules) ||
    modules.length === 0 ||
    !modules.every((m: unknown) => typeof m === 'string' && m.length > 0)
  ) {
    throw new Error(
      `ForkSUI buildPackage: ${dir} compiled to no modules ` +
        `(modules=${JSON.stringify(modules)?.slice(0, 200)}). ` +
        'Check sources/ contains at least one module.',
    );
  }
  if (
    !Array.isArray(dependencies) ||
    !dependencies.every((d: unknown) => typeof d === 'string')
  ) {
    throw new Error(
      `ForkSUI buildPackage: malformed dependencies in build output for ${dir}: ` +
        JSON.stringify(dependencies)?.slice(0, 200),
    );
  }
  const digestBytes: number[] = Array.isArray(digest)
    ? digest.map((b: unknown) => Number(b))
    : typeof digest === 'string'
      ? Array.from(Buffer.from(digest.replace(/^0x/, ''), 'hex'))
      : [];
  return { modules, dependencies, digest: digestBytes };
}

/**
 * Compile a Move package with the sui CLI as compiler only:
 *   sui move build --dump-bytecode-as-base64 --no-tree-shaking
 *                  --build-env mainnet --path <dir>
 * Retries without --build-env when the installed CLI rejects the flag.
 * NEVER runs `sui client publish`. Hash-guards <dir>/Published.toml:
 * if compilation created or modified it, this throws — that file is the
 * user's real mainnet deployment record and ForkSUI must not touch it.
 */
export async function buildPackage(
  dir: string,
  opts: BuildPackageOptions = {},
): Promise<BuiltPackage> {
  const absDir = resolve(dir);
  if (!existsSync(join(absDir, 'Move.toml'))) {
    throw new Error(
      `ForkSUI buildPackage: no Move.toml in ${absDir} — ` +
        'pass the Move package directory (the one containing Move.toml).',
    );
  }
  const suiBin = findSuiBinary(opts.suiBin);
  if (!suiBin) {
    throw new Error(
      'ForkSUI buildPackage: no sui CLI found. Install the Sui CLI ' +
        '(https://docs.sui.io/guides/developer/getting-started/sui-install), ' +
        'put `sui` on PATH, or set FORKSUI_SUI=/path/to/sui. ' +
        'ForkSUI uses it as a compiler only (`sui move build`), never ' +
        '`sui client publish`.',
    );
  }
  const buildEnv = opts.buildEnv === undefined ? 'mainnet' : opts.buildEnv;
  const timeoutMs = opts.timeoutMs ?? 300_000;
  const publishedToml = join(absDir, 'Published.toml');
  const hashBefore = await hashFileIfExists(publishedToml);

  const baseArgs = [
    'move',
    'build',
    '--dump-bytecode-as-base64',
    '--no-tree-shaking',
    '--path',
    absDir,
  ];
  let stdout: string;
  let stderr: string;
  let usedBuildEnv = false;
  try {
    const args =
      buildEnv === null ? baseArgs : [...baseArgs, '--build-env', buildEnv];
    ({ stdout, stderr } = await runCompiler(suiBin, args, timeoutMs));
    usedBuildEnv = buildEnv !== null;
  } catch (err: any) {
    if (buildEnv !== null && looksLikeUnsupportedBuildEnv(err)) {
      // Older CLI without --build-env: retry without it. Any other
      // failure (real compile error) must surface, not be retried away.
      try {
        ({ stdout, stderr } = await runCompiler(suiBin, baseArgs, timeoutMs));
        usedBuildEnv = false;
      } catch (retryErr: any) {
        throw compilerError(suiBin, absDir, retryErr);
      }
    } else {
      throw compilerError(suiBin, absDir, err);
    }
  }

  const hashAfter = await hashFileIfExists(publishedToml);
  if (hashAfter !== hashBefore) {
    throw new Error(
      `ForkSUI buildPackage: REFUSING — compilation ` +
        `${hashBefore === null ? 'created' : 'modified'} ${publishedToml}. ` +
        'Published.toml is your real mainnet deployment record; ForkSUI ' +
        'records fork publishes in .forksui/Pub.fork.toml only. ' +
        'Restore Published.toml from version control and report this.',
    );
  }

  const { modules, dependencies, digest } = parseBuildOutput(stdout, absDir);
  return {
    modules,
    dependencies,
    digest,
    digestHex: `0x${Buffer.from(digest).toString('hex')}`,
    dir: absDir,
    suiBin,
    usedBuildEnv,
    stderr,
  };
}

function compilerError(suiBin: string, dir: string, err: any): Error {
  const detail = [err?.stderr, err?.stdout]
    .filter((s) => typeof s === 'string' && s.trim().length > 0)
    .join('\n')
    .trim();
  const hint =
    err?.code === 'ENOENT'
      ? ` (binary not found/executable: ${suiBin} — set FORKSUI_SUI or pass { suiBin })`
      : err?.killed
        ? ' (compiler timed out — first builds can be slow; raise { timeoutMs })'
        : '';
  return new Error(
    `ForkSUI buildPackage: \`sui move build\` failed for ${dir}${hint}` +
      (detail ? `:\n${detail.slice(0, 4000)}` : `: ${err?.message ?? err}`),
  );
}

// ---------------------------------------------------------------------------
// Effects parsing (package / UpgradeCap discovery)
// ---------------------------------------------------------------------------

// gRPC enum values (sui.rpc.v2): OutputObjectState.PACKAGE_WRITE = 3,
// OwnerKind.IMMUTABLE = 4, IdOperation.CREATED = 2. String forms appear
// in JSON-RPC-shaped effects. Handle both; never guess from position.
const PACKAGE_WRITE = 3;
const OWNER_IMMUTABLE = 4;
const ID_CREATED = 2;

function changedObjectsOf(result: any): any[] {
  const buckets = [
    result?.effects?.changedObjects,
    result?.effects?.created,
    result?.changedObjects,
    result?.objectChanges,
  ];
  for (const bucket of buckets) {
    if (Array.isArray(bucket) && bucket.length > 0) return bucket;
  }
  return [];
}

function objectIdOf(entry: any): string | undefined {
  const id = entry?.objectId ?? entry?.id ?? entry?.object_id;
  return typeof id === 'string' && id.startsWith('0x') ? id : undefined;
}

function typeOf(entry: any): string {
  return String(entry?.objectType ?? entry?.type ?? entry?.object_type ?? '');
}

function isCreated(entry: any): boolean {
  return (
    entry?.idOperation === ID_CREATED ||
    entry?.idOperation === 'CREATED' ||
    entry?.type === 'created' ||
    entry?.inputState === 1 || // DOES_NOT_EXIST
    entry?.inputState === 'DOES_NOT_EXIST'
  );
}

function isPackageEntry(entry: any): boolean {
  const owner = entry?.outputOwner ?? entry?.owner;
  return (
    entry?.outputState === PACKAGE_WRITE ||
    entry?.outputState === 'PACKAGE_WRITE' ||
    owner?.kind === OWNER_IMMUTABLE ||
    owner?.kind === 'IMMUTABLE' ||
    owner === 'Immutable' ||
    owner?.$kind === 'Immutable' ||
    typeOf(entry) === 'package'
  );
}

function ownerAddressOf(entry: any): string | undefined {
  const owner = entry?.outputOwner ?? entry?.owner;
  if (!owner || typeof owner !== 'object') return undefined;
  const addr =
    owner.address ??
    owner.AddressOwner ??
    (owner.$kind === 'AddressOwner' ? owner.AddressOwner : undefined);
  return typeof addr === 'string' ? addr : undefined;
}

function normalizeId(id: string): string {
  return `0x${id.replace(/^0x/i, '').toLowerCase().padStart(64, '0')}`;
}

async function lookupObjectTypes(
  fork: MoveFork | null | undefined,
  ids: string[],
): Promise<Map<string, string>> {
  const types = new Map<string, string>();
  const core = fork?.client?.core ?? fork?.client;
  if (!core || ids.length === 0) return types;
  try {
    if (typeof core.getObjects === 'function') {
      const res = await core.getObjects({ objectIds: ids });
      for (const obj of res?.objects ?? []) {
        if (!obj || obj instanceof Error) continue;
        const id = obj.id ?? obj.objectId;
        const type = obj.type ?? obj.objectType;
        if (typeof id === 'string' && typeof type === 'string') {
          types.set(normalizeId(id), type);
        }
      }
    } else if (typeof core.getObject === 'function') {
      for (const id of ids) {
        const res = await core.getObject({ objectId: id });
        const obj = res?.object ?? res;
        const type = obj?.type ?? obj?.objectType;
        if (typeof type === 'string') types.set(normalizeId(id), type);
      }
    }
  } catch {
    // Type lookup is best-effort enrichment; effects alone usually decide.
  }
  return types;
}

/**
 * Extract { packageId, upgradeCapId } from an executed publish result.
 * Package: the changed object with PACKAGE_WRITE output state / Immutable
 * owner / type 'package'. UpgradeCap: a created object whose type ends
 * ::package::UpgradeCap (from effects objectType when present, else a
 * getObjects lookup via the fork client), preferring one owned by
 * `actorAddress`. Exported for tests and for callers composing their own
 * publish PTBs.
 */
export async function parsePublishEffects(
  result: any,
  opts: { fork?: MoveFork | null; actorAddress?: string } = {},
): Promise<{ packageId?: string; upgradeCapId?: string }> {
  const changed = changedObjectsOf(result);
  let packageId: string | undefined;
  for (const entry of changed) {
    if (isPackageEntry(entry)) {
      packageId = objectIdOf(entry);
      if (packageId) break;
    }
  }

  const created = changed.filter((e) => isCreated(e) && objectIdOf(e));
  const needTypes = created
    .filter((e) => !typeOf(e))
    .map((e) => objectIdOf(e) as string);
  const lookedUp = await lookupObjectTypes(opts.fork, needTypes);
  const typeFor = (entry: any): string =>
    typeOf(entry) || lookedUp.get(normalizeId(objectIdOf(entry) as string)) || '';

  if (!packageId) {
    for (const entry of created) {
      if (typeFor(entry) === 'package') {
        packageId = objectIdOf(entry);
        break;
      }
    }
  }

  const caps = created.filter((e) =>
    /::package::UpgradeCap$/.test(typeFor(e)),
  );
  let upgradeCapId: string | undefined;
  if (caps.length > 0) {
    const wanted = opts.actorAddress
      ? normalizeId(opts.actorAddress)
      : undefined;
    const owned = wanted
      ? caps.find((e) => {
          const owner = ownerAddressOf(e);
          return owner !== undefined && normalizeId(owner) === wanted;
        })
      : undefined;
    upgradeCapId = objectIdOf(owned ?? caps[0]);
  }
  return { packageId, upgradeCapId };
}

// ---------------------------------------------------------------------------
// publishPackage
// ---------------------------------------------------------------------------

function journal(
  fork: MoveFork | null | undefined,
  kind: string,
  detail: string,
  digest?: string,
): void {
  try {
    fork?.logJournal?.(kind, detail, digest);
  } catch {
    // Journaling must never fail a publish that already executed.
  }
}

async function appendPublishRecord(
  recordPath: string,
  fields: Record<string, string | undefined>,
): Promise<void> {
  await mkdir(dirname(recordPath), { recursive: true });
  const lines = ['[[publish]]'];
  for (const [key, value] of Object.entries(fields)) {
    if (value !== undefined) {
      lines.push(`${key} = ${JSON.stringify(value)}`);
    }
  }
  lines.push('');
  await appendFile(recordPath, lines.join('\n'), 'utf8');
}

/**
 * Publish a Move package onto the fork:
 *   build (compiler only) -> PTB tx.publish({modules, dependencies})
 *   + transfer the UpgradeCap to the actor -> actor.execute(tx)
 *   (empty signatures; impersonation taint is logged by Actor itself).
 * Records the publish in .forksui/Pub.fork.toml (never Published.toml)
 * and journals it on the fork when available.
 *
 * The published package exists ONLY on the fork. Its ID is a fork-local
 * artifact; linkage is against the real mainnet framework (0x1/0x2) and
 * any mainnet dependencies the package was built against.
 */
export async function publishPackage(
  fork: MoveFork | null,
  actor: MoveActor,
  dir: string,
  opts: PublishOptions = {},
): Promise<PublishResult> {
  if (!actor || typeof actor.execute !== 'function' || !actor.address) {
    throw new Error(
      'ForkSUI publishPackage: actor must be an SDK Actor ' +
        '(fork.as(address) / fork.ephemeral()) with address + execute().',
    );
  }
  const built = opts.built ?? (await buildPackage(dir, opts));

  const tx = new Transaction();
  const [upgradeCap] = tx.publish({
    modules: built.modules,
    dependencies: built.dependencies,
  });
  tx.transferObjects([upgradeCap as any], actor.address);

  // Preset gas payment + budget on the PTB. Actor.execute caps an
  // unpreset budget at the selected gas coins' total, but a seeded
  // mainnet actor may hold almost all its SUI as address balance
  // (SIP-58): the Gate0 actor @354795672 holds 109 SUI total but only
  // 32,604,000 MIST in coin objects, while publish computation alone
  // measured 1,030,100,000 MIST. With gas payment preset to the actor's
  // coin objects and a budget backed by coin objects + address balance,
  // the fork charges the difference against address balance (verified
  // e2e: publish succeeded, packageId parsed from effects). Actor
  // respects preset payment/budget/price. Without a fork client we
  // fall back to Actor's own gas selection.
  const desiredBudget =
    opts.gasBudget !== undefined
      ? BigInt(opts.gasBudget)
      : DEFAULT_PUBLISH_GAS_BUDGET;
  if (fork?.client) {
    try {
      const coins = await selectGasCoins(fork.client, actor.address);
      if (coins.length > 0) {
        const coinTotal = coins.reduce((sum, c) => sum + c.balance, 0n);
        let available = coinTotal;
        try {
          // getAllBalances total includes coin objects + address balance.
          const total = await fetchBalance(
            fork as any,
            actor.address,
            SUI_COIN_TYPE,
          );
          if (total > available) available = total;
        } catch {
          // Balance read is seed-bounded/best-effort; coin total stands.
        }
        const budget =
          available > 0n && available < desiredBudget
            ? available
            : desiredBudget;
        tx.setGasPayment(
          coins.slice(0, 256).map((c) => ({
            objectId: c.objectId,
            version: c.version,
            digest: c.digest,
          })),
        );
        tx.setGasPrice(100);
        tx.setGasBudget(budget);
      }
    } catch {
      // Gas pre-selection is best-effort; Actor.execute will select and
      // surface its own clear error if the actor cannot pay.
    }
  }

  journal(
    fork,
    'move-publish',
    `publishing ${basename(built.dir)} (${built.modules.length} module(s), ` +
      `deps ${built.dependencies.join(',') || 'none'}, digest ${built.digestHex}) ` +
      `as ${actor.address}`,
  );
  const result = await actor.execute(tx, {
    gasBudget: opts.gasBudget ?? DEFAULT_PUBLISH_GAS_BUDGET,
  });
  const digest: string | undefined =
    typeof result?.digest === 'string' ? result.digest : undefined;
  const effects = result?.effects ?? result;

  const { packageId, upgradeCapId } = await parsePublishEffects(result, {
    fork,
    actorAddress: actor.address,
  });
  if (!packageId) {
    throw new Error(
      'ForkSUI publishPackage: publish executed' +
        (digest ? ` (digest ${digest})` : '') +
        ' but no package object (PACKAGE_WRITE / Immutable owner) was ' +
        'found in effects.changedObjects. Effects head: ' +
        JSON.stringify(effects, (_k, v) =>
          typeof v === 'bigint' ? v.toString() : v,
        )?.slice(0, 800),
    );
  }

  journal(
    fork,
    'move-publish',
    `published ${basename(built.dir)} packageId=${packageId}` +
      (upgradeCapId ? ` upgradeCapId=${upgradeCapId}` : ' upgradeCapId=unknown') +
      ` publisher=${actor.address}`,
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
      // Record without checkpoint rather than failing the publish.
    }
    await appendPublishRecord(recordPath, {
      package: basename(built.dir),
      package_dir: built.dir,
      package_id: packageId,
      upgrade_cap_id: upgradeCapId,
      publisher: actor.address,
      digest,
      build_digest: built.digestHex,
      fork_rpc: fork?.rpcUrl,
      forked_at_checkpoint: checkpoint,
      published_at: new Date().toISOString(),
      note: 'fork-local publish; not a mainnet deployment',
    });
  }

  return { packageId, upgradeCapId, digest, effects, result, built, recordPath };
}

// ---------------------------------------------------------------------------
// moveCall helpers
// ---------------------------------------------------------------------------

function resolveCallSpec(spec: MoveCallSpec): {
  packageId: string;
  module: string;
  fn: string;
  typeArguments?: string[];
  argsBuilder?: ((tx: Transaction) => any[]) | any[];
} {
  const fn = spec.function ?? spec.fn;
  if (!spec.packageId || !spec.module || !fn) {
    throw new Error(
      'ForkSUI moveCall: spec needs { packageId, module, function } ' +
        `(got packageId=${JSON.stringify(spec.packageId)}, ` +
        `module=${JSON.stringify(spec.module)}, function=${JSON.stringify(fn)})`,
    );
  }
  return {
    packageId: spec.packageId,
    module: spec.module,
    fn,
    typeArguments: spec.typeArguments,
    argsBuilder: spec.args ?? spec.arguments,
  };
}

/**
 * Build (but do not execute) a PTB containing one Move call. Compose
 * further commands on the returned Transaction, or hand it to
 * actor.execute(tx). Arguments are built by the `args` callback so
 * tx.object / tx.pure / tx.splitCoins(tx.gas, …) all work:
 *
 *   const tx = buildMoveCallTx({
 *     packageId, module: 'counter', function: 'deposit',
 *     args: (tx) => {
 *       const [coin] = tx.splitCoins(tx.gas, [1_000_000]);
 *       return [tx.object(counterId), coin];
 *     },
 *   });
 *   await actor.execute(tx);
 */
export function buildMoveCallTx(
  spec: MoveCallSpec,
  tx: Transaction = new Transaction(),
): Transaction {
  const { packageId, module, fn, typeArguments, argsBuilder } =
    resolveCallSpec(spec);
  const args =
    typeof argsBuilder === 'function'
      ? argsBuilder(tx)
      : (argsBuilder ?? []);
  tx.moveCall({
    package: packageId,
    module,
    function: fn,
    typeArguments,
    arguments: args,
  });
  return tx;
}

/**
 * Build and execute one Move call as `actor`. Resolves with the executed
 * result {digest, effects, events, balanceChanges}; Move aborts throw
 * (SDK TransactionAbortError) — assert them with expectAbort from the SDK.
 *
 *   await moveCall(actor, {
 *     packageId, module: 'counter', function: 'increment_by',
 *     args: (tx) => [tx.object(counterId), tx.pure.u64(41)],
 *   });
 */
export async function moveCall(
  actor: MoveActor,
  spec: MoveCallSpec,
  opts?: { gasBudget?: bigint | number },
): Promise<any> {
  if (!actor || typeof actor.execute !== 'function') {
    throw new Error('ForkSUI moveCall: actor must have execute() (SDK Actor).');
  }
  const tx = buildMoveCallTx(spec);
  return actor.execute(tx, opts);
}

/** CONTRACTS §F spelling. */
export const callEntry = moveCall;

// ---------------------------------------------------------------------------
// Object arguments for offline PTB building
// ---------------------------------------------------------------------------

/**
 * Why this exists: Actor.execute builds the PTB offline (no client —
 * tx resolution is unsupported with the gRPC client, Gate0 S6), so a bare
 * tx.object(id) for a shared/owned object fails at build time with
 * "No sui client passed to Transaction#build". Object arguments must be
 * fully-resolved refs: sharedObjectRef({objectId, initialSharedVersion,
 * mutable}) for shared objects, objectRef({objectId, version, digest})
 * for owned/immutable ones. resolveObjectArg fetches the object from the
 * fork and returns the right ref for a given Transaction.
 */
export async function resolveObjectArg(
  fork: MoveFork,
  tx: Transaction,
  objectId: string,
  opts: { mutable?: boolean } = {},
): Promise<any> {
  const core = fork?.client?.core ?? fork?.client;
  if (!core || typeof core.getObjects !== 'function') {
    throw new Error(
      'ForkSUI resolveObjectArg: fork.client.core.getObjects is unavailable',
    );
  }
  const res = await core.getObjects({ objectIds: [objectId] });
  const obj = res?.objects?.[0];
  if (!obj || obj instanceof Error) {
    throw new Error(
      `ForkSUI resolveObjectArg: object ${objectId} not found on fork` +
        (obj?.message ? `: ${obj.message}` : '') +
        ' (seed it at fork start if it is a mainnet object)',
    );
  }
  const owner = obj.owner ?? {};
  const initialSharedVersion =
    owner.Shared?.initialSharedVersion ??
    owner.shared?.initialSharedVersion ??
    owner.initialSharedVersion ??
    (owner.$kind === 'Shared' ? owner.Shared?.initialSharedVersion : undefined);
  if (initialSharedVersion !== undefined) {
    return tx.sharedObjectRef({
      objectId,
      initialSharedVersion: String(initialSharedVersion),
      mutable: opts.mutable ?? true,
    });
  }
  return tx.objectRef({
    objectId,
    version: String(obj.version),
    digest: String(obj.digest),
  });
}

/**
 * Argument for the real mainnet Clock (0x6): a shared object with
 * initialSharedVersion 1, read-only. No fork lookup needed.
 *   args: (tx) => [counterArg, clockArg(tx)]
 */
export function clockArg(tx: Transaction): any {
  return tx.sharedObjectRef({
    objectId: CLOCK_OBJECT_ID,
    initialSharedVersion: '1',
    mutable: false,
  });
}

export * from './upgrade.js';
export * from './ptb-helpers.js';
