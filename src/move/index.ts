/**
 * SuiForge Move publish + call subsystem .
 *
 * Move testing on a mainnet fork is a core SuiForge surface: publish a new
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
 *    Publish PTB is built and submitted by SuiForge itself, over the fork's
 *    loopback gRPC endpoint, via Actor.execute (empty signatures).
 *  - Publish records go to `.suiforge/Pub.fork.toml` by default; an
 *    explicit recordPath is refused (preflight, before build/execute)
 *    if it is, resolves to, or hardlinks Published.toml, and a leaf
 *    symlink record target is never followed. buildPackage() hash-guards
 *    Published.toml (before/after, including compiler-error paths) and
 *    throws if the compiler touched it.
 *  - `--no-tree-shaking` is passed to the compiler: by default tree-shaking
 *    "makes calls to the RPC" (sui CLI help) — a compiler invocation from
 *    SuiForge must never talk to a network endpoint, let alone mainnet.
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
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { homedir, tmpdir } from 'node:os';
import { basename, join, resolve } from 'node:path';
import { Transaction } from '@mysten/sui/transactions';
import {
  SUI_COIN_TYPE,
  fetchBalance,
  fetchObjects,
  selectGasCoins,
} from '../sdk/index.js';
import {
  assertNotPublishedToml,
  assertSafeLeaf,
  assertSafeManagedPath,
  safeAppendFile,
} from '../fs/safe-write.js';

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
  /** Explicit sui CLI path. Default discovery: $SUIFORGE_SUI, PATH `sui`,
   *  then the documented dev fallback (see findSuiBinary). */
  suiBin?: string;
  /** Opt-in strictness (GAP 10): when set, the probed compiler version
   *  must equal this (a `-<suffix>` build suffix on the probed version
   *  still matches, e.g. expected `1.85.3` accepts `1.85.3-abc123`), or
   *  buildPackage throws before compiling. Unset = record + proceed. */
  expectedSuiVersion?: string;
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
  /** Probed compiler version (`sui --version`), null when unprobeable.
   *  Recorded in journals/records for reproducibility (GAP 10); the
   *  binary *path* is deliberately not recorded there. */
  suiVersion: string | null;
  /** First line of `sui --version` output, when it ran. */
  suiVersionRaw?: string;
  /** True when --build-env was accepted; false on the fallback retry. */
  usedBuildEnv: boolean;
  /** Compiler stderr (INCLUDING DEPENDENCY … / BUILDING … lines). */
  stderr: string;
}

export interface PublishOptions extends BuildPackageOptions {
  /** Pre-built package (skip compilation). */
  built?: BuiltPackage;
  /** Where to append the publish record. Default:
   *  <cwd>/.suiforge/Pub.fork.toml. Pass null to skip recording. */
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
  /** Path of the .suiforge/Pub.fork.toml record, if written. */
  recordPath?: string;
  /** Non-fatal post-execute problems (e.g. record append failed after
   *  the publish executed — the publish DID happen; do not retry it). */
  warnings: string[];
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
  /** Alias for `args` . */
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
 * this repo's own e2e in the dev VM. It is only used when $SUIFORGE_SUI is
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

function onPath(
  name: string,
  env: Record<string, string | undefined>,
): string | null {
  for (const dir of (env.PATH ?? '').split(':')) {
    if (!dir) continue;
    const candidate = join(dir, name);
    if (isExecutable(candidate)) return candidate;
  }
  return null;
}

/**
 * Pinned Move compiler version (GAP 10), aligned with the engine pin
 * `mainnet-v1.85.3` (ENGINE_PIN in src/engine/index.ts) so compiler,
 * framework linkage and fork protocol tell one story. Duplicated as a
 * literal — importing the engine here risks a cycle and pulls the
 * engine module into every move consumer; a sync test pins the two
 * together. Builds with another compiler still work and are recorded;
 * bytecode reproducibility is only claimed against this version.
 */
export const SUI_COMPILER_PIN = '1.85.3';

export type SuiBinarySource = 'explicit' | 'env' | 'path' | 'dev-fallback';

export interface FindSuiBinaryOptions {
  /** Environment to consult for SUIFORGE_SUI / PATH (default process.env).
   *  Threading this makes doctor testable without mutating process.env. */
  env?: Record<string, string | undefined>;
  /** Set false to disable the dev-VM fallback (tests). Default true. */
  allowDevFallback?: boolean;
}

export function findSuiBinaryWithSource(
  explicit?: string,
  opts: FindSuiBinaryOptions = {},
): { path: string; source: SuiBinarySource } | null {
  const env = opts.env ?? process.env;
  // Explicit/env values are returned unverified, deliberately: a binary
  // the user named must be reported broken, never silently replaced by
  // a different compiler (same rule as SUIFORGE_ENGINE). Probe/build
  // surface the ENOENT with the named path.
  if (explicit) return { path: explicit, source: 'explicit' };
  if (env.SUIFORGE_SUI) return { path: env.SUIFORGE_SUI, source: 'env' };
  const pathHit = onPath('sui', env);
  if (pathHit) return { path: pathHit, source: 'path' };
  if (
    opts.allowDevFallback !== false &&
    existsSync(DEV_FALLBACK_SUI) &&
    isExecutable(DEV_FALLBACK_SUI)
  ) {
    return { path: DEV_FALLBACK_SUI, source: 'dev-fallback' };
  }
  return null;
}

/**
 * Discover the sui CLI used as compiler. Order:
 *   1. explicit argument, 2. $SUIFORGE_SUI, 3. `sui` on PATH,
 *   4. documented dev fallback ~/workspace/bug-bounty/cetus/toolchain/sui
 *      (only if it exists; never on end-user machines).
 * Returns null when nothing is found — buildPackage turns that into an
 * actionable error. The binary is only ever invoked as `sui move build`;
 * see the module header for why `sui client …` is never run.
 */
export function findSuiBinary(
  explicit?: string,
  opts: FindSuiBinaryOptions = {},
): string | null {
  return findSuiBinaryWithSource(explicit, opts)?.path ?? null;
}

export interface SuiCompilerInfo {
  path: string;
  source: SuiBinarySource;
  /** Parsed version (e.g. `1.85.3` or `1.85.3-abc123`), null when the
   *  binary could not be run or its output carried no version. */
  version: string | null;
  /** First line of `--version` output (truncated), null when it did not run. */
  raw: string | null;
  /** Why probing failed (spawn error / non-zero exit / unparseable). */
  error?: string;
}

/**
 * Probe the sui compiler's version. Never throws: returns null when no
 * binary is discoverable (compiler not installed — only needed for Move
 * publish/upgrade), otherwise an info object whose `version` is null
 * with `error` set when the named/discovered binary is broken. A
 * set-but-broken SUIFORGE_SUI is reported as that binary broken; it does
 * NOT fall through to PATH.
 */
export async function probeSuiCompiler(
  explicit?: string,
  opts: FindSuiBinaryOptions & { timeoutMs?: number } = {},
): Promise<SuiCompilerInfo | null> {
  const found = findSuiBinaryWithSource(explicit, opts);
  if (!found) return null;
  const timeoutMs = opts.timeoutMs ?? 5_000;
  const run = await new Promise<{
    ok: boolean;
    output: string;
    error?: string;
  }>((resolvePromise) => {
    const child = execFile(
      found.path,
      ['--version'],
      { timeout: timeoutMs, maxBuffer: 1024 * 1024 },
      (err, stdout, stderr) => {
        const output = `${stdout ?? ''}${stderr ? `\n${stderr}` : ''}`.trim();
        if (err) {
          const e = err as NodeJS.ErrnoException & {
            killed?: boolean;
            signal?: string;
          };
          const why = e.killed
            ? `timed out after ${timeoutMs}ms`
            : e.signal
              ? `killed by signal ${e.signal}`
              : typeof e.code === 'number'
                ? `exited with code ${e.code}`
                : (e.code ?? e.message);
          resolvePromise({ ok: false, output, error: String(why) });
        } else {
          resolvePromise({ ok: true, output });
        }
      },
    );
    child.stdin?.end(); // EOF: never block on an interactive prompt
  });
  const first = run.output.split('\n')[0]?.trim() ?? '';
  const raw = first ? (first.length > 200 ? `${first.slice(0, 200)}…` : first) : null;
  if (!run.ok) {
    return { path: found.path, source: found.source, version: null, raw, error: run.error };
  }
  const match = /(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)/.exec(run.output);
  if (!match) {
    return {
      path: found.path,
      source: found.source,
      version: null,
      raw,
      error: 'could not parse a version from --version output',
    };
  }
  return { path: found.path, source: found.source, version: match[1], raw };
}

/** Version equality with build-suffix tolerance: `1.85.3` matches
 *  `1.85.3-abc123`; an expected value carrying its own suffix must
 *  match exactly. */
export function suiVersionMatches(
  actual: string | null,
  expected: string,
): boolean {
  return (
    actual !== null &&
    (actual === expected || actual.startsWith(`${expected}-`))
  );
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
    const child = execFile(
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
    // Stdin EOF: the CLI must never block on an interactive prompt
    // (first run asks to create a sui config/keypair).
    child.stdin?.end();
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
  return /build-env|build_env|client\.config|unexpected argument|unrecognized|unknown argument/i.test(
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
      `SuiForge buildPackage: sui move build produced no JSON for ${dir}. ` +
        `stdout head: ${JSON.stringify(stdout.slice(0, 400))}`,
    );
  }
  let parsed: any;
  try {
    parsed = JSON.parse(stdout.slice(start, end + 1));
  } catch (err) {
    throw new Error(
      `SuiForge buildPackage: could not parse sui move build JSON for ${dir}: ` +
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
      `SuiForge buildPackage: ${dir} compiled to no modules ` +
        `(modules=${JSON.stringify(modules)?.slice(0, 200)}). ` +
        'Check sources/ contains at least one module.',
    );
  }
  if (
    !Array.isArray(dependencies) ||
    !dependencies.every((d: unknown) => typeof d === 'string')
  ) {
    throw new Error(
      `SuiForge buildPackage: malformed dependencies in build output for ${dir}: ` +
        JSON.stringify(dependencies)?.slice(0, 200),
    );
  }
  const digestBytes: number[] = Array.isArray(digest)
    ? digest.map((b: unknown) => Number(b))
    : typeof digest === 'string'
      ? Array.from(Buffer.from(digest.replace(/^0x/, ''), 'hex'))
      : [];
  // Wave 7: a malformed build output must fail HERE with the compiler
  // named, not as an opaque fork publish/upgrade abort. The real
  // compiler always emits a 32-byte digest and padded dependency IDs.
  if (
    digestBytes.length !== 32 ||
    !digestBytes.every((b) => Number.isInteger(b) && b >= 0 && b <= 255)
  ) {
    throw new Error(
      `SuiForge buildPackage: sui move build for ${dir} emitted a ` +
        `malformed digest (expected 32 bytes, got ${digestBytes.length}); ` +
        'refusing to publish/upgrade with it — check the sui CLI version ' +
        `(pinned ${SUI_COMPILER_PIN}) and the package sources.`,
    );
  }
  for (const dep of dependencies) {
    if (!/^0x[0-9a-fA-F]{1,64}$/.test(dep) || /^0x0+$/.test(dep)) {
      throw new Error(
        `SuiForge buildPackage: sui move build for ${dir} emitted a ` +
          `malformed dependency id ${JSON.stringify(dep)}; refusing to ` +
          'publish/upgrade with it.',
      );
    }
  }
  return { modules, dependencies, digest: digestBytes };
}

/**
 * Compile a Move package with the sui CLI as compiler only:
 *   sui move build --dump-bytecode-as-base64 --no-tree-shaking
 *                  --build-env mainnet --path <dir>
 * Retries without --build-env when the installed CLI rejects the flag.
 * NEVER runs `sui client publish`. Hash-guards <dir>/Published.toml:
 * if compilation created or modified it, this throws — that file is the
 * user's real mainnet deployment record and SuiForge must not touch it.
 */
export async function buildPackage(
  dir: string,
  opts: BuildPackageOptions = {},
): Promise<BuiltPackage> {
  const absDir = resolve(dir);
  if (!existsSync(join(absDir, 'Move.toml'))) {
    throw new Error(
      `SuiForge buildPackage: no Move.toml in ${absDir} — ` +
        'pass the Move package directory (the one containing Move.toml).',
    );
  }
  const suiBin = findSuiBinary(opts.suiBin);
  if (!suiBin) {
    throw new Error(
      'SuiForge buildPackage: no sui CLI found (needed only to compile ' +
        'Move for publish/upgrade). Install the pinned Sui CLI ' +
        `${SUI_COMPILER_PIN} ` +
        '(https://docs.sui.io/guides/developer/getting-started/sui-install), ' +
        'put `sui` on PATH, or set SUIFORGE_SUI=/path/to/sui. ' +
        'SuiForge uses it as a compiler only (`sui move build`), never ' +
        '`sui client publish`.',
    );
  }
  const buildEnv = opts.buildEnv === undefined ? 'mainnet' : opts.buildEnv;
  const timeoutMs = opts.timeoutMs ?? 300_000;
  // Probe BEFORE compiling (GAP 10): strict-mode mismatch must fail
  // before any bytecode is produced, and existing mock compilers that
  // record their last invocation's args keep seeing the build args.
  // Probe failure alone never fails the build — version records as null.
  const compiler = await probeSuiCompiler(suiBin);
  if (
    opts.expectedSuiVersion !== undefined &&
    !suiVersionMatches(compiler?.version ?? null, opts.expectedSuiVersion)
  ) {
    throw new Error(
      `SuiForge buildPackage: sui compiler version ` +
        `${compiler?.version ?? 'unknown'} does not match expected ` +
        `${opts.expectedSuiVersion} (binary: ${suiBin}` +
        `${compiler?.error ? `, probe: ${compiler.error}` : ''}); install ` +
        'the pinned Sui CLI or unset expectedSuiVersion — bytecode ' +
        'reproducibility is only claimed against the pinned compiler ' +
        `(${SUI_COMPILER_PIN})`,
    );
  }
  const publishedToml = join(absDir, 'Published.toml');
  const hashBefore = await hashFileIfExists(publishedToml);

  // Wave 7: isolate the compiler from the user's sui config. A first
  // `sui move build` on a fresh machine otherwise prompts to create
  // ~/.sui/sui_config and generates a real keypair — SuiForge must
  // neither hang on that prompt nor create/load real keys for a
  // compile. Point --client.config at a disposable temp file instead
  // (older CLIs rejecting the flag fall back, below).
  const configDir = await mkdtemp(join(tmpdir(), 'suiforge-sui-config-'));
  const bareArgs = [
    'move',
    'build',
    '--dump-bytecode-as-base64',
    '--no-tree-shaking',
    '--path',
    absDir,
  ];
  const isolatedArgs = [
    'move',
    '--client.config',
    join(configDir, 'client.yaml'),
    ...bareArgs.slice(1),
  ];
  const variants: { args: string[]; usedBuildEnv: boolean }[] = [];
  if (buildEnv !== null) {
    variants.push({
      args: [...isolatedArgs, '--build-env', buildEnv],
      usedBuildEnv: true,
    });
  }
  variants.push({ args: isolatedArgs, usedBuildEnv: false });
  if (buildEnv !== null) {
    variants.push({
      args: [...bareArgs, '--build-env', buildEnv],
      usedBuildEnv: true,
    });
  }
  variants.push({ args: bareArgs, usedBuildEnv: false });
  let stdout = '';
  let stderr = '';
  let usedBuildEnv = false;
  let compileFailure: Error | null = null;
  try {
    for (let i = 0; i < variants.length; i++) {
      try {
        ({ stdout, stderr } = await runCompiler(
          suiBin,
          variants[i].args,
          timeoutMs,
        ));
        usedBuildEnv = variants[i].usedBuildEnv;
        compileFailure = null;
        break;
      } catch (err: any) {
        // Older CLI without --build-env / --client.config: try the
        // next, plainer variant. Any other failure (real compile
        // error) must surface, not be retried away.
        if (i + 1 < variants.length && looksLikeUnsupportedBuildEnv(err)) {
          continue;
        }
        compileFailure = compilerError(suiBin, absDir, err);
        break;
      }
    }
  } finally {
    await rm(configDir, { recursive: true, force: true }).catch(() => {});
  }

  // GAP 9: the after-hash runs on EVERY path, compiler failure
  // included — a compiler (or wrapper) that modifies Published.toml
  // and then exits non-zero must not slip past undetected. Detection
  // only, deliberately: rewriting the user's file ourselves would be
  // another write through a possible link, so refuse + instruct
  // restore from version control. If the hash is unchanged the
  // original compiler error surfaces untouched; if it changed, the
  // REFUSING error wins and chains the compiler failure.
  let hashAfter: string | null;
  try {
    hashAfter = await hashFileIfExists(publishedToml);
  } catch (hashErr: any) {
    throw new Error(
      `SuiForge buildPackage: REFUSING — ${publishedToml} became ` +
        `unreadable during compilation (${hashErr?.message ?? hashErr}). ` +
        'Published.toml is your real mainnet deployment record; SuiForge ' +
        'records fork publishes in .suiforge/Pub.fork.toml only. ' +
        'Restore Published.toml from version control and report this.' +
        (compileFailure ? ` Compiler also failed: ${compileFailure.message}` : ''),
    );
  }
  if (hashAfter !== hashBefore) {
    throw new Error(
      `SuiForge buildPackage: REFUSING — compilation ` +
        `${hashBefore === null ? 'created' : 'modified'} ${publishedToml}. ` +
        'Published.toml is your real mainnet deployment record; SuiForge ' +
        'records fork publishes in .suiforge/Pub.fork.toml only. ' +
        'Restore Published.toml from version control and report this.' +
        (compileFailure ? ` Compiler also failed: ${compileFailure.message}` : ''),
    );
  }
  if (compileFailure) throw compileFailure;

  const { modules, dependencies, digest } = parseBuildOutput(stdout, absDir);
  return {
    modules,
    dependencies,
    digest,
    digestHex: `0x${Buffer.from(digest).toString('hex')}`,
    dir: absDir,
    suiBin,
    suiVersion: compiler?.version ?? null,
    suiVersionRaw: compiler?.raw ?? undefined,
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
      ? ` (binary not found/executable: ${suiBin} — set SUIFORGE_SUI or pass { suiBin })`
      : err?.killed
        ? ' (compiler timed out — first builds can be slow; raise { timeoutMs })'
        : '';
  return new Error(
    `SuiForge buildPackage: \`sui move build\` failed for ${dir}${hint}` +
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

interface RecordTarget {
  recordPath: string;
  /** Set for the default (managed) record path under cwd. */
  anchor?: string;
}

/**
 * GAP 9 preflight: resolve and validate the record target BEFORE any
 * compilation or execution, so a refusal never happens after the
 * publish has already executed (and opts.built cannot bypass it).
 * Refuses Published.toml in direct / case-variant / symlink / hardlink
 * form, a leaf-symlink record target, and — for the default managed
 * path — a planted `.suiforge` link. Returns undefined when recording
 * is disabled (recordPath: null). Creates nothing.
 */
function preflightRecordTarget(
  opts: { recordPath?: string | null },
  packageDirs: (string | undefined)[],
): RecordTarget | undefined {
  if (opts.recordPath === null) return undefined;
  const isDefault = opts.recordPath === undefined;
  const recordPath = resolve(
    opts.recordPath ?? join(process.cwd(), '.suiforge', 'Pub.fork.toml'),
  );
  for (const packageDir of packageDirs) {
    assertNotPublishedToml(recordPath, packageDir);
  }
  if (isDefault) {
    assertSafeManagedPath(recordPath, process.cwd());
    return { recordPath, anchor: process.cwd() };
  }
  assertSafeLeaf(recordPath);
  return { recordPath };
}

async function appendPublishRecord(
  target: RecordTarget,
  packageDir: string,
  fields: Record<string, string | undefined>,
): Promise<void> {
  const lines = ['[[publish]]'];
  for (const [key, value] of Object.entries(fields)) {
    if (value !== undefined) {
      lines.push(`${key} = ${JSON.stringify(value)}`);
    }
  }
  lines.push('');
  // Belt-and-braces re-check at append time (the path could have been
  // swapped since preflight); safeAppendFile never follows a leaf link
  // and, for the managed default, refuses a linked `.suiforge`.
  await safeAppendFile(target.recordPath, lines.join('\n'), {
    anchor: target.anchor,
    forbidPublishedToml: packageDir,
  });
}

/**
 * Publish a Move package onto the fork:
 *   build (compiler only) -> PTB tx.publish({modules, dependencies})
 *   + transfer the UpgradeCap to the actor -> actor.execute(tx)
 *   (empty signatures; impersonation taint is logged by Actor itself).
 * Records the publish in .suiforge/Pub.fork.toml (never Published.toml)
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
      'SuiForge publishPackage: actor must be an SDK Actor ' +
        '(fork.as(address) / fork.ephemeral()) with address + execute().',
    );
  }
  // Record-target preflight first: before compilation (opts.built
  // included) and before execute, so a Published.toml / symlink record
  // target refuses with nothing built and nothing executed.
  const recordTarget = preflightRecordTarget(opts, [resolve(dir), opts.built?.dir]);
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
      `deps ${built.dependencies.join(',') || 'none'}, digest ${built.digestHex}, ` +
      `compiler sui ${built.suiVersion ?? 'unknown'}) ` +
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
      'SuiForge publishPackage: publish executed' +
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

  const warnings: string[] = [];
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
      // Record without checkpoint rather than failing the publish.
    }
    try {
      await appendPublishRecord(recordTarget, built.dir, {
        package: basename(built.dir),
        package_dir: built.dir,
        package_id: packageId,
        upgrade_cap_id: upgradeCapId,
        publisher: actor.address,
        digest,
        build_digest: built.digestHex,
        compiler_version: built.suiVersion ?? 'unknown',
        compiler_build_env:
          built.usedBuildEnv === undefined
          ? 'unknown'
          : built.usedBuildEnv
            ? 'mainnet'
            : 'none',
        fork_rpc: fork?.rpcUrl,
        forked_at_checkpoint: checkpoint,
        published_at: new Date().toISOString(),
        note: 'fork-local publish; not a mainnet deployment',
      });
    } catch (err) {
      // Wave 7 (mirrors upgradePackage): the publish EXECUTED. Throwing
      // here would look like publish failure, lose the packageId, and
      // invite a blind double-publish retry — warn instead.
      const warning =
        `SuiForge publishPackage: published ${packageId} but writing ` +
        `the record to ${recordTarget.recordPath} failed: ` +
        `${err instanceof Error ? err.message : String(err)}. ` +
        'The publish DID execute on the fork; do not retry it.';
      warnings.push(warning);
      journal(fork, 'move-publish', warning, digest);
      recordPath = undefined;
    }
  }

  return {
    packageId,
    upgradeCapId,
    digest,
    effects,
    result,
    built,
    recordPath,
    warnings,
  };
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
      'SuiForge moveCall: spec needs { packageId, module, function } ' +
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
    throw new Error('SuiForge moveCall: actor must have execute() (SDK Actor).');
  }
  const tx = buildMoveCallTx(spec);
  return actor.execute(tx, opts);
}

/** Alias spelling. */
export const callEntry = moveCall;

// ---------------------------------------------------------------------------
// Object arguments for offline PTB building
// ---------------------------------------------------------------------------

/**
 * Fetch an object from the fork and return the right PTB ref for it:
 * sharedObjectRef (mutable default true) for shared/consensus objects,
 * objectRef for owned/immutable, receivingRef for object-owned.
 * Delegates fetching/owner parsing to the SDK's shared fetchObjects
 * wrapper (Wave 4). Note bare `tx.object(id)` in actor.execute now
 * auto-resolves too (Gap 3); this helper remains for building refs
 * explicitly / offline.
 */
export async function resolveObjectArg(
  fork: MoveFork,
  tx: Transaction,
  objectId: string,
  opts: { mutable?: boolean } = {},
): Promise<any> {
  let result;
  try {
    result = await fetchObjects(fork as any, [objectId]);
  } catch (err) {
    if (err instanceof Error && /getObjects is unavailable/.test(err.message)) {
      throw new Error(
        'SuiForge resolveObjectArg: fork.client.core.getObjects is unavailable',
      );
    }
    throw err;
  }
  const normalized = objectId.trim().toLowerCase().replace(/^0x0*/, '0x');
  const obj =
    [...result.objects.values()][0] ??
    result.objects.get(normalized);
  if (!obj) {
    throw new Error(
      `SuiForge resolveObjectArg: object ${objectId} not found on fork` +
        (result.missing[0]?.error ? `: ${result.missing[0].error}` : '') +
        ' (seed it at fork start if it is a mainnet object)',
    );
  }
  if (obj.owner.kind === 'shared' || obj.owner.kind === 'consensus') {
    return tx.sharedObjectRef({
      objectId: obj.objectId,
      initialSharedVersion:
        obj.owner.kind === 'shared'
          ? obj.owner.initialSharedVersion
          : obj.owner.startVersion,
      mutable: opts.mutable ?? true,
    });
  }
  const ref = {
    objectId: obj.objectId,
    version: obj.version,
    digest: obj.digest,
  };
  return obj.owner.kind === 'object'
    ? tx.receivingRef(ref)
    : tx.objectRef(ref);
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
