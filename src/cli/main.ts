/**
 * suiforge CLI.
 *
 * Commands: init, start, stop, status, warp, advance, test, run, report,
 * doctor, engine pull|status. Global --json on every command (stdout stays
 * machine-parseable; the fidelity banner moves to stderr in JSON mode).
 *
 * Exit codes: 0 ok · 1 test/script failure · 2 usage (incl. bad config)
 *             3 infra (no binary, fork not running, port busy, …)
 *             4 seed/abort failure while starting or executing
 */
import {
  accessSync,
  chmodSync,
  constants as fsConstants,
  existsSync,
  lstatSync,
  readdirSync,
  readFileSync,
  realpathSync,
  statSync,
} from 'node:fs';
import { createServer } from 'node:net';
import { dirname, isAbsolute, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

import {
  ConfigError,
  DEFAULT_CONFIG,
  loadConfig,
  renderConfig,
  type SuiForgeConfig,
  type LoadedConfig,
} from './config.js';
import { validateConfig } from './config-schema.js';
import {
  loadEngine,
  loadMove,
  loadReport,
  loadRunner,
  loadSdk,
  loadStamp,
  type EngineInstance,
  type ForkHandle,
  type ResolvedBinary,
  type RunRecord,
} from './deps.js';
import { classifyError, formatClassifiedError } from './errors.js';
import {
  explorerCheckpointUrl,
  graphqlUrlForNetwork,
  isNetwork,
  networkCaveat,
} from '../network.js';
import { runPublishCommand } from './publish-cmd.js';
import { verifyEvidenceBundleText } from '../evidence/verify.js';
import {
  actualSeedManifest,
  attachIdentityMismatch,
  stateBelongsToFork,
  type AttachMismatch,
  type SeedManifest,
} from './seed-manifest.js';
import {
  assertNotPublishedToml,
  assertSafeDir,
  assertSafeLeaf,
  ensureSafeDir,
  safeWriteFileSync,
  SafeWriteError,
} from '../fs/safe-write.js';

export const VERSION = '0.1.5';

export const FIDELITY_BANNER =
  'Exact state, exact execution — not exact network, time, randomness, or economics.';

export const EXIT = { OK: 0, TEST_FAIL: 1, USAGE: 2, INFRA: 3, SEED_ABORT: 4 } as const;

class CliError extends Error {
  constructor(
    message: string,
    readonly exitCode: number,
  ) {
    super(message);
    this.name = 'CliError';
  }
}
const usage = (m: string) => new CliError(m, EXIT.USAGE);
const infra = (m: string) => new CliError(m, EXIT.INFRA);

export interface MainOptions {
  cwd?: string;
  stdout?: (s: string) => void;
  stderr?: (s: string) => void;
  env?: NodeJS.ProcessEnv;
}

interface Ctx {
  cwd: string;
  json: boolean;
  out: (s: string) => void;
  err: (s: string) => void;
  env: NodeJS.ProcessEnv;
}

const USAGE = `SuiForge ${VERSION} — The Sui Mainnet & Testnet Fork Testing Framework
Fork. Execute. Simulate. Verify.
${FIDELITY_BANNER}

Usage: suiforge [--json] <command> [options]

Commands:
  init [--checkpoint N] [--port P] [--network mainnet|testnet|devnet] [--force]
                        write suiforge.toml + .suiforge/ layout
  start                 start the fork (prints the fidelity banner)
  stop                  stop the fork (idempotent)
  status                fork status (exit 3 when not running)
  warp <seconds>        advance fork clock
  advance               advance one checkpoint
  test [dir] [--no-isolation]
                        run *.fork.js tests (default: tests/ or .)
  publish <dir> --as <addr>
                        publish a Move package onto the fork (never mainnet)
  run <file>            run a module: export default async (fork) => {}
  report [--out <file>] regenerate Markdown report from latest run
                        (--out - prints to stdout)
  doctor                check node, engine binary, config, port
  engine pull           download the pinned sui-fork engine
  engine status         engine binary + pin status
  verify <bundle.json> [--allow-unsigned]
        [--expected-fingerprint <sha256hex>] [--expected-bundle-id <id>]
                        offline-verify a security evidence bundle
                        (exit 1 on any tamper / verification failure)

Global: --json (machine-readable stdout), --help, --version
Signing (optional, test/run): SUIFORGE_SIGNING_KEY_PATH=<key file> or
        SUIFORGE_SIGNING_KEY_ENV=<name of env var holding the key>
        Ed25519-signs the run record; unset = unsigned record.
        Report policy: SUIFORGE_REQUIRE_SIGNED_RECORD=1 and/or
        SUIFORGE_EXPECTED_SIGNER_FINGERPRINT=<sha256 hex>.
Config: suiforge.toml (network, checkpoint, port, seed_addresses,
        seed_objects, whale). State under .suiforge/ (data/, runs/, bin/).
Exit codes: 0 ok, 1 test fail, 2 usage, 3 infra, 4 seed/abort.`;

// ---------------------------------------------------------------- parsing

type FlagSpec = Record<string, 'bool' | 'value'>;

function parseArgs(
  args: string[],
  spec: FlagSpec,
  cmd: string,
): { flags: Record<string, string | boolean>; positionals: string[] } {
  const flags: Record<string, string | boolean> = {};
  const positionals: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === '--') {
      positionals.push(...args.slice(i + 1));
      break;
    }
    if (a.startsWith('--')) {
      const eq = a.indexOf('=');
      const name = eq === -1 ? a.slice(2) : a.slice(2, eq);
      const kind = spec[name];
      if (!kind) throw usage(`suiforge ${cmd}: unknown option --${name}\n\n${USAGE}`);
      if (kind === 'bool') {
        if (eq !== -1) throw usage(`suiforge ${cmd}: --${name} takes no value`);
        flags[name] = true;
      } else {
        // A repeated value flag silently taking the last value is how
        // `--port 9000 --port 1` boots somewhere nobody asked for;
        // publish --as already refuses duplicates — match it.
        if (name in flags) {
          throw usage(`suiforge ${cmd}: --${name} given more than once`);
        }
        if (eq !== -1) {
          flags[name] = a.slice(eq + 1);
        } else {
          const next = args[++i];
          if (next === undefined || next.startsWith('--')) {
            throw usage(
              `suiforge ${cmd}: --${name} needs a value` +
                (next === undefined
                  ? ''
                  : ` (got ${next}; use --${name}=<value> if the value itself starts with --)`),
            );
          }
          flags[name] = next;
        }
      }
    } else if (a.startsWith('-') && a !== '-') {
      throw usage(`suiforge ${cmd}: unknown option ${a}\n\n${USAGE}`);
    } else {
      positionals.push(a);
    }
  }
  return { flags, positionals };
}

function intFlag(value: string | boolean | undefined, name: string): number | undefined {
  if (value === undefined) return undefined;
  // Strict decimal: Number() also accepts 0x10, 1e3, +9000, 9000.0 and
  // '' — none of which is an integer a user typed on purpose here.
  if (typeof value !== 'string' || !/^-?\d+$/.test(value)) {
    throw usage(`--${name} must be an integer, got ${value}`);
  }
  const n = Number(value);
  if (!Number.isSafeInteger(n)) throw usage(`--${name} must be an integer, got ${value}`);
  return n;
}

// ---------------------------------------------------------------- output

/** Human lines to stdout, or one JSON object when --json. */
function emit(ctx: Ctx, human: string[], jsonObj: Record<string, unknown>): void {
  if (ctx.json) ctx.out(JSON.stringify({ ok: true, ...jsonObj }, null, 2));
  else for (const line of human) ctx.out(line);
}

function banner(ctx: Ctx): void {
  // Banner always prints on start; in JSON mode it goes to stderr so
  // stdout remains parseable (and is also a field of the JSON object).
  (ctx.json ? ctx.err : ctx.out)(`SuiForge: ${FIDELITY_BANNER}`);
}

function classify(err: unknown): { message: string; exitCode: number } {
  if (err instanceof CliError) return { message: err.message, exitCode: err.exitCode };
  if (err instanceof ConfigError) return { message: err.message, exitCode: EXIT.USAGE };
  const c = classifyError(err);
  return { message: c.fix ? `${c.message}
fix: ${c.fix}` : c.message, exitCode: c.exitCode };
}

// ---------------------------------------------------------------- helpers

/**
 * GAP 8: semantic config enforcement, per command (never inside
 * loadConfig — stop/status/warp/advance/report/engine must keep working
 * with a config edited invalid after start; trapping a running fork
 * unstoppable is worse than the invalid config). Errors throw
 * ConfigError (exit 2) listing every problem; warnings go to stderr on
 * boot paths only, so stdout/--json stays parseable.
 */
function assertValidConfig(
  config: SuiForgeConfig,
  configPath: string | null,
  ctx?: Ctx,
): void {
  const r = validateConfig(config);
  if (!r.ok) {
    throw new ConfigError(
      `invalid suiforge.toml${configPath ? ` (${configPath})` : ''}:\n` +
        r.errors.map((e) => `  - ${e}`).join('\n') +
        '\nfix the config, or run `suiforge doctor` for the full board',
    );
  }
  if (ctx) {
    for (const w of r.warnings) ctx.err(`suiforge: warning: ${w}`);
  }
}

function engineConfig(
  loaded: LoadedConfig,
  binary?: ResolvedBinary | null,
) {
  const c = loaded.config;
  return {
    network: c.network,
    checkpoint: c.checkpoint,
    port: c.port,
    dataDir: loaded.dataDir,
    seedAddresses: c.seedAddresses,
    seedObjects: c.seedObjects,
    // Provenance travels WITH the path (GAP 5): an ambient-discovered
    // binary must never be laundered into user-trusted by passing a
    // bare binaryPath downstream.
    binaryPath: binary?.path,
    binarySource: binary?.source,
  };
}

async function makeEngine(
  ctx: Ctx,
  loaded: LoadedConfig,
  opts: { requireBinary?: boolean } = {},
): Promise<{
  engine: EngineInstance;
  binary: ResolvedBinary | null;
  binaryPath: string | null;
  pinTag: string;
  readState: (stateDir: string) => Record<string, unknown> | null;
}> {
  const mod = await loadEngine();
  // Resolve+authorise here, in the project cwd: an ambient binary that
  // fails the digest pin throws EngineTrustError before any probe
  // executes it (doctor/status/start included).
  const binary = mod.resolveBinary(undefined, { cwd: ctx.cwd, env: ctx.env });
  if (opts.requireBinary && !binary) {
    throw infra(
      'sui-fork engine binary not found. Run `suiforge engine pull` or set SUIFORGE_ENGINE=/path/to/sui-fork.',
    );
  }
  return {
    engine: new mod.Engine(engineConfig(loaded, binary)),
    binary,
    binaryPath: binary?.path ?? null,
    pinTag: (mod.enginePinFor() ?? mod.ENGINE_PIN).tag,
    readState: mod.readState,
  };
}

async function isRunning(engine: EngineInstance): Promise<boolean> {
  try {
    return await engine.isRunning();
  } catch {
    return false;
  }
}

function ensureLayout(loaded: LoadedConfig): void {
  // GAP 6: `.suiforge` and its subdirs are managed paths under the
  // project cwd. A planted symlink for any of them (cloned repo) must
  // refuse here, before every later write lands outside the project.
  const anchor = dirname(loaded.stateDir);
  ensureSafeDir(loaded.stateDir, { anchor });
  const gi = join(loaded.stateDir, '.gitignore');
  // lstat-based: a dangling .gitignore link is not "absent" (the old
  // existsSync check wrote '*\n' through it into its target).
  let giExists = true;
  try {
    // Only a link refuses; a pre-existing real .gitignore (or other
    // non-link entry) is left alone, as before.
    if (lstatSync(gi).isSymbolicLink()) assertSafeLeaf(gi, { anchor });
  } catch (err) {
    if (err instanceof SafeWriteError) throw err;
    giExists = false;
  }
  for (const d of [loaded.dataDir, loaded.runsDir, loaded.binDir]) {
    ensureSafeDir(d, { anchor });
  }
  if (process.platform !== 'win32') {
    // The ambient binary gate refuses group/other-writable .suiforge
    // or bin dirs; a pre-existing dir created under a lax umask must
    // not make a pulled binary unexecutable. Clear only write bits.
    for (const d of [loaded.stateDir, loaded.binDir]) {
      try {
        const mode = lstatSync(d).mode & 0o777;
        if (mode & 0o022) chmodSync(d, mode & ~0o022);
      } catch {
        /* ensureSafeDir above already validated existence */
      }
    }
  }
  if (!giExists) {
    try {
      safeWriteFileSync(gi, '*\n', { mode: 'create', anchor });
    } catch (err) {
      // Raced creation of a real .gitignore is fine; a link is not.
      if (err instanceof SafeWriteError && /create-only/.test(err.message)) {
        assertSafeLeaf(gi, { anchor });
      } else {
        throw err;
      }
    }
  }
}

function statusLines(
  s: {
    epoch: number;
    checkpoint: number;
    timestampMs: number;
    forkedAtCheckpoint: number;
    rpcUrl: string;
    pid?: number;
  },
  network?: string,
): string[] {
  return [
    ...(network ? [`network:    ${network}`] : []),
    `rpc:        ${s.rpcUrl}`,
    `epoch:      ${s.epoch}`,
    `checkpoint: ${s.checkpoint} (forked at ${s.forkedAtCheckpoint})`,
    `time:       ${new Date(s.timestampMs).toISOString()}`,
    ...(s.pid ? [`pid:        ${s.pid}`] : []),
  ];
}

/**
 * Boot-identity check for every attach path (Wave 8): seeds, checkpoint
 * pin and network are fixed at fork start. A config edited after start
 * must refuse on start-already-running / warp / advance exactly as it
 * does on test/run/publish — never silently adopt or mutate the old
 * fork while output/record claims the new config. Seed mismatch is
 * exit 4 (seed/abort, per the CLI reference); checkpoint/network 3.
 * Unknown actual manifest (no belonging state.json) is a warning, and
 * callers record it as unknown.
 */
function checkAttach(
  loaded: LoadedConfig,
  rpcUrl: string,
  readState: (stateDir: string) => Record<string, unknown> | null,
  liveForkedAtCheckpoint?: number,
): { actual: SeedManifest | null; mismatch: AttachMismatch | null } {
  let state: Record<string, unknown> | null = null;
  try {
    state = readState(loaded.stateDir);
  } catch {
    state = null;
  }
  const identity = {
    rpcUrl,
    dataDir: loaded.dataDir,
    network: loaded.config.network,
    checkpoint: loaded.config.checkpoint,
    liveForkedAtCheckpoint,
    forkedAtCheckpoint: liveForkedAtCheckpoint,
  };
  const requested = {
    seedAddresses: loaded.config.seedAddresses,
    seedObjects: loaded.config.seedObjects,
  };
  return {
    actual: actualSeedManifest(state, identity),
    mismatch: attachIdentityMismatch(state, identity, requested),
  };
}

function verifyAttach(
  ctx: Ctx,
  loaded: LoadedConfig,
  rpcUrl: string,
  readState: (stateDir: string) => Record<string, unknown> | null,
  opts: { liveForkedAtCheckpoint?: number; warnUnknown?: string } = {},
): SeedManifest | null {
  const { actual, mismatch } = checkAttach(
    loaded,
    rpcUrl,
    readState,
    opts.liveForkedAtCheckpoint,
  );
  if (mismatch) {
    throw new CliError(
      mismatch.message,
      mismatch.kind === 'seed' ? EXIT.SEED_ABORT : EXIT.INFRA,
    );
  }
  if (!actual && opts.warnUnknown) ctx.err(opts.warnUnknown);
  return actual;
}

const UNKNOWN_MANIFEST_WARNING =
  'WARNING: could not verify the running fork\'s seed manifest ' +
  'from .suiforge/state.json — the run record will state the ' +
  'manifest as unknown, and seed-bounded reads (balances, ' +
  'enumeration) may be misleading. Restart the fork with ' +
  '`suiforge stop && suiforge start` for a verified manifest.\n';

// ---------------------------------------------------------------- commands

async function cmdInit(ctx: Ctx, args: string[]): Promise<number> {
  const { flags, positionals } = parseArgs(
    args,
    { checkpoint: 'value', port: 'value', network: 'value', force: 'bool' },
    'init',
  );
  if (positionals.length) throw usage(`suiforge init: unexpected argument ${positionals[0]}`);

  const configPath = join(ctx.cwd, 'suiforge.toml');
  // lstat, not existsSync: a dangling suiforge.toml symlink counts as
  // existing (existsSync is false for it, and the old code then wrote
  // through the link, creating/overwriting its target).
  let configExists = true;
  try {
    lstatSync(configPath);
  } catch {
    configExists = false;
  }
  if (configExists && !flags.force) {
    throw infra('suiforge.toml already exists (use --force to overwrite)');
  }
  // Even --force must not write through a planted link.
  if (configExists) assertSafeLeaf(configPath, { anchor: ctx.cwd });
  const testsDir = join(ctx.cwd, 'tests');
  let testsExists = true;
  try {
    lstatSync(testsDir);
  } catch {
    testsExists = false;
  }
  if (testsExists && lstatSync(testsDir).isSymbolicLink()) {
    // Dangling/live `tests` link: mkdir/write would go through it.
    // (A real dir, or even a plain file, keeps the old skip-smoke path.)
    assertSafeDir(testsDir, { anchor: ctx.cwd });
  }
  const checkpoint = intFlag(flags.checkpoint, 'checkpoint');
  const port = intFlag(flags.port, 'port');
  if (checkpoint !== undefined && checkpoint <= 0) {
    throw usage(
      '--checkpoint must be positive (> 0); omit it to fork the latest checkpoint',
    );
  }
  if (port !== undefined && (port < 1 || port > 65535)) throw usage('--port must be 1-65535');

  const cfg: SuiForgeConfig = {
    ...DEFAULT_CONFIG,
    seedAddresses: [],
    seedObjects: [],
    network: typeof flags.network === 'string' ? flags.network : DEFAULT_CONFIG.network,
    checkpoint,
    port: port ?? DEFAULT_CONFIG.port,
  };
  // GAP 8: validate the candidate before writing anything (layout
  // included) — init must not write a config every later command
  // rejects. Errors only; warnings suppressed (empty seeds / unpinned
  // are the normal init state).
  assertValidConfig(cfg, configPath);
  // Layout first: a planted `.suiforge` link refuses before any file
  // in the project is written. Dirs are fixed under cwd; do not parse
  // an existing (possibly broken, --force-replaced) suiforge.toml here.
  const stateDir = join(ctx.cwd, '.suiforge');
  ensureLayout({
    config: cfg,
    configPath: null,
    stateDir,
    dataDir: join(stateDir, 'data'),
    runsDir: join(stateDir, 'runs'),
    binDir: join(stateDir, 'bin'),
  });
  if (configExists) {
    safeWriteFileSync(configPath, renderConfig(cfg), {
      mode: 'atomic',
      anchor: ctx.cwd,
    });
  } else {
    safeWriteFileSync(configPath, renderConfig(cfg), {
      mode: 'create',
      anchor: ctx.cwd,
    });
  }

  const loaded = loadConfig(ctx.cwd);

  // A runnable smoke test, only when the project has no tests/ yet.
  let example: string | null = null;
  if (!testsExists) {
    ensureSafeDir(testsDir, { anchor: ctx.cwd });
    example = join(testsDir, 'smoke.fork.js');
    safeWriteFileSync(
      example,
      `// SuiForge smoke test — run with: suiforge test\n` +
        `export default async (fork) => {\n` +
        `  const s = await fork.status();\n` +
        `  if (!(s.checkpoint > 0)) throw new Error('fork has no checkpoint');\n` +
        `};\n`,
      { mode: 'create', anchor: ctx.cwd },
    );
  }

  emit(
    ctx,
    [
      'Initialized SuiForge project:',
      `  network: ${cfg.network}${isNetwork(cfg.network) && cfg.network !== 'mainnet' ? ` (${networkCaveat(cfg.network)})` : ''}`,
      '  suiforge.toml',
      '  .suiforge/ (data/, runs/, bin/)',
      ...(example ? ['  tests/smoke.fork.js'] : []),
      '',
      'Next: suiforge engine pull && suiforge start && suiforge test',
      FIDELITY_BANNER,
    ],
    { configPath, stateDir: loaded.stateDir, example, config: cfg },
  );
  return EXIT.OK;
}

async function cmdStart(ctx: Ctx, args: string[]): Promise<number> {
  const { positionals } = parseArgs(args, {}, 'start');
  if (positionals.length) throw usage(`suiforge start: unexpected argument ${positionals[0]}`);
  const loaded = loadConfig(ctx.cwd);
  assertValidConfig(loaded.config, loaded.configPath, ctx);
  ensureLayout(loaded);
  const { engine, binary, readState } = await makeEngine(ctx, loaded, { requireBinary: true });

  banner(ctx);
  if (!loaded.configPath) {
    ctx.err('suiforge: no suiforge.toml — using defaults (run `suiforge init` to pin a checkpoint)');
  }
  // Always go through engine.start(), even when a fork already
  // answers: the adopt path verifies pin/network/seed manifest
  // against config. Short-circuiting on isRunning() reported
  // "already running" success for a fork pinned/seeded differently
  // than suiforge.toml requests.
  const alreadyRunning = await isRunning(engine);
  if (alreadyRunning) {
    // CLI-level boot-identity check first (seed mismatch = exit 4,
    // checkpoint/network = exit 3 with named messages); engine.start
    // adopt verification below is the backstop, not the classifier.
    const live = await engine.status().catch(() => null);
    verifyAttach(ctx, loaded, engine.rpcUrl, readState, {
      liveForkedAtCheckpoint: live?.forkedAtCheckpoint,
      warnUnknown: UNKNOWN_MANIFEST_WARNING,
    });
  }
  const s = await engine.start(); // seed failures classify to exit 4
  // Seed integrity on a FRESH boot (Wave 9): seeded objects must be
  // present in actual fork state, not merely claimed by the manifest.
  // Adopted/resumed forks are exempt — they may legitimately have
  // consumed seeded objects since boot. Failure stops the fork we
  // just spawned and exits 4; partial state is never reported ready.
  if (s.resumed !== true && loaded.config.seedObjects.length > 0) {
    try {
      const sdk = await loadSdk();
      const fork = await sdk.createFork({
        rpcUrl: engine.rpcUrl,
        binaryPath: binary?.path,
        binarySource: binary?.source,
      });
      await fork.verifySeedObjects(loaded.config.seedObjects);
    } catch (err) {
      await engine.stop().catch(() => undefined);
      throw new CliError(
        err instanceof Error ? err.message : String(err),
        EXIT.SEED_ABORT,
      );
    }
  }
  let actualManifest: SeedManifest | null = null;
  try {
    actualManifest = actualSeedManifest(readState(loaded.stateDir), {
      rpcUrl: engine.rpcUrl,
      dataDir: loaded.dataDir,
      forkedAtCheckpoint: s.forkedAtCheckpoint,
    });
  } catch { actualManifest = null; }
  emit(
    ctx,
    [alreadyRunning ? 'Fork already running.' : 'Fork started.', ...statusLines(s, loaded.config.network), ...(isNetwork(loaded.config.network) && loaded.config.network !== 'mainnet' ? [networkCaveat(loaded.config.network)] : [])],
    {
      running: true,
      network: loaded.config.network,
      alreadyRunning,
      seedManifestVerified: actualManifest !== null,
      fidelity: FIDELITY_BANNER,
      status: s,
    },
  );
  return EXIT.OK;
}

async function cmdStop(ctx: Ctx, args: string[]): Promise<number> {
  const { positionals } = parseArgs(args, {}, 'stop');
  if (positionals.length) throw usage(`suiforge stop: unexpected argument ${positionals[0]}`);
  // Stop must never be trapped (GAP 8): even a config edited into an
  // unparseable state after start (e.g. checkpoint = 0, now a parse
  // error) must not make a running fork unstoppable. Fall back to
  // defaults — stop() works from the pid recorded in state.json, whose
  // dataDir check does not need the config's port/checkpoint.
  let loaded: LoadedConfig;
  try {
    loaded = loadConfig(ctx.cwd);
  } catch (err) {
    if (!(err instanceof ConfigError)) throw err;
    ctx.err(
      `suiforge: warning: suiforge.toml is invalid (${err.message}); ` +
        'stopping via recorded state anyway',
    );
    const stateDir = join(ctx.cwd, '.suiforge');
    loaded = {
      config: { ...DEFAULT_CONFIG, seedAddresses: [], seedObjects: [] },
      configPath: join(ctx.cwd, 'suiforge.toml'),
      stateDir,
      dataDir: join(stateDir, 'data'),
      runsDir: join(stateDir, 'runs'),
      binDir: join(stateDir, 'bin'),
    };
  }
  // Same stop-trap guard for a semantically invalid network: the
  // engine constructor now validates the enum eagerly, but stop()
  // works from recorded state and must not be trapped by a config
  // edited to network = "bogus" after start. Port/dataDir are kept.
  if (!isNetwork(loaded.config.network)) {
    ctx.err(
      `suiforge: warning: suiforge.toml network ${JSON.stringify(loaded.config.network)} ` +
        'is invalid; stopping via recorded state anyway',
    );
    loaded = {
      ...loaded,
      config: { ...loaded.config, network: DEFAULT_CONFIG.network },
    };
  }
  let engine: EngineInstance;
  let readStateFn: ((stateDir: string) => Record<string, unknown> | null) | null =
    null;
  try {
    ({ engine, readState: readStateFn } = await makeEngine(ctx, loaded));
  } catch (err) {
    // Stop must not be trapped by a replaced/planted binary: killing the
    // pid recorded in state.json needs no binary execution. Build an
    // engine with a deliberately missing explicit binary (discovery
    // disabled) and let stop() work from state; if it cannot (no pid
    // recorded), surface the original trust refusal.
    if ((err as Error).name !== 'EngineTrustError') throw err;
    const mod = await loadEngine();
    const stateEngine = new mod.Engine({
      ...engineConfig(loaded, null),
      binaryPath: join(loaded.stateDir, '.no-engine-binary'),
      binarySource: 'explicit',
    });
    try {
      await stateEngine.stop();
    } catch {
      throw err;
    }
    emit(
      ctx,
      ['Fork stopped (via recorded pid; engine binary was refused).', (err as Error).message],
      { running: false, stopped: true, trustError: (err as Error).message },
    );
    return EXIT.OK;
  }
  const wasRunning = await isRunning(engine);
  // A hung fork (pid alive, status not answering) reads not-running
  // above, but stop() still kills the recorded pid: report that
  // honestly instead of "not running / stopped:false".
  let recordedPidAlive = false;
  try {
    const state = readStateFn?.(loaded.stateDir);
    const pid = state?.pid;
    if (
      typeof pid === 'number' &&
      Number.isSafeInteger(pid) &&
      pid > 1 &&
      pid !== process.pid
    ) {
      try {
        process.kill(pid, 0);
        recordedPidAlive = true;
      } catch (err) {
        recordedPidAlive =
          (err as NodeJS.ErrnoException).code === 'EPERM';
      }
    }
  } catch {
    recordedPidAlive = false;
  }
  await engine.stop();
  if (wasRunning || recordedPidAlive) {
    emit(ctx, ['Fork stopped.'], { running: false, stopped: true });
  } else {
    emit(ctx, ['Fork is not running.'], { running: false, stopped: false });
  }
  return EXIT.OK;
}

async function cmdStatus(ctx: Ctx, args: string[]): Promise<number> {
  const { positionals } = parseArgs(args, {}, 'status');
  if (positionals.length) throw usage(`suiforge status: unexpected argument ${positionals[0]}`);
  const loaded = loadConfig(ctx.cwd);
  const { engine, readState } = await makeEngine(ctx, loaded);
  if (!(await isRunning(engine))) {
    if (ctx.json) ctx.out(JSON.stringify({ ok: false, running: false }, null, 2));
    else ctx.out('Fork is not running. Start it with `suiforge start`.');
    return EXIT.INFRA;
  }
  const s = await engine.status();
  // Status is a read-only probe (exit 0 = a fork answers), but it must
  // not bless a config that no longer matches that fork: surface the
  // boot-identity mismatch on stderr + JSON instead of hiding it.
  const { actual, mismatch } = checkAttach(
    loaded,
    engine.rpcUrl,
    readState,
    s.forkedAtCheckpoint,
  );
  if (mismatch) {
    ctx.err(`suiforge: warning: config does not match the running fork:\n${mismatch.message}`);
  } else if (!actual) {
    ctx.err(
      'suiforge: warning: could not verify the running fork\'s seed ' +
        'manifest from .suiforge/state.json (unknown).',
    );
  }
  emit(ctx, ['Fork running.', ...statusLines(s, loaded.config.network)], {
    running: true,
    network: loaded.config.network,
    seedManifestVerified: actual !== null,
    configMismatch: mismatch?.message ?? null,
    status: s,
  });
  return EXIT.OK;
}

async function runningEngine(ctx: Ctx, cmd: string) {
  const loaded = loadConfig(ctx.cwd);
  const made = await makeEngine(ctx, loaded, { requireBinary: true });
  let status;
  try {
    status = await made.engine.status();
  } catch {
    throw infra(`fork is not running — run \`suiforge start\` before \`suiforge ${cmd}\``);
  }
  // Warp/advance mutate the running fork: same boot-identity refusal
  // as test/run/publish, before any mutation. (Semantic config
  // validation stays ungated here per GAP 8; a config whose seeds /
  // pin / network no longer describe this fork is a mismatch, not a
  // semantics trap — restoring the matching config unblocks it.)
  verifyAttach(ctx, loaded, made.engine.rpcUrl, made.readState, {
    liveForkedAtCheckpoint: status.forkedAtCheckpoint,
    warnUnknown: UNKNOWN_MANIFEST_WARNING,
  });
  return { loaded, ...made };
}

async function cmdWarp(ctx: Ctx, args: string[]): Promise<number> {
  const { positionals } = parseArgs(args, {}, 'warp');
  if (positionals.length !== 1) throw usage('usage: suiforge warp <seconds>');
  // Strict decimal (Number() accepts 0x10 / Infinity spellings), and
  // the millisecond duration handed to the engine must stay a safe
  // integer — warp 1e308 used to pass --duration-ms Infinity.
  if (!/^(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?$/.test(positionals[0])) {
    throw usage(`suiforge warp: seconds must be a positive number, got ${positionals[0]}`);
  }
  const seconds = Number(positionals[0]);
  if (
    !Number.isFinite(seconds) ||
    seconds <= 0 ||
    seconds * 1000 > Number.MAX_SAFE_INTEGER
  ) {
    throw usage(
      `suiforge warp: seconds must be a positive number whose ` +
        `millisecond duration is a safe integer, got ${positionals[0]}`,
    );
  }
  const { engine } = await runningEngine(ctx, 'warp');
  const r = await engine.warp(seconds);
  emit(
    ctx,
    [`Warped ${seconds}s${r.digest ? ` (digest ${r.digest})` : ''}.`, ...statusLines(r.status)],
    { warpedSeconds: seconds, digest: r.digest ?? null, status: r.status },
  );
  return EXIT.OK;
}

async function cmdAdvance(ctx: Ctx, args: string[]): Promise<number> {
  const { positionals } = parseArgs(args, {}, 'advance');
  if (positionals.length) throw usage(`suiforge advance: unexpected argument ${positionals[0]}`);
  const { engine } = await runningEngine(ctx, 'advance');
  const s = await engine.advanceCheckpoint();
  emit(ctx, ['Advanced one checkpoint.', ...statusLines(s)], { status: s });
  return EXIT.OK;
}

// ---- test / run share fork acquisition + run-record writing ----

interface Acquired {
  fork: ForkHandle;
  attached: boolean;
  engineVersion: string;
  binary: ResolvedBinary | null;
  loaded: LoadedConfig;
  /** Pinned checkpoint's own timestamp, captured at acquire (pre-test,
   *  pre-warp). Null = unknown; stamp fails closed to YELLOW. */
  pinTimestampMs: number | null;
  forkedAtCheckpoint: number | null;
  /** Actual seed manifest of the fork that will run; null = unknown. */
  seedAddresses: string[] | null;
  seedObjects: string[] | null;
  seedManifestVerified: boolean;
}

/**
 * Capture pin time at acquire (GAP 4), before any test code can warp
 * the Clock. An attached fork may already have been warped, so
 * cross-check state.json's preserved pinTimestampMs (matching
 * forkedAtCheckpoint only) and take the earlier — staler wins. Status
 * failure is not fatal: state alone may still prove the pin, else null.
 */
async function capturePin(
  fork: ForkHandle,
  loaded: LoadedConfig,
  readState: (stateDir: string) => Record<string, unknown> | null,
  opts: { rpcUrl: string; attached: boolean },
): Promise<{ pinTimestampMs: number | null; forkedAtCheckpoint: number | null }> {
  let status: { timestampMs: number; forkedAtCheckpoint: number } | null =
    null;
  try {
    status = await fork.status();
  } catch {
    status = null;
  }
  let state: Record<string, unknown> | null = null;
  try {
    state = readState(loaded.stateDir);
  } catch {
    state = null;
  }
  // State contributes pin provenance only when it demonstrably belongs
  // to this fork (rpcUrl AND dataDir) at the same forked-at checkpoint.
  // A stale/cloned state.json with a fresh-looking pinTimestampMs must
  // not launder a stale (or warped) pin into a fresh one.
  const belongs = stateBelongsToFork(state, {
    rpcUrl: opts.rpcUrl,
    dataDir: loaded.dataDir,
  });
  const stateForkedAt =
    belongs && typeof state?.forkedAtCheckpoint === 'number'
      ? state.forkedAtCheckpoint
      : null;
  const stateMatches =
    belongs &&
    state !== null &&
    stateForkedAt !== null &&
    (status
      ? stateForkedAt === status.forkedAtCheckpoint
      : loaded.config.checkpoint === undefined ||
        stateForkedAt === loaded.config.checkpoint);
  const candidates: number[] = [];
  // Owned fork: status Clock at acquire IS the pin time (pre-warp).
  // Attached fork: its Clock may already have been warped forward, so
  // status time only overstates freshness — only the belonging
  // state.json's preserved pin time proves it; absent that, unknown.
  if (!opts.attached && status && status.timestampMs > 0) {
    candidates.push(status.timestampMs);
  }
  if (stateMatches && state) {
    const statePin =
      typeof state.pinTimestampMs === 'number' && state.pinTimestampMs > 0
        ? state.pinTimestampMs
        : typeof state.timestampMs === 'number' && state.timestampMs > 0
          ? state.timestampMs
          : null;
    if (statePin !== null) candidates.push(statePin);
    // Attached + belonging state: the live Clock is an upper bound on
    // pin time only when it is EARLIER than the recorded pin (staler
    // wins); a warped-forward Clock must not raise the candidate.
    if (opts.attached && status && status.timestampMs > 0) {
      candidates.push(status.timestampMs);
    }
  }
  return {
    pinTimestampMs: candidates.length > 0 ? Math.min(...candidates) : null,
    forkedAtCheckpoint: status?.forkedAtCheckpoint ?? stateForkedAt,
  };
}

async function acquireFork(ctx: Ctx): Promise<Acquired> {
  const loaded = loadConfig(ctx.cwd);
  assertValidConfig(loaded.config, loaded.configPath, ctx);
  ensureLayout(loaded);
  const { engine, binary, binaryPath, pinTag, readState } =
    await makeEngine(ctx, loaded);
  const sdk = await loadSdk();
  const c = loaded.config;

  let liveStatus: Awaited<ReturnType<EngineInstance['status']>> | null = null;
  try {
    liveStatus = await engine.status();
  } catch {
    liveStatus = null; // not running (or no binary): owned-boot path below
  }
  if (liveStatus) {
    // Attach: seeds/checkpoint/network are boot-time. Verify the
    // running fork against config BEFORE running anything — a changed
    // suiforge.toml must refuse, not silently run/report the old fork
    // under the new config's network/pin/manifest.
    const actual = verifyAttach(ctx, loaded, engine.rpcUrl, readState, {
      liveForkedAtCheckpoint: liveStatus.forkedAtCheckpoint,
      warnUnknown: UNKNOWN_MANIFEST_WARNING,
    });    const fork = await sdk.createFork({
      rpcUrl: engine.rpcUrl, // attach; SDK asserts loopback (mainnet refusal)
      whale: c.whale,
      binaryPath: binary?.path,
      binarySource: binary?.source,
    });
    // STATE_COMPLETENESS: declare the verified actual manifest so
    // unseeded reads during the run are tracked/warned. Unknown
    // manifest stays unknown (never assumed).
    if (actual) {
      fork.declareSeedManifest?.({
        seedAddresses: actual.seedAddresses,
        seedObjects: actual.seedObjects,
      });
    }
    // The binary resolved NOW is not necessarily the binary that
    // booted the running fork. Claim it in the record only when a
    // belonging state.json (actual manifest verified above) records
    // the same sha256; otherwise the running engine is unknown and
    // must be labelled untrusted-by-pin, never quoted as pinned
    // (Wave 10). `binary` still served status probes above.
    let recordBinary = binary;
    if (binary) {
      let stateSha: unknown;
      try {
        stateSha = readState(loaded.stateDir)?.binarySha256;
      } catch {
        stateSha = undefined;
      }
      if (actual === null || stateSha !== binary.sha256) {
        recordBinary = null;
      }
    }
    return {
      fork,
      attached: true,
      engineVersion: recordBinary?.pinned
        ? pinTag
        : recordBinary
          ? 'untrusted-by-pin (user-named binary)'
          : 'unknown (attached fork; engine binary untrusted-by-pin)',
      binary: recordBinary,
      loaded,
      seedAddresses: actual?.seedAddresses ?? null,
      seedObjects: actual?.seedObjects ?? null,
      seedManifestVerified: actual !== null,
      ...(await capturePin(fork, loaded, readState, { rpcUrl: engine.rpcUrl, attached: true })),
    };
  }
  if (!binaryPath) {
    throw infra(
      'sui-fork engine binary not found. Run `suiforge engine pull` or set SUIFORGE_ENGINE=/path/to/sui-fork.',
    );
  }
  banner(ctx);
  const fork = await sdk.createFork({
    network: c.network,
    checkpoint: c.checkpoint,
    port: c.port,
    dataDir: loaded.dataDir,
    seedAddresses: c.seedAddresses,
    seedObjects: c.seedObjects,
    binaryPath: binaryPath ?? undefined,
    binarySource: binary?.source,
    whale: c.whale,
    start: true,
  });
  return {
    fork,
    attached: false,
    engineVersion: binary?.pinned ? pinTag : 'untrusted-by-pin (user-named binary)',
    binary,
    loaded,
    seedAddresses: c.seedAddresses,
    seedObjects: c.seedObjects,
    seedManifestVerified: true,
    ...(await capturePin(fork, loaded, readState, { rpcUrl: fork.rpcUrl, attached: false })),
  };
}

/** Signing config from env, validated pre-run (never echoes key). */
async function signingOptions(ctx: Ctx) {
  const report = await loadReport();
  try {
    return report.recordSigningOptionsFromEnv(ctx.env);
  } catch (err) {
    throw usage((err as Error).message);
  }
}

function signatureSummary(record: RunRecord): {
  status: 'signed' | 'unsigned';
  fingerprint?: string;
  line: string;
} {
  // readRunRecord has already verified a present signature.
  return record.signature
    ? {
        status: 'signed',
        fingerprint: record.signature.fingerprint,
        line:
          'record signature: signed (Ed25519, verified; signer ' +
          `fingerprint ${record.signature.fingerprint})`,
      }
    : {
        status: 'unsigned',
        line: 'record signature: unsigned (valid, unauthenticated)',
      };
}

async function writeRecord(
  ctx: Ctx,
  acq: Acquired,
  startedAt: Date,
  command: string,
  tests: RunRecord['tests'],
  opts: { isolationEnabled: boolean },
): Promise<{ recordPath: string; reportPath: string; record: RunRecord; stampLine: string }> {
  const report = await loadReport();
  // Actual forked-at checkpoint: live status, else the acquire-time
  // capture. NEVER the merely-requested config checkpoint — claiming
  // it as actual would forge pin provenance when status is down.
  let forkedAt: number | null = acq.forkedAtCheckpoint ?? null;  try {
    const s = await acq.fork.status();
    if (typeof s.forkedAtCheckpoint === 'number' && s.forkedAtCheckpoint > 0) {
      forkedAt = s.forkedAtCheckpoint;
    }  } catch {
    /* fork may be down after a failure; acquire capture stands */  }
  const checkpoint = forkedAt ?? acq.loaded.config.checkpoint ?? 0;  const stamp = startedAt.toISOString().replace(/[-:]/g, '').replace(/\..+/, '');
  const rand = Math.random().toString(36).slice(2, 6);
  const stampMod = await loadStamp();
  // GAP 4: judge pin age at run start (startedAt − checkpointTimestamp),
  // never fork-start/config time; unknown pin fails closed to YELLOW.
  // Stamp inputs must be exactly what generateReport recomputes from
  // the persisted record, so regeneration reproduces this stamp.
  // Wave 9: per-test provenance from the runner (cmdTest) or a
  // single whole-run slice (cmdRun: one function, no isolation).
  // The stamp is the aggregate over tests with per-test stamps
  // attached; attached runs disclose + downgrade (pre-attach state
  // is not in this journal).
  const journal = acq.fork.journal ?? [];
  const taint = acq.fork.taint ?? [];
  const seqRange = (entries: readonly { seq?: unknown }[]): [number, number] | null => {
    const seqs = entries
      .map((e) => e?.seq)
      .filter((x): x is number => typeof x === 'number' && Number.isInteger(x) && x >= 0);
    return seqs.length ? [Math.min(...seqs), Math.max(...seqs)] : null;
  };
  const testProvenance = tests.map((t, i) =>
    t.provenance ?? {
      testId: `test-${i + 1}`,
      testName: t.name,
      snapshotId: null,
      journalIndexRange: [0, journal.length] as [number, number],
      taintIndexRange: [0, taint.length] as [number, number],
      journalSeqRange: seqRange(journal as readonly { seq?: unknown }[]),
      taintSeqRange: seqRange(taint as readonly { seq?: unknown }[]),
      reverted: false,
      attached: acq.attached,
      isolation: {
        requested: opts.isolationEnabled,
        available: false,
        achieved: false,
        reason: acq.attached
          ? 'snapshot/revert unavailable on attached fork (no owned engine)'
          : 'isolation not requested (--no-isolation / not applicable)',
      },
    },
  );
  const customClientUsed =
    acq.fork.customClientUsed === true ||
    (acq.fork.journal ?? []).some(
      (j) => j.kind === 'custom-client' || j.customClient === true,
    );
  const equivalenceStamp = stampMod.computeStamp(taint, {
    ...stampMod.stampOptionsForPin(acq.pinTimestampMs, startedAt.getTime()),
    journal,
    forkedAtCheckpoint: forkedAt !== null && forkedAt > 0 ? forkedAt : null,
    // checkpoint 0 = unpinned/unknown sentinel in the record;
    // generateReport maps it to null, so pass null here too —
    // otherwise the CLI stamp carries a 'pinned checkpoint invalid'
    // reason regeneration never reproduces (SFR-10).
    pinnedCheckpoint: checkpoint > 0 ? checkpoint : null,
    requestedCheckpoint: acq.loaded.config.checkpoint ?? null,
    seedManifestVerified: acq.seedManifestVerified,
    engineBinaryPinned: acq.binary ? acq.binary.pinned : false,
    network: acq.loaded.config.network,
    customClientUsed, // explicit false: unknown provenance must never grade GREEN (Wave 11 G3)
    attached: acq.attached,
    provenance: testProvenance,
  });
  const testsWithStamps = tests.map((t, i) => ({
    ...t,
    provenance: testProvenance[i],
    ...(equivalenceStamp.perTest?.[i]
      ? { stamp: equivalenceStamp.perTest[i].stamp }
      : {}),
  }));
  const record: RunRecord = {
    schemaVersion: 2, // authoritative value stamped by writeRunRecord
    suiforgeVersion: VERSION,
    forkedAtCheckpoint: forkedAt !== null && forkedAt > 0 ? forkedAt : undefined,    requestedCheckpoint: acq.loaded.config.checkpoint ?? null,
    configSnapshot: {
      whale: acq.loaded.config.whale,
      port: acq.loaded.config.port,
      network: acq.loaded.config.network,
    },
    id: `run-${stamp}-${rand}`,
    startedAt: startedAt.toISOString(),
    network: acq.loaded.config.network,
    checkpoint,
    pinTimestampMs: acq.pinTimestampMs,
    engineVersion: acq.engineVersion,
    engineBinaryPath: acq.binary?.path?.split('/').pop(),
    engineBinarySource: acq.binary?.source,
    engineBinarySha256: acq.binary?.sha256,
    engineBinaryPinned: acq.binary ? acq.binary.pinned : false,
    engineBinaryTrust: acq.binary?.pinned ? 'pinned' : 'untrusted-by-pin',
    seedAddresses: acq.seedAddresses,
    seedObjects: acq.seedObjects,
    seedManifestVerified: acq.seedManifestVerified,
    customClientUsed,
    seedVerification: acq.fork.seedVerification ? [...acq.fork.seedVerification] : undefined,
    stateCompleteness: acq.fork.stateCompleteness
      ? JSON.parse(JSON.stringify(acq.fork.stateCompleteness))
      : undefined,
    requestedSeedAddresses: acq.loaded.config.seedAddresses,
    requestedSeedObjects: acq.loaded.config.seedObjects,
    // Spread the frozen snapshot views into plain record arrays.
    journal: [...journal],
    taint: [...taint],
    tests: testsWithStamps,
    attached: acq.attached,
    isolationEnabled: opts.isolationEnabled,
    testProvenance,
    command,
    phaseProvenance: equivalenceStamp.phaseProvenance,
    stamp: equivalenceStamp,
  };
  // Managed runs dir under the project cwd (GAP 6): refuse a planted
  // `.suiforge`/`runs` link before the record or its derived .md lands
  // outside the project; the .md leaf link is refused too.
  const anchor = dirname(acq.loaded.stateDir);
  ensureSafeDir(acq.loaded.runsDir, { anchor });
  const signing = await signingOptions(ctx);
  const recordPath = report.writeRunRecord(
    acq.loaded.runsDir,
    record,
    signing,
  );
  const reportPath = recordPath.replace(/\.json$/, '.md');
  // Generate from the persisted record read back through the
  // integrity-verifying reader, so the report that lands beside the
  // record is chain-verified (not marked unverified-legacy because
  // the in-memory copy predates the hash-chain writeRunRecord added).
  const persisted = report.readRunRecord(recordPath);
  safeWriteFileSync(reportPath, report.generateReport(persisted), {
    mode: 'atomic',
    anchor,
    createParents: false,
  });
  return { recordPath, reportPath, record: persisted, stampLine: stampMod.formatStamp(equivalenceStamp) };
  const perTestLines = (equivalenceStamp.perTest ?? []).map(
    (pt) => `per-test stamp [${pt.testName}]: ${pt.stamp.color}` +
      (pt.provenance.isolation.achieved
        ? ' (isolation achieved, reverted)'
        : ` (isolation NOT achieved${pt.provenance.isolation.reason ? `: ${pt.provenance.isolation.reason}` : ''})`),
  );
  return {
    recordPath,
    reportPath,
    record,
    stampLine: [
      `aggregate stamp (all tests; per-test stamps are authoritative):`,
      stampMod.formatStamp(equivalenceStamp),
      ...perTestLines,
    ].join('\n'),
  };
}

async function releaseFork(acq: Acquired): Promise<void> {
  // Attached forks belong to `suiforge start`; only close forks we started.
  if (!acq.attached) {
    try {
      await acq.fork.close();
    } catch {
      /* closing must not mask the test result */
    }
  }
}

async function cmdTest(ctx: Ctx, args: string[]): Promise<number> {
  const { flags, positionals } = parseArgs(args, { 'no-isolation': 'bool' }, 'test');
  if (positionals.length > 1) throw usage('usage: suiforge test [dir]');
  const dirArg =
    positionals[0] ?? (existsSync(join(ctx.cwd, 'tests')) ? 'tests' : '.');
  const dir = isAbsolute(dirArg) ? dirArg : join(ctx.cwd, dirArg);
  let dirStat;
  try {
    dirStat = statSync(dir);
  } catch {
    throw usage(`suiforge test: no such directory: ${dirArg}`);
  }
  if (!dirStat.isDirectory()) {
    throw usage(`suiforge test: not a directory: ${dirArg}`);
  }

  await signingOptions(ctx); // fail on broken signing config pre-run
  const startedAt = new Date();
  const acq = await acquireFork(ctx);
  try {
    const runner = await loadRunner();
    // Wave 9 F1: pass the REQUESTED isolation through even when
    // attached — the runner warns per test that snapshot/revert are
    // unavailable on an attached fork and discloses requested vs
    // achieved. Silently forcing isolation off here hid shared
    // state from the user and the run record.
    const isolationEnabled = !flags['no-isolation'];
    const results = await runner.runForkTests({
      dir,
      fork: acq.fork,
      isolation: isolationEnabled,
      attached: acq.attached,
    });
    const tests =
      results.length > 0
        ? results
        : [{ name: '(discovery)', ok: false, detail: `no *.fork.js tests found in ${dirArg}` }];
    const { recordPath, reportPath, record, stampLine } = await writeRecord(
      ctx,
      acq,
      startedAt,
      `suiforge test ${dirArg}`,
      tests,
      { isolationEnabled },
    );
    const passed = tests.filter((t) => t.ok).length;
    emit(
      ctx,
      [
        ...(runner.formatResults
          ? runner.formatResults(tests).split('\n')
          : tests.map((t) => `${t.ok ? '✓' : '✗'} ${t.name}${t.detail ? ` — ${t.detail}` : ''}`)),
        stampLine,
        signatureSummary(record).line,
        `run record: ${recordPath}`,
        `report:     ${reportPath}`,
      ],
      {
        recordSignature: signatureSummary(record),
        passed,
        failed: tests.length - passed,
        tests: record.tests,
        attached: acq.attached,
        isolationEnabled,
        stamp: record.stamp,
        recordPath,
        reportPath,
      },
    );
    return passed === tests.length ? EXIT.OK : EXIT.TEST_FAIL;
  } finally {
    await releaseFork(acq);
  }
}

async function cmdRun(ctx: Ctx, args: string[]): Promise<number> {
  const { positionals } = parseArgs(args, {}, 'run');
  if (positionals.length !== 1) throw usage('usage: suiforge run <file>');
  const fileArg = positionals[0];
  const file = isAbsolute(fileArg) ? fileArg : join(ctx.cwd, fileArg);
  let fileStat;
  try {
    fileStat = statSync(file);
  } catch {
    throw usage(`suiforge run: no such file: ${fileArg}`);
  }
  if (!fileStat.isFile()) throw usage(`suiforge run: not a file: ${fileArg}`);
  // Validate config BEFORE importing the module: top-level code in the
  // script must not execute for a run that config validation refuses.
  // (acquireFork re-loads/re-validates; this is the pre-import gate.)
  const preLoaded = loadConfig(ctx.cwd);
  assertValidConfig(preLoaded.config, preLoaded.configPath); // warnings: acquireFork prints them
  await signingOptions(ctx); // fail on broken signing config pre-run

  let mod: { default?: unknown };
  try {
    mod = (await import(pathToFileURL(file).href)) as { default?: unknown };
  } catch (err) {
    // SyntaxError = the script cannot load (usage); a top-level throw
    // is the script failing (test failure) — neither is infra.
    if (err instanceof SyntaxError) {
      throw usage(`suiforge run: ${fileArg} failed to parse: ${err.message}`);
    }
    throw new CliError(
      `suiforge run: ${fileArg} threw during import: ${(err as Error)?.message ?? String(err)}`,
      EXIT.TEST_FAIL,
    );
  }
  if (typeof mod.default !== 'function') {
    throw usage(
      `suiforge run: ${fileArg} must default-export an async function (fork) => {}`,
    );
  }
  const fn = mod.default as (fork: ForkHandle) => Promise<void>;

  const startedAt = new Date();
  const acq = await acquireFork(ctx);
  let failure: { message: string; exitCode: number } | null = null;
  try {
    await fn(acq.fork);
  } catch (err) {
    const c = classify(err);
    // A script throwing is a test failure (1) unless it is an abort (4).
    failure = {
      message: c.message,
      exitCode: c.exitCode === EXIT.SEED_ABORT ? EXIT.SEED_ABORT : EXIT.TEST_FAIL,
    };
  }
  try {
    const tests = [
      failure
        ? { name: fileArg, ok: false, detail: failure.message }
        : { name: fileArg, ok: true },
    ];
    const { recordPath, reportPath, record, stampLine } = await writeRecord(
      ctx,
      acq,
      startedAt,
      `suiforge run ${fileArg}`,
      tests,
      { isolationEnabled: false },
    );
    if (failure) {
      if (ctx.json) {
        ctx.out(
          JSON.stringify(
            {
              ok: false,
              error: { exitCode: failure.exitCode, message: failure.message },
              recordPath,
              reportPath,
            },
            null,
            2,
          ),
        );
      } else {
        ctx.err(`suiforge run: ${failure.message}`);
        ctx.out(
          `${signatureSummary(record).line}\nrun record: ${recordPath}\nreport:     ${reportPath}`,
        );
      }
      return failure.exitCode;
    }
    emit(ctx, [`✓ ${fileArg}`, stampLine, signatureSummary(record).line, `run record: ${recordPath}`, `report:     ${reportPath}`], {
      recordSignature: signatureSummary(record),
      stamp: record.stamp,
      file: fileArg,
      attached: acq.attached,
      isolationEnabled: false,
      recordPath,
      reportPath,
    });
    return EXIT.OK;
  } finally {
    await releaseFork(acq);
  }
}

async function cmdReport(ctx: Ctx, args: string[]): Promise<number> {
  const { flags, positionals } = parseArgs(args, { out: 'value' }, 'report');
  if (positionals.length) throw usage(`suiforge report: unexpected argument ${positionals[0]}`);
  const loaded = loadConfig(ctx.cwd);

  let records: string[] = [];
  if (existsSync(loaded.runsDir)) {
    let entries: string[];
    try {
      entries = readdirSync(loaded.runsDir);
    } catch (err) {
      throw infra(
        `run records directory is unreadable (${loaded.runsDir}): ${(err as Error).message}`,
      );
    }
    // lstat (not stat) for ordering: a dangling *.json symlink is a
    // corrupt latest record to report as infra, not an ENOENT that
    // the error classifier turns into a usage error with test advice.
    records = entries
      .filter((f: string) => f.endsWith('.json'))
      .map((f: string) => join(loaded.runsDir, f))
      .map((path: string) => {
        try {
          return { path, mtimeMs: lstatSync(path).mtimeMs };
        } catch {
          return { path, mtimeMs: Number.POSITIVE_INFINITY };
        }
      })
      .sort((a, b) => b.mtimeMs - a.mtimeMs)
      .map((r) => r.path);
  }
  if (records.length === 0) {
    throw infra('no run records yet — run `suiforge test` or `suiforge run <file>` first');
  }
  const recordPath = records[0];
  const report = await loadReport();
  // Optional CI attestation policy: require a signature and/or a
  // signer fingerprint pinned out-of-band (never from the record).
  const requireRaw = ctx.env.SUIFORGE_REQUIRE_SIGNED_RECORD;
  if (
    requireRaw !== undefined &&
    !['1', 'true', 'yes'].includes(requireRaw.trim().toLowerCase())
  ) {
    throw usage(
      'SUIFORGE_REQUIRE_SIGNED_RECORD must be 1/true/yes when set',
    );
  }
  const expectedFingerprint =
    ctx.env.SUIFORGE_EXPECTED_SIGNER_FINGERPRINT?.trim() || undefined;
  let record: RunRecord;
  try {
    // Validated read: a forged/corrupt record (future schema, deleted
    // taint, mistyped fields, tampered signature) must be refused,
    // not rendered clean.
    record = report.readRunRecord(recordPath, {
      requireSigned: requireRaw !== undefined,
      expectedFingerprint,
    });
  } catch (err) {    throw infra(`latest run record is unreadable (${recordPath}): ${(err as Error).message}`);
  }
  const markdown = report.generateReport(record);

  const out = typeof flags.out === 'string' ? flags.out : undefined;
  if (out === '-') {
    if (ctx.json) {
      ctx.out(JSON.stringify({ ok: true, recordPath, markdown }, null, 2));
    } else {
      ctx.out(markdown.replace(/\n$/, ''));
    }
    return EXIT.OK;
  }
  const reportPath = out
    ? isAbsolute(out)
      ? out
      : join(ctx.cwd, out)
    : recordPath.replace(/\.json$/, '.md');
  // GAP 6/9: --out must never land on Published.toml; the default
  // derived .md is a managed path (planted link refused). An explicit
  // --out leaf link is replaced itself by rename, never followed.
  assertNotPublishedToml(reportPath, ctx.cwd);
  safeWriteFileSync(reportPath, markdown, {
    mode: 'atomic',
    anchor: out ? undefined : dirname(loaded.stateDir),
    createParents: false,
  });
  emit(
    ctx,
    [
      `Report written: ${reportPath}`,
      `from run record: ${recordPath}`,
      signatureSummary(record).line,
    ],
    {
      recordPath,
      reportPath,
      recordSignature: signatureSummary(record),
    },
  );
  return EXIT.OK;
}

// ---- doctor / engine ----

interface Check {
  name: string;
  status: 'ok' | 'warn' | 'fail';
  detail: string;
}

function portFree(port: number): Promise<boolean> {
  return new Promise((resolvePromise) => {
    const srv = createServer();
    srv.once('error', () => resolvePromise(false));
    srv.listen(port, '127.0.0.1', () => srv.close(() => resolvePromise(true)));
  });
}

async function cmdDoctor(ctx: Ctx, args: string[]): Promise<number> {
  const { positionals } = parseArgs(args, {}, 'doctor');
  if (positionals.length) throw usage(`suiforge doctor: unexpected argument ${positionals[0]}`);
  const checks: Check[] = [];

  const major = Number(process.versions.node.split('.')[0]);
  checks.push({
    name: 'node',
    status: major >= 24 ? 'ok' : major >= 20 ? 'warn' : 'fail',
    detail:
      major >= 24
        ? `node ${process.version}`
        : `node ${process.version} (supported: Node >=20 ESM; Node 24 recommended — .fork.ts type-stripping needs it)`,
  });

  let loaded: LoadedConfig | null = null;
  try {
    loaded = loadConfig(ctx.cwd);
    checks.push(
      loaded.configPath
        ? {
            name: 'config',
            status: 'ok',
            detail: `${loaded.configPath} (network=${loaded.config.network}, port=${loaded.config.port}, checkpoint=${loaded.config.checkpoint ?? 'latest'}, seeds=${loaded.config.seedAddresses.length} addresses/${loaded.config.seedObjects.length} objects)`,
          }
        : {
            name: 'config',
            status: 'warn',
            detail: 'no suiforge.toml — defaults in use; run `suiforge init`',
          },
    );
  } catch (err) {
    checks.push({ name: 'config', status: 'fail', detail: (err as Error).message });
  }
  // GAP 8: semantic validation as its own check (parse check above is
  // untouched). Errors fail doctor; warnings warn. Skipped when the
  // config did not parse — that fail already covers it.
  if (loaded) {
    const r = validateConfig(loaded.config);
    checks.push(
      !r.ok
        ? {
            name: 'config semantics',
            status: 'fail',
            detail: r.errors.join('; '),
          }
        : r.warnings.length > 0
          ? {
              name: 'config semantics',
              status: 'warn',
              detail: r.warnings.join('; '),
            }
          : {
              name: 'config semantics',
              status: 'ok',
              detail: 'semantic validation passed',
            },
    );
  }
  // Network row (Wave 9): name the fork network, its GraphQL
  // verification endpoint and explorer, and fence non-mainnet
  // honestly. Offline — doctor never probes the public endpoints.
  if (loaded) {
    const net = loaded.config.network;
    checks.push(
      isNetwork(net)
        ? {
            name: 'network',
            status: net === 'mainnet' ? 'ok' : 'warn',
            detail:
              `${net} (graphql ${graphqlUrlForNetwork(net)}; explorer ` +
              `${loaded.config.checkpoint ? explorerCheckpointUrl(net, loaded.config.checkpoint) : 'https://suiscan.xyz/' + net}); ` +
              networkCaveat(net),
          }
        : {
            name: 'network',
            status: 'fail',
            detail: `network ${JSON.stringify(net)} is not one of mainnet | testnet | devnet`,
          },
    );
  }
  const port = loaded?.config.port ?? DEFAULT_CONFIG.port;

  let running = false;
  let runningStatus: { forkedAtCheckpoint: number; pid?: number } | null = null;
  // The health board's port check (fork-ownership aware) supersedes
  // the legacy standalone port check below; only fall back to the
  // legacy check when the board did not report a port row.
  let healthPortReported = false;
  try {
    const mod = await loadEngine();
    // Trust gate before any probe (GAP 5): doctor must report a planted
    // ambient binary, never execute it to find out.
    let binary: ResolvedBinary | null = null;
    let trustDetail: string | null = null;
    try {
      binary = mod.resolveBinary(undefined, { cwd: ctx.cwd, env: ctx.env });
    } catch (err) {
      if (err instanceof mod.EngineTrustError) trustDetail = err.message;
      else throw err;
    }
    const hostPin = mod.enginePinFor() ?? mod.ENGINE_PIN;
    checks.push(
      binary
        ? {
            name: 'engine binary',
            // An unpinned user-named binary runs, but fidelity is only
            // claimed against the pin: warn, never a plain ok.
            status: binary.pinned ? 'ok' : 'warn',
            detail:
              `${binary.path} (source=${binary.source}, sha256=${binary.sha256}, ` +
              (binary.pinned
                ? `pinned ${hostPin.tag})`
                : 'user-named, not the pinned build)'),
          }
        : {
            name: 'engine binary',
            status: 'fail',
            detail:
              trustDetail ??
              'sui-fork not found — run `suiforge engine pull` or set SUIFORGE_ENGINE=/path/to/sui-fork',
          },
    );
    try {
      mod.assertLoopbackRpc(`http://127.0.0.1:${port}`);
      checks.push({ name: 'rpc loopback', status: 'ok', detail: `127.0.0.1:${port}` });
    } catch (err) {
      checks.push({ name: 'rpc loopback', status: 'fail', detail: (err as Error).message });
    }
    // Full engine health board (GAP 13/10): binary exists/executable/
    // digest, --version runs + matches pin, port ownership, platform
    // (Linux ELF on macOS / wrong arch). checkEngineHealth applies the
    // Wave-2 trust gate itself — an unverified ambient binary is
    // reported, never probe-executed.
    try {
      const health = await mod.checkEngineHealth({
        cwd: ctx.cwd,
        env: ctx.env,
        port,
        timeoutMs: 5_000,
      });
      for (const h of health) {
        if (h.name === 'port') healthPortReported = true;
        checks.push({
          name: `engine ${h.name}`,
          status: !h.ok ? 'fail' : h.warn ? 'warn' : 'ok',
          detail: h.detail,
        });
      }
    } catch (err) {
      checks.push({
        name: 'engine health',
        status: 'fail',
        detail: `engine health board failed: ${(err as Error).message}`,
      });
    }
    if (loaded && binary) {
      const engine = new mod.Engine(engineConfig(loaded, binary));
      running = await isRunning(engine);
      if (running) {
        // A running fork that no longer matches suiforge.toml (seeds /
        // pin / network edited after start) is a doctor failure, not
        // "ready": every attach path will refuse or warn.
        try {
          const s = await engine.status();
          runningStatus = s;
          const { actual, mismatch } = checkAttach(
            loaded,
            engine.rpcUrl,
            mod.readState,
            s.forkedAtCheckpoint,
          );
          checks.push(
            mismatch
              ? { name: 'fork config match', status: 'fail', detail: mismatch.message }
              : actual
                ? {
                    name: 'fork config match',
                    status: 'ok',
                    detail: 'running fork matches suiforge.toml (seeds, pin, network)',
                  }
                : {
                    name: 'fork config match',
                    status: 'warn',
                    detail:
                      'running fork seed manifest could not be verified ' +
                      'from .suiforge/state.json (unknown)',
                  },
          );
        } catch (err) {
          checks.push({
            name: 'fork config match',
            status: 'warn',
            detail: `could not probe running fork: ${(err as Error).message}`,
          });
        }
      }    }
  } catch (err) {
    checks.push({
      name: 'engine binary',
      status: 'fail',
      detail: `engine module failed to load: ${(err as Error).message}`,
    });
  }

  // GAP 10: sui compiler check, WARN-ONLY — the compiler is optional
  // (Move publish/upgrade only), so absence/mismatch/broken must never
  // fail doctor for non-Move users. Lazy-loaded so doctor's config half
  // stays instant/offline; a load failure is a warn, not a crash.
  try {
    const move = await loadMove();
    const compiler = await move.probeSuiCompiler(undefined, {
      env: ctx.env,
      timeoutMs: 5_000,
    });
    if (!compiler) {
      checks.push({
        name: 'sui compiler',
        status: 'warn',
        detail:
          'sui CLI not found — only needed for Move publish/upgrade ' +
          '(suiforge publish, publishPackage); install it or set ' +
          'SUIFORGE_SUI=/path/to/sui',
      });
    } else if (compiler.version === null) {
      checks.push({
        name: 'sui compiler',
        status: 'warn',
        detail:
          `${compiler.path} (source=${compiler.source}) could not be ` +
          `probed: ${compiler.error ?? 'unknown error'} — Move ` +
          'publish/upgrade will fail until this is fixed; a named ' +
          'SUIFORGE_SUI is reported broken, not replaced via PATH',
      });
    } else {
      const matchesPin =
        compiler.version === move.SUI_COMPILER_PIN ||
        compiler.version.startsWith(`${move.SUI_COMPILER_PIN}-`);
      const fallbackNote =
        compiler.source === 'dev-fallback'
          ? ' (dev-VM fallback path — set SUIFORGE_SUI or install sui on PATH for a portable setup)'
          : '';
      checks.push(
        matchesPin
          ? {
              name: 'sui compiler',
              status: 'ok',
              detail:
                `${compiler.path} (sui ${compiler.version}, matches pin ` +
                `${move.SUI_COMPILER_PIN})${fallbackNote}`,
            }
          : {
              name: 'sui compiler',
              status: 'warn',
              detail:
                `${compiler.path} (sui ${compiler.version}; pinned ` +
                `compiler is ${move.SUI_COMPILER_PIN} — builds still ` +
                'work, bytecode reproducibility is claimed against the ' +
                `pin)${fallbackNote}`,
            },
      );
    }
  } catch (err) {
    checks.push({
      name: 'sui compiler',
      status: 'warn',
      detail: `compiler check unavailable: ${(err as Error).message}`,
    });
  }

  if (!healthPortReported) {
    // Fallback only (health board unavailable): the board's
    // `engine port` row is the canonical port check.
    if (running) {
      checks.push({ name: 'port', status: 'ok', detail: `${port} in use by the running fork` });
    } else if (await portFree(port)) {
      checks.push({ name: 'port', status: 'ok', detail: `${port} is free` });
    } else {
      checks.push({
        name: 'port',
        status: 'fail',
        detail: `${port} is in use by another process — change port in suiforge.toml`,
      });
    }
  }

  const stateDir = loaded?.stateDir ?? join(ctx.cwd, '.suiforge');
  let stateDirStat: ReturnType<typeof lstatSync> | null = null;
  try {
    stateDirStat = lstatSync(stateDir);
  } catch {
    stateDirStat = null;
  }
  if (!stateDirStat) {
    checks.push({
      name: 'state dir',
      status: 'warn',
      detail: '.suiforge/ does not exist yet (init/start creates it)',
    });
  } else if (stateDirStat.isSymbolicLink() || !stateDirStat.isDirectory()) {
    // existsSync/accessSync follow links: a planted .suiforge symlink
    // used to report "writable" ok while every managed write refuses.
    checks.push({
      name: 'state dir',
      status: 'fail',
      detail: `${stateDir} is ${stateDirStat.isSymbolicLink() ? 'a symlink' : 'not a directory'} — managed writes will refuse it; replace it with a real directory`,
    });
  } else {
    try {
      accessSync(stateDir, fsConstants.W_OK);
      checks.push({ name: 'state dir', status: 'ok', detail: `${stateDir} writable` });
    } catch {
      checks.push({ name: 'state dir', status: 'fail', detail: `${stateDir} not writable` });
    }
  }

  // state.json integrity: doctor previously never looked at it, so a
  // corrupt/stale/planted record (invalid pid, dead pid, wrong pin,
  // unknown seed manifest) reported "ready" while stop/attach would
  // refuse or mislead.
  const statePath = join(stateDir, 'state.json');
  let stateStat: ReturnType<typeof lstatSync> | null = null;
  try {
    stateStat = lstatSync(statePath);
  } catch {
    stateStat = null;
  }
  if (!stateStat) {
    checks.push({
      name: 'state file',
      status: running ? 'warn' : 'ok',
      detail: running
        ? 'a fork answers but no .suiforge/state.json records its pid/manifest — `suiforge stop` will refuse to guess'
        : 'no state.json (no fork recorded)',
    });
  } else if (stateStat.isSymbolicLink() || !stateStat.isFile()) {
    checks.push({
      name: 'state file',
      status: 'fail',
      detail: `${statePath} is ${stateStat.isSymbolicLink() ? 'a symlink' : 'not a regular file'} — state reads/writes refuse it`,
    });
  } else {
    let state: Record<string, unknown> | null = null;
    try {
      const parsed: unknown = JSON.parse(readFileSync(statePath, 'utf8'));
      state =
        parsed !== null && typeof parsed === 'object' && !Array.isArray(parsed)
          ? (parsed as Record<string, unknown>)
          : null;
    } catch {
      state = null;
    }
    if (!state) {
      checks.push({
        name: 'state file',
        status: 'fail',
        detail: `${statePath} is corrupt/not a JSON object — stop/attach cannot use it; remove it if no fork is running`,
      });
    } else {
      const pid = state.pid;
      const pidValid =
        typeof pid === 'number' &&
        Number.isSafeInteger(pid) &&
        pid > 1 &&
        pid !== process.pid;
      let pidAliveNow = false;
      if (pidValid) {
        try {
          process.kill(pid as number, 0);
          pidAliveNow = true;
        } catch (err) {
          pidAliveNow = (err as NodeJS.ErrnoException).code === 'EPERM';
        }
      }
      const problems: string[] = [];
      const warnings: string[] = [];
      if (!pidValid) {
        problems.push(`invalid pid ${JSON.stringify(pid)} (never signalled)`);
      } else if (!pidAliveNow) {
        warnings.push(`recorded pid ${pid} is not alive (stale state)`);
      }
      if (
        runningStatus &&
        typeof state.forkedAtCheckpoint === 'number' &&
        state.forkedAtCheckpoint !== runningStatus.forkedAtCheckpoint
      ) {
        problems.push(
          `state pin ${state.forkedAtCheckpoint} != running fork pin ${runningStatus.forkedAtCheckpoint} (stale record; seed manifest unverifiable)`,
        );
      }
      if (!Array.isArray(state.seedAddresses) || !Array.isArray(state.seedObjects)) {
        warnings.push('seed manifest unknown (not recorded as verified)');
      }
      if (
        loaded &&
        typeof state.rpcUrl === 'string' &&
        state.rpcUrl !== `http://127.0.0.1:${loaded.config.port}`
      ) {
        warnings.push(
          `recorded rpcUrl ${state.rpcUrl} != config port ${loaded.config.port}`,
        );
      }
      checks.push({
        name: 'state file',
        status: problems.length > 0 ? 'fail' : warnings.length > 0 ? 'warn' : 'ok',
        detail:
          problems.length + warnings.length > 0
            ? [...problems, ...warnings].join('; ')
            : `${statePath} pid=${String(pid)} forkedAt=${String(state.forkedAtCheckpoint)} manifest recorded`,
      });
    }
  }

  const failed = checks.filter((c) => c.status === 'fail');
  const mark = { ok: '✓', warn: '!', fail: '✗' } as const;
  if (ctx.json) {
    ctx.out(
      JSON.stringify({ ok: failed.length === 0, checks }, null, 2),
    );
  } else {
    for (const c of checks) ctx.out(`${mark[c.status]} ${c.name}: ${c.detail}`);
    ctx.out(
      failed.length === 0
        ? '\nDoctor: ready.'
        : `\nDoctor: ${failed.length} problem(s) to fix.`,
    );
  }
  return failed.length === 0 ? EXIT.OK : EXIT.INFRA;
}

async function cmdEngine(ctx: Ctx, args: string[]): Promise<number> {
  const [sub, ...rest] = args;
  if (sub === 'pull') {
    const { positionals } = parseArgs(rest, {}, 'engine pull');
    if (positionals.length) throw usage('usage: suiforge engine pull');
    const loaded = loadConfig(ctx.cwd);
    ensureLayout(loaded);
    const mod = await loadEngine();
    if (!ctx.json) ctx.err(`Pulling pinned engine ${(mod.enginePinFor() ?? mod.ENGINE_PIN).tag} …`);
    const r = await mod.pullEngine(loaded.binDir);
    emit(
      ctx,
      [
        `Engine installed: ${r.path}`,
        `version: ${r.version}`,
        `tag:     ${r.tag}`,
        `layer:   ${r.layerDigest}`,
        `binary:  ${r.binarySha256}`,
        `record:  ${r.sidecarPath}`,
      ],
      {
        path: r.path,
        version: r.version,
        digest: r.digest,
        tag: r.tag,
        manifestDigest: r.manifestDigest,
        layerDigest: r.layerDigest,
        binarySha256: r.binarySha256,
        sidecarPath: r.sidecarPath,
        platform: r.platform,
        arch: r.arch,
        pinned: r.pinned,
        pin: mod.enginePinFor() ?? mod.ENGINE_PIN,
      },
    );
    return EXIT.OK;
  }
  if (sub === 'status') {
    const { positionals } = parseArgs(rest, {}, 'engine status');
    if (positionals.length) throw usage('usage: suiforge engine status');
    const loaded = loadConfig(ctx.cwd);
    const mod = await loadEngine();
    const hostPin = mod.enginePinFor() ?? mod.ENGINE_PIN;
    // Trust gate before the --version probe (GAP 5).
    let binary: ResolvedBinary | null = null;
    let trustError: string | null = null;
    try {
      binary = mod.resolveBinary(undefined, { cwd: ctx.cwd, env: ctx.env });
    } catch (err) {
      if (err instanceof mod.EngineTrustError) trustError = err.message;
      else throw err;
    }
    let version: string | null = null;
    if (binary) {
      try {
        // Re-verified from the executed fd: a swap since resolveBinary
        // is refused, never probe-executed under the recorded digest.
        const { stdout } = await mod.execVerifiedBinary(binary, ['--version'], {
          timeoutMs: 5000,
          env: mod.engineEnv(ctx.env),
        });
        version = stdout.trim().split('\n')[0] || null;
      } catch {
        version = null; // binary may not support --version; path+pin still reported
      }
    }
    const engine = new mod.Engine(engineConfig(loaded, binary));
    const running = binary ? await isRunning(engine) : false;
    if (ctx.json) {
      ctx.out(
        JSON.stringify(
          {
            ok: binary !== null,
            installed: binary !== null,
            path: binary?.path ?? null,
            source: binary?.source ?? null,
            sha256: binary?.sha256 ?? null,
            pinned: binary?.pinned ?? false,
            trustError,
            version,
            pin: hostPin,
            pins: mod.ENGINE_PINS,
            forkRunning: running,
          },
          null,
          2,
        ),
      );
    } else if (binary) {
      ctx.out(`engine:  ${binary.path}`);
      ctx.out(`source:  ${binary.source}`);
      ctx.out(`sha256:  ${binary.sha256}`);
      ctx.out(`version: ${version ?? 'unknown'}`);
      ctx.out(
        `pinned:  ${hostPin.tag}` +
          (binary.pinned ? ' (binary matches pin)' : ' (binary is NOT the pinned build)'),
      );
      ctx.out(`fork:    ${running ? 'running' : 'not running'}`);
    } else if (trustError) {
      ctx.out(`engine:  REFUSED — ${trustError}`);
      ctx.out(`pinned:  ${hostPin.tag}`);
    } else {
      ctx.out('engine:  not installed — run `suiforge engine pull`');
      ctx.out(`pinned:  ${hostPin.tag}`);
    }
    return binary ? EXIT.OK : EXIT.INFRA;
  }
  throw usage('usage: suiforge engine pull|status');
}

// ---------------------------------------------------------------- main

async function cmdVerify(ctx: Ctx, args: string[]): Promise<number> {
  const { positionals, flags } = parseArgs(args, {
    'allow-unsigned': 'bool',
    'expected-fingerprint': 'value',
    'expected-bundle-id': 'value',
  }, 'verify');
  if (positionals.length !== 1) throw usage('usage: suiforge verify <bundle.json> [--allow-unsigned] [--expected-fingerprint <hex>] [--expected-bundle-id <id>]');
  const file = resolve(ctx.cwd, positionals[0]);
  let text: string;
  try { text = readFileSync(file, 'utf8'); }
  catch { throw usage(`suiforge verify: no such file: ${positionals[0]}`); }
  const result = verifyEvidenceBundleText(text, {
    requireSigned: flags['allow-unsigned'] !== true,
    ...(typeof flags['expected-fingerprint'] === 'string' ? { expectedFingerprint: flags['expected-fingerprint'] } : {}),
    ...(typeof flags['expected-bundle-id'] === 'string' ? { expectedBundleId: flags['expected-bundle-id'] } : {}),
  });
  if (ctx.json) {
    ctx.out(JSON.stringify({ ...result }, null, 2));
  } else if (result.ok) {
    ctx.out(`suiforge verify: OK (${result.status}) bundle ${result.bundleId ?? 'unknown'} stamp ${result.stampColor ?? 'unknown'}`);
    for (const w of result.warnings) ctx.out(`  warning: ${w}`);
  } else {
    ctx.err(`suiforge verify: FAILED (${result.status})`);
    for (const f of result.failures) ctx.err(`  ${f.code} ${f.path}: ${f.message}`);
  }
  return result.ok ? EXIT.OK : EXIT.TEST_FAIL;
}

export async function main(argv: string[], opts: MainOptions = {}): Promise<number> {
  // Global --json is recognised only before a `--` separator: after
  // it, `--json` is a positional (e.g. `verify -- --json` names a
  // bundle file literally called --json) and must reach the command.
  const sep = argv.indexOf('--');
  const head = sep === -1 ? argv : argv.slice(0, sep);
  const tail = sep === -1 ? [] : argv.slice(sep);
  const ctx: Ctx = {
    cwd: opts.cwd ?? process.cwd(),
    json: head.includes('--json'),
    out: opts.stdout ?? ((s) => process.stdout.write(s + '\n')),
    err: opts.stderr ?? ((s) => process.stderr.write(s + '\n')),
    env: opts.env ?? process.env,
  };
  const args = [...head.filter((a) => a !== '--json'), ...tail];
  const [cmd, ...rest] = args;

  try {
    if (cmd === undefined) throw usage(USAGE);
    if (cmd === '--help' || cmd === '-h' || cmd === 'help') {
      if (ctx.json) {
        ctx.out(JSON.stringify({ ok: true, version: VERSION, usage: USAGE }, null, 2));
      } else {
        ctx.out(USAGE);
      }
      return EXIT.OK;
    }
    if (cmd === '--version' || cmd === '-v' || cmd === 'version') {
      emit(ctx, [`suiforge ${VERSION}`], { version: VERSION });
      return EXIT.OK;
    }
    // --help only before a `--` separator (after it, --help is a
    // positional, e.g. a test dir literally named --help), and JSON
    // mode keeps stdout parseable here too.
    const helpScan = rest.slice(
      0,
      rest.indexOf('--') === -1 ? rest.length : rest.indexOf('--'),
    );
    if (helpScan.includes('--help') || helpScan.includes('-h')) {
      if (ctx.json) {
        ctx.out(JSON.stringify({ ok: true, version: VERSION, usage: USAGE }, null, 2));
      } else {
        ctx.out(USAGE);
      }
      return EXIT.OK;
    }

    switch (cmd) {
      case 'init':
        return await cmdInit(ctx, rest);
      case 'start':
        return await cmdStart(ctx, rest);
      case 'stop':
        return await cmdStop(ctx, rest);
      case 'status':
        return await cmdStatus(ctx, rest);
      case 'warp':
        return await cmdWarp(ctx, rest);
      case 'advance':
        return await cmdAdvance(ctx, rest);
      case 'test':
        return await cmdTest(ctx, rest);
      case 'run':
        return await cmdRun(ctx, rest);
      case 'publish':
        return await runPublishCommand(rest, { cwd: ctx.cwd, json: ctx.json, stdout: ctx.out, stderr: ctx.err });
      case 'report':
        return await cmdReport(ctx, rest);
      case 'doctor':
        return await cmdDoctor(ctx, rest);
      case 'engine':
        return await cmdEngine(ctx, rest);
      case 'verify':
        return await cmdVerify(ctx, rest);
      default:
        throw usage(`suiforge: unknown command "${cmd}"\n\n${USAGE}`);
    }
  } catch (err) {
    const { message, exitCode } = classify(err);
    if (ctx.json) {
      ctx.out(
        JSON.stringify({ ok: false, error: { exitCode, message } }, null, 2),
      );
    } else {
      ctx.err(message.startsWith('suiforge') || message.includes('\n') ? message : `suiforge: ${message}`);
    }
    return exitCode;
  }
}

/**
 * Run the CLI to completion and set process.exitCode. A ref'd
 * keepalive interval guards the await: if some path ever awaits a
 * promise backed only by unref'd handles (detached engine child),
 * the event loop must not drain and exit 0 silently mid-command —
 * a hang with internal timeouts firing is loud, a silent 0 is a
 * false green. Cleared the moment main() settles.
 */
export function runCli(argv: string[]): void {
  const keepalive = setInterval(() => undefined, 1 << 30);
  main(argv).then(
    (code) => {
      clearInterval(keepalive);
      process.exitCode = code;
    },
    (err) => {
      clearInterval(keepalive);
      process.stderr.write(
        `suiforge: ${err instanceof Error ? err.message : String(err)}\n`,
      );
      process.exitCode = EXIT.INFRA;
    },
  );
}

// Self-execute only when this module IS the process entry
// (`node dist/cli/main.js`). bin/suiforge imports main() and invokes
// it explicitly, so a renamed/symlinked/shimmed bin can never exit 0
// silently because argv[1]'s basename did not match a sniffed name
// (the old guard did exactly that). Importing from tests runs nothing.
const entry = process.argv[1] ? resolve(process.argv[1]) : '';
let invokedAsCli = false;
try {
  invokedAsCli =
    entry !== '' && realpathSync(entry) === realpathSync(fileURLToPath(import.meta.url));
} catch {
  invokedAsCli = false;
}
if (invokedAsCli && process.env.SUIFORGE_NO_AUTORUN !== '1') {
  runCli(process.argv.slice(2));
}
