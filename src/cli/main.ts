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
import { execFile } from 'node:child_process';
import {
  accessSync,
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
import { promisify } from 'node:util';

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
import { runPublishCommand } from './publish-cmd.js';
import {
  assertNotPublishedToml,
  assertSafeDir,
  assertSafeLeaf,
  ensureSafeDir,
  safeWriteFileSync,
  SafeWriteError,
} from '../fs/safe-write.js';

export const VERSION = '0.1.1';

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

const USAGE = `SuiForge ${VERSION} — The Sui Mainnet Testing Framework
Fork. Execute. Simulate. Verify.
${FIDELITY_BANNER}

Usage: suiforge [--json] <command> [options]

Commands:
  init [--checkpoint N] [--port P] [--network X] [--force]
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

Global: --json (machine-readable stdout), --help, --version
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
      } else if (eq !== -1) {
        flags[name] = a.slice(eq + 1);
      } else {
        const next = args[++i];
        if (next === undefined) throw usage(`suiforge ${cmd}: --${name} needs a value`);
        flags[name] = next;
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
    pinTag: mod.ENGINE_PIN.tag,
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

function statusLines(s: {
  epoch: number;
  checkpoint: number;
  timestampMs: number;
  forkedAtCheckpoint: number;
  rpcUrl: string;
  pid?: number;
}): string[] {
  return [
    `rpc:        ${s.rpcUrl}`,
    `epoch:      ${s.epoch}`,
    `checkpoint: ${s.checkpoint} (forked at ${s.forkedAtCheckpoint})`,
    `time:       ${new Date(s.timestampMs).toISOString()}`,
    ...(s.pid ? [`pid:        ${s.pid}`] : []),
  ];
}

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
  const { engine } = await makeEngine(ctx, loaded, { requireBinary: true });

  banner(ctx);
  if (await isRunning(engine)) {
    const s = await engine.status();
    emit(ctx, ['Fork already running.', ...statusLines(s)], {
      running: true,
      alreadyRunning: true,
      fidelity: FIDELITY_BANNER,
      status: s,
    });
    return EXIT.OK;
  }
  if (!loaded.configPath) {
    ctx.err('suiforge: no suiforge.toml — using defaults (run `suiforge init` to pin a checkpoint)');
  }
  const s = await engine.start(); // seed failures classify to exit 4
  emit(ctx, ['Fork started.', ...statusLines(s)], {
    running: true,
    alreadyRunning: false,
    fidelity: FIDELITY_BANNER,
    status: s,
  });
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
  let engine: EngineInstance;
  try {
    ({ engine } = await makeEngine(ctx, loaded));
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
  if (!(await isRunning(engine))) {
    // isRunning probes through the binary; with no binary it reads
    // false even if a state pid exists — stop() itself is authoritative.
    await engine.stop();
    emit(ctx, ['Fork is not running.'], { running: false, stopped: false });
    return EXIT.OK;
  }
  await engine.stop();
  emit(ctx, ['Fork stopped.'], { running: false, stopped: true });
  return EXIT.OK;
}

async function cmdStatus(ctx: Ctx, args: string[]): Promise<number> {
  const { positionals } = parseArgs(args, {}, 'status');
  if (positionals.length) throw usage(`suiforge status: unexpected argument ${positionals[0]}`);
  const loaded = loadConfig(ctx.cwd);
  const { engine } = await makeEngine(ctx, loaded);
  if (!(await isRunning(engine))) {
    if (ctx.json) ctx.out(JSON.stringify({ ok: false, running: false }, null, 2));
    else ctx.out('Fork is not running. Start it with `suiforge start`.');
    return EXIT.INFRA;
  }
  const s = await engine.status();
  emit(ctx, ['Fork running.', ...statusLines(s)], { running: true, status: s });
  return EXIT.OK;
}

async function runningEngine(ctx: Ctx, cmd: string) {
  const loaded = loadConfig(ctx.cwd);
  const made = await makeEngine(ctx, loaded, { requireBinary: true });
  if (!(await isRunning(made.engine))) {
    throw infra(`fork is not running — run \`suiforge start\` before \`suiforge ${cmd}\``);
  }
  return { loaded, ...made };
}

async function cmdWarp(ctx: Ctx, args: string[]): Promise<number> {
  const { positionals } = parseArgs(args, {}, 'warp');
  if (positionals.length !== 1) throw usage('usage: suiforge warp <seconds>');
  const seconds = Number(positionals[0]);
  if (!Number.isFinite(seconds) || seconds <= 0) {
    throw usage(`suiforge warp: seconds must be a positive number, got ${positionals[0]}`);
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
): Promise<{ pinTimestampMs: number | null; forkedAtCheckpoint: number | null }> {
  let status: { timestampMs: number; forkedAtCheckpoint: number } | null =
    null;
  try {
    status = await fork.status();
  } catch {
    status = null;
  }
  const candidates: number[] = [];
  if (status && status.timestampMs > 0) candidates.push(status.timestampMs);
  let state: Record<string, unknown> | null = null;
  try {
    state = readState(loaded.stateDir);
  } catch {
    state = null;
  }
  const stateForkedAt =
    typeof state?.forkedAtCheckpoint === 'number'
      ? state.forkedAtCheckpoint
      : null;
  const stateMatches =
    state !== null &&
    stateForkedAt !== null &&
    (status
      ? stateForkedAt === status.forkedAtCheckpoint
      : loaded.config.checkpoint === undefined ||
        stateForkedAt === loaded.config.checkpoint);
  if (stateMatches && state) {
    const statePin =
      typeof state.pinTimestampMs === 'number' && state.pinTimestampMs > 0
        ? state.pinTimestampMs
        : typeof state.timestampMs === 'number' && state.timestampMs > 0
          ? state.timestampMs
          : null;
    if (statePin !== null) candidates.push(statePin);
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

  if (await isRunning(engine)) {
    const fork = await sdk.createFork({
      rpcUrl: engine.rpcUrl, // attach; SDK asserts loopback (mainnet refusal)
      whale: c.whale,
      seedAddresses: c.seedAddresses,
      seedObjects: c.seedObjects,
      binaryPath: binary?.path,
      binarySource: binary?.source,
    });
    return {
      fork,
      attached: true,
      engineVersion: binary?.pinned ? pinTag : 'unpinned (user-named binary)',
      binary,
      loaded,
      ...(await capturePin(fork, loaded, readState)),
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
    engineVersion: binary?.pinned ? pinTag : 'unpinned (user-named binary)',
    binary,
    loaded,
    ...(await capturePin(fork, loaded, readState)),
  };
}

async function writeRecord(
  acq: Acquired,
  startedAt: Date,
  command: string,
  tests: RunRecord['tests'],
): Promise<{ recordPath: string; reportPath: string; record: RunRecord; stampLine: string }> {
  const report = await loadReport();
  let checkpoint = acq.loaded.config.checkpoint ?? 0;
  try {
    const s = await acq.fork.status();
    checkpoint = s.forkedAtCheckpoint ?? checkpoint;
  } catch {
    /* fork may be down after a failure; config pin is the fallback */
  }
  const stamp = startedAt.toISOString().replace(/[-:]/g, '').replace(/\..+/, '');
  const rand = Math.random().toString(36).slice(2, 6);
  const stampMod = await loadStamp();
  // GAP 4: judge pin age at run start (startedAt − checkpointTimestamp),
  // never fork-start/config time; unknown pin fails closed to YELLOW.
  const equivalenceStamp = stampMod.computeStamp(acq.fork.taint ?? [], {
    ...stampMod.stampOptionsForPin(acq.pinTimestampMs, startedAt.getTime()),
    journal: acq.fork.journal ?? [],
    forkedAtCheckpoint: checkpoint > 0 ? checkpoint : null,
  });
  const record: RunRecord = {
    schemaVersion: 1,
    suiforgeVersion: VERSION,
    forkedAtCheckpoint: checkpoint > 0 ? checkpoint : undefined,
    requestedCheckpoint: acq.loaded.config.checkpoint ?? null,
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
    engineBinaryPinned: acq.binary?.pinned,
    seedAddresses: acq.loaded.config.seedAddresses,
    seedObjects: acq.loaded.config.seedObjects,
    journal: acq.fork.journal ?? [],
    taint: acq.fork.taint ?? [],
    tests,
    command,
    stamp: equivalenceStamp,
  };
  // Managed runs dir under the project cwd (GAP 6): refuse a planted
  // `.suiforge`/`runs` link before the record or its derived .md lands
  // outside the project; the .md leaf link is refused too.
  const anchor = dirname(acq.loaded.stateDir);
  ensureSafeDir(acq.loaded.runsDir, { anchor });
  const recordPath = report.writeRunRecord(acq.loaded.runsDir, record);
  const reportPath = recordPath.replace(/\.json$/, '.md');
  safeWriteFileSync(reportPath, report.generateReport(record), {
    mode: 'atomic',
    anchor,
    createParents: false,
  });
  return { recordPath, reportPath, record, stampLine: stampMod.formatStamp(equivalenceStamp) };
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
  if (!existsSync(dir)) throw usage(`suiforge test: no such directory: ${dirArg}`);

  const startedAt = new Date();
  const acq = await acquireFork(ctx);
  try {
    const runner = await loadRunner();
    const results = await runner.runForkTests({ dir, fork: acq.fork, isolation: !flags['no-isolation'] && !acq.attached });
    const tests =
      results.length > 0
        ? results
        : [{ name: '(discovery)', ok: false, detail: `no *.fork.js tests found in ${dirArg}` }];
    const { recordPath, reportPath, record, stampLine } = await writeRecord(
      acq,
      startedAt,
      `suiforge test ${dirArg}`,
      tests,
    );
    const passed = tests.filter((t) => t.ok).length;
    emit(
      ctx,
      [
        ...(runner.formatResults
          ? runner.formatResults(tests).split('\n')
          : tests.map((t) => `${t.ok ? '✓' : '✗'} ${t.name}${t.detail ? ` — ${t.detail}` : ''}`)),
        stampLine,
        `run record: ${recordPath}`,
        `report:     ${reportPath}`,
      ],
      {
        passed,
        failed: tests.length - passed,
        tests,
        attached: acq.attached,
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
  if (!existsSync(file)) throw usage(`suiforge run: no such file: ${fileArg}`);

  const mod = (await import(pathToFileURL(file).href)) as {
    default?: unknown;
  };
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
      acq,
      startedAt,
      `suiforge run ${fileArg}`,
      tests,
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
        ctx.out(`run record: ${recordPath}\nreport:     ${reportPath}`);
      }
      return failure.exitCode;
    }
    emit(ctx, [`✓ ${fileArg}`, stampLine, `run record: ${recordPath}`, `report:     ${reportPath}`], {
      stamp: record.stamp,
      file: fileArg,
      attached: acq.attached,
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
    records = readdirSync(loaded.runsDir)
      .filter((f: string) => f.endsWith('.json'))
      .map((f: string) => join(loaded.runsDir, f))
      .sort((a: string, b: string) => statSync(b).mtimeMs - statSync(a).mtimeMs);
  }
  if (records.length === 0) {
    throw infra('no run records yet — run `suiforge test` or `suiforge run <file>` first');
  }
  const recordPath = records[0];
  let record: RunRecord;
  try {
    record = JSON.parse(readFileSync(recordPath, 'utf8')) as RunRecord;
  } catch (err) {
    throw infra(`latest run record is unreadable (${recordPath}): ${(err as Error).message}`);
  }
  const report = await loadReport();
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
  emit(ctx, [`Report written: ${reportPath}`, `from run record: ${recordPath}`], {
    recordPath,
    reportPath,
  });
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
  const port = loaded?.config.port ?? DEFAULT_CONFIG.port;

  let running = false;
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
    checks.push(
      binary
        ? {
            name: 'engine binary',
            status: 'ok',
            detail:
              `${binary.path} (source=${binary.source}, sha256=${binary.sha256}, ` +
              (binary.pinned
                ? `pinned ${mod.ENGINE_PIN.tag})`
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
    }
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
  if (!existsSync(stateDir)) {
    checks.push({
      name: 'state dir',
      status: 'warn',
      detail: '.suiforge/ does not exist yet (init/start creates it)',
    });
  } else {
    try {
      accessSync(stateDir, fsConstants.W_OK);
      checks.push({ name: 'state dir', status: 'ok', detail: `${stateDir} writable` });
    } catch {
      checks.push({ name: 'state dir', status: 'fail', detail: `${stateDir} not writable` });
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

const execFileAsync = promisify(execFile);

async function cmdEngine(ctx: Ctx, args: string[]): Promise<number> {
  const [sub, ...rest] = args;
  if (sub === 'pull') {
    const { positionals } = parseArgs(rest, {}, 'engine pull');
    if (positionals.length) throw usage('usage: suiforge engine pull');
    const loaded = loadConfig(ctx.cwd);
    ensureLayout(loaded);
    const mod = await loadEngine();
    if (!ctx.json) ctx.err(`Pulling pinned engine ${mod.ENGINE_PIN.tag} …`);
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
        pin: mod.ENGINE_PIN,
      },
    );
    return EXIT.OK;
  }
  if (sub === 'status') {
    const { positionals } = parseArgs(rest, {}, 'engine status');
    if (positionals.length) throw usage('usage: suiforge engine status');
    const loaded = loadConfig(ctx.cwd);
    const mod = await loadEngine();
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
        const { stdout } = await execFileAsync(binary.path, ['--version'], {
          timeout: 5000,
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
            pin: mod.ENGINE_PIN,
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
        `pinned:  ${mod.ENGINE_PIN.tag}` +
          (binary.pinned ? ' (binary matches pin)' : ' (binary is NOT the pinned build)'),
      );
      ctx.out(`fork:    ${running ? 'running' : 'not running'}`);
    } else if (trustError) {
      ctx.out(`engine:  REFUSED — ${trustError}`);
      ctx.out(`pinned:  ${mod.ENGINE_PIN.tag}`);
    } else {
      ctx.out('engine:  not installed — run `suiforge engine pull`');
      ctx.out(`pinned:  ${mod.ENGINE_PIN.tag}`);
    }
    return binary ? EXIT.OK : EXIT.INFRA;
  }
  throw usage('usage: suiforge engine pull|status');
}

// ---------------------------------------------------------------- main

export async function main(argv: string[], opts: MainOptions = {}): Promise<number> {
  const ctx: Ctx = {
    cwd: opts.cwd ?? process.cwd(),
    json: argv.includes('--json'),
    out: opts.stdout ?? ((s) => process.stdout.write(s + '\n')),
    err: opts.stderr ?? ((s) => process.stderr.write(s + '\n')),
    env: opts.env ?? process.env,
  };
  const args = argv.filter((a) => a !== '--json');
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
    if (rest.includes('--help') || rest.includes('-h')) {
      ctx.out(USAGE);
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
