/**
 * forksui CLI.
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
  mkdirSync,
  readdirSync,
  readFileSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { createServer } from 'node:net';
import { basename, isAbsolute, join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { promisify } from 'node:util';

import {
  ConfigError,
  DEFAULT_CONFIG,
  loadConfig,
  renderConfig,
  type ForksuiConfig,
  type LoadedConfig,
} from './config.js';
import {
  loadEngine,
  loadReport,
  loadRunner,
  loadSdk,
  loadStamp,
  type EngineInstance,
  type ForkHandle,
  type RunRecord,
} from './deps.js';
import { classifyError, formatClassifiedError } from './errors.js';
import { runPublishCommand } from './publish-cmd.js';

export const VERSION = '0.1.0';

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

const USAGE = `forksui ${VERSION} — mainnet-fork testing for Sui
${FIDELITY_BANNER}

Usage: forksui [--json] <command> [options]

Commands:
  init [--checkpoint N] [--port P] [--network X] [--force]
                        write forksui.toml + .forksui/ layout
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
Config: forksui.toml (network, checkpoint, port, seed_addresses,
        seed_objects, whale). State under .forksui/ (data/, runs/, bin/).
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
      if (!kind) throw usage(`forksui ${cmd}: unknown option --${name}\n\n${USAGE}`);
      if (kind === 'bool') {
        if (eq !== -1) throw usage(`forksui ${cmd}: --${name} takes no value`);
        flags[name] = true;
      } else if (eq !== -1) {
        flags[name] = a.slice(eq + 1);
      } else {
        const next = args[++i];
        if (next === undefined) throw usage(`forksui ${cmd}: --${name} needs a value`);
        flags[name] = next;
      }
    } else if (a.startsWith('-') && a !== '-') {
      throw usage(`forksui ${cmd}: unknown option ${a}\n\n${USAGE}`);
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
  (ctx.json ? ctx.err : ctx.out)(`ForkSUI: ${FIDELITY_BANNER}`);
}

function classify(err: unknown): { message: string; exitCode: number } {
  if (err instanceof CliError) return { message: err.message, exitCode: err.exitCode };
  if (err instanceof ConfigError) return { message: err.message, exitCode: EXIT.USAGE };
  const c = classifyError(err);
  return { message: c.fix ? `${c.message}
fix: ${c.fix}` : c.message, exitCode: c.exitCode };
}

// ---------------------------------------------------------------- helpers

function engineConfig(loaded: LoadedConfig, binaryPath?: string) {
  const c = loaded.config;
  return {
    network: c.network,
    checkpoint: c.checkpoint,
    port: c.port,
    dataDir: loaded.dataDir,
    seedAddresses: c.seedAddresses,
    seedObjects: c.seedObjects,
    binaryPath,
  };
}

async function makeEngine(
  loaded: LoadedConfig,
  opts: { requireBinary?: boolean } = {},
): Promise<{ engine: EngineInstance; binaryPath: string | null; pinTag: string }> {
  const mod = await loadEngine();
  const binaryPath = mod.findBinary();
  if (opts.requireBinary && !binaryPath) {
    throw infra(
      'sui-fork engine binary not found. Run `forksui engine pull` or set FORKSUI_ENGINE=/path/to/sui-fork.',
    );
  }
  return {
    engine: new mod.Engine(engineConfig(loaded, binaryPath ?? undefined)),
    binaryPath,
    pinTag: mod.ENGINE_PIN.tag,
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
  for (const d of [loaded.dataDir, loaded.runsDir, loaded.binDir]) {
    mkdirSync(d, { recursive: true });
  }
  const gi = join(loaded.stateDir, '.gitignore');
  if (!existsSync(gi)) writeFileSync(gi, '*\n');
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
  if (positionals.length) throw usage(`forksui init: unexpected argument ${positionals[0]}`);

  const configPath = join(ctx.cwd, 'forksui.toml');
  if (existsSync(configPath) && !flags.force) {
    throw infra('forksui.toml already exists (use --force to overwrite)');
  }
  const checkpoint = intFlag(flags.checkpoint, 'checkpoint');
  const port = intFlag(flags.port, 'port');
  if (checkpoint !== undefined && checkpoint < 0) throw usage('--checkpoint must be >= 0');
  if (port !== undefined && (port < 1 || port > 65535)) throw usage('--port must be 1-65535');

  const cfg: ForksuiConfig = {
    ...DEFAULT_CONFIG,
    seedAddresses: [],
    seedObjects: [],
    network: typeof flags.network === 'string' ? flags.network : DEFAULT_CONFIG.network,
    checkpoint,
    port: port ?? DEFAULT_CONFIG.port,
  };
  writeFileSync(configPath, renderConfig(cfg));

  const loaded = loadConfig(ctx.cwd);
  ensureLayout(loaded);

  // A runnable smoke test, only when the project has no tests/ yet.
  let example: string | null = null;
  const testsDir = join(ctx.cwd, 'tests');
  if (!existsSync(testsDir)) {
    mkdirSync(testsDir, { recursive: true });
    example = join(testsDir, 'smoke.fork.js');
    writeFileSync(
      example,
      `// ForkSUI smoke test — run with: forksui test\n` +
        `export default async (fork) => {\n` +
        `  const s = await fork.status();\n` +
        `  if (!(s.checkpoint > 0)) throw new Error('fork has no checkpoint');\n` +
        `};\n`,
    );
  }

  emit(
    ctx,
    [
      'Initialized ForkSUI project:',
      '  forksui.toml',
      '  .forksui/ (data/, runs/, bin/)',
      ...(example ? ['  tests/smoke.fork.js'] : []),
      '',
      'Next: forksui engine pull && forksui start && forksui test',
      FIDELITY_BANNER,
    ],
    { configPath, stateDir: loaded.stateDir, example, config: cfg },
  );
  return EXIT.OK;
}

async function cmdStart(ctx: Ctx, args: string[]): Promise<number> {
  const { positionals } = parseArgs(args, {}, 'start');
  if (positionals.length) throw usage(`forksui start: unexpected argument ${positionals[0]}`);
  const loaded = loadConfig(ctx.cwd);
  ensureLayout(loaded);
  const { engine } = await makeEngine(loaded, { requireBinary: true });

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
    ctx.err('forksui: no forksui.toml — using defaults (run `forksui init` to pin a checkpoint)');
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
  if (positionals.length) throw usage(`forksui stop: unexpected argument ${positionals[0]}`);
  const loaded = loadConfig(ctx.cwd);
  const { engine } = await makeEngine(loaded);
  if (!(await isRunning(engine))) {
    emit(ctx, ['Fork is not running.'], { running: false, stopped: false });
    return EXIT.OK;
  }
  await engine.stop();
  emit(ctx, ['Fork stopped.'], { running: false, stopped: true });
  return EXIT.OK;
}

async function cmdStatus(ctx: Ctx, args: string[]): Promise<number> {
  const { positionals } = parseArgs(args, {}, 'status');
  if (positionals.length) throw usage(`forksui status: unexpected argument ${positionals[0]}`);
  const loaded = loadConfig(ctx.cwd);
  const { engine } = await makeEngine(loaded);
  if (!(await isRunning(engine))) {
    if (ctx.json) ctx.out(JSON.stringify({ ok: false, running: false }, null, 2));
    else ctx.out('Fork is not running. Start it with `forksui start`.');
    return EXIT.INFRA;
  }
  const s = await engine.status();
  emit(ctx, ['Fork running.', ...statusLines(s)], { running: true, status: s });
  return EXIT.OK;
}

async function runningEngine(ctx: Ctx, cmd: string) {
  const loaded = loadConfig(ctx.cwd);
  const made = await makeEngine(loaded, { requireBinary: true });
  if (!(await isRunning(made.engine))) {
    throw infra(`fork is not running — run \`forksui start\` before \`forksui ${cmd}\``);
  }
  return { loaded, ...made };
}

async function cmdWarp(ctx: Ctx, args: string[]): Promise<number> {
  const { positionals } = parseArgs(args, {}, 'warp');
  if (positionals.length !== 1) throw usage('usage: forksui warp <seconds>');
  const seconds = Number(positionals[0]);
  if (!Number.isFinite(seconds) || seconds <= 0) {
    throw usage(`forksui warp: seconds must be a positive number, got ${positionals[0]}`);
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
  if (positionals.length) throw usage(`forksui advance: unexpected argument ${positionals[0]}`);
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
  loaded: LoadedConfig;
}

async function acquireFork(ctx: Ctx): Promise<Acquired> {
  const loaded = loadConfig(ctx.cwd);
  ensureLayout(loaded);
  const { engine, binaryPath, pinTag } = await makeEngine(loaded);
  const sdk = await loadSdk();
  const c = loaded.config;

  if (await isRunning(engine)) {
    const fork = await sdk.createFork({
      rpcUrl: engine.rpcUrl, // attach; SDK asserts loopback (mainnet refusal)
      whale: c.whale,
      seedAddresses: c.seedAddresses,
      seedObjects: c.seedObjects,
    });
    return { fork, attached: true, engineVersion: pinTag, loaded };
  }
  if (!binaryPath) {
    throw infra(
      'sui-fork engine binary not found. Run `forksui engine pull` or set FORKSUI_ENGINE=/path/to/sui-fork.',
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
    binaryPath,
    whale: c.whale,
    start: true,
  });
  return { fork, attached: false, engineVersion: pinTag, loaded };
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
  const equivalenceStamp = stampMod.computeStamp(acq.fork.taint ?? []);
  const record: RunRecord = {
    id: `run-${stamp}-${rand}`,
    startedAt: startedAt.toISOString(),
    network: acq.loaded.config.network,
    checkpoint,
    engineVersion: acq.engineVersion,
    seedAddresses: acq.loaded.config.seedAddresses,
    seedObjects: acq.loaded.config.seedObjects,
    journal: acq.fork.journal ?? [],
    taint: acq.fork.taint ?? [],
    tests,
    command,
    stamp: equivalenceStamp,
  };
  const recordPath = report.writeRunRecord(acq.loaded.runsDir, record);
  const reportPath = recordPath.replace(/\.json$/, '.md');
  writeFileSync(reportPath, report.generateReport(record));
  return { recordPath, reportPath, record, stampLine: stampMod.formatStamp(equivalenceStamp) };
}

async function releaseFork(acq: Acquired): Promise<void> {
  // Attached forks belong to `forksui start`; only close forks we started.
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
  if (positionals.length > 1) throw usage('usage: forksui test [dir]');
  const dirArg =
    positionals[0] ?? (existsSync(join(ctx.cwd, 'tests')) ? 'tests' : '.');
  const dir = isAbsolute(dirArg) ? dirArg : join(ctx.cwd, dirArg);
  if (!existsSync(dir)) throw usage(`forksui test: no such directory: ${dirArg}`);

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
      `forksui test ${dirArg}`,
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
  if (positionals.length !== 1) throw usage('usage: forksui run <file>');
  const fileArg = positionals[0];
  const file = isAbsolute(fileArg) ? fileArg : join(ctx.cwd, fileArg);
  if (!existsSync(file)) throw usage(`forksui run: no such file: ${fileArg}`);

  const mod = (await import(pathToFileURL(file).href)) as {
    default?: unknown;
  };
  if (typeof mod.default !== 'function') {
    throw usage(
      `forksui run: ${fileArg} must default-export an async function (fork) => {}`,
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
      `forksui run ${fileArg}`,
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
        ctx.err(`forksui run: ${failure.message}`);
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
  if (positionals.length) throw usage(`forksui report: unexpected argument ${positionals[0]}`);
  const loaded = loadConfig(ctx.cwd);

  let records: string[] = [];
  if (existsSync(loaded.runsDir)) {
    records = readdirSync(loaded.runsDir)
      .filter((f: string) => f.endsWith('.json'))
      .map((f: string) => join(loaded.runsDir, f))
      .sort((a: string, b: string) => statSync(b).mtimeMs - statSync(a).mtimeMs);
  }
  if (records.length === 0) {
    throw infra('no run records yet — run `forksui test` or `forksui run <file>` first');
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
  writeFileSync(reportPath, markdown);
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
  if (positionals.length) throw usage(`forksui doctor: unexpected argument ${positionals[0]}`);
  const checks: Check[] = [];

  const major = Number(process.versions.node.split('.')[0]);
  checks.push({
    name: 'node',
    status: major >= 24 ? 'ok' : major >= 20 ? 'warn' : 'fail',
    detail:
      major >= 24
        ? `node ${process.version}`
        : `node ${process.version} (ForkSUI targets Node 24)`,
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
            detail: 'no forksui.toml — defaults in use; run `forksui init`',
          },
    );
  } catch (err) {
    checks.push({ name: 'config', status: 'fail', detail: (err as Error).message });
  }
  const port = loaded?.config.port ?? DEFAULT_CONFIG.port;

  let binaryPath: string | null = null;
  let running = false;
  try {
    const mod = await loadEngine();
    binaryPath = mod.findBinary();
    checks.push(
      binaryPath
        ? {
            name: 'engine binary',
            status: 'ok',
            detail: `${binaryPath} (pinned ${mod.ENGINE_PIN.tag})`,
          }
        : {
            name: 'engine binary',
            status: 'fail',
            detail:
              'sui-fork not found — run `forksui engine pull` or set FORKSUI_ENGINE=/path/to/sui-fork',
          },
    );
    try {
      mod.assertLoopbackRpc(`http://127.0.0.1:${port}`);
      checks.push({ name: 'rpc loopback', status: 'ok', detail: `127.0.0.1:${port}` });
    } catch (err) {
      checks.push({ name: 'rpc loopback', status: 'fail', detail: (err as Error).message });
    }
    if (loaded) {
      const engine = new mod.Engine(engineConfig(loaded, binaryPath ?? undefined));
      running = await isRunning(engine);
    }
  } catch (err) {
    checks.push({
      name: 'engine binary',
      status: 'fail',
      detail: `engine module failed to load: ${(err as Error).message}`,
    });
  }

  if (running) {
    checks.push({ name: 'port', status: 'ok', detail: `${port} in use by the running fork` });
  } else if (await portFree(port)) {
    checks.push({ name: 'port', status: 'ok', detail: `${port} is free` });
  } else {
    checks.push({
      name: 'port',
      status: 'fail',
      detail: `${port} is in use by another process — change port in forksui.toml`,
    });
  }

  const stateDir = loaded?.stateDir ?? join(ctx.cwd, '.forksui');
  if (!existsSync(stateDir)) {
    checks.push({
      name: 'state dir',
      status: 'warn',
      detail: '.forksui/ does not exist yet (init/start creates it)',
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
    if (positionals.length) throw usage('usage: forksui engine pull');
    const loaded = loadConfig(ctx.cwd);
    ensureLayout(loaded);
    const mod = await loadEngine();
    if (!ctx.json) ctx.err(`Pulling pinned engine ${mod.ENGINE_PIN.tag} …`);
    const r = await mod.pullEngine(loaded.binDir);
    emit(ctx, [`Engine installed: ${r.path}`, `version: ${r.version}`, `digest:  ${r.digest}`], {
      path: r.path,
      version: r.version,
      digest: r.digest,
      pin: mod.ENGINE_PIN,
    });
    return EXIT.OK;
  }
  if (sub === 'status') {
    const { positionals } = parseArgs(rest, {}, 'engine status');
    if (positionals.length) throw usage('usage: forksui engine status');
    const loaded = loadConfig(ctx.cwd);
    const mod = await loadEngine();
    const binaryPath = mod.findBinary();
    let version: string | null = null;
    if (binaryPath) {
      try {
        const { stdout } = await execFileAsync(binaryPath, ['--version'], {
          timeout: 5000,
        });
        version = stdout.trim().split('\n')[0] || null;
      } catch {
        version = null; // binary may not support --version; path+pin still reported
      }
    }
    const engine = new mod.Engine(engineConfig(loaded, binaryPath ?? undefined));
    const running = binaryPath ? await isRunning(engine) : false;
    if (ctx.json) {
      ctx.out(
        JSON.stringify(
          {
            ok: binaryPath !== null,
            installed: binaryPath !== null,
            path: binaryPath,
            version,
            pin: mod.ENGINE_PIN,
            forkRunning: running,
          },
          null,
          2,
        ),
      );
    } else if (binaryPath) {
      ctx.out(`engine:  ${binaryPath}`);
      ctx.out(`version: ${version ?? 'unknown'}`);
      ctx.out(`pinned:  ${mod.ENGINE_PIN.tag}`);
      ctx.out(`fork:    ${running ? 'running' : 'not running'}`);
    } else {
      ctx.out('engine:  not installed — run `forksui engine pull`');
      ctx.out(`pinned:  ${mod.ENGINE_PIN.tag}`);
    }
    return binaryPath ? EXIT.OK : EXIT.INFRA;
  }
  throw usage('usage: forksui engine pull|status');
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
      emit(ctx, [`forksui ${VERSION}`], { version: VERSION });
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
        throw usage(`forksui: unknown command "${cmd}"\n\n${USAGE}`);
    }
  } catch (err) {
    const { message, exitCode } = classify(err);
    if (ctx.json) {
      ctx.out(
        JSON.stringify({ ok: false, error: { exitCode, message } }, null, 2),
      );
    } else {
      ctx.err(message.startsWith('forksui') || message.includes('\n') ? message : `forksui: ${message}`);
    }
    return exitCode;
  }
}

// Self-execute only when invoked as the CLI (bin/forksui imports this
// module; `node dist/cli/main.js` also works). Importing from tests must
// not run anything.
const entry = process.argv[1] ? resolve(process.argv[1]) : '';
const entryBase = basename(entry);
const invokedAsCli =
  entryBase === 'forksui' ||
  (entryBase === 'main.js' && entry.includes(`${join('cli', 'main.js')}`));
if (invokedAsCli && process.env.FORKSUI_NO_AUTORUN !== '1') {
  main(process.argv.slice(2)).then(
    (code) => {
      process.exitCode = code;
    },
    (err) => {
      process.stderr.write(`forksui: ${(err as Error).message}\n`);
      process.exitCode = EXIT.INFRA;
    },
  );
}
