/**
 * `suiforge publish <dir> --as <addr> [--json]` — publish a Move package
 * onto the already-running fork, impersonating <addr> (empty signatures).
 *
 * Coordinator wiring (main.ts): strip nothing except the command name —
 * both `runPublishCommand(rest, …)` and `runPublishCommand(['publish',
 * ...rest], …)` work; forward the global --json flag via opts.json
 * (main strips it from argv) and ctx.out/ctx.err via opts.stdout/stderr.
 * Returns a process exit code (0 ok, 2 usage, 3 infra, 4 abort) and
 * prints its own output/errors, mirroring the other cmd* functions.
 *
 * Flow: parse -> load src/move (clear error if that module is missing)
 * -> createFork ATTACH mode (rpcUrl from suiforge.toml port; loopback
 * asserted inside createFork, so this can never target mainnet) ->
 * fork.as(addr) -> publishPackage(fork, actor, dir). The package exists
 * only on the fork; the record goes to <cwd>/.suiforge/Pub.fork.toml.
 * The sui CLI is used by publishPackage as compiler only — never
 * `sui client publish` (see src/move/index.ts header). A Move.toml
 * git dependency makes the compile fetch network code: publishPackage
 * warns on stderr + journals pre-build, and SUIFORGE_OFFLINE=1
 * refuses (exit 2, nothing fetched/compiled/executed).
 */
import { existsSync, readFileSync } from 'node:fs';
import { isAbsolute, join } from 'node:path';

import { ConfigError, loadConfig, type LoadedConfig } from './config.js';
import { validateConfig } from './config-schema.js';
import {
  assertNotPublishedToml,
  assertSafeManagedPath,
} from '../fs/safe-write.js';
import {
  actualSeedManifest,
  attachIdentityMismatch,
} from './seed-manifest.js';

export const PUBLISH_USAGE =
  'usage: suiforge publish <dir> --as <address> [--json]\n' +
  '  <dir>       Move package directory (containing Move.toml)\n' +
  '  --as <addr> publisher address to impersonate on the fork\n' +
  '              (must be seeded/funded on the fork, e.g. via\n' +
  '              seed_addresses in suiforge.toml)\n' +
  '  --json      machine-readable stdout\n' +
  'Publishes onto the running fork only (start it with `suiforge start`);\n' +
  'the package ID is a fork-local artifact, not a mainnet deployment.';

// Exit codes mirror src/cli/main.ts EXIT.
const EXIT = { OK: 0, USAGE: 2, INFRA: 3, SEED_ABORT: 4 } as const;

// ------------------------------------------------------------------ types

export interface PublishActorLike {
  address: string;
  execute(tx: unknown, opts?: unknown): Promise<unknown>;
}

export interface PublishForkLike {
  rpcUrl?: string;
  as(address: string): PublishActorLike;
  close?: () => Promise<void>;
  [key: string]: unknown;
}

export interface PublishResultLike {
  packageId: string;
  upgradeCapId?: string;
  digest?: string;
  recordPath?: string;
  /** Non-fatal post-execute problems (e.g. record append failed). */
  warnings?: string[];
  built?: {
    suiVersion?: string | null;
    gitDependencies?: { name: string; git: string | null; [key: string]: unknown }[];
    [key: string]: unknown;
  };
  [key: string]: unknown;
}

export interface PublishDeps {
  /** Default: dynamic import of ../sdk/index.js createFork (attach). */
  createFork?: (opts: {
    rpcUrl: string;
    network?: string;
    whale?: string;
    seedAddresses?: string[];
    seedObjects?: string[];
  }) => Promise<PublishForkLike>;
  /** Default: dynamic import of ../move/index.js publishPackage. */
  publishPackage?: (
    fork: PublishForkLike,
    actor: PublishActorLike,
    dir: string,
    opts?: { recordPath?: string | null },
  ) => Promise<PublishResultLike>;
  /** Override the move-module loader (tests / missing-module handling). */
  loadMoveModule?: () => Promise<unknown>;
  /** Default: loadConfig from ./config.js. */
  loadConfig?: (cwd: string) => LoadedConfig;
}

export interface PublishCommandOptions {
  cwd?: string;
  /** Global --json (main strips it from argv, so forward it here). */
  json?: boolean;
  stdout?: (s: string) => void;
  stderr?: (s: string) => void;
  deps?: PublishDeps;
}

export interface ParsedPublishArgs {
  dir: string;
  as: string;
  json: boolean;
  help: boolean;
}

class PublishError extends Error {
  constructor(
    message: string,
    readonly exitCode: number,
  ) {
    super(message);
    this.name = 'PublishError';
  }
}
const usageError = (m: string) => new PublishError(m, EXIT.USAGE);
const infraError = (m: string) => new PublishError(m, EXIT.INFRA);

// ---------------------------------------------------------------- parsing

const ADDRESS_RE = /^0x[0-9a-fA-F]{1,64}$/;

/**
 * Parse `publish <dir> --as <addr> [--json]` (the leading `publish`
 * token is optional, so main can pass either argv slice). Throws
 * PublishError (exitCode 2) on any usage problem.
 */
export function parsePublishArgs(args: string[]): ParsedPublishArgs {
  const argv = args[0] === 'publish' ? args.slice(1) : [...args];
  const positionals: string[] = [];
  let as: string | undefined;
  let json = false;
  let help = false;

  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--') {
      positionals.push(...argv.slice(i + 1));
      break;
    } else if (a === '--json') {
      json = true;
    } else if (a === '--help' || a === '-h') {
      help = true;
    } else if (a === '--as' || a.startsWith('--as=')) {
      if (as !== undefined) {
        throw usageError('suiforge publish: --as given more than once');
      }
      const value = a === '--as' ? argv[++i] : a.slice('--as='.length);
      if (value === undefined || value === '' || value.startsWith('--')) {
        throw usageError(
          'suiforge publish: --as needs a publisher address, e.g. --as 0xabc…',
        );
      }
      as = value;
    } else if (a.startsWith('-') && a !== '-') {
      throw usageError(`suiforge publish: unknown option ${a}\n\n${PUBLISH_USAGE}`);
    } else {
      positionals.push(a);
    }
  }

  if (help) return { dir: positionals[0] ?? '', as: as ?? '', json, help };
  if (positionals.length === 0) {
    throw usageError(
      `suiforge publish: missing Move package directory\n\n${PUBLISH_USAGE}`,
    );
  }
  if (positionals.length > 1) {
    throw usageError(
      `suiforge publish: unexpected argument ${positionals[1]}\n\n${PUBLISH_USAGE}`,
    );
  }
  if (as === undefined) {
    throw usageError(
      'suiforge publish: missing --as <address> (the seeded/funded ' +
        `publisher to impersonate on the fork)\n\n${PUBLISH_USAGE}`,
    );
  }
  if (!ADDRESS_RE.test(as) || /^0x0+$/.test(as)) {
    throw usageError(
      `suiforge publish: --as is not a Sui address (0x + up to 64 hex chars): ${as}`,
    );
  }
  return { dir: positionals[0], as: as.toLowerCase(), json, help };
}

// ------------------------------------------------------------- dep loading

// Plain-string specifiers (same pattern as ./deps.ts): this file
// type-checks and loads even if a sibling module is absent, so a
// missing move/sdk module becomes a clear runtime error below instead
// of a build failure or an opaque ERR_MODULE_NOT_FOUND stack.
const MOVE_SPEC: string = '../move/index.js';
const SDK_SPEC: string = '../sdk/index.js';

function isModuleNotFound(err: unknown): boolean {
  const e = err as { code?: string; message?: string };
  return (
    e?.code === 'ERR_MODULE_NOT_FOUND' ||
    e?.code === 'MODULE_NOT_FOUND' ||
    /cannot find module/i.test(e?.message ?? '')
  );
}

async function resolvePublishPackage(
  deps: PublishDeps,
): Promise<NonNullable<PublishDeps['publishPackage']>> {
  if (deps.publishPackage) return deps.publishPackage;
  let mod: any;
  try {
    mod = deps.loadMoveModule
      ? await deps.loadMoveModule()
      : await import(MOVE_SPEC);
  } catch (err) {
    if (isModuleNotFound(err)) {
      throw infraError(
        'suiforge publish: the Move publish module is missing ' +
          '(src/move/index.ts, built to dist/move/index.js). ' +
          'Run `npm run build` in the suiforge package; if it is still ' +
          'missing, this suiforge build does not include Move publish ' +
          'support. Nothing was published.',
      );
    }
    throw infraError(
      `suiforge publish: failed to load the Move publish module ` +
        `(dist/move/index.js): ${(err as Error)?.message ?? String(err)}`,
    );
  }
  if (!mod || typeof mod.publishPackage !== 'function') {
    throw infraError(
      'suiforge publish: the Move module (dist/move/index.js) does not ' +
        'export publishPackage() — rebuild suiforge (`npm run build`) ' +
        'or update it. Nothing was published.',
    );
  }
  return mod.publishPackage as NonNullable<PublishDeps['publishPackage']>;
}

async function resolveCreateFork(
  deps: PublishDeps,
): Promise<NonNullable<PublishDeps['createFork']>> {
  if (deps.createFork) return deps.createFork;
  let mod: any;
  try {
    mod = await import(SDK_SPEC);
  } catch (err) {
    if (isModuleNotFound(err)) {
      throw infraError(
        'suiforge publish: the SDK module is missing ' +
          '(src/sdk/index.ts, built to dist/sdk/index.js). ' +
          'Run `npm run build` in the suiforge package. Nothing was published.',
      );
    }
    throw err;
  }
  if (!mod || typeof mod.createFork !== 'function') {
    throw infraError(
      'suiforge publish: the SDK module (dist/sdk/index.js) does not ' +
        'export createFork() — rebuild suiforge (`npm run build`).',
    );
  }
  return mod.createFork as NonNullable<PublishDeps['createFork']>;
}

// ---------------------------------------------------------------- command

function classify(err: unknown): { message: string; exitCode: number } {
  if (err instanceof PublishError) {
    return { message: err.message, exitCode: err.exitCode };
  }
  const e = err as Error;
  const message = e?.message ?? String(err);
  if (e?.name === 'ConfigError') return { message, exitCode: EXIT.USAGE };
  // SUIFORGE_OFFLINE refusal: user configuration, not infra. Nothing
  // was fetched, compiled or executed.
  if ((e as { code?: string })?.code === 'SUIFORGE_GIT_DEPENDENCIES') {
    return { message, exitCode: EXIT.USAGE };
  }
  if (e?.name === 'MainnetRefusalError') {
    return { message, exitCode: EXIT.INFRA };
  }
  if (e?.name === 'TransactionAbortError' || /\babort(ed)?\b/i.test(message)) {
    return { message, exitCode: EXIT.SEED_ABORT };
  }
  if (
    /ECONNREFUSED|fetch failed|connection refused|socket hang up/i.test(message)
  ) {
    return {
      message:
        `${message}\nsuiforge publish: could not reach the fork — ` +
        'is it running? Start it with `suiforge start` (check the port ' +
        'in suiforge.toml), then retry.',
      exitCode: EXIT.INFRA,
    };
  }
  return { message, exitCode: EXIT.INFRA };
}

export async function runPublishCommand(
  args: string[],
  opts: PublishCommandOptions = {},
): Promise<number> {
  const cwd = opts.cwd ?? process.cwd();
  const out = opts.stdout ?? ((s: string) => process.stdout.write(s + '\n'));
  const errOut = opts.stderr ?? ((s: string) => process.stderr.write(s + '\n'));
  const deps = opts.deps ?? {};
  // --json may arrive in argv (standalone) or via opts (main strips it).
  let json = opts.json === true || args.includes('--json');

  let fork: PublishForkLike | undefined;
  try {
    const parsed = parsePublishArgs(args);
    json = json || parsed.json;
    if (parsed.help) {
      if (json) out(JSON.stringify({ ok: true, usage: PUBLISH_USAGE }, null, 2));
      else out(PUBLISH_USAGE);
      return EXIT.OK;
    }

    const dir = isAbsolute(parsed.dir) ? parsed.dir : join(cwd, parsed.dir);

    // Load the move module BEFORE attaching: a missing module must fail
    // fast with a clear message, not after touching the fork.
    const publishPackage = await resolvePublishPackage(deps);

    // Real publish path: fail fast on a bad package dir. With an
    // injected publishPackage (tests), validation is the dep's job.
    if (!deps.publishPackage) {
      if (!existsSync(dir)) {
        throw usageError(`suiforge publish: no such directory: ${parsed.dir}`);
      }
      if (!existsSync(join(dir, 'Move.toml'))) {
        throw usageError(
          `suiforge publish: no Move.toml in ${dir} — ` +
            'pass the Move package directory (the one containing Move.toml).',
        );
      }
    }

    // GAP 6/9 preflight, before attaching/executing: the fixed record
    // path is a managed path under cwd. A planted `.suiforge` link or
    // `.suiforge/Pub.fork.toml -> ../Published.toml` in a cloned repo
    // refuses here, not after the publish has executed.
    const recordPath = join(cwd, '.suiforge', 'Pub.fork.toml');
    assertNotPublishedToml(recordPath, dir);
    assertSafeManagedPath(recordPath, cwd);

    const loaded = (deps.loadConfig ?? loadConfig)(cwd);
    // GAP 8: semantic config enforcement before attaching (exit 2 via
    // ConfigError). Warnings are not printed here — publish output stays
    // clean; boot paths and doctor surface them.
    const validation = validateConfig(loaded.config);
    if (!validation.ok) {
      throw new ConfigError(
        `invalid suiforge.toml${loaded.configPath ? ` (${loaded.configPath})` : ''}:\n` +
          validation.errors.map((e) => `  - ${e}`).join('\n') +
          '\nfix the config, or run `suiforge doctor` for the full board',
      );
    }
    const rpcUrl = `http://127.0.0.1:${loaded.config.port}`;
    // Attach seed-manifest verification: publishing impersonates an
    // actor that must be seeded/funded on the RUNNING fork; a config
    // edited after fork start must refuse, not silently mislead.
    let state: Record<string, unknown> | null = null;
    try {
      state = JSON.parse(
        readFileSync(join(loaded.stateDir, 'state.json'), 'utf8'),
      ) as Record<string, unknown>;
    } catch {
      state = null;
    }
    const identity = {
      rpcUrl,
      dataDir: loaded.dataDir,
      network: loaded.config.network,
      checkpoint: loaded.config.checkpoint,
    };
    const actual = actualSeedManifest(state, identity);
    const mismatch = attachIdentityMismatch(state, identity, {
      seedAddresses: loaded.config.seedAddresses,
      seedObjects: loaded.config.seedObjects,
    });
    if (mismatch) {
      // Seed mismatch is exit 4 (seed/abort); checkpoint/network 3.
      throw new PublishError(
        mismatch.message,
        mismatch.kind === 'seed' ? EXIT.SEED_ABORT : EXIT.INFRA,
      );
    }
    if (!actual) {
      (opts.stderr ?? ((m: string) => process.stderr.write(m)))(
        'WARNING: could not verify the running fork\'s seed manifest ' +
          'from .suiforge/state.json — the publisher actor may not be ' +
          'seeded/funded on this fork.\n',
      );
    }
    const createFork = await resolveCreateFork(deps);
    // Attach mode only: publish never starts (or stops) a fork.
    // createFork asserts the loopback rpcUrl before any client exists.
    fork = await createFork({
      rpcUrl,
      network: loaded.config.network,
      whale: loaded.config.whale,
    });
    if (!fork || typeof fork.as !== 'function') {
      throw infraError(
        'suiforge publish: createFork did not return a fork with as() — ' +
          'SDK contract mismatch; rebuild suiforge (`npm run build`).',
      );
    }
    const actor = fork.as(parsed.as);

    const result = await publishPackage(fork, actor, dir, {
      recordPath,
    });
    if (!result || typeof result.packageId !== 'string' || !result.packageId) {
      throw infraError(
        'suiforge publish: publishPackage returned no packageId — ' +
          'the publish may not have executed; check the fork journal.',
      );
    }

    const publisher = actor.address ?? parsed.as;
    // Wave 8: publishPackage demotes post-execute record failures to
    // warnings; the CLI dropped them, exiting 0 with no record and no
    // explanation. Surface every warning (stderr + JSON).
    const warnings = Array.isArray(result.warnings) ? result.warnings : [];
    for (const w of warnings) errOut(`WARNING: ${w}`);
    if (json) {
      out(
        JSON.stringify(
          {
            ok: true,
            packageId: result.packageId,
            upgradeCapId: result.upgradeCapId ?? null,
            digest: result.digest ?? null,
            publisher,
            dir,
            rpcUrl: fork.rpcUrl ?? rpcUrl,
            recordPath: result.recordPath ?? null,
            warnings,
            compilerVersion: result.built?.suiVersion ?? null,
            gitDependencies: result.built?.gitDependencies ?? [],
            note: 'fork-local publish; not a mainnet deployment',
          },
          null,
          2,
        ),
      );
    } else {
      out(`Published ${parsed.dir} on the fork (fork-local only — not mainnet).`);
      out(`packageId:    ${result.packageId}`);
      if (result.upgradeCapId) out(`upgradeCapId: ${result.upgradeCapId}`);
      if (result.digest) out(`digest:       ${result.digest}`);
      out(`publisher:    ${publisher}`);
      out(`rpc:          ${fork.rpcUrl ?? rpcUrl}`);
      if (result.built) {
        out(`compiler:     sui ${result.built.suiVersion ?? 'unknown'}`);
        const gitDeps = result.built.gitDependencies ?? [];
        if (gitDeps.length > 0) {
          out(
            `gitDeps:      ${gitDeps.length} declared in Move.toml ` +
              `(build may have fetched network code; see warning above)`,
          );
        }
      }
      if (result.recordPath) out(`record:       ${result.recordPath}`);
    }
    return EXIT.OK;
  } catch (err) {
    const { message, exitCode } = classify(err);
    if (json) {
      out(JSON.stringify({ ok: false, error: { exitCode, message } }, null, 2));
    } else {
      errOut(
        message.startsWith('suiforge') || message.includes('\n')
          ? message
          : `suiforge publish: ${message}`,
      );
    }
    return exitCode;
  } finally {
    // Attach-mode close leaves the fork running; never mask the result.
    try {
      await fork?.close?.();
    } catch {
      /* ignore */
    }
  }
}
