/**
 * `forksui publish <dir> --as <addr> [--json]` — publish a Move package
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
 * -> createFork ATTACH mode (rpcUrl from forksui.toml port; loopback
 * asserted inside createFork, so this can never target mainnet) ->
 * fork.as(addr) -> publishPackage(fork, actor, dir). The package exists
 * only on the fork; the record goes to <cwd>/.forksui/Pub.fork.toml.
 * The sui CLI is used by publishPackage as compiler only — never
 * `sui client publish` (see src/move/index.ts header).
 */
import { existsSync } from 'node:fs';
import { isAbsolute, join } from 'node:path';

import { loadConfig, type LoadedConfig } from './config.js';

export const PUBLISH_USAGE =
  'usage: forksui publish <dir> --as <address> [--json]\n' +
  '  <dir>       Move package directory (containing Move.toml)\n' +
  '  --as <addr> publisher address to impersonate on the fork\n' +
  '              (must be seeded/funded on the fork, e.g. via\n' +
  '              seed_addresses in forksui.toml)\n' +
  '  --json      machine-readable stdout\n' +
  'Publishes onto the running fork only (start it with `forksui start`);\n' +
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
        throw usageError('forksui publish: --as given more than once');
      }
      const value = a === '--as' ? argv[++i] : a.slice('--as='.length);
      if (value === undefined || value === '' || value.startsWith('--')) {
        throw usageError(
          'forksui publish: --as needs a publisher address, e.g. --as 0xabc…',
        );
      }
      as = value;
    } else if (a.startsWith('-') && a !== '-') {
      throw usageError(`forksui publish: unknown option ${a}\n\n${PUBLISH_USAGE}`);
    } else {
      positionals.push(a);
    }
  }

  if (help) return { dir: positionals[0] ?? '', as: as ?? '', json, help };
  if (positionals.length === 0) {
    throw usageError(
      `forksui publish: missing Move package directory\n\n${PUBLISH_USAGE}`,
    );
  }
  if (positionals.length > 1) {
    throw usageError(
      `forksui publish: unexpected argument ${positionals[1]}\n\n${PUBLISH_USAGE}`,
    );
  }
  if (as === undefined) {
    throw usageError(
      'forksui publish: missing --as <address> (the seeded/funded ' +
        `publisher to impersonate on the fork)\n\n${PUBLISH_USAGE}`,
    );
  }
  if (!ADDRESS_RE.test(as)) {
    throw usageError(
      `forksui publish: --as is not a Sui address (0x + up to 64 hex chars): ${as}`,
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
        'forksui publish: the Move publish module is missing ' +
          '(src/move/index.ts, built to dist/move/index.js). ' +
          'Run `npm run build` in the forksui package; if it is still ' +
          'missing, this forksui build does not include Move publish ' +
          'support. Nothing was published.',
      );
    }
    throw infraError(
      `forksui publish: failed to load the Move publish module ` +
        `(dist/move/index.js): ${(err as Error)?.message ?? String(err)}`,
    );
  }
  if (!mod || typeof mod.publishPackage !== 'function') {
    throw infraError(
      'forksui publish: the Move module (dist/move/index.js) does not ' +
        'export publishPackage() — rebuild forksui (`npm run build`) ' +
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
        'forksui publish: the SDK module is missing ' +
          '(src/sdk/index.ts, built to dist/sdk/index.js). ' +
          'Run `npm run build` in the forksui package. Nothing was published.',
      );
    }
    throw err;
  }
  if (!mod || typeof mod.createFork !== 'function') {
    throw infraError(
      'forksui publish: the SDK module (dist/sdk/index.js) does not ' +
        'export createFork() — rebuild forksui (`npm run build`).',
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
        `${message}\nforksui publish: could not reach the fork — ` +
        'is it running? Start it with `forksui start` (check the port ' +
        'in forksui.toml), then retry.',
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
        throw usageError(`forksui publish: no such directory: ${parsed.dir}`);
      }
      if (!existsSync(join(dir, 'Move.toml'))) {
        throw usageError(
          `forksui publish: no Move.toml in ${dir} — ` +
            'pass the Move package directory (the one containing Move.toml).',
        );
      }
    }

    const loaded = (deps.loadConfig ?? loadConfig)(cwd);
    const rpcUrl = `http://127.0.0.1:${loaded.config.port}`;
    const createFork = await resolveCreateFork(deps);
    // Attach mode only: publish never starts (or stops) a fork.
    // createFork asserts the loopback rpcUrl before any client exists.
    fork = await createFork({
      rpcUrl,
      network: loaded.config.network,
      whale: loaded.config.whale,
      seedAddresses: loaded.config.seedAddresses,
      seedObjects: loaded.config.seedObjects,
    });
    if (!fork || typeof fork.as !== 'function') {
      throw infraError(
        'forksui publish: createFork did not return a fork with as() — ' +
          'SDK contract mismatch; rebuild forksui (`npm run build`).',
      );
    }
    const actor = fork.as(parsed.as);

    const result = await publishPackage(fork, actor, dir, {
      recordPath: join(cwd, '.forksui', 'Pub.fork.toml'),
    });
    if (!result || typeof result.packageId !== 'string' || !result.packageId) {
      throw infraError(
        'forksui publish: publishPackage returned no packageId — ' +
          'the publish may not have executed; check the fork journal.',
      );
    }

    const publisher = actor.address ?? parsed.as;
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
      if (result.recordPath) out(`record:       ${result.recordPath}`);
    }
    return EXIT.OK;
  } catch (err) {
    const { message, exitCode } = classify(err);
    if (json) {
      out(JSON.stringify({ ok: false, error: { exitCode, message } }, null, 2));
    } else {
      errOut(
        message.startsWith('forksui') || message.includes('\n')
          ? message
          : `forksui publish: ${message}`,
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
