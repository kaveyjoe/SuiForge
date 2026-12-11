/**
 * Engine health checks for `suiforge doctor` / `suiforge engine status`.
 *
 * `checkEngineHealth` never throws for an unhealthy engine: every problem
 * (missing binary, wrong version, busy port, wrong-arch ELF, …) is reported
 * as a failed check so doctor can print the whole board in one pass instead
 * of dying on the first fault. It performs no network access beyond binding
 * 127.0.0.1:<port> momentarily (to test freeness) and, when the port is
 * taken, asking the local binary for `sui-fork --json status` on loopback
 * to decide whether the occupant is our own fork.
 */
import { accessSync, constants as fsConstants, openSync, readSync, closeSync, statSync } from 'node:fs';
import { createServer } from 'node:net';
import { resolve } from 'node:path';
import {
  DEFAULT_PORT,
  ENGINE_PIN,
  EngineTrustError,
  enginePinFor,
  execVerifiedBinary,
  resolveBinary,
  type BinarySource,
  type ResolvedBinary,
  type ResolveBinaryOptions,
} from './index.js';

export interface EngineHealthCheck {
  name: string;
  ok: boolean;
  /** True when ok but not fully verified (doctor prints !, never ✓). */
  warn?: boolean;
  detail: string;
}

export interface EngineHealthOptions {
  /** Explicit binary to check. Defaults to ambient discovery. */
  binaryPath?: string;
  /** Provenance of binaryPath (ambient sources are digest-checked). */
  binarySource?: BinarySource;
  /** Expected sha256 for an explicit/env binary. */
  binarySha256?: string;
  cwd?: string;
  home?: string;
  pathEnv?: string;
  env?: Record<string, string | undefined>;
  pins?: ResolveBinaryOptions['pins'];
  /** Loopback port the fork would bind. Defaults to DEFAULT_PORT (9000). */
  port?: number;
  /** Timeout for `--version` / status probes. Default 10s. */
  timeoutMs?: number;
}

/** Version the pin expects, e.g. tag `mainnet-v1.85.3` -> `1.85.3`. */
export function pinnedEngineVersion(): string {
  const match = /(\d+\.\d+\.\d+)/.exec(ENGINE_PIN.tag);
  return match ? (match[1] as string) : ENGINE_PIN.tag;
}

function firstLine(text: string, max = 200): string {
  const line = text.trim().split('\n')[0]?.trim() ?? '';
  return line.length > max ? `${line.slice(0, max)}…` : line;
}

interface RunResult {
  ok: boolean;
  output: string;
  error?: string;
}

async function runBinary(
  binary: ResolvedBinary,
  args: string[],
  timeoutMs: number,
): Promise<RunResult> {
  try {
    // Re-verified from the executed fd immediately pre-exec: a binary
    // swapped after resolveBinary (doctor resolves, then probes) is
    // refused here and reported, never run (Wave 9 TOCTOU).
    const { stdout, stderr } = await execVerifiedBinary(binary, args, {
      timeoutMs,
      maxBuffer: 1024 * 1024,
    });
    return {
      ok: true,
      output: `${stdout ?? ''}${stderr ? `\n${stderr}` : ''}`.trim(),
    };
  } catch (err) {
    const e = err as NodeJS.ErrnoException & {
      code?: string | number;
      killed?: boolean;
      signal?: string;
      stdout?: string;
      stderr?: string;
    };
    const output = `${e.stdout ?? ''}${e.stderr ? `\n${e.stderr}` : ''}`.trim();
    const why =
      err instanceof EngineTrustError
        ? err.message
        : e.killed
          ? `timed out after ${timeoutMs}ms`
          : e.signal
            ? `killed by signal ${e.signal}`
            : typeof e.code === 'number'
              ? `exited with code ${e.code}`
              : (e.code ?? e.message);
    return { ok: false, output, error: String(why) };
  }
}

/** ELF e_machine values we care about. */
const ELF_MACHINE: Record<number, string> = {
  62: 'x86-64',
  183: 'aarch64',
  3: 'x86',
  40: 'arm',
};

/**
 * Sniff the binary format from its first bytes. Returns a human label such
 * as `linux/x86-64 ELF`, `linux/aarch64 ELF`, `Mach-O`, `script (shebang)`,
 * or null when unreadable / unrecognised. This is what lets doctor explain
 * an `exec format error` instead of just reporting one: the pinned engine
 * is a Linux ELF, so on macOS (incl. Apple-silicon arm64) or with the wrong
 * arch's build it can never run natively.
 */
export function sniffBinaryFormat(path: string): string | null {
  let fd: number;
  try {
    fd = openSync(path, 'r');
  } catch {
    return null;
  }
  try {
    const buf = Buffer.alloc(20);
    const read = readSync(fd, buf, 0, 20, 0);
    if (read < 4) return null;
    if (buf[0] === 0x7f && buf.toString('latin1', 1, 4) === 'ELF') {
      // EI_DATA at 5: 1 = little-endian, 2 = big-endian; e_machine at 18.
      const machine =
        read >= 20
          ? buf[5] === 2
            ? buf.readUInt16BE(18)
            : buf.readUInt16LE(18)
          : 0;
      const arch = ELF_MACHINE[machine] ?? `e_machine=${machine}`;
      return `linux/${arch} ELF`;
    }
    const magic = buf.readUInt32BE(0);
    if (
      magic === 0xfeedface ||
      magic === 0xfeedfacf ||
      magic === 0xcefaedfe ||
      magic === 0xcffaedfe ||
      magic === 0xcafebabe
    ) {
      return 'Mach-O';
    }
    if (buf[0] === 0x23 && buf[1] === 0x21) return 'script (shebang)';
    if (buf[0] === 0x4d && buf[1] === 0x5a) return 'PE (Windows)';
    return null;
  } catch {
    return null;
  } finally {
    closeSync(fd);
  }
}

function platformCheck(binaryPath: string | null): EngineHealthCheck {
  const host = `${process.platform}/${process.arch}`;
  const format = binaryPath ? sniffBinaryFormat(binaryPath) : null;
  const expectedElfArch =
    process.arch === 'x64'
      ? 'x86-64'
      : process.arch === 'arm64'
        ? 'aarch64'
        : null;

  if (format?.endsWith(' ELF')) {
    const elfArch = format.slice('linux/'.length, -' ELF'.length);
    if (process.platform !== 'linux') {
      return {
        name: 'platform',
        ok: false,
        detail:
          `host is ${host} but the engine binary is a ${format}: a Linux ELF ` +
          'cannot run natively here (this includes macOS/arm64 — the ' +
          `${ENGINE_PIN.tag}-arm64 image is still Linux). Run SuiForge in a ` +
          'Linux VM/container/CI, or point SUIFORGE_ENGINE at a native build.',
      };
    }
    if (expectedElfArch && elfArch !== expectedElfArch) {
      return {
        name: 'platform',
        ok: false,
        detail:
          `host is ${host} but the engine binary is a ${format}: wrong CPU ` +
          'architecture, it will fail with "exec format error". ' +
          (process.arch === 'arm64'
            ? `Re-pull so the ${ENGINE_PIN.tag}-arm64 image is used ` +
              '(`suiforge engine pull`).'
            : 'Re-pull the amd64 engine (`suiforge engine pull`).'),
      };
    }
    return {
      name: 'platform',
      ok: true,
      detail:
        `host ${host}, engine binary is a matching ${format}` +
        (process.arch === 'arm64'
          ? ` (pinned ${ENGINE_PIN.tag}-arm64)`
          : ` (pinned ${ENGINE_PIN.tag})`),
    };
  }

  if (format) {
    // Script wrapper / native non-ELF build: format alone is not a fault;
    // the --version check is the authority on whether it runs.
    return {
      name: 'platform',
      ok: true,
      warn: true,
      detail: `host ${host}, engine binary is a ${format} (not the pinned Linux ELF; --version check decides runnability)`,
    };
  }

  // No binary (or unreadable header): report what a pull would deliver here.
  if (process.platform === 'linux' && expectedElfArch) {
    return {
      name: 'platform',
      ok: true,
      detail:
        `host ${host}: \`suiforge engine pull\` fetches the ` +
        (process.arch === 'arm64'
          ? `${ENGINE_PIN.tag}-arm64 linux/aarch64 ELF (digest-pinned)`
          : `${ENGINE_PIN.tag} linux/x86-64 ELF (digest-pinned)`) +
        ' for this platform',
    };
  }
  if (process.platform === 'darwin') {
    return {
      name: 'platform',
      ok: false,
      detail:
        `host is ${host}: the upstream sui-fork engine is a Linux ELF ` +
        `(amd64, or linux/aarch64 via ${ENGINE_PIN.tag}-arm64) and cannot ` +
        'run natively on macOS, Apple silicon included. Run SuiForge in a ' +
        'Linux VM/container/CI, or supply a native build via SUIFORGE_ENGINE.',
    };
  }
  return {
    name: 'platform',
    ok: false,
    detail:
      `host is ${host}: engine pull supports linux x64/arm64 only ` +
      '(the upstream sui-fork binary is a Linux ELF); supply a native ' +
      'build via SUIFORGE_ENGINE or run in a Linux VM/container/CI.',
  };
}

type PortProbe =
  | { state: 'free' }
  | { state: 'in-use' }
  | { state: 'error'; message: string };

function probePort(port: number): Promise<PortProbe> {
  return new Promise((resolvePromise) => {
    const server = createServer();
    server.once('error', (err: NodeJS.ErrnoException) => {
      if (err.code === 'EADDRINUSE') resolvePromise({ state: 'in-use' });
      else
        resolvePromise({
          state: 'error',
          message: `${err.code ?? 'error'}: ${err.message}`,
        });
    });
    server.listen(port, '127.0.0.1', () => {
      server.close(() => resolvePromise({ state: 'free' }));
    });
  });
}

/**
 * Is the thing already listening on `port` our fork? Ask the engine binary
 * itself: `sui-fork --json status --rpc-addr 127.0.0.1:<port>` answering
 * with a parseable status (numeric epoch + checkpoint) means fork-owned.
 * Anything else — no binary, non-zero exit, unparseable output — means some
 * other process holds the port.
 */
async function forkOwnsPort(
  binaryPath: ResolvedBinary | null,
  port: number,
  timeoutMs: number,
): Promise<{ owned: boolean; detail: string }> {
  if (!binaryPath) {
    return {
      owned: false,
      detail: 'no engine binary available to ask whether it is a fork',
    };
  }
  const run = await runBinary(
    binaryPath,
    ['--json', 'status', '--rpc-addr', `127.0.0.1:${port}`],
    timeoutMs,
  );
  if (!run.ok) {
    return {
      owned: false,
      detail: `\`sui-fork status\` against 127.0.0.1:${port} failed (${run.error ?? 'unknown error'})`,
    };
  }
  const start = run.output.indexOf('{');
  const end = run.output.lastIndexOf('}');
  if (start < 0 || end <= start) {
    return { owned: false, detail: 'status output was not JSON' };
  }
  try {
    const raw = JSON.parse(run.output.slice(start, end + 1)) as Record<
      string,
      unknown
    >;
    const num = (...keys: string[]): number => {
      for (const key of keys) {
        const v = raw[key];
        if (typeof v === 'number' && Number.isFinite(v)) return v;
        if (typeof v === 'string' && /^\d+$/.test(v.trim()))
          return Number(v.trim());
      }
      return NaN;
    };
    const epoch = num('epoch');
    const checkpoint = num(
      'checkpoint_sequence_number',
      'checkpoint',
      'checkpointSequenceNumber',
    );
    const forked = num('forked_at_checkpoint', 'forkedAtCheckpoint');
    if (
      Number.isSafeInteger(epoch) &&
      epoch >= 0 &&
      Number.isSafeInteger(checkpoint) &&
      checkpoint > 0 &&
      (!Number.isFinite(forked) ||
        (Number.isSafeInteger(forked) &&
          forked > 0 &&
          checkpoint >= forked))
    ) {
      return {
        owned: true,
        detail: `sui-fork status answered (epoch ${epoch}, checkpoint ${checkpoint})`,
      };
    }
    return {
      owned: false,
      detail: 'status JSON lacked numeric epoch/checkpoint',
    };
  } catch {
    return { owned: false, detail: 'status output was not parseable JSON' };
  }
}

async function portCheck(
  binaryPath: ResolvedBinary | null,
  port: number,
  timeoutMs: number,
): Promise<EngineHealthCheck> {
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    return {
      name: 'port',
      ok: false,
      detail: `invalid port ${JSON.stringify(port)} (expected integer 1-65535)`,
    };
  }
  const probe = await probePort(port);
  if (probe.state === 'free') {
    return {
      name: 'port',
      ok: true,
      detail: `127.0.0.1:${port} is free`,
    };
  }
  if (probe.state === 'error') {
    return {
      name: 'port',
      ok: false,
      detail: `cannot bind 127.0.0.1:${port}: ${probe.message}`,
    };
  }
  const owner = await forkOwnsPort(binaryPath, port, timeoutMs);
  if (owner.owned) {
    return {
      name: 'port',
      ok: true,
      detail: `127.0.0.1:${port} is in use by a running fork (${owner.detail})`,
    };
  }
  return {
    name: 'port',
    ok: false,
    detail:
      `127.0.0.1:${port} is already in use by a non-fork process ` +
      `(${owner.detail}); stop it or choose another port`,
  };
}

/**
 * Run the engine health board. Checks, in order:
 *   binary-exists, binary-executable, binary-digest, version-runs,
 *   version-matches-pin, port, platform.
 *
 * The digest gate runs BEFORE any execution (GAP 5): an ambient binary
 * that fails resolveBinary is reported, never probed — `--version` and
 * the port-ownership status call only run on a verified binary. An
 * explicitly named binary (option or $SUIFORGE_ENGINE) is checked as-is,
 * even when broken — doctor must report *that* binary broken, not
 * silently fall through to a different one.
 */
export async function checkEngineHealth(
  opts: EngineHealthOptions = {},
): Promise<EngineHealthCheck[]> {
  const port = opts.port ?? DEFAULT_PORT;
  const timeoutMs =
    opts.timeoutMs !== undefined &&
    Number.isFinite(opts.timeoutMs) &&
    opts.timeoutMs > 0
      ? opts.timeoutMs
      : 10_000;
  const hostPin = enginePinFor() ?? ENGINE_PIN;
  const env = opts.env ?? process.env;
  const named = opts.binaryPath ?? env.SUIFORGE_ENGINE;

  let resolved: ResolvedBinary | null = null;
  let trustError: EngineTrustError | null = null;
  try {
    resolved = resolveBinary(opts.binaryPath, {
      source: opts.binarySource,
      expectedSha256: opts.binarySha256,
      cwd: opts.cwd,
      home: opts.home,
      pathEnv: opts.pathEnv,
      env,
      pins: opts.pins,
    });
  } catch (err) {
    if (err instanceof EngineTrustError) trustError = err;
    else throw err;
  }
  const binaryPath =
    resolved?.path ??
    trustError?.binaryPath ??
    (named ? resolve(opts.cwd ?? process.cwd(), named) : null);

  const checks: EngineHealthCheck[] = [];

  // --- binary exists / executable -------------------------------------
  let isFile = false;
  let exists = false;
  let statError = '';
  if (binaryPath) {
    try {
      const st = statSync(binaryPath);
      exists = true;
      isFile = st.isFile();
      if (!isFile) statError = 'path exists but is not a regular file';
    } catch (err) {
      statError = (err as NodeJS.ErrnoException).code ?? (err as Error).message;
    }
  }
  checks.push({
    name: 'binary-exists',
    ok: exists && isFile,
    detail: !binaryPath
      ? 'sui-fork not found (checked $SUIFORGE_ENGINE, .suiforge/bin/sui-fork, ' +
        '~/.suiforge/bin/sui-fork, PATH) — run `suiforge engine pull` or set ' +
        'SUIFORGE_ENGINE=/path/to/sui-fork'
      : exists && isFile
        ? binaryPath
        : exists
          ? `${binaryPath}: ${statError}`
          : `${binaryPath} does not exist (${statError}) — run \`suiforge engine pull\` or fix SUIFORGE_ENGINE`,
  });

  let executable = false;
  if (binaryPath && isFile) {
    try {
      accessSync(binaryPath, fsConstants.X_OK);
      executable = true;
    } catch {
      executable = false;
    }
  }
  checks.push({
    name: 'binary-executable',
    ok: executable,
    detail: executable
      ? `${binaryPath} is executable`
      : !binaryPath
        ? 'no binary to check'
        : !isFile
          ? `${binaryPath} is not a regular file`
          : `${binaryPath} is not executable (chmod +x it, or re-run \`suiforge engine pull\`)`,
  });

  // --- digest / provenance gate (before ANY execution) ------------------
  checks.push({
    name: 'binary-digest',
    ok: resolved !== null,
    warn: resolved !== null && !resolved.pinned,
    detail: resolved
      ? `${resolved.path} source=${resolved.source} sha256=${resolved.sha256} ` +
        (resolved.pinned
          ? `matches the pinned ${hostPin.tag} binary`
          : 'user-named binary, not the pinned build (digest recorded, not pin-checked)')
      : trustError
        ? trustError.message
        : 'skipped: no verified binary (missing or broken named binary)',
  });
  const mayExecute = resolved !== null && executable;

  // --- --version runs / matches pin ------------------------------------
  const expected = pinnedEngineVersion();
  let versionOutput = '';
  let versionRan = false;
  if (mayExecute && binaryPath) {
    const run = await runBinary(resolved as ResolvedBinary, ['--version'], timeoutMs);
    versionRan = run.ok;
    versionOutput = run.output;
    checks.push({
      name: 'version-runs',
      ok: run.ok,
      detail: run.ok
        ? `\`sui-fork --version\` -> ${firstLine(run.output) || '(no output)'}`
        : `\`sui-fork --version\` failed (${run.error ?? 'unknown error'})` +
          (run.output ? `: ${firstLine(run.output)}` : '') +
          ' — wrong-arch / non-Linux ELF is the usual cause; see platform check',
    });
  } else {
    checks.push({
      name: 'version-runs',
      ok: false,
      detail: trustError
        ? 'skipped: binary failed digest/provenance verification and was not executed'
        : 'skipped: binary missing or not executable',
    });
  }

  if (versionRan) {
    const match = /(\d+\.\d+\.\d+)(?:-([0-9A-Za-z.-]+))?/.exec(versionOutput);
    if (!match) {
      checks.push({
        name: 'version-matches-pin',
        ok: false,
        detail:
          `could not parse a version from \`--version\` output ` +
          `${JSON.stringify(firstLine(versionOutput))}; pinned engine is ` +
          `${hostPin.tag} (version ${expected})`,
      });
    } else {
      const actual = match[1] as string;
      checks.push({
        name: 'version-matches-pin',
        ok: actual === expected,
        warn: actual === expected && Boolean(match[2]) && !resolved?.pinned,
        detail:
          actual === expected
            ? `engine version ${actual}${match[2] ? `-${match[2]}` : ''} matches pin ${hostPin.tag}`
            : `engine version ${actual} does not match pin ${hostPin.tag} ` +
              `(expected ${expected}); re-run \`suiforge engine pull\` — ` +
              'fork fidelity is only claimed against the pinned engine',
      });
    }
  } else {
    checks.push({
      name: 'version-matches-pin',
      ok: false,
      detail: `skipped: --version did not run; pinned engine is ${hostPin.tag} (version ${expected})`,
    });
  }

  // --- port + platform --------------------------------------------------
  // Port-ownership probe executes the binary: verified binaries only.
  checks.push(
    await portCheck(mayExecute ? resolved : null, port, timeoutMs),
  );
  checks.push(platformCheck(binaryPath && isFile ? binaryPath : null));

  return checks;
}
