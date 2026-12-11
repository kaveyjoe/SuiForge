/**
 * ForkSUI engine adapter: process manager for Mysten's `sui-fork` binary.
 *
 * ForkSUI is an execution-and-state fork, not a network fork: exact state,
 * exact execution — not exact network, time, randomness, or economics
 * (DECISION.md §3). The fork keeps mainnet chain identity and Sui tx data
 * carries no chain-id, so a transaction built for the fork is replayable on
 * mainnet. The loopback-only guard in this module is therefore a hard safety
 * rail, not a convenience: the engine only ever binds 127.0.0.1 (or ::1 /
 * localhost when explicitly requested) and `assertLoopbackRpc` refuses every
 * non-loopback tx endpoint, mainnet included.
 */
import { spawn, execFile, type ChildProcess } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  accessSync,
  chmodSync,
  constants as fsConstants,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { homedir } from 'node:os';
import { basename, delimiter, dirname, join, resolve } from 'node:path';
import { gunzipSync } from 'node:zlib';

/** Pinned upstream engine image (mysten/sui-tools) and its sui-fork layer. */
export const ENGINE_PIN = {
  tag: 'mainnet-v1.85.3',
  manifestDigest:
    'sha256:14b9567daae9a0551a5a3e80023fb530dc6c67fd78a43fc55d02ac5491c3fa14',
  layerDigest:
    'sha256:7733b197e9174a4d0d83624e4addd543bd38423f1a6ccf8da37dc0878a5b4e16',
} as const;

export const ENGINE_IMAGE = 'mysten/sui-tools';
export const DEFAULT_PORT = 9000;
/** Path of the binary inside the engine image layer. */
export const ENGINE_BINARY_IN_IMAGE = 'usr/local/bin/sui-fork';

const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '::1']);

/**
 * Thrown when a tx/RPC endpoint is not loopback. Named for the case that
 * matters most: pointing ForkSUI at real mainnet, where impersonation
 * transactions (empty signatures, mainnet chain identity) must never be sent.
 */
export class MainnetRefusalError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'MainnetRefusalError';
  }
}

function normalizeHost(hostname: string): string {
  let host = hostname.trim().toLowerCase();
  if (host.startsWith('[') && host.endsWith(']')) host = host.slice(1, -1);
  if (host.endsWith('.')) host = host.slice(0, -1);
  return host;
}

function refusal(what: string): MainnetRefusalError {
  return new MainnetRefusalError(
    `ForkSUI refuses non-loopback RPC endpoint ${JSON.stringify(what)}: ` +
      'only 127.0.0.1, localhost or ::1 are allowed. A fork keeps mainnet ' +
      'chain identity and Sui transactions carry no chain-id, so fork ' +
      'transactions sent to a real network would be replayable there.',
  );
}

/**
 * Assert that `url` is a loopback http(s) RPC endpoint. Throws
 * MainnetRefusalError for anything else — mainnet fullnodes, LAN addresses,
 * 0.0.0.0, other 127.0.0.0/8 addresses, and unparseable input alike.
 */
export function assertLoopbackRpc(url: string): void {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    throw refusal(url);
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw refusal(url);
  }
  if (!LOOPBACK_HOSTS.has(normalizeHost(parsed.hostname))) {
    throw refusal(url);
  }
}

/**
 * Assert that a `host:port` rpc-addr (the sui-fork CLI shape) is loopback.
 * Returns the parsed parts. Throws MainnetRefusalError otherwise — this is
 * what stops the engine ever binding 0.0.0.0 or a LAN interface.
 */
export function assertLoopbackRpcAddr(rpcAddr: string): {
  host: string;
  port: number;
} {
  const match = /^(?:\[([^\]]+)\]|([^:\s]+)):(\d{1,5})$/.exec(rpcAddr.trim());
  if (!match) throw refusal(rpcAddr);
  const host = normalizeHost(match[1] ?? match[2] ?? '');
  const port = Number(match[3]);
  if (!LOOPBACK_HOSTS.has(host) || port < 1 || port > 65535) {
    throw refusal(rpcAddr);
  }
  return { host, port };
}

export interface ForkConfig {
  network?: string;
  checkpoint?: number;
  port?: number;
  dataDir: string;
  seedAddresses?: string[];
  seedObjects?: string[];
  binaryPath?: string;
  /**
   * Optional explicit `host:port` bind address. Must be loopback
   * (127.0.0.1 / localhost / ::1); anything else is refused in the
   * constructor. When set it takes precedence over `port`.
   */
  rpcAddr?: string;
  /** How long start() waits for the engine to answer status. Default 180s. */
  startTimeoutMs?: number;
}

export interface ForkStatus {
  epoch: number;
  checkpoint: number;
  timestampMs: number;
  forkedAtCheckpoint: number;
  rpcUrl: string;
  pid?: number;
}

function isExecutableFile(path: string): boolean {
  try {
    if (!statSync(path).isFile()) return false;
    accessSync(path, fsConstants.X_OK);
    return true;
  } catch {
    return false;
  }
}

/**
 * Locate the sui-fork binary. Discovery order:
 *   1. explicit argument
 *   2. $FORKSUI_ENGINE
 *   3. ./.forksui/bin/sui-fork   (project-local, from `forksui engine pull`)
 *   4. ~/.forksui/bin/sui-fork
 *   5. `sui-fork` on PATH
 * An explicit path or $FORKSUI_ENGINE that is set but not executable returns
 * null rather than silently falling through to a different binary — the user
 * named that binary; doctor should report it broken, not run another one.
 */
export function findBinary(explicit?: string): string | null {
  const named = explicit ?? process.env.FORKSUI_ENGINE;
  if (named) {
    const path = resolve(named);
    return isExecutableFile(path) ? path : null;
  }
  const exe = process.platform === 'win32' ? 'sui-fork.exe' : 'sui-fork';
  const candidates = [
    join(process.cwd(), '.forksui', 'bin', exe),
    join(homedir(), '.forksui', 'bin', exe),
  ];
  for (const candidate of candidates) {
    if (isExecutableFile(candidate)) return candidate;
  }
  for (const dir of (process.env.PATH ?? '').split(delimiter)) {
    if (!dir) continue;
    const candidate = join(dir, exe);
    if (isExecutableFile(candidate)) return candidate;
  }
  return null;
}

/**
 * Read `.forksui/state.json`. `stateDir` is the directory containing
 * state.json (conventionally `.forksui/`); passing the state.json file path
 * itself also works. Returns null when missing or unreadable/corrupt.
 */
export function readState(stateDir: string): any | null {
  const path =
    basename(stateDir) === 'state.json' || stateDir.endsWith('.json')
      ? resolve(stateDir)
      : join(resolve(stateDir), 'state.json');
  try {
    const parsed: unknown = JSON.parse(readFileSync(path, 'utf8'));
    return parsed !== null && typeof parsed === 'object' ? parsed : null;
  } catch {
    return null;
  }
}

function validateSeedList(
  values: string[] | undefined,
  label: string,
): string[] {
  if (!values) return [];
  const seen = new Set<string>();
  const out: string[] = [];
  for (const value of values) {
    const v = value.trim();
    if (!/^0x[0-9a-fA-F]{1,64}$/.test(v)) {
      throw new Error(
        `ForkSUI: invalid ${label} ${JSON.stringify(value)} (expected 0x-prefixed hex, <= 32 bytes)`,
      );
    }
    const key = v.toLowerCase();
    if (!seen.has(key)) {
      seen.add(key);
      out.push(v);
    }
  }
  return out;
}

interface NormalizedConfig extends ForkConfig {
  network: string;
  port: number;
  seedAddresses: string[];
  seedObjects: string[];
  startTimeoutMs: number;
}

function normalizeConfig(cfg: ForkConfig): NormalizedConfig {
  if (!cfg || typeof cfg.dataDir !== 'string' || cfg.dataDir.trim() === '') {
    throw new Error('ForkSUI: ForkConfig.dataDir is required');
  }
  let host = '127.0.0.1';
  let port = cfg.port ?? DEFAULT_PORT;
  if (cfg.rpcAddr !== undefined) {
    // Refuse non-loopback binds before anything is spawned.
    ({ host, port } = assertLoopbackRpcAddr(cfg.rpcAddr));
  }
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(
      `ForkSUI: invalid port ${JSON.stringify(cfg.port)} (expected integer 1-65535)`,
    );
  }
  if (
    cfg.checkpoint !== undefined &&
    (!Number.isInteger(cfg.checkpoint) || cfg.checkpoint < 0)
  ) {
    throw new Error(
      `ForkSUI: invalid checkpoint ${JSON.stringify(cfg.checkpoint)} (expected non-negative integer)`,
    );
  }
  const network = (cfg.network ?? 'mainnet').trim();
  if (network === '') throw new Error('ForkSUI: network must not be empty');
  return {
    ...cfg,
    network,
    port,
    rpcAddr: host === '::1' ? `[::1]:${port}` : `${host}:${port}`,
    dataDir: resolve(cfg.dataDir),
    seedAddresses: validateSeedList(cfg.seedAddresses, 'seed address'),
    seedObjects: validateSeedList(cfg.seedObjects, 'seed object id'),
    startTimeoutMs: cfg.startTimeoutMs ?? 180_000,
  };
}

function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

function pidAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === 'EPERM';
  }
}

/**
 * Best-effort identity check before signalling a pid from a state file: a
 * stale state.json must never cause us to kill an unrelated process that
 * reused the pid. Returns true when the process looks like sui-fork or when
 * identity cannot be determined on this platform.
 */
async function pidLooksLikeEngine(pid: number): Promise<boolean> {
  if (process.platform === 'linux') {
    try {
      const cmdline = readFileSync(`/proc/${pid}/cmdline`, 'utf8');
      return cmdline.includes('sui-fork');
    } catch {
      return !pidAlive(pid);
    }
  }
  try {
    const out = await new Promise<string>((resolvePromise, reject) => {
      execFile(
        'ps',
        ['-p', String(pid), '-o', 'command='],
        { timeout: 5_000 },
        (err, stdout) => (err ? reject(err) : resolvePromise(stdout)),
      );
    });
    return out.trim() === '' || out.includes('sui-fork');
  } catch {
    return true;
  }
}

export class Engine {
  readonly config: ForkConfig;
  readonly rpcUrl: string;
  private readonly cfg: NormalizedConfig;
  private readonly rpcAddr: string;
  private readonly stateDir: string;
  private readonly statePath: string;
  private child: ChildProcess | null = null;
  private childExit: { code: number | null; signal: string | null } | null =
    null;

  constructor(cfg: ForkConfig) {
    this.cfg = normalizeConfig(cfg);
    this.config = this.cfg;
    this.rpcAddr = this.cfg.rpcAddr as string;
    const { host, port } = assertLoopbackRpcAddr(this.rpcAddr);
    this.rpcUrl =
      host === '::1' ? `http://[::1]:${port}` : `http://${host}:${port}`;
    assertLoopbackRpc(this.rpcUrl);
    // State lives beside the data dir: <dataDir>/../state.json
    // (conventionally .forksui/data + .forksui/state.json).
    this.stateDir = dirname(this.cfg.dataDir);
    this.statePath = join(this.stateDir, 'state.json');
  }

  private binary(): string {
    const binary = findBinary(this.cfg.binaryPath);
    if (!binary) {
      throw new Error(
        'ForkSUI: sui-fork engine binary not found. Run `forksui engine pull` ' +
          'or set FORKSUI_ENGINE to the path of a sui-fork binary ' +
          `(pinned upstream: ${ENGINE_IMAGE}:${ENGINE_PIN.tag}).`,
      );
    }
    return binary;
  }

  private runCli(
    args: string[],
    timeoutMs = 15_000,
  ): Promise<{ stdout: string; stderr: string }> {
    const binary = this.binary();
    return new Promise((resolvePromise, reject) => {
      execFile(
        binary,
        args,
        { timeout: timeoutMs, maxBuffer: 16 * 1024 * 1024 },
        (err, stdout, stderr) => {
          if (err) {
            const detail = (stderr || stdout || err.message).trim();
            reject(
              new Error(
                `ForkSUI: \`sui-fork ${args.join(' ')}\` failed: ${detail}`,
              ),
            );
          } else {
            resolvePromise({ stdout, stderr });
          }
        },
      );
    });
  }

  private parseStatus(stdout: string): ForkStatus {
    const raw = parseJsonObject(stdout);
    if (!raw) {
      throw new Error(
        `ForkSUI: could not parse sui-fork status output: ${stdout.trim().slice(0, 500)}`,
      );
    }
    const num = (...keys: string[]): number => {
      for (const key of keys) {
        const v = raw[key];
        if (typeof v === 'number' && Number.isFinite(v)) return v;
        if (typeof v === 'string' && v.trim() !== '' && Number.isFinite(Number(v)))
          return Number(v);
      }
      return NaN;
    };
    const status: ForkStatus = {
      epoch: num('epoch'),
      checkpoint: num('checkpoint_sequence_number', 'checkpoint', 'checkpointSequenceNumber'),
      timestampMs: num('timestamp_ms', 'timestampMs'),
      forkedAtCheckpoint: num('forked_at_checkpoint', 'forkedAtCheckpoint'),
      rpcUrl: this.rpcUrl,
    };
    if (
      !Number.isFinite(status.epoch) ||
      !Number.isFinite(status.checkpoint) ||
      !Number.isFinite(status.forkedAtCheckpoint)
    ) {
      throw new Error(
        `ForkSUI: unexpected sui-fork status shape: ${stdout.trim().slice(0, 500)}`,
      );
    }
    if (!Number.isFinite(status.timestampMs)) {
      // Fall back to the human-readable "timestamp" field if present.
      const ts = typeof raw.timestamp === 'string' ? Date.parse(raw.timestamp) : NaN;
      status.timestampMs = Number.isFinite(ts) ? ts : 0;
    }
    const pid = this.knownPid();
    if (pid !== undefined) status.pid = pid;
    return status;
  }

  private knownPid(): number | undefined {
    if (this.child?.pid && !this.childExit) return this.child.pid;
    const state = readState(this.stateDir);
    if (
      state &&
      typeof state.pid === 'number' &&
      (state.rpcUrl === this.rpcUrl || state.dataDir === this.cfg.dataDir) &&
      pidAlive(state.pid)
    ) {
      return state.pid;
    }
    return undefined;
  }

  /** Current fork status, via `sui-fork --json status --rpc-addr host:port`. */
  async status(): Promise<ForkStatus> {
    const { stdout } = await this.runCli([
      '--json',
      'status',
      '--rpc-addr',
      this.rpcAddr,
    ]);
    return this.parseStatus(stdout);
  }

  async isRunning(): Promise<boolean> {
    try {
      await this.status();
      return true;
    } catch {
      return false;
    }
  }

  private writeState(status: ForkStatus, pid: number): void {
    mkdirSync(this.stateDir, { recursive: true });
    const state = {
      pid,
      rpcUrl: this.rpcUrl,
      rpcAddr: this.rpcAddr,
      port: this.cfg.port,
      network: this.cfg.network,
      checkpoint: status.checkpoint,
      forkedAtCheckpoint: status.forkedAtCheckpoint,
      epoch: status.epoch,
      timestampMs: status.timestampMs,
      dataDir: this.cfg.dataDir,
      binaryPath: findBinary(this.cfg.binaryPath) ?? undefined,
      seedAddresses: this.cfg.seedAddresses,
      seedObjects: this.cfg.seedObjects,
      startedAt: new Date().toISOString(),
      status,
    };
    const tmp = `${this.statePath}.tmp-${process.pid}`;
    writeFileSync(tmp, `${JSON.stringify(state, null, 2)}\n`);
    renameSync(tmp, this.statePath);
  }

  private logTail(lines = 40): string {
    try {
      const log = readFileSync(join(this.stateDir, 'engine.log'), 'utf8');
      return log.trimEnd().split('\n').slice(-lines).join('\n');
    } catch {
      return '';
    }
  }

  /**
   * Spawn the engine detached (it outlives this process; `forksui stop`
   * kills it via state.json), wait until it answers status, then write
   * <dataDir>/../state.json. Idempotent when the same fork is already
   * running on this rpc-addr; refuses to silently adopt a fork pinned at a
   * different checkpoint.
   */
  async start(): Promise<ForkStatus> {
    const existing = await this.status().catch(() => null);
    if (existing) {
      if (
        this.cfg.checkpoint !== undefined &&
        existing.forkedAtCheckpoint !== this.cfg.checkpoint
      ) {
        throw new Error(
          `ForkSUI: a fork is already running at ${this.rpcUrl} pinned at ` +
            `checkpoint ${existing.forkedAtCheckpoint}, not ${this.cfg.checkpoint}. ` +
            'Stop it first (`forksui stop`) or choose another port.',
        );
      }
      if (existing.pid !== undefined) this.writeState(existing, existing.pid);
      return existing;
    }

    const binary = this.binary();
    mkdirSync(this.cfg.dataDir, { recursive: true });
    mkdirSync(this.stateDir, { recursive: true });
    const logFd = openSync(join(this.stateDir, 'engine.log'), 'a');

    const args = [
      'start',
      '--network',
      this.cfg.network,
      '--data-dir',
      this.cfg.dataDir,
      '--rpc-addr',
      this.rpcAddr,
    ];
    if (this.cfg.checkpoint !== undefined) {
      args.push('--checkpoint', String(this.cfg.checkpoint));
    }
    // Seed manifest: immutable boot-time enumeration scope (DECISION N8).
    for (const address of this.cfg.seedAddresses) args.push('--address', address);
    for (const object of this.cfg.seedObjects) args.push('--object', object);

    const child = spawn(binary, args, {
      detached: true,
      stdio: ['ignore', logFd, logFd],
      env: process.env,
    });
    this.child = child;
    this.childExit = null;
    child.on('exit', (code, signal) => {
      this.childExit = { code, signal };
    });
    child.unref();
    if (!child.pid) {
      throw new Error(`ForkSUI: failed to spawn engine binary ${binary}`);
    }
    const pid = child.pid;

    const deadline = Date.now() + this.cfg.startTimeoutMs;
    let lastError: Error | null = null;
    while (Date.now() < deadline) {
      const exit = this.childExit as
        | { code: number | null; signal: string | null }
        | null;
      if (exit) {
        throw new Error(
          `ForkSUI: sui-fork exited during start (code ${exit.code}, ` +
            `signal ${exit.signal}). Engine log tail:\n${this.logTail()}`,
        );
      }
      try {
        const status = await this.status();
        status.pid = pid;
        this.writeState(status, pid);
        return status;
      } catch (err) {
        lastError = err as Error;
        await sleep(250);
      }
    }
    await this.stop().catch(() => undefined);
    throw new Error(
      `ForkSUI: sui-fork did not answer status at ${this.rpcUrl} within ` +
        `${this.cfg.startTimeoutMs}ms (${lastError?.message ?? 'no response'}). ` +
        `Engine log tail:\n${this.logTail()}`,
    );
  }

  /**
   * Kill the engine pid recorded in state.json (or the child this instance
   * spawned). SIGTERM first, SIGKILL after a grace period. Idempotent when
   * nothing is running; removes state.json on success.
   */
  async stop(): Promise<void> {
    const state = readState(this.stateDir);
    let pid: number | undefined;
    if (this.child?.pid && !this.childExit) {
      pid = this.child.pid;
    } else if (
      state &&
      typeof state.pid === 'number' &&
      (state.rpcUrl === this.rpcUrl || state.dataDir === this.cfg.dataDir)
    ) {
      pid = state.pid;
    }

    if (pid === undefined) {
      if (await this.isRunning()) {
        throw new Error(
          `ForkSUI: a fork answers at ${this.rpcUrl} but no pid is recorded ` +
            `in ${this.statePath}; refusing to guess which process to kill.`,
        );
      }
      return;
    }

    if (pidAlive(pid)) {
      if (!(await pidLooksLikeEngine(pid))) {
        // Stale state: pid was reused by an unrelated process. Never kill it.
        rmSync(this.statePath, { force: true });
        this.child = null;
        return;
      }
      try {
        process.kill(pid, 'SIGTERM');
      } catch {
        /* already gone */
      }
      const termDeadline = Date.now() + 10_000;
      while (pidAlive(pid) && Date.now() < termDeadline) await sleep(100);
      if (pidAlive(pid)) {
        try {
          process.kill(pid, 'SIGKILL');
        } catch {
          /* already gone */
        }
        const killDeadline = Date.now() + 5_000;
        while (pidAlive(pid) && Date.now() < killDeadline) await sleep(100);
      }
      if (pidAlive(pid)) {
        throw new Error(`ForkSUI: engine pid ${pid} did not exit after SIGKILL`);
      }
    }
    this.child = null;
    this.childExit = null;
    const current = readState(this.stateDir);
    if (!current || current.pid === pid) {
      rmSync(this.statePath, { force: true });
    }
  }

  /**
   * Advance the fork Clock by `seconds` (fractional allowed).
   * Note DECISION N3: warp moves the Clock timestamp only — it does NOT
   * advance the epoch, rotate validators, or distribute rewards.
   */
  async warp(seconds: number): Promise<{ digest?: string; status: ForkStatus }> {
    if (!Number.isFinite(seconds) || seconds <= 0) {
      throw new Error(
        `ForkSUI: warp seconds must be a positive number, got ${JSON.stringify(seconds)}`,
      );
    }
    const durationMs = Math.max(1, Math.round(seconds * 1000));
    const { stdout } = await this.runCli(
      [
        '--json',
        'advance-clock',
        '--rpc-addr',
        this.rpcAddr,
        '--duration-ms',
        String(durationMs),
      ],
      60_000,
    );
    const digest = parseDigest(stdout);
    const status = await this.status();
    if (status.pid !== undefined) this.writeState(status, status.pid);
    return digest ? { digest, status } : { status };
  }

  /** Seal a new local checkpoint without advancing the Clock. */
  async advanceCheckpoint(): Promise<ForkStatus> {
    await this.runCli(
      ['--json', 'advance-checkpoint', '--rpc-addr', this.rpcAddr],
      60_000,
    );
    const status = await this.status();
    if (status.pid !== undefined) this.writeState(status, status.pid);
    return status;
  }
}

function parseJsonObject(text: string): Record<string, unknown> | null {
  const trimmed = text.trim();
  try {
    const parsed: unknown = JSON.parse(trimmed);
    return parsed !== null && typeof parsed === 'object'
      ? (parsed as Record<string, unknown>)
      : null;
  } catch {
    // Tolerate log lines around the JSON object.
    const start = trimmed.indexOf('{');
    const end = trimmed.lastIndexOf('}');
    if (start >= 0 && end > start) {
      try {
        const parsed: unknown = JSON.parse(trimmed.slice(start, end + 1));
        return parsed !== null && typeof parsed === 'object'
          ? (parsed as Record<string, unknown>)
          : null;
      } catch {
        return null;
      }
    }
    return null;
  }
}

function parseDigest(stdout: string): string | undefined {
  const raw = parseJsonObject(stdout);
  if (raw) {
    for (const key of ['tx_digest', 'digest', 'transaction_digest', 'txDigest']) {
      const v = raw[key];
      if (typeof v === 'string' && v !== '') return v;
    }
  }
  const match = /(?:tx_digest|digest)["']?\s*[:=]\s*["']?([A-Za-z0-9+/=_-]{20,})/.exec(
    stdout,
  );
  return match?.[1];
}

/**
 * Extract one file from a .tar.gz buffer (ustar + pax `path=` + GNU longname
 * `L` entries; no dependencies). Exact normalized path match only — nothing
 * is written to disk here, so archive path traversal is impossible.
 * Returns null when the entry is absent.
 */
export function extractTarGzEntry(
  tarGz: Buffer,
  entryPath: string,
): Buffer | null {
  const tar = gunzipSync(tarGz);
  const wanted = entryPath.replace(/^\.\//, '');
  let offset = 0;
  let pendingLongName: string | null = null;
  let pendingPaxPath: string | null = null;
  while (offset + 512 <= tar.length) {
    const header = tar.subarray(offset, offset + 512);
    if (header.every((b) => b === 0)) break; // end-of-archive blocks
    const readString = (start: number, length: number): string =>
      header
        .subarray(start, start + length)
        .toString('utf8')
        .replace(/\0.*$/s, '');
    const sizeField = readString(124, 12).trim();
    // Size is octal in ustar; base-256 (high bit set) for very large files.
    const size =
      header[124] !== undefined && (header[124] & 0x80) !== 0
        ? Number(
            header
              .subarray(124, 136)
              .reduce(
                (acc, b, i) =>
                  acc * 256n + BigInt(i === 0 ? b & 0x7f : b),
                0n,
              ),
          )
        : parseInt(sizeField || '0', 8) || 0;
    const typeFlag = String.fromCharCode(header[156] ?? 0x30);
    const dataStart = offset + 512;
    const data = tar.subarray(dataStart, dataStart + size);

    if (typeFlag === 'L') {
      pendingLongName = data.toString('utf8').replace(/\0.*$/s, '');
    } else if (typeFlag === 'x' || typeFlag === 'g') {
      // pax extended header: "<len> path=<value>\n" records.
      const text = data.toString('utf8');
      const match = /(?:^|\n)\d+ path=([^\n]*)/.exec(text);
      if (match && typeFlag === 'x') pendingPaxPath = match[1] ?? null;
    } else {
      const prefix = readString(345, 155);
      const name = readString(0, 100);
      const fullName = (
        pendingPaxPath ??
        pendingLongName ??
        (prefix ? `${prefix}/${name}` : name)
      ).replace(/^\.\//, '');
      pendingLongName = null;
      pendingPaxPath = null;
      if (
        (typeFlag === '0' || typeFlag === '\0' || typeFlag === '') &&
        fullName === wanted
      ) {
        return Buffer.from(data);
      }
    }
    offset = dataStart + Math.ceil(size / 512) * 512;
  }
  return null;
}

function sha256Digest(bytes: Buffer): string {
  return `sha256:${createHash('sha256').update(bytes).digest('hex')}`;
}

async function fetchChecked(
  url: string,
  init: RequestInit,
  what: string,
): Promise<Response> {
  let response: Response;
  try {
    response = await fetch(url, init);
  } catch (err) {
    throw new Error(
      `ForkSUI: engine pull failed fetching ${what}: ${(err as Error).message}`,
    );
  }
  if (!response.ok) {
    throw new Error(
      `ForkSUI: engine pull failed fetching ${what}: HTTP ${response.status} ${response.statusText}`,
    );
  }
  return response;
}

export interface PullEngineResult {
  path: string;
  version: string;
  /** Digest of the layer the binary was extracted from (verified). */
  digest: string;
  tag: string;
  manifestDigest: string;
  layerDigest: string;
}

/**
 * Download the pinned sui-fork binary from Docker Hub without Docker:
 * anonymous registry token -> image manifest -> the single layer containing
 * usr/local/bin/sui-fork -> verify its sha256 -> extract just that file.
 *
 * amd64 uses ENGINE_PIN.tag and verifies both the manifest digest and the
 * layer digest against the pin. arm64 uses the `-arm64` tag suffix; no
 * arm64 digests are pinned yet, so layers are checked against their own
 * manifest digests and searched newest-first for the binary (on amd64 the
 * sui-fork layer is the last one).
 */
export async function pullEngine(destDir: string): Promise<PullEngineResult> {
  const arch = process.arch;
  if (arch !== 'x64' && arch !== 'arm64') {
    throw new Error(
      `ForkSUI: unsupported architecture ${arch} for engine pull (x64/arm64 only)`,
    );
  }
  const isArm = arch === 'arm64';
  const tag = isArm ? `${ENGINE_PIN.tag}-arm64` : ENGINE_PIN.tag;
  const registryArch = isArm ? 'arm64' : 'amd64';

  const tokenResponse = await fetchChecked(
    'https://auth.docker.io/token?service=registry.docker.io' +
      `&scope=repository:${ENGINE_IMAGE}:pull`,
    {},
    'Docker Hub anonymous token',
  );
  const tokenBody = (await tokenResponse.json()) as { token?: string };
  if (!tokenBody.token) {
    throw new Error('ForkSUI: Docker Hub token response carried no token');
  }
  const auth = { Authorization: `Bearer ${tokenBody.token}` };
  const manifestAccept = [
    'application/vnd.docker.distribution.manifest.v2+json',
    'application/vnd.oci.image.manifest.v1+json',
    'application/vnd.docker.distribution.manifest.list.v2+json',
    'application/vnd.oci.image.index.v1+json',
  ].join(', ');

  const fetchManifest = async (
    reference: string,
  ): Promise<{ bytes: Buffer; json: any }> => {
    const response = await fetchChecked(
      `https://registry-1.docker.io/v2/${ENGINE_IMAGE}/manifests/${reference}`,
      { headers: { ...auth, Accept: manifestAccept } },
      `manifest ${reference}`,
    );
    const bytes = Buffer.from(await response.arrayBuffer());
    return { bytes, json: JSON.parse(bytes.toString('utf8')) };
  };

  let { bytes: manifestBytes, json: manifest } = await fetchManifest(tag);
  if (Array.isArray(manifest.manifests)) {
    // Manifest list / OCI index: pick the linux image for this arch.
    const entry =
      manifest.manifests.find(
        (m: any) =>
          m?.platform?.architecture === registryArch &&
          (m?.platform?.os === 'linux' || m?.platform?.os === undefined),
      ) ?? manifest.manifests[0];
    if (!entry?.digest) {
      throw new Error(
        `ForkSUI: manifest list for ${ENGINE_IMAGE}:${tag} has no ${registryArch} image`,
      );
    }
    ({ bytes: manifestBytes, json: manifest } = await fetchManifest(entry.digest));
  }
  const manifestDigest = sha256Digest(manifestBytes);
  if (!isArm && manifestDigest !== ENGINE_PIN.manifestDigest) {
    throw new Error(
      `ForkSUI: manifest digest mismatch for ${ENGINE_IMAGE}:${tag}: ` +
        `got ${manifestDigest}, pinned ${ENGINE_PIN.manifestDigest}. ` +
        'The upstream tag moved; refusing to install an unpinned engine.',
    );
  }
  const layers: { digest: string; size?: number }[] = Array.isArray(manifest.layers)
    ? manifest.layers
    : [];
  if (layers.length === 0) {
    throw new Error(`ForkSUI: manifest for ${ENGINE_IMAGE}:${tag} lists no layers`);
  }

  const downloadLayer = async (digest: string): Promise<Buffer> => {
    const response = await fetchChecked(
      `https://registry-1.docker.io/v2/${ENGINE_IMAGE}/blobs/${digest}`,
      { headers: auth },
      `layer ${digest}`,
    );
    const bytes = Buffer.from(await response.arrayBuffer());
    const actual = sha256Digest(bytes);
    if (actual !== digest) {
      throw new Error(
        `ForkSUI: layer sha256 mismatch: downloaded ${actual}, manifest says ${digest}`,
      );
    }
    return bytes;
  };

  let binary: Buffer | null = null;
  let layerDigest = '';
  if (!isArm) {
    if (!layers.some((l) => l.digest === ENGINE_PIN.layerDigest)) {
      throw new Error(
        `ForkSUI: pinned sui-fork layer ${ENGINE_PIN.layerDigest} is not in ` +
          `the manifest for ${ENGINE_IMAGE}:${tag} (layers: ${layers
            .map((l) => l.digest)
            .join(', ')})`,
      );
    }
    layerDigest = ENGINE_PIN.layerDigest;
    const layer = await downloadLayer(layerDigest);
    binary = extractTarGzEntry(layer, ENGINE_BINARY_IN_IMAGE);
  } else {
    for (const layer of [...layers].reverse()) {
      const bytes = await downloadLayer(layer.digest);
      binary = extractTarGzEntry(bytes, ENGINE_BINARY_IN_IMAGE);
      if (binary) {
        layerDigest = layer.digest;
        break;
      }
    }
  }
  if (!binary) {
    throw new Error(
      `ForkSUI: ${ENGINE_BINARY_IN_IMAGE} not found in any layer of ${ENGINE_IMAGE}:${tag}`,
    );
  }

  const dest = resolve(destDir);
  mkdirSync(dest, { recursive: true });
  const path = join(dest, 'sui-fork');
  const tmp = `${path}.tmp-${process.pid}`;
  writeFileSync(tmp, binary);
  chmodSync(tmp, 0o755);
  renameSync(tmp, path);

  let version = ENGINE_PIN.tag.replace(/^mainnet-/, '');
  try {
    const out = await new Promise<string>((resolvePromise, reject) => {
      execFile(path, ['--version'], { timeout: 10_000 }, (err, stdout) =>
        err ? reject(err) : resolvePromise(stdout),
      );
    });
    const match = /(\d+\.\d+\.\d+(?:-[0-9a-f]+)?)/.exec(out);
    if (match) version = match[1] as string;
  } catch {
    // Binary extracted and digest-verified but not runnable here (e.g. a
    // linux/arm64 ELF on macOS). Report the pinned version; `doctor`
    // surfaces runnability. Never fail the pull after a verified install.
  }
  return { path, version, digest: layerDigest, tag, manifestDigest, layerDigest };
}

export { suggestSeeds, preflightSeedCheck, classifyMissingSeedError, formatSeedTomlSnippet, isValidSeedId, InvalidSeedError, SEED_OBJECTS_OVER_ADDRESSES_WARNING, extractPtbObjectRefs, suggestSeedClosure, assertSeeded, UnseededError, explainMissingSeedError, toLoudUnseededError, SYSTEM_SEED_IDS } from './autoseed.js';
export { validateSeedManifest, pickWhaleCoin, estimateSeedCost, SEED_WARN_THRESHOLD, SEED_ERROR_THRESHOLD, SEED_COST_MODEL, assertSeedManifest, SeedGuardError, isSeeded, assertSeededId, summarizeWhaleCoins, assertWhaleCoin, estimateSeedArgvBytes, SEED_ARGV_BYTES } from './seed-guard.js';
export { checkEngineHealth, pinnedEngineVersion, sniffBinaryFormat } from './health.js';
