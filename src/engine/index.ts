/**
 * SuiForge engine adapter: process manager for Mysten's `sui-fork` binary.
 *
 * SuiForge is an execution-and-state fork, not a network fork: exact state,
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
  closeSync,
  constants as fsConstants,
  lstatSync,
  openSync,
  readFileSync,
  readSync,
  rmSync,
  statSync,
} from 'node:fs';
import { homedir } from 'node:os';
import { basename, delimiter, dirname, join, resolve } from 'node:path';
import { gunzipSync } from 'node:zlib';
import {
  assertSafeDir,
  assertSafeLeaf,
  ensureSafeDir,
  safeOpenAppendSync,
  safeWriteFileSync,
} from '../fs/safe-write.js';

export interface EnginePin {
  tag: string;
  manifestDigest: string;
  layerDigest: string;
  /** sha256 of the extracted sui-fork binary itself (exec-time trust root). */
  binarySha256: string;
}

/**
 * Pinned upstream engine (mysten/sui-tools) per platform. This table is
 * the compile-time trust root for ambient binaries (GAP 5): a digest in
 * committed config or in the sidecar next to the binary would be
 * self-attesting, because whoever plants the binary can plant those too.
 * binarySha256 values were taken from binaries extracted from the
 * pin-verified layers below (amd64 re-verified 2026-12-11; arm64 fetched
 * from the registry the same day, layer digest verified, binary hashed
 * without executing it, ELF e_machine=183).
 */
export const ENGINE_PINS: Record<'linux-x64' | 'linux-arm64', EnginePin> = {
  'linux-x64': {
    tag: 'mainnet-v1.85.3',
    manifestDigest:
      'sha256:14b9567daae9a0551a5a3e80023fb530dc6c67fd78a43fc55d02ac5491c3fa14',
    layerDigest:
      'sha256:7733b197e9174a4d0d83624e4addd543bd38423f1a6ccf8da37dc0878a5b4e16',
    binarySha256:
      'sha256:f80b43e8938405899d3faaf4f4d442c2e2581dc16c80381cdc6fc28aa2bf7a3f',
  },
  'linux-arm64': {
    tag: 'mainnet-v1.85.3-arm64',
    manifestDigest:
      'sha256:eeab9b267fe325c6b333562f10e8420682130aee4d56fd5c923c6935f2f1028c',
    layerDigest:
      'sha256:ac16fb4b7894a82d53544b3e8c77cb8d98bbe38a0c2559baaa71ee23c43a22a6',
    binarySha256:
      'sha256:30bf62d24937c2ebc4e5e04c225c1d5c7ee801c247d5161ac2601d8e1f52ea5e',
  },
};

/** amd64 pin (back-compat alias; prefer ENGINE_PINS for platform logic). */
export const ENGINE_PIN: EnginePin = ENGINE_PINS['linux-x64'];

/** Pin for a platform/arch, or null when no pinned engine exists there. */
export function enginePinFor(
  platform: string = process.platform,
  arch: string = process.arch,
  pins?: ResolveBinaryOptions['pins'],
): EnginePin | null {
  const key = `${platform}-${arch}`;
  if (pins && key in pins) return pins[key] ?? null;
  return (ENGINE_PINS as Record<string, EnginePin>)[key] ?? null;
}

export const ENGINE_IMAGE = 'mysten/sui-tools';
export const DEFAULT_PORT = 9000;
/** Path of the binary inside the engine image layer. */
export const ENGINE_BINARY_IN_IMAGE = 'usr/local/bin/sui-fork';

const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '::1']);

/**
 * Thrown when a tx/RPC endpoint is not loopback. Named for the case that
 * matters most: pointing SuiForge at real mainnet, where impersonation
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
    `SuiForge refuses non-loopback RPC endpoint ${JSON.stringify(what)}: ` +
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
   * Provenance of binaryPath. Ambient sources ('project'|'home'|'path')
   * are digest-checked against ENGINE_PINS before any execution;
   * 'explicit'/'env' are user-named and trusted as-is (digest recorded).
   * Defaults to 'explicit' when binaryPath is set. Callers that discover
   * a binary ambiently MUST pass its source — passing a bare discovered
   * path would launder it into user-trusted (GAP 5).
   */
  binarySource?: BinarySource;
  /** Optional expected sha256 for an explicit/env binary (CI pin). */
  binarySha256?: string;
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
 * Where a binary came from — the trust classification (GAP 5).
 * 'explicit' (binaryPath argument from user code) and 'env'
 * ($SUIFORGE_ENGINE) mean the user named this exact file: trusted as-is,
 * digest recorded. 'project' (./.suiforge/bin), 'home' (~/.suiforge/bin)
 * and 'path' are ambient discoveries by location: an attacker can plant
 * the project one in a cloned repo, so ambient binaries are executed
 * only when their sha256 matches the compile-time ENGINE_PINS entry.
 */
export type BinarySource = 'explicit' | 'env' | 'project' | 'home' | 'path';

export interface ResolvedBinary {
  path: string;
  source: BinarySource;
  /** sha256:<hex> of the file as verified. */
  sha256: string;
  /** True when sha256 matches the compile-time pin for this platform. */
  pinned: boolean;
}

/** Thrown when a binary must not be executed (digest/provenance failure). */
export class EngineTrustError extends Error {
  readonly code = 'SUIFORGE_ENGINE_TRUST';
  readonly binaryPath?: string;
  readonly source?: BinarySource;
  readonly expected?: string;
  readonly actual?: string;
  constructor(
    message: string,
    fields: {
      binaryPath?: string;
      source?: BinarySource;
      expected?: string;
      actual?: string;
    } = {},
  ) {
    super(message);
    this.name = 'EngineTrustError';
    this.binaryPath = fields.binaryPath;
    this.source = fields.source;
    this.expected = fields.expected;
    this.actual = fields.actual;
  }
}

export interface ResolveBinaryOptions {
  /** Provenance label for an explicitly passed path. Default 'explicit'. */
  source?: BinarySource;
  /** Project root for ./.suiforge/bin discovery. Default process.cwd(). */
  cwd?: string;
  /** Home dir for ~/.suiforge/bin discovery. Default os.homedir(). */
  home?: string;
  /** PATH string for PATH discovery. Default env.PATH. */
  pathEnv?: string;
  /** Environment for $SUIFORGE_ENGINE / $SUIFORGE_ENGINE_SHA256. */
  env?: Record<string, string | undefined>;
  platform?: string;
  arch?: string;
  /**
   * Pin table override (tests / future platforms). A key present with a
   * null value means "no pin for this platform" (ambient fails closed).
   */
  pins?: Record<string, EnginePin | null | undefined>;
  /**
   * Expected sha256 (bare hex or sha256:-prefixed). When set — or when
   * $SUIFORGE_ENGINE_SHA256 is set — the binary must match it in addition
   * to any ambient pin. It can only narrow trust, never widen it.
   */
  expectedSha256?: string;
}

const AMBIENT_SOURCES: ReadonlySet<BinarySource> = new Set([
  'project',
  'home',
  'path',
]);

export function isAmbientSource(source: BinarySource): boolean {
  return AMBIENT_SOURCES.has(source);
}

function normalizeSha256(value: string): string | null {
  const v = value.trim().toLowerCase();
  const hex = v.startsWith('sha256:') ? v.slice('sha256:'.length) : v;
  return /^[0-9a-f]{64}$/.test(hex) ? `sha256:${hex}` : null;
}

// Verification cache: the binary is ~98MB and status polls exec it every
// 250ms during start. Keyed by (path, dev, ino, size, mtimeNs) so any
// replacement re-hashes. Residual TOCTOU (swap between hash and exec by
// someone who can already write the directory) is accepted and
// documented in docs/security.md; the threat closed is the planted /
// replaced-after-pull binary, not a live local attacker.
const hashCache = new Map<string, string>();

/** sha256:<hex> of a file, chunked (never loads ~98MB whole). */
export function hashBinaryFile(path: string): string {
  const st = statSync(path, { bigint: true });
  const key = `${resolve(path)}|${st.dev}|${st.ino}|${st.size}|${st.mtimeNs}`;
  const cached = hashCache.get(key);
  if (cached) return cached;
  const hash = createHash('sha256');
  const fd = openSync(path, 'r');
  try {
    const buf = Buffer.alloc(1024 * 1024);
    let read: number;
    while ((read = readSync(fd, buf, 0, buf.length, null)) > 0) {
      hash.update(buf.subarray(0, read));
    }
  } finally {
    closeSync(fd);
  }
  const digest = `sha256:${hash.digest('hex')}`;
  if (hashCache.size > 64) hashCache.clear();
  hashCache.set(key, digest);
  return digest;
}

interface BinaryCandidate {
  path: string;
  source: BinarySource;
  /** Intermediate dirs that must not be symlinks (project/home layout). */
  guardedDirs: string[];
}

function lstatOrNull(path: string) {
  try {
    return lstatSync(path);
  } catch {
    return null;
  }
}

/**
 * Discovery only: which candidate would be used, with provenance.
 * Ambient candidates count as present when anything exists at the path
 * (even a symlink / non-executable file) so resolution can fail closed
 * instead of falling through to the next candidate.
 */
function discoverCandidate(
  explicit: string | undefined,
  opts: ResolveBinaryOptions,
): BinaryCandidate | null {
  const env = opts.env ?? process.env;
  const guardedFor = (path: string, source: BinarySource): string[] =>
    source === 'project' || source === 'home'
      ? [dirname(dirname(path)), dirname(path)]
      : [];
  if (explicit) {
    const path = resolve(opts.cwd ?? process.cwd(), explicit);
    const source = opts.source ?? 'explicit';
    return { path, source, guardedDirs: guardedFor(path, source) };
  }
  const named = env.SUIFORGE_ENGINE;
  if (named) {
    const path = resolve(opts.cwd ?? process.cwd(), named);
    const source = opts.source ?? 'env';
    return { path, source, guardedDirs: guardedFor(path, source) };
  }
  const platform = opts.platform ?? process.platform;
  const exe = platform === 'win32' ? 'sui-fork.exe' : 'sui-fork';
  const cwd = resolve(opts.cwd ?? process.cwd());
  const home = resolve(opts.home ?? homedir());
  const ambient: BinaryCandidate[] = [
    {
      path: join(cwd, '.suiforge', 'bin', exe),
      source: 'project',
      guardedDirs: [join(cwd, '.suiforge'), join(cwd, '.suiforge', 'bin')],
    },
    {
      path: join(home, '.suiforge', 'bin', exe),
      source: 'home',
      guardedDirs: [join(home, '.suiforge'), join(home, '.suiforge', 'bin')],
    },
  ];
  for (const candidate of ambient) {
    if (lstatOrNull(candidate.path)) return candidate;
  }
  for (const dir of (opts.pathEnv ?? env.PATH ?? '').split(delimiter)) {
    if (!dir) continue;
    // Resolve relative PATH entries against cwd NOW, at discovery time:
    // returning them relative would make the executed file depend on
    // the cwd at exec time instead.
    const candidate = resolve(cwd, dir, exe);
    if (lstatOrNull(candidate)) {
      return { path: candidate, source: 'path', guardedDirs: [] };
    }
  }
  return null;
}

/**
 * Locate the sui-fork binary. Discovery order:
 *   1. explicit argument
 *   2. $SUIFORGE_ENGINE
 *   3. ./.suiforge/bin/sui-fork   (project-local, from `suiforge engine pull`)
 *   4. ~/.suiforge/bin/sui-fork
 *   5. `sui-fork` on PATH
 * An explicit path or $SUIFORGE_ENGINE that is set but not executable returns
 * null rather than silently falling through to a different binary — the user
 * named that binary; doctor should report it broken, not run another one.
 *
 * DISCOVERY ONLY, not authorisation: this says where a binary is, not
 * that it may run. Anything about to execute the result must go through
 * resolveBinary() (GAP 5) so ambient binaries are digest-checked.
 */
export function findBinary(
  explicit?: string,
  opts: ResolveBinaryOptions = {},
): string | null {
  const candidate = discoverCandidate(explicit, opts);
  if (!candidate) return null;
  return isExecutableFile(candidate.path) ? candidate.path : null;
}

function trustRemedies(source: BinarySource): string {
  return (
    'Run `suiforge engine pull` to install the pinned binary, or set ' +
    'SUIFORGE_ENGINE=/path/to/sui-fork to explicitly trust this file' +
    (source === 'project'
      ? ' (a project-local binary in a cloned repo is never auto-trusted)'
      : '') +
    '.'
  );
}

function checkAmbientHardening(candidate: BinaryCandidate): void {
  const { path, source } = candidate;
  const fail = (why: string): never => {
    throw new EngineTrustError(
      `SuiForge: refusing to execute ambient engine binary ${path} ` +
        `(source: ${source}): ${why}. ${trustRemedies(source)}`,
      { binaryPath: path, source },
    );
  };
  for (const dir of candidate.guardedDirs) {
    const st = lstatOrNull(dir);
    if (st?.isSymbolicLink()) fail(`${dir} is a symlink`);
    if (st && !st.isDirectory()) fail(`${dir} is not a directory`);
  }
  const st = lstatOrNull(path);
  if (!st) fail('it disappeared during resolution');
  if (st!.isSymbolicLink()) fail('it is a symlink');
  if (!st!.isFile()) fail('it is not a regular file');
  if (process.platform !== 'win32') {
    const uid = typeof process.getuid === 'function' ? process.getuid() : null;
    // Owner must be us or root (a root-owned system PATH install whose
    // digest matches the pin is legitimate; another user's file is not).
    if (uid !== null && st!.uid !== uid && st!.uid !== 0) {
      fail(`it is owned by uid ${st!.uid}, not ${uid} or root`);
    }
    if (st!.mode & 0o022) {
      fail('it is group/other-writable, so anyone could replace it');
    }
    const parent = dirname(path);
    const pst = lstatOrNull(parent);
    if (pst && pst.mode & 0o022) {
      fail(`its directory ${parent} is group/other-writable`);
    }
  }
  if (!isExecutableFile(path)) fail('it is not executable');
}

function checkSidecar(candidate: BinaryCandidate, pin: EnginePin): void {
  // Sidecar = record, not trust root: pull writes sui-fork.json beside
  // the binary. Missing sidecar + pin-matching binary is OK (legacy
  // installs); a present sidecar that disagrees with the pin is tamper
  // evidence and fails closed. It can never authorise execution alone.
  const sidecarPath = join(dirname(candidate.path), 'sui-fork.json');
  const st = lstatOrNull(sidecarPath);
  if (!st) return;
  const fail = (why: string): never => {
    throw new EngineTrustError(
      `SuiForge: refusing to execute ambient engine binary ${candidate.path} ` +
        `(source: ${candidate.source}): install record ${sidecarPath} ${why}. ` +
        trustRemedies(candidate.source),
      { binaryPath: candidate.path, source: candidate.source },
    );
  };
  if (st.isSymbolicLink()) fail('is a symlink');
  let parsed: any;
  try {
    parsed = JSON.parse(readFileSync(sidecarPath, 'utf8'));
  } catch {
    fail('is unreadable/corrupt');
  }
  if (!parsed || typeof parsed !== 'object') fail('is not a JSON object');
  const fields: [string, string][] = [
    ['tag', pin.tag],
    ['manifestDigest', pin.manifestDigest],
    ['layerDigest', pin.layerDigest],
    ['binarySha256', pin.binarySha256],
  ];
  for (const [field, expected] of fields) {
    const value = parsed[field];
    if (value === undefined) continue;
    const normalized =
      field === 'tag' ? value : normalizeSha256(String(value));
    if (normalized !== expected) {
      fail(`records ${field}=${JSON.stringify(value)}, pinned is ${expected}`);
    }
  }
}

/**
 * Resolve AND authorise the engine binary — the single gate every
 * execution site must pass (GAP 5). Returns null when no binary exists
 * or a user-named (explicit/env) binary is broken (doctor reports it;
 * no fallthrough). Throws EngineTrustError when an ambient binary does
 * not match the compile-time pin, fails hardening, or an expected
 * sha256 (option / $SUIFORGE_ENGINE_SHA256) does not match. A probe must
 * never execute a binary this function refused.
 */
export function resolveBinary(
  explicit?: string,
  opts: ResolveBinaryOptions = {},
): ResolvedBinary | null {
  const env = opts.env ?? process.env;
  const candidate = discoverCandidate(explicit, opts);
  if (!candidate) return null;
  const { path, source } = candidate;
  const ambient = isAmbientSource(source);

  if (!ambient && !isExecutableFile(path)) return null; // named-but-broken
  if (ambient) checkAmbientHardening(candidate);

  const platform = opts.platform ?? process.platform;
  const arch = opts.arch ?? process.arch;
  const pin = enginePinFor(platform, arch, opts.pins);

  if (ambient && !pin) {
    throw new EngineTrustError(
      `SuiForge: refusing to execute ambient engine binary ${path} ` +
        `(source: ${source}): no pinned engine exists for ` +
        `${platform}/${arch}, so it cannot be digest-verified. Supply a ` +
        'native build explicitly via SUIFORGE_ENGINE=/path/to/sui-fork, ' +
        'or run SuiForge on linux x64/arm64.',
      { binaryPath: path, source },
    );
  }

  const sha256 = hashBinaryFile(path);
  const pinned = pin !== null && sha256 === pin.binarySha256;

  if (ambient && pin && !pinned) {
    throw new EngineTrustError(
      `SuiForge: refusing to execute ambient engine binary ${path} ` +
        `(source: ${source}): sha256 ${sha256} does not match the ` +
        `pinned ${pin.tag} binary ${pin.binarySha256}. ` +
        trustRemedies(source),
      { binaryPath: path, source, expected: pin.binarySha256, actual: sha256 },
    );
  }
  if (ambient && pin) checkSidecar(candidate, pin);

  const expectedRaw = opts.expectedSha256 ?? env.SUIFORGE_ENGINE_SHA256;
  if (expectedRaw) {
    const expected = normalizeSha256(expectedRaw);
    if (!expected) {
      throw new EngineTrustError(
        `SuiForge: invalid expected engine sha256 ${JSON.stringify(expectedRaw)} ` +
          '(expected 64 hex chars, optionally sha256:-prefixed).',
        { binaryPath: path, source, actual: sha256 },
      );
    }
    if (sha256 !== expected) {
      throw new EngineTrustError(
        `SuiForge: refusing to execute engine binary ${path} ` +
          `(source: ${source}): sha256 ${sha256} does not match the ` +
          `expected ${expected} (SUIFORGE_ENGINE_SHA256 / binarySha256).`,
        { binaryPath: path, source, expected, actual: sha256 },
      );
    }
  }

  return { path, source, sha256, pinned };
}

/**
 * Environment handed to the engine binary: an allowlist, never the
 * wholesale parent env (GAP 7) — shell API keys must not leak into a
 * spawned binary. PATH/HOME/TMPDIR/locale for normal operation, RUST_*
 * for engine logging, proxy + CA vars because the engine fetches
 * mainnet state over the network.
 */
const ENGINE_ENV_ALLOWLIST = [
  'PATH',
  'HOME',
  'TMPDIR',
  'USER',
  'LOGNAME',
  'LANG',
  'LC_ALL',
  'LC_CTYPE',
  'TZ',
  'TERM',
  'NO_COLOR',
  'RUST_LOG',
  'RUST_BACKTRACE',
  'HTTP_PROXY',
  'HTTPS_PROXY',
  'NO_PROXY',
  'http_proxy',
  'https_proxy',
  'no_proxy',
  'SSL_CERT_FILE',
  'SSL_CERT_DIR',
] as const;

export function engineEnv(
  source: Record<string, string | undefined> = process.env,
): Record<string, string> {
  const out: Record<string, string> = {};
  for (const key of ENGINE_ENV_ALLOWLIST) {
    const value = source[key];
    if (value !== undefined) out[key] = value;
  }
  return out;
}

/**
 * Read `.suiforge/state.json`. `stateDir` is the directory containing
 * state.json (conventionally `.suiforge/`); passing the state.json file path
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
        `SuiForge: invalid ${label} ${JSON.stringify(value)} (expected 0x-prefixed hex, <= 32 bytes)`,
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
    throw new Error('SuiForge: ForkConfig.dataDir is required');
  }
  let host = '127.0.0.1';
  let port = cfg.port ?? DEFAULT_PORT;
  if (cfg.rpcAddr !== undefined) {
    // Refuse non-loopback binds before anything is spawned.
    ({ host, port } = assertLoopbackRpcAddr(cfg.rpcAddr));
  }
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(
      `SuiForge: invalid port ${JSON.stringify(cfg.port)} (expected integer 1-65535)`,
    );
  }
  if (
    cfg.checkpoint !== undefined &&
    (!Number.isInteger(cfg.checkpoint) || cfg.checkpoint <= 0)
  ) {
    throw new Error(
      `SuiForge: invalid checkpoint ${JSON.stringify(cfg.checkpoint)} ` +
        '(checkpoint must be positive (> 0); omit it to fork the latest checkpoint)',
    );
  }
  const network = (cfg.network ?? 'mainnet').trim();
  if (network === '') throw new Error('SuiForge: network must not be empty');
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
  private childError: Error | null = null;
  private childExitPromise: Promise<{
    code: number | null;
    signal: string | null;
  }> | null = null;
  private startInFlight: Promise<ForkStatus> | null = null;
  private lastResolved: ResolvedBinary | null = null;

  constructor(cfg: ForkConfig) {
    this.cfg = normalizeConfig(cfg);
    this.config = this.cfg;
    this.rpcAddr = this.cfg.rpcAddr as string;
    const { host, port } = assertLoopbackRpcAddr(this.rpcAddr);
    this.rpcUrl =
      host === '::1' ? `http://[::1]:${port}` : `http://${host}:${port}`;
    assertLoopbackRpc(this.rpcUrl);
    // State lives beside the data dir: <dataDir>/../state.json
    // (conventionally .suiforge/data + .suiforge/state.json).
    this.stateDir = dirname(this.cfg.dataDir);
    this.statePath = join(this.stateDir, 'state.json');
  }

  /**
   * The authorisation gate (GAP 5): every execution in this class goes
   * through resolveBinary, so an ambient binary that fails the digest
   * pin is never executed — not even by a status probe.
   */
  private binary(): ResolvedBinary {
    const binary = resolveBinary(this.cfg.binaryPath, {
      source: this.cfg.binarySource,
      expectedSha256: this.cfg.binarySha256,
    });
    if (!binary) {
      throw new Error(
        'SuiForge: sui-fork engine binary not found. Run `suiforge engine pull` ' +
          'or set SUIFORGE_ENGINE to the path of a sui-fork binary ' +
          `(pinned upstream: ${ENGINE_IMAGE}:${ENGINE_PIN.tag}).`,
      );
    }
    this.lastResolved = binary;
    return binary;
  }

  /** Last verified binary (path/source/sha256/pinned), if resolved yet. */
  get resolvedBinary(): ResolvedBinary | null {
    return this.lastResolved;
  }

  private runCli(
    args: string[],
    timeoutMs = 15_000,
  ): Promise<{ stdout: string; stderr: string }> {
    const binary = this.binary();
    return new Promise((resolvePromise, reject) => {
      execFile(
        binary.path,
        args,
        { timeout: timeoutMs, maxBuffer: 16 * 1024 * 1024, env: engineEnv() },
        (err, stdout, stderr) => {
          if (err) {
            const detail = (stderr || stdout || err.message).trim();
            reject(
              new Error(
                `SuiForge: \`sui-fork ${args.join(' ')}\` failed: ${detail}`,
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
        `SuiForge: could not parse sui-fork status output: ${stdout.trim().slice(0, 500)}`,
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
        `SuiForge: unexpected sui-fork status shape: ${stdout.trim().slice(0, 500)}`,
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
  async status(timeoutMs?: number): Promise<ForkStatus> {
    const { stdout } = await this.runCli(
      ['--json', 'status', '--rpc-addr', this.rpcAddr],
      timeoutMs,
    );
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
    ensureSafeDir(this.stateDir);
    // Pin-time preservation (GAP 4): state.json is rewritten on adopt,
    // warp and advance, all with the *current* (possibly warped) Clock.
    // The pinned checkpoint's own timestamp must survive those rewrites
    // or stale-pin judging loses its source. Keep the earliest valid
    // candidate for the same forkedAtCheckpoint (staler wins — a warp
    // only moves the Clock forward, so min() is the safe direction);
    // legacy state without pinTimestampMs contributes its timestampMs.
    const prev = readState(this.stateDir);
    const pinCandidates: number[] = [];
    if (status.timestampMs > 0) pinCandidates.push(status.timestampMs);
    if (
      prev &&
      prev.forkedAtCheckpoint === status.forkedAtCheckpoint
    ) {
      const prevPin =
        typeof prev.pinTimestampMs === 'number' && prev.pinTimestampMs > 0
          ? prev.pinTimestampMs
          : typeof prev.timestampMs === 'number' && prev.timestampMs > 0
            ? prev.timestampMs
            : null;
      if (prevPin !== null) pinCandidates.push(prevPin);
    }
    const pinTimestampMs =
      pinCandidates.length > 0 ? Math.min(...pinCandidates) : null;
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
      // Timestamp of the pinned checkpoint itself (pre-warp), for
      // stale-pin stamp judging. Null when the engine never reported one.
      pinTimestampMs,
      dataDir: this.cfg.dataDir,
      binaryPath: this.lastResolved?.path,
      binarySource: this.lastResolved?.source,
      binarySha256: this.lastResolved?.sha256,
      binaryPinned: this.lastResolved?.pinned,
      seedAddresses: this.cfg.seedAddresses,
      seedObjects: this.cfg.seedObjects,
      // Original fork start, preserved across adopt/warp/advance
      // rewrites for the same pid (not the rewrite time).
      startedAt:
        prev && prev.pid === pid && typeof prev.startedAt === 'string'
          ? prev.startedAt
          : new Date().toISOString(),
      status,
    };
    // Atomic tmp+rename with an unpredictable tmp name (GAP 6): a
    // pre-planted predictable `state.json.tmp-<pid>` symlink can no
    // longer redirect the write, and a planted state.json link is
    // refused (anchor = stateDir) rather than silently replaced.
    safeWriteFileSync(this.statePath, `${JSON.stringify(state, null, 2)}\n`, {
      mode: 'atomic',
      anchor: this.stateDir,
    });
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
   * Spawn the engine detached (it outlives this process; `suiforge stop`
   * kills it via state.json), wait until it answers status, then write
   * <dataDir>/../state.json. Idempotent when the same fork is already
   * running on this rpc-addr; refuses to silently adopt a fork pinned at a
   * different checkpoint.
   */
  async start(): Promise<ForkStatus> {
    // Coalesce concurrent starts (GAP 7): two racing calls must not both
    // spawn on the same port/dataDir and orphan the first child.
    if (this.startInFlight) return this.startInFlight;
    this.startInFlight = this.startOnce().finally(() => {
      this.startInFlight = null;
    });
    return this.startInFlight;
  }

  private async startOnce(): Promise<ForkStatus> {
    // startTimeoutMs bounds the whole start, probe included: a hung
    // status CLI must not overshoot it by its own 15s timeout.
    const deadline = Date.now() + this.cfg.startTimeoutMs;
    const existing = await this.status(
      Math.max(1, Math.min(15_000, deadline - Date.now())),
    ).catch((err) => {
      // A trust refusal is not "not running": never fall through to
      // spawning (or adopting) around an unverified ambient binary.
      if (err instanceof EngineTrustError) throw err;
      return null;
    });
    if (existing) {
      if (
        this.cfg.checkpoint !== undefined &&
        existing.forkedAtCheckpoint !== this.cfg.checkpoint
      ) {
        throw new Error(
          `SuiForge: a fork is already running at ${this.rpcUrl} pinned at ` +
            `checkpoint ${existing.forkedAtCheckpoint}, not ${this.cfg.checkpoint}. ` +
            'Stop it first (`suiforge stop`) or choose another port.',
        );
      }
      if (existing.pid !== undefined) this.writeState(existing, existing.pid);
      return existing;
    }

    const binary = this.binary();
    // GAP 6: dataDir/stateDir must be real directories (not planted
    // links) before the engine is spawned writing under them, and
    // engine.log must not be a symlink the detached child appends
    // through indefinitely.
    ensureSafeDir(this.cfg.dataDir);
    ensureSafeDir(this.stateDir);
    const logFd = safeOpenAppendSync(join(this.stateDir, 'engine.log'), {
      anchor: this.stateDir,
    });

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

    let child: ChildProcess;
    try {
      child = spawn(binary.path, args, {
        detached: true,
        stdio: ['ignore', logFd, logFd],
        env: engineEnv(),
      });
    } finally {
      // The child dup'd the fd during spawn; the parent copy is never
      // needed again. Closing here (every path, incl. spawn throwing)
      // fixes the one-fd-per-start/stop-cycle leak (GAP 7).
      closeSync(logFd);
    }
    this.child = child;
    this.childExit = null;
    this.childError = null;
    this.childExitPromise = new Promise((resolvePromise) => {
      let settled = false;
      const settle = (code: number | null, signal: string | null) => {
        if (settled) return;
        settled = true;
        this.childExit = { code, signal };
        resolvePromise({ code, signal });
      };
      child.once('exit', (code, signal) => settle(code, signal));
      // Spawn failure (ENOEXEC wrong-arch/foreign ELF — the documented
      // macOS flow — ENOENT race, EACCES) arrives as an 'error' event;
      // unhandled it crashes the parent instead of rejecting start().
      // 'exit' may or may not follow, so settle the promise here too.
      child.once('error', (err) => {
        this.childError = err;
        settle(null, null);
      });
    });
    child.unref();
    const pid = child.pid;

    let lastError: Error | null = null;
    while (Date.now() < deadline) {
      const spawnError = this.childError as Error | null;
      if (spawnError) {
        throw new Error(
          `SuiForge: failed to spawn engine binary ${binary.path}: ` +
            `${spawnError.message}. Engine log tail:\n${this.logTail()}`,
        );
      }
      const exit = this.childExit as
        | { code: number | null; signal: string | null }
        | null;
      if (exit) {
        throw new Error(
          `SuiForge: sui-fork exited during start (code ${exit.code}, ` +
            `signal ${exit.signal}). Engine log tail:\n${this.logTail()}`,
        );
      }
      const remaining = deadline - Date.now();
      try {
        // Bound the probe by the remaining deadline (a hung status must
        // not overshoot startTimeoutMs by its own 15s timeout) and race
        // it against child exit/error for prompt failure.
        const status = await Promise.race([
          this.status(Math.max(1, Math.min(15_000, remaining))),
          (this.childExitPromise as Promise<unknown>).then(() => {
            throw new Error('engine exited or failed to spawn during start');
          }),
        ]);
        const spawnError = this.childError as Error | null;
        if (spawnError) {
          throw new Error(
            `SuiForge: failed to spawn engine binary ${binary.path}: ` +
              `${spawnError.message}. Engine log tail:\n${this.logTail()}`,
          );
        }
        if (!pid) {
          throw new Error(
            `SuiForge: failed to spawn engine binary ${binary.path}. ` +
              `Engine log tail:\n${this.logTail()}`,
          );
        }
        if (Date.now() > deadline) break; // answered, but too late
        status.pid = pid;
        this.writeState(status, pid);
        return status;
      } catch (err) {
        if (err instanceof EngineTrustError) throw err;
        if (this.childError || this.childExit) continue; // loop head throws precisely
        lastError = err as Error;
        const wait = Math.min(250, Math.max(0, deadline - Date.now()));
        if (wait > 0) await sleep(wait);
      }
    }
    await this.stopInternal().catch(() => undefined);
    throw new Error(
      `SuiForge: sui-fork did not answer status at ${this.rpcUrl} within ` +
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
    // Never race a start in flight: let it settle, then stop what it made.
    if (this.startInFlight) {
      await this.startInFlight.catch(() => undefined);
    }
    return this.stopInternal();
  }

  private async stopInternal(): Promise<void> {
    const state = readState(this.stateDir);
    let pid: number | undefined;
    const ownChild =
      this.child?.pid && !this.childExit ? this.child : null;
    if (ownChild?.pid) {
      pid = ownChild.pid;
    } else if (
      state &&
      typeof state.pid === 'number' &&
      (state.rpcUrl === this.rpcUrl || state.dataDir === this.cfg.dataDir)
    ) {
      pid = state.pid;
    }

    if (pid === undefined) {
      // status() through the trust gate: a refusal surfaces instead of
      // masquerading as "not running" (but a recorded pid above never
      // needs the binary, so stop is not trapped by a replaced binary).
      const running = await this.status().then(
        () => true,
        (err) => {
          if (err instanceof EngineTrustError) throw err;
          return false;
        },
      );
      if (running) {
        throw new Error(
          `SuiForge: a fork answers at ${this.rpcUrl} but no pid is recorded ` +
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
        this.childError = null;
        this.childExitPromise = null;
        return;
      }
      const waitExit = async (graceMs: number): Promise<boolean> => {
        const deadline = Date.now() + graceMs;
        if (ownChild && this.childExitPromise) {
          // Exact: await the child's exit event, not kill(pid,0) polling
          // (a zombie reports alive until reaped). The grace timer must
          // stay REF'D: the child is unref'd (detached fork outlives
          // `suiforge start`), so an unref'd timer lets the event loop
          // drain mid-stop and the process exits 0 silently before the
          // exit event — measured: `suiforge test` vanishing during
          // snapshot isolation, no results, no run record. Clear the
          // timer after the race so a fast exit is not delayed.
          let timer: ReturnType<typeof setTimeout> | undefined;
          try {
            await Promise.race([
              this.childExitPromise,
              new Promise((r) => {
                timer = setTimeout(r, graceMs);
              }),
            ]);
          } finally {
            if (timer !== undefined) clearTimeout(timer);
          }
          if (this.childExit) return true;
        }
        while (pidAlive(pid) && Date.now() < deadline) await sleep(100);
        return !pidAlive(pid);
      };
      try {
        process.kill(pid, 'SIGTERM');
      } catch {
        /* already gone */
      }
      if (!(await waitExit(10_000))) {
        try {
          process.kill(pid, 'SIGKILL');
        } catch {
          /* already gone */
        }
        if (!(await waitExit(5_000))) {
          throw new Error(`SuiForge: engine pid ${pid} did not exit after SIGKILL`);
        }
      }
    }
    this.child = null;
    this.childExit = null;
    this.childError = null;
    this.childExitPromise = null;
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
        `SuiForge: warp seconds must be a positive number, got ${JSON.stringify(seconds)}`,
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
  opts: { maxDecompressedBytes?: number } = {},
): Buffer | null {
  // Cap decompression: a hostile/moved tag must not be a memory DoS.
  const tar = gunzipSync(tarGz, {
    maxOutputLength: opts.maxDecompressedBytes ?? 512 * 1024 * 1024,
  });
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

export interface PullEngineOptions {
  platform?: string;
  arch?: string;
  /** Fetch implementation seam (tests). Default global fetch. */
  fetchImpl?: typeof fetch;
  pins?: ResolveBinaryOptions['pins'];
  /** Clock seam for the sidecar pulledAt stamp. */
  now?: () => Date;
}

export interface PullEngineResult {
  path: string;
  version: string;
  /** Digest of the layer the binary was extracted from (verified). */
  digest: string;
  tag: string;
  manifestDigest: string;
  layerDigest: string;
  /** sha256 of the installed binary itself (verified against the pin). */
  binarySha256: string;
  sidecarPath: string;
  platform: string;
  arch: string;
  pinned: true;
}

const MAX_MANIFEST_BYTES = 4 * 1024 * 1024;
const MAX_LAYER_BYTES = 256 * 1024 * 1024;
const FETCH_TIMEOUT_MS = 120_000;

/**
 * Download the pinned sui-fork binary from Docker Hub without Docker:
 * anonymous registry token -> image manifest -> the single pinned layer
 * containing usr/local/bin/sui-fork -> verify manifest, layer AND
 * extracted-binary sha256 against ENGINE_PINS -> install + sidecar.
 *
 * Both linux/x64 and linux/arm64 are digest-pinned (GAP 5). Non-Linux
 * platforms are refused up front: the upstream binary is a Linux ELF,
 * and installing it on macOS/Windows only to report success was a lie.
 * Nothing is written or executed until every digest verifies, and the
 * post-install `--version` probe runs only when the pulled arch matches
 * the host (never execute a foreign/unpinned result).
 */
export async function pullEngine(
  destDir: string,
  opts: PullEngineOptions = {},
): Promise<PullEngineResult> {
  const platform = opts.platform ?? process.platform;
  const arch = opts.arch ?? process.arch;
  if (platform !== 'linux') {
    throw new Error(
      `SuiForge: engine pull is linux-only (host is ${platform}/${arch}): ` +
        'the upstream sui-fork binary is a Linux ELF and cannot run ' +
        'natively here. Run SuiForge in a Linux VM/container/CI, or supply ' +
        'a native build via SUIFORGE_ENGINE=/path/to/sui-fork.',
    );
  }
  if (arch !== 'x64' && arch !== 'arm64') {
    throw new Error(
      `SuiForge: unsupported architecture ${arch} for engine pull (x64/arm64 only)`,
    );
  }
  const pin = enginePinFor(platform, arch, opts.pins);
  if (!pin) {
    throw new Error(
      `SuiForge: no pinned engine for ${platform}/${arch}; refusing to ` +
        'install an unpinned binary (no trust-on-first-use). Supply a ' +
        'native build via SUIFORGE_ENGINE=/path/to/sui-fork.',
    );
  }
  const fetchImpl = opts.fetchImpl ?? fetch;
  const tag = pin.tag;
  const registryArch = arch === 'arm64' ? 'arm64' : 'amd64';
  const dest = resolve(destDir);
  const path = join(dest, 'sui-fork');
  const sidecarPath = join(dest, 'sui-fork.json');

  // GAP 6 preflight, before any network: a planted symlink destDir
  // (e.g. `.suiforge/bin -> /elsewhere` in a cloned repo), binary leaf or
  // sidecar leaf is refused rather than installing (and later
  // executing) a binary through it.
  assertSafeDir(dest, { allowMissing: true });
  if (lstatOrNull(dest)) {
    if (lstatOrNull(path)) assertSafeLeaf(path, { anchor: dest });
    if (lstatOrNull(sidecarPath)) assertSafeLeaf(sidecarPath, { anchor: dest });
  }

  const fetchChecked = async (
    url: string,
    init: RequestInit,
    what: string,
    maxBytes: number,
  ): Promise<Buffer> => {
    let response: Response;
    try {
      response = await fetchImpl(url, {
        ...init,
        signal: init.signal ?? AbortSignal.timeout(FETCH_TIMEOUT_MS),
      });
    } catch (err) {
      throw new Error(
        `SuiForge: engine pull failed fetching ${what}: ${(err as Error).message}`,
      );
    }
    if (!response.ok) {
      throw new Error(
        `SuiForge: engine pull failed fetching ${what}: HTTP ${response.status} ${response.statusText}`,
      );
    }
    const declared = Number(response.headers?.get?.('content-length'));
    if (Number.isFinite(declared) && declared > maxBytes) {
      throw new Error(
        `SuiForge: engine pull refused ${what}: declared ${declared} bytes ` +
          `exceeds the ${maxBytes}-byte cap.`,
      );
    }
    const bytes = Buffer.from(await response.arrayBuffer());
    if (bytes.length > maxBytes) {
      throw new Error(
        `SuiForge: engine pull refused ${what}: ${bytes.length} bytes ` +
          `exceeds the ${maxBytes}-byte cap.`,
      );
    }
    return bytes;
  };

  const tokenBytes = await fetchChecked(
    'https://auth.docker.io/token?service=registry.docker.io' +
      `&scope=repository:${ENGINE_IMAGE}:pull`,
    {},
    'Docker Hub anonymous token',
    1024 * 1024,
  );
  const tokenBody = JSON.parse(tokenBytes.toString('utf8')) as {
    token?: string;
  };
  if (!tokenBody.token) {
    throw new Error('SuiForge: Docker Hub token response carried no token');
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
    const bytes = await fetchChecked(
      `https://registry-1.docker.io/v2/${ENGINE_IMAGE}/manifests/${reference}`,
      { headers: { ...auth, Accept: manifestAccept } },
      `manifest ${reference}`,
      MAX_MANIFEST_BYTES,
    );
    return { bytes, json: JSON.parse(bytes.toString('utf8')) };
  };

  let { bytes: manifestBytes, json: manifest } = await fetchManifest(tag);
  if (Array.isArray(manifest.manifests)) {
    // Manifest list / OCI index: pick the linux image for this arch.
    // No fallback to manifests[0] — that can silently select the wrong
    // arch/OS image (GAP 5).
    const entry = manifest.manifests.find(
      (m: any) =>
        m?.platform?.architecture === registryArch &&
        (m?.platform?.os === 'linux' || m?.platform?.os === undefined),
    );
    if (!entry?.digest) {
      throw new Error(
        `SuiForge: manifest list for ${ENGINE_IMAGE}:${tag} has no linux/${registryArch} image`,
      );
    }
    ({ bytes: manifestBytes, json: manifest } = await fetchManifest(entry.digest));
  }
  const manifestDigest = sha256Digest(manifestBytes);
  if (manifestDigest !== pin.manifestDigest) {
    throw new Error(
      `SuiForge: manifest digest mismatch for ${ENGINE_IMAGE}:${tag}: ` +
        `got ${manifestDigest}, pinned ${pin.manifestDigest}. ` +
        'The upstream tag moved; refusing to install an unpinned engine.',
    );
  }
  const layers: { digest: string; size?: number }[] = Array.isArray(manifest.layers)
    ? manifest.layers
    : [];
  if (!layers.some((l) => l.digest === pin.layerDigest)) {
    throw new Error(
      `SuiForge: pinned sui-fork layer ${pin.layerDigest} is not in ` +
        `the manifest for ${ENGINE_IMAGE}:${tag} (layers: ${layers
          .map((l) => l.digest)
          .join(', ')})`,
    );
  }
  const layerDigest = pin.layerDigest;
  const layerBytes = await fetchChecked(
    `https://registry-1.docker.io/v2/${ENGINE_IMAGE}/blobs/${layerDigest}`,
    { headers: auth },
    `layer ${layerDigest}`,
    MAX_LAYER_BYTES,
  );
  const actualLayerDigest = sha256Digest(layerBytes);
  if (actualLayerDigest !== layerDigest) {
    throw new Error(
      `SuiForge: layer sha256 mismatch: downloaded ${actualLayerDigest}, ` +
        `pinned ${layerDigest}`,
    );
  }
  const binary = extractTarGzEntry(layerBytes, ENGINE_BINARY_IN_IMAGE);
  if (!binary) {
    throw new Error(
      `SuiForge: ${ENGINE_BINARY_IN_IMAGE} not found in the pinned layer of ${ENGINE_IMAGE}:${tag}`,
    );
  }
  // Verify the extracted binary itself BEFORE writing or executing it:
  // this is the digest resolveBinary will check at every exec.
  const binarySha256 = sha256Digest(binary);
  if (binarySha256 !== pin.binarySha256) {
    throw new Error(
      `SuiForge: extracted sui-fork sha256 mismatch: got ${binarySha256}, ` +
        `pinned ${pin.binarySha256}. Refusing to install.`,
    );
  }

  ensureSafeDir(dest);
  if (process.platform !== 'win32') {
    // The ambient gate refuses group/other-writable bin dirs; a lax
    // umask (or a pre-existing 0770 dir) must not make pull install a
    // binary SuiForge then refuses to execute.
    chmodSync(dest, 0o755);
  }
  // Unpredictable O_EXCL tmp + fchmod on the fd + rename (GAP 6): a
  // pre-planted predictable `sui-fork.tmp-<pid>` symlink can no longer
  // be overwritten/chmodded through, and a planted `sui-fork` leaf
  // link is refused (anchor = dest) instead of executed through.
  safeWriteFileSync(path, binary, { mode: 'atomic', anchor: dest, chmod: 0o755 });
  const sidecar = {
    schema: 1,
    image: ENGINE_IMAGE,
    tag,
    manifestDigest,
    layerDigest,
    binarySha256,
    platform,
    arch,
    pulledAt: (opts.now ? opts.now() : new Date()).toISOString(),
  };
  safeWriteFileSync(sidecarPath, `${JSON.stringify(sidecar, null, 2)}\n`, {
    mode: 'atomic',
    anchor: dest,
  });

  let version = tag.replace(/^mainnet-v?/, '').replace(/-arm64$/, '');
  if (platform === process.platform && arch === process.arch) {
    try {
      const out = await new Promise<string>((resolvePromise, reject) => {
        execFile(
          path,
          ['--version'],
          { timeout: 10_000, env: engineEnv() },
          (err, stdout) => (err ? reject(err) : resolvePromise(stdout)),
        );
      });
      const match = /(\d+\.\d+\.\d+(?:-[0-9a-f]+)?)/.exec(out);
      if (match) version = match[1] as string;
    } catch {
      // Pin-verified binary that will not run here (sandbox exec policy,
      // missing loader, …): report the pinned version; doctor/health
      // surface runnability. Never fail the pull after a verified install.
    }
  }
  return {
    path,
    version,
    digest: layerDigest,
    tag,
    manifestDigest,
    layerDigest,
    binarySha256,
    sidecarPath,
    platform,
    arch,
    pinned: true,
  };
}

export { suggestSeeds, preflightSeedCheck, classifyMissingSeedError, formatSeedTomlSnippet, isValidSeedId, InvalidSeedError, SEED_OBJECTS_OVER_ADDRESSES_WARNING, extractPtbObjectRefs, suggestSeedClosure, assertSeeded, UnseededError, explainMissingSeedError, toLoudUnseededError, SYSTEM_SEED_IDS } from './autoseed.js';
export { validateSeedManifest, pickWhaleCoin, estimateSeedCost, SEED_WARN_THRESHOLD, SEED_ERROR_THRESHOLD, SEED_COST_MODEL, assertSeedManifest, SeedGuardError, isSeeded, assertSeededId, summarizeWhaleCoins, assertWhaleCoin, estimateSeedArgvBytes, SEED_ARGV_BYTES } from './seed-guard.js';
export { checkEngineHealth, pinnedEngineVersion, sniffBinaryFormat } from './health.js';
