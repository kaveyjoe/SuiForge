/**
 * SuiForge engine adapter: process manager for Mysten's `sui-fork` binary.
 *
 * SuiForge is an execution-and-state fork, not a network fork: exact state,
 * exact execution — not exact network, time, randomness, or economics
 * (DECISION.md §3). The fork keeps the forked network's chain identity
 * (mainnet by default; testnet/devnet via ForkConfig.network) and Sui tx
 * data carries no chain-id, so a transaction built for the fork is
 * replayable on that network. The loopback-only guard is a hard safety
 * rail: the engine only ever binds a numeric loopback address
 * (127.0.0.1, or ::1 when explicitly requested; `localhost` input is
 * canonicalised to 127.0.0.1 so no DNS lookup decides where fork
 * transactions go) and `assertLoopbackRpc` refuses every non-loopback
 * tx endpoint, mainnet included.
 */
import { AsyncLocalStorage } from 'node:async_hooks';
import { spawn, execFile, type ChildProcess } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import {
  accessSync,
  chmodSync,
  closeSync,
  constants as fsConstants,
  fstatSync,
  linkSync,
  lstatSync,
  openSync,
  readFileSync,
  readSync,
  readlinkSync,
  readdirSync,
  realpathSync,
  renameSync,
  rmSync,
  statSync,
  writeSync,
} from 'node:fs';
import { homedir } from 'node:os';
import { basename, delimiter, dirname, join, resolve } from 'node:path';
import { gunzipSync } from 'node:zlib';
import {
  assertSafeDir,
  assertSafeLeaf,
  assertSafeTreeSync,
  ensureSafeDir,
  safeOpenAppendSync,
  safeWriteFileSync,
} from '../fs/safe-write.js';
import {
  assertNetwork,
  graphqlUrlForNetwork,
  explorerUrlForNetwork,
  networkCaveat,
  NETWORKS,
  type Network,
} from '../network.js';

export {
  assertNetwork,
  graphqlUrlForNetwork,
  explorerUrlForNetwork,
  networkCaveat,
  NETWORKS,
  type Network,
};

// Pin table lives in the leaf ./pins.js so the report layer can
// cross-check record claims without importing this process manager.
import {
  ENGINE_PIN,
  ENGINE_PINS,
  engineBinaryTrust,
  isPinnedEngineSha256,
  type EngineBinaryTrust,
  type EnginePin,
} from './pins.js';
export {
  ENGINE_PIN,
  ENGINE_PINS,
  engineBinaryTrust,
  isPinnedEngineSha256,
  type EngineBinaryTrust,
  type EnginePin,
};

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
 * transactions (empty signatures, the forked network's chain identity) must never be sent.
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
      'only 127.0.0.1, localhost or ::1 are allowed. A fork keeps the ' +
      'chain identity of the forked network and Sui transactions carry ' +
      'no chain-id, so fork ' +
      'transactions sent to a real network would be replayable there.',
  );
}

/**
 * Validate `url` as a loopback http(s) RPC endpoint AND return its
 * canonical form — the only form downstream code may hand to a client.
 *
 * Why canonicalise instead of merely asserting (Wave 9 adversarial):
 * the WHATWG URL parser normalises exotic loopback spellings
 * (`2130706433`, `0x7f.0.0.1`, `127.1`, unicode-dot / IDNA forms of
 * `localhost`, `[0:0::1]`) to a loopback hostname, but the gRPC/fetch
 * stack, the sui-fork CLI, and log/state identity checks each parse the
 * stored string again with their own rules. Storing the verbatim input
 * therefore let the *checked* endpoint and the *used* endpoint differ
 * in spelling, and `localhost` verbatim made the destination depend on
 * DNS/hosts resolution at connect time (rebinding / poisoned hosts).
 * The canonical form is numeric-only (`127.0.0.1` or `[::1]`), carries
 * an explicit port, and never carries credentials, a query, or a
 * fragment (a fork RPC needs none; userinfo in particular is a classic
 * parser-differential and credential-leak vector). A non-root path
 * prefix is preserved for loopback reverse proxies.
 *
 * Throws MainnetRefusalError for anything else — mainnet fullnodes, LAN
 * addresses, 0.0.0.0, [::], other 127.0.0.0/8 addresses, port 0,
 * non-http(s) schemes, and unparseable input alike.
 */
export function normalizeLoopbackRpcUrl(url: string): string {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    throw refusal(url);
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw refusal(url);
  }
  const host = normalizeHost(parsed.hostname);
  if (!LOOPBACK_HOSTS.has(host)) throw refusal(url);
  if (
    parsed.username !== '' ||
    parsed.password !== '' ||
    parsed.search !== '' ||
    parsed.hash !== ''
  ) {
    throw refusal(url);
  }
  const port =
    parsed.port === ''
      ? parsed.protocol === 'https:'
        ? 443
        : 80
      : Number(parsed.port);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw refusal(url);
  }
  const canonicalHost = host === '::1' ? '[::1]' : '127.0.0.1';
  const path = parsed.pathname === '/' ? '' : parsed.pathname;
  return `${parsed.protocol}//${canonicalHost}:${port}${path}`;
}

/**
 * Assert that `url` is a loopback http(s) RPC endpoint. Throws
 * MainnetRefusalError for anything else. Callers that will actually
 * connect must use {@link normalizeLoopbackRpcUrl} and connect to the
 * canonical form, never to the verbatim input.
 */
export function assertLoopbackRpc(url: string): void {
  normalizeLoopbackRpcUrl(url);
}

/**
 * Assert that a `host:port` rpc-addr (the sui-fork CLI shape) is loopback.
 * Returns the parsed parts with a NUMERIC host: `localhost` (and its
 * trailing-dot form) canonicalises to 127.0.0.1 so the engine binary
 * never resolves a name to decide its bind address. Exotic numeric
 * spellings (`2130706433`, `127.1`, `0x7f.0.0.1`) are refused outright
 * in this form — the CLI shape has no WHATWG parser to normalise them
 * identically on both sides. Throws MainnetRefusalError otherwise —
 * this is what stops the engine ever binding 0.0.0.0 or a LAN interface.
 */
export function assertLoopbackRpcAddr(rpcAddr: string): {
  host: string;
  port: number;
} {
  const match = /^(?:\[([^\]]+)\]|([^:\s]+)):(\d{1,5})$/.exec(rpcAddr.trim());
  if (!match) throw refusal(rpcAddr);
  const rawHost = normalizeHost(match[1] ?? match[2] ?? '');
  const port = Number(match[3]);
  if (!LOOPBACK_HOSTS.has(rawHost) || port < 1 || port > 65535) {
    throw refusal(rpcAddr);
  }
  return { host: rawHost === '::1' ? '::1' : '127.0.0.1', port };
}

export interface ForkConfig {
  /** Network to fork: 'mainnet' (default) | 'testnet' | 'devnet'.
   *  Anything else (incl. upstream's custom-GraphQL-URL form) is
   *  rejected in the constructor — see src/network.ts. */
  network?: Network;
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
   * (127.0.0.1 / localhost / ::1; localhost canonicalises to the
   * numeric 127.0.0.1 so the engine never resolves a name to bind);
   * anything else is refused in the constructor. When set it takes
   * precedence over `port`.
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
  /**
   * True when start() adopted an already-running fork or resumed
   * existing dataDir state instead of booting a fresh fork. Boot-time
   * checks (seeded-object presence) apply only to a fresh boot: a
   * resumed fork may legitimately have consumed seeded objects.
   */
  resumed?: boolean;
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
  /**
   * Explicit trust label: 'pinned', or 'untrusted-by-pin' for a
   * user-named binary (explicit/env) the pin does not vouch for.
   * Stamp caps untrusted-by-pin at YELLOW; records/reports must
   * carry this label verbatim.
   */
  trust: EngineBinaryTrust;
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

// Verification cache: the binary is ~98MB and resolution is called on
// every status poll during start. Keyed by the OPENED file's identity
// (path, dev, ino, size, mtimeNs, ctimeNs from fstat of the same fd the
// bytes are hashed from): the previous stat-by-path-then-open-by-path
// shape let a swap between the two cache one file's digest under
// another file's identity (cache poisoning), after which restoring the
// first file served the second file's hash. ctime cannot be restored
// with utimes, so a same-size in-place rewrite with a restored mtime
// still re-hashes on any filesystem with sub-second ctime granularity.
// The cache is a resolution-time optimisation only: execution never
// trusts it — execVerifiedBinary/spawnVerifiedBinary re-hash the exact
// fd they execute, bypassing the cache (Wave 9 TOCTOU).
const hashCache = new Map<string, string>();

interface OpenFileHash {
  digest: string;
  /** First bytes of the file (format sniff for the exec path). */
  header: Buffer;
}

function hashOpenFile(
  fd: number,
  path: string,
  useCache: boolean,
): OpenFileHash {
  const before = fstatSync(fd, { bigint: true });
  if (!before.isFile()) {
    throw new Error(`SuiForge: engine binary ${path} is not a regular file`);
  }
  const key = `${resolve(path)}|${before.dev}|${before.ino}|${before.size}|${before.mtimeNs}|${before.ctimeNs}`;
  const header = Buffer.alloc(4);
  const headerRead = readSync(fd, header, 0, 4, 0);
  if (useCache) {
    const cached = hashCache.get(key);
    if (cached) return { digest: cached, header: header.subarray(0, headerRead) };
  }
  const hash = createHash('sha256');
  const buf = Buffer.alloc(1024 * 1024);
  let position = 0;
  let read: number;
  while ((read = readSync(fd, buf, 0, buf.length, position)) > 0) {
    hash.update(buf.subarray(0, read));
    position += read;
  }
  const after = fstatSync(fd, { bigint: true });
  if (
    after.dev !== before.dev ||
    after.ino !== before.ino ||
    after.size !== before.size ||
    after.mtimeNs !== before.mtimeNs ||
    after.ctimeNs !== before.ctimeNs ||
    BigInt(position) !== before.size
  ) {
    // In-place modification mid-read: the digest is of no file that
    // ever existed. Fail closed and never cache it.
    throw new Error(
      `SuiForge: engine binary ${path} changed while it was being hashed; ` +
        'refusing to trust a digest of a moving target',
    );
  }
  const digest = `sha256:${hash.digest('hex')}`;
  if (hashCache.size > 64) hashCache.clear();
  hashCache.set(key, digest);
  return { digest, header: header.subarray(0, headerRead) };
}

/** sha256:<hex> of a file, chunked (never loads ~98MB whole). The
 *  digest and its cache identity come from one opened fd, so a path
 *  swap during hashing cannot poison the cache (see above). */
export function hashBinaryFile(path: string): string {
  const fd = openSync(path, 'r');
  try {
    return hashOpenFile(fd, path, true).digest;
  } finally {
    closeSync(fd);
  }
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
  if (named !== undefined) {
    // Set-but-empty is a broken named binary, not "unset": falling
    // through to an ambient binary would run a different engine than
    // the environment named (and could launder a planted one).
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
    if (st && process.platform !== 'win32') {
      // A group/other-writable ancestor lets another user rename the
      // bin dir (and binary) out from under the digest check, even
      // when bin/ itself is tight.
      if (st.mode & 0o022) fail(`directory ${dir} is group/other-writable`);
      const uid = typeof process.getuid === 'function' ? process.getuid() : null;
      if (uid !== null && st.uid !== uid && st.uid !== 0) {
        fail(`${dir} is owned by uid ${st.uid}, not ${uid} or root`);
      }
    }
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
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    fail('is not a JSON object');
  }
  if (parsed.schema !== undefined && parsed.schema !== 1) {
    fail(`records schema=${JSON.stringify(parsed.schema)}, expected 1`);
  }
  if (parsed.image !== undefined && parsed.image !== ENGINE_IMAGE) {
    fail(`records image=${JSON.stringify(parsed.image)}, expected ${ENGINE_IMAGE}`);
  }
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

  let sha256: string;
  try {
    sha256 = hashBinaryFile(path);
  } catch (err) {
    throw new EngineTrustError(
      `SuiForge: refusing to execute engine binary ${path} ` +
        `(source: ${source}): ${(err as Error).message}`,
      { binaryPath: path, source },
    );
  }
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
  if (expectedRaw !== undefined) {
    // Set-but-empty/invalid must fail closed: treating '' as unset let
    // an empty binarySha256 silently defeat $SUIFORGE_ENGINE_SHA256.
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

  return { path, source, sha256, pinned, trust: engineBinaryTrust(pinned) };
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

export interface ExecVerifiedBinaryOptions {
  timeoutMs?: number;
  maxBuffer?: number;
  env?: Record<string, string | undefined>;
}

export interface SpawnVerifiedBinaryOptions {
  detached?: boolean;
  stdio?: Parameters<typeof spawn>[2] extends { stdio?: infer S } ? S : never;
  env?: Record<string, string | undefined>;
}

interface PreparedExec {
  /** File argument for execve: /proc/self/fd/<fd> for a Linux ELF. */
  file: string;
  /** Kept open until the child spawns (fd-exec), else null. */
  fd: number | null;
}

/**
 * Re-verify a resolved binary immediately before execution and prepare
 * the exec target (Wave 9 TOCTOU). resolveBinary's digest is a claim
 * about a path at resolution time; health/CLI/SDK callers may exec
 * seconds later, and a replaced file would otherwise run under the
 * recorded sha256/pin. Here the file is opened once, hashed from that
 * fd (cache bypassed), and refused unless the digest still equals the
 * resolved claim. On Linux an ELF (the pinned ambient engine) is then
 * executed via /proc/self/fd/<fd> with argv0 set to the real path:
 * execve opens the already-verified inode, so renaming a different
 * file over the path between verify and exec cannot substitute it.
 * Scripts and non-Linux binaries cannot fd-exec portably (a shebang
 * interpreter re-opens the path after CLOEXEC drops the fd), so they
 * fall back to exec-by-path after a synchronous identity recheck
 * (path still names the hashed inode) with no await between check and
 * spawn. Residual window, stated honestly: for that fallback, and for
 * in-place modification of the verified inode itself, a writer who can
 * already write the binary/directory in the microseconds before
 * execve can still win. Wave 10 closed the other-uid arm of that
 * window for EVERY source (previously only ambient binaries were
 * ownership/writability-checked, so an explicit/env script or ELF
 * that was group/other-writable — or in a group/other-writable
 * non-sticky directory, for the exec-by-path fallback — could be
 * swapped or rewritten in place by another user between hash and
 * exec, running bytes other than the recorded sha256): the exec
 * gate now refuses a group/other-writable binary, a binary owned by
 * neither this uid nor root, and (fallback only) a parent directory
 * another user can rename entries in. The remaining writer is the
 * same uid (or root), who could ptrace the process anyway; POSIX
 * ACLs and ancestor directories above the parent are not checked
 * (parity with the ambient gate), and Windows mode bits carry no
 * such meaning, so the check is POSIX-only. The planted-checkout,
 * replaced-after-pull, and other-user replacement cases are closed.
 */
function prepareVerifiedExec(binary: ResolvedBinary): PreparedExec {
  let fd: number;
  try {
    fd = openSync(binary.path, 'r');
  } catch (err) {
    throw new EngineTrustError(
      `SuiForge: refusing to execute engine binary ${binary.path} ` +
        `(source: ${binary.source}): it cannot be opened for ` +
        `re-verification (${(err as Error).message}).`,
      { binaryPath: binary.path, source: binary.source },
    );
  }
  try {
    const { digest, header } = hashOpenFile(fd, binary.path, false);
    const expected = normalizeSha256(binary.sha256);
    if (!expected || digest !== expected) {
      throw new EngineTrustError(
        `SuiForge: refusing to execute engine binary ${binary.path} ` +
          `(source: ${binary.source}): it changed after verification ` +
          `(sha256 ${digest} does not match the verified ${binary.sha256}). ` +
          trustRemedies(binary.source),
        {
          binaryPath: binary.path,
          source: binary.source,
          expected: binary.sha256,
          actual: digest,
        },
      );
    }
    // Wave 10 TOCTOU: other-uid writers must not be able to change
    // the bytes between this hash and execve, whatever the source.
    // In-place rewrite defeats even fd-exec (same inode), so the
    // file check applies on every path; the directory check applies
    // to the exec-by-path fallback below (fd-exec pins the inode,
    // so a rename over the path cannot substitute it).
    const refuseWritable = (why: string): never => {
      throw new EngineTrustError(
        `SuiForge: refusing to execute engine binary ${binary.path} ` +
          `(source: ${binary.source}): ${why}, so another user could ` +
          'replace it between verification and execution and the ' +
          'recorded sha256 would not be the bytes that ran. Copy it ' +
          'to a directory only you can write, chmod go-w it, or run ' +
          '`suiforge engine pull` for the pinned binary.',
        { binaryPath: binary.path, source: binary.source },
      );
    };
    const uid =
      typeof process.getuid === 'function' ? process.getuid() : null;
    if (process.platform !== 'win32') {
      const fst = fstatSync(fd);
      if (fst.mode & 0o022) {
        refuseWritable('it is group/other-writable');
      }
      if (uid !== null && fst.uid !== uid && fst.uid !== 0) {
        refuseWritable(
          `it is owned by uid ${fst.uid}, not ${uid} or root`,
        );
      }
    }
    const isElf =
      header.length === 4 &&
      header[0] === 0x7f &&
      header.toString('latin1', 1, 4) === 'ELF';
    if (process.platform === 'linux' && isElf) {
      const fdPath = `/proc/self/fd/${fd}`;
      try {
        const viaFd = statSync(fdPath, { bigint: true });
        const direct = fstatSync(fd, { bigint: true });
        if (viaFd.dev === direct.dev && viaFd.ino === direct.ino) {
          return { file: fdPath, fd };
        }
      } catch {
        /* no usable /proc: fall through to exec-by-path */
      }
    }
    if (process.platform !== 'win32') {
      // The interpreter/kernel re-opens this path: anyone who can
      // rename entries in its directory (or in the symlink target's
      // directory) can substitute a different file after the hash.
      // A sticky-bit directory (/tmp) is exempt: only the file's
      // owner can rename/delete entries there.
      const parents = new Set([dirname(binary.path)]);
      try {
        parents.add(dirname(realpathSync(binary.path)));
      } catch {
        /* identity recheck below reports a vanished path */
      }
      for (const parent of parents) {
        const pst = lstatOrNull(parent);
        if (!pst) continue;
        if (uid !== null && pst.uid !== uid && pst.uid !== 0) {
          refuseWritable(
            `its directory ${parent} is owned by uid ${pst.uid}, not ${uid} or root`,
          );
        }
        if ((pst.mode & 0o022) && !(pst.mode & 0o1000)) {
          refuseWritable(
            `its directory ${parent} is group/other-writable (non-sticky)`,
          );
        }
      }
    }
    // Exec-by-path fallback: the path must still name the hashed inode
    // at this synchronous instant; callers spawn with no intervening
    // await, so the remaining window is the execve path lookup itself.
    const byPath = statSync(binary.path, { bigint: true });
    const direct = fstatSync(fd, { bigint: true });
    if (byPath.dev !== direct.dev || byPath.ino !== direct.ino) {
      throw new EngineTrustError(
        `SuiForge: refusing to execute engine binary ${binary.path} ` +
          `(source: ${binary.source}): the path was replaced after ` +
          'verification. ' +
          trustRemedies(binary.source),
        { binaryPath: binary.path, source: binary.source },
      );
    }
    closeSync(fd);
    return { file: binary.path, fd: null };
  } catch (err) {
    try {
      closeSync(fd);
    } catch {
      /* already closed on the fallback path */
    }
    throw err;
  }
}

/**
 * Spawn a prepared exec. For fd-exec the verified fd MUST be passed as
 * an explicit stdio slot (child fd 3): openSync fds are CLOEXEC, so
 * /proc/self/fd/<parent-fd> does not exist in the child on stock
 * Node/GitHub runners — the exec then fails or the child dies
 * instantly. Passing the fd in stdio makes libuv dup it to fd 3 in
 * the child, and execve opens that verified inode.
 */
function spawnPrepared(
  prepared: PreparedExec,
  args: string[],
  opts: { argv0: string; detached?: boolean; stdio?: unknown; env: NodeJS.ProcessEnv },
): ChildProcess {
  if (prepared.fd === null) {
    return spawn(prepared.file, args, opts as Parameters<typeof spawn>[2]);
  }
  let stdio: unknown[];
  if (Array.isArray(opts.stdio)) stdio = [...opts.stdio];
  else if (typeof opts.stdio === 'string') stdio = [opts.stdio, opts.stdio, opts.stdio];
  else stdio = ['pipe', 'pipe', 'pipe'];
  while (stdio.length < 3) stdio.push('ignore');
  stdio[3] = prepared.fd;
  return spawn('/proc/self/fd/3', args, {
    argv0: opts.argv0,
    detached: opts.detached,
    stdio: stdio as Parameters<typeof spawn>[2]['stdio'],
    env: opts.env,
  });
}

function closePreparedFd(prepared: PreparedExec, child: ChildProcess): void {
  if (prepared.fd === null) return;
  const fd = prepared.fd;
  let closed = false;
  const close = () => {
    if (closed) return;
    closed = true;
    try {
      closeSync(fd);
    } catch {
      /* already closed */
    }
  };
  // The child dup'd the fd at fork; once it has spawned (or failed),
  // the parent copy is dead weight. Keeping it until 'spawn' avoids
  // racing the fork on runtimes where spawn is not fully synchronous.
  child.once('spawn', close);
  child.once('error', close);
  child.once('exit', close);
}

/**
 * Execute a resolved engine binary to completion, re-verifying its
 * digest from the executed fd immediately beforehand (see
 * prepareVerifiedExec). Every short-lived engine execution
 * (status/warp/advance/--version probes) must go through here, never
 * execFile(binary.path) directly.
 */
export async function execVerifiedBinary(
  binary: ResolvedBinary,
  args: string[],
  opts: ExecVerifiedBinaryOptions = {},
): Promise<{ stdout: string; stderr: string }> {
  const prepared = prepareVerifiedExec(binary);
  const maxBuffer = opts.maxBuffer ?? 16 * 1024 * 1024;
  return new Promise((resolvePromise, reject) => {
    let child: ChildProcess;
    try {
      // spawn (not execFile) because only spawn's options carry argv0
      // in the Node types: argv0 must be the real path, not the fd.
      child = spawnPrepared(prepared, args, {
        argv0: binary.path,
        env: opts.env ?? engineEnv(),
        stdio: ['ignore', 'pipe', 'pipe'],
      });
    } catch (err) {
      if (prepared.fd !== null) closeSync(prepared.fd);
      throw err;
    }
    closePreparedFd(prepared, child);
    const outChunks: Buffer[] = [];
    const errChunks: Buffer[] = [];
    let outBytes = 0;
    let errBytes = 0;
    let settled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const fail = (err: Error & Record<string, unknown>) => {
      if (settled) return;
      settled = true;
      if (timer !== undefined) clearTimeout(timer);
      err.stdout = Buffer.concat(outChunks).toString('utf8');
      err.stderr = Buffer.concat(errChunks).toString('utf8');
      reject(err);
    };
    if (opts.timeoutMs !== undefined && opts.timeoutMs > 0) {
      timer = setTimeout(() => {
        const err = new Error(
          `Command timed out after ${opts.timeoutMs}ms: ${binary.path} ${args.join(' ')}`,
        ) as Error & Record<string, unknown>;
        err.killed = true;
        err.signal = 'SIGTERM';
        try {
          child.kill('SIGTERM');
        } catch {
          /* already gone */
        }
        fail(err);
      }, opts.timeoutMs);
    }
    child.stdout?.on('data', (chunk: Buffer) => {
      outBytes += chunk.length;
      if (outBytes > maxBuffer) {
        const err = new Error(
          `stdout maxBuffer length exceeded (${maxBuffer} bytes)`,
        ) as Error & Record<string, unknown>;
        err.code = 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER';
        try {
          child.kill('SIGTERM');
        } catch {
          /* already gone */
        }
        fail(err);
        return;
      }
      outChunks.push(chunk);
    });
    child.stderr?.on('data', (chunk: Buffer) => {
      errBytes += chunk.length;
      if (errBytes > maxBuffer) {
        const err = new Error(
          `stderr maxBuffer length exceeded (${maxBuffer} bytes)`,
        ) as Error & Record<string, unknown>;
        err.code = 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER';
        try {
          child.kill('SIGTERM');
        } catch {
          /* already gone */
        }
        fail(err);
        return;
      }
      errChunks.push(chunk);
    });
    child.once('error', (err) => fail(err as Error & Record<string, unknown>));
    child.once('close', (code, signal) => {
      if (settled) return;
      settled = true;
      if (timer !== undefined) clearTimeout(timer);
      const stdout = Buffer.concat(outChunks).toString('utf8');
      const stderr = Buffer.concat(errChunks).toString('utf8');
      if (code === 0) {
        resolvePromise({ stdout, stderr });
      } else {
        const err = new Error(
          signal
            ? `Command failed: ${binary.path} ${args.join(' ')} (signal ${signal})`
            : `Command failed: ${binary.path} ${args.join(' ')} (exit ${code})`,
        ) as Error & Record<string, unknown>;
        err.code = code ?? undefined;
        err.signal = signal ?? undefined;
        err.stdout = stdout;
        err.stderr = stderr;
        reject(err);
      }
    });
  });
}

/**
 * Spawn a resolved engine binary (the detached fork process),
 * re-verifying its digest from the executed fd immediately beforehand
 * (see prepareVerifiedExec). argv0 is the real binary path so process
 * identity checks (pidLooksLikeEngine) see the engine, not the fd.
 */
export function spawnVerifiedBinary(
  binary: ResolvedBinary,
  args: string[],
  opts: SpawnVerifiedBinaryOptions = {},
): ChildProcess {
  const prepared = prepareVerifiedExec(binary);
  let child: ChildProcess;
  try {
    child = spawnPrepared(prepared, args, {
      argv0: binary.path,
      detached: opts.detached,
      stdio: opts.stdio,
      env: opts.env ?? engineEnv(),
    });
  } catch (err) {
    if (prepared.fd !== null) closeSync(prepared.fd);
    throw err;
  }
  closePreparedFd(prepared, child);
  return child;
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
    const st = lstatSync(path);
    // A planted state.json symlink must not redirect state reads (its
    // pid/manifest would be another project's), and an oversized file
    // is not a state record.
    if (st.isSymbolicLink() || !st.isFile() || st.size > 1024 * 1024) {
      return null;
    }
    const parsed: unknown = JSON.parse(readFileSync(path, 'utf8'));
    return parsed !== null &&
      typeof parsed === 'object' &&
      !Array.isArray(parsed)
      ? parsed
      : null;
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
    const v = typeof value === 'string' ? value.trim() : '';
    if (!/^0x[0-9a-fA-F]{1,64}$/.test(v)) {
      throw new Error(
        `SuiForge: invalid ${label} ${JSON.stringify(value)} (expected 0x-prefixed hex, <= 32 bytes)`,
      );
    }
    // Canonical dedupe: 0x6 and its padded spelling are one seed;
    // passing both to the engine argv is a duplicate seed.
    const key = `0x${v.slice(2).toLowerCase().padStart(64, '0')}`;
    if (!seen.has(key)) {
      seen.add(key);
      out.push(v);
    }
  }
  return out;
}

interface NormalizedConfig extends ForkConfig {
  network: Network;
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
    (!Number.isSafeInteger(cfg.checkpoint) || cfg.checkpoint <= 0)
  ) {
    throw new Error(
      `SuiForge: invalid checkpoint ${JSON.stringify(cfg.checkpoint)} ` +
        '(checkpoint must be positive (> 0); omit it to fork the latest checkpoint)',
    );
  }
  const network = assertNetwork(cfg.network, 'ForkConfig.network');
  const startTimeoutMs = cfg.startTimeoutMs ?? 180_000;
  if (
    !Number.isFinite(startTimeoutMs) ||
    startTimeoutMs <= 0 ||
    startTimeoutMs > 86_400_000
  ) {
    throw new Error(
      `SuiForge: invalid startTimeoutMs ${JSON.stringify(cfg.startTimeoutMs)} ` +
        '(expected a finite number of milliseconds, 1..86400000)',
    );
  }
  return {
    ...cfg,
    network,
    port,
    rpcAddr: host === '::1' ? `[::1]:${port}` : `${host}:${port}`,
    dataDir: resolve(cfg.dataDir),
    seedAddresses: validateSeedList(cfg.seedAddresses, 'seed address'),
    seedObjects: validateSeedList(cfg.seedObjects, 'seed object id'),
    startTimeoutMs,
  };
}

function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

/**
 * A pid from state.json is untrusted input (stale, planted, corrupt).
 * Only a plain integer > 1 that is not this process may ever be
 * signalled: pid 0 / negative values address process *groups*
 * (kill(-1, SIGTERM) signals everything the user can signal), pid 1 is
 * init, and our own pid would be suicide, not engine stop.
 */
export function isValidEnginePid(pid: unknown): pid is number {
  return (
    typeof pid === 'number' &&
    Number.isSafeInteger(pid) &&
    pid > 1 &&
    pid !== process.pid
  );
}

function pidAlive(pid: number): boolean {
  if (!isValidEnginePid(pid)) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === 'EPERM';
  }
}

export interface EnginePidIdentity {
  binaryPath?: string;
  rpcAddr?: string;
  dataDir?: string;
}

/**
 * Best-effort identity check before signalling a pid from a state file: a
 * stale state.json must never cause us to kill an unrelated process that
 * reused the pid. The recorded binary may have any name (an explicit
 * SUIFORGE_ENGINE=/opt/custom-engine is legitimate), so identity is:
 * argv[0] (or the script path for a shebang wrapper) matches the
 * recorded binary path/basename or `sui-fork`, and any --rpc-addr /
 * --data-dir arguments present match the recorded ones. A bare
 * substring search for "sui-fork" anywhere in the command line is NOT
 * identity (`grep sui-fork`, an editor, another project's fork).
 * Returns true when identity cannot be determined on this platform.
 */
async function pidLooksLikeEngine(
  pid: number,
  identity: EnginePidIdentity = {},
): Promise<boolean> {
  const expectedNames = new Set(['sui-fork', 'sui-fork.exe']);
  if (identity.binaryPath) expectedNames.add(basename(identity.binaryPath));
  const argValue = (args: string[], flag: string): string | undefined => {
    const i = args.indexOf(flag);
    if (i >= 0 && args[i + 1]) return args[i + 1];
    const eq = args.find((a) => a.startsWith(`${flag}=`));
    return eq?.slice(flag.length + 1);
  };
  const argsMatch = (args: string[]): boolean => {
    if (args.length === 0) return false;
    const argv0 = args[0] as string;
    const script = args[1];
    const named =
      expectedNames.has(basename(argv0)) ||
      (identity.binaryPath !== undefined &&
        (argv0 === identity.binaryPath || script === identity.binaryPath)) ||
      (script !== undefined && expectedNames.has(basename(script)));
    if (!named) return false;
    const rpc = argValue(args, '--rpc-addr');
    if (rpc !== undefined && identity.rpcAddr && rpc !== identity.rpcAddr) {
      return false;
    }
    const data = argValue(args, '--data-dir');
    if (
      data !== undefined &&
      identity.dataDir &&
      resolve(data) !== resolve(identity.dataDir)
    ) {
      return false;
    }
    return true;
  };
  if (process.platform === 'linux') {
    try {
      const cmdline = readFileSync(`/proc/${pid}/cmdline`, 'utf8');
      const args = cmdline.split('\0').filter((a) => a !== '');
      if (!argsMatch(args)) return false;
      // Kernel-recorded executable: when readable it must also name the
      // engine (argv0 alone is attacker-controlled). A binary replaced
      // after start shows as "<path> (deleted)"; strip that suffix. An
      // unreadable exe link (hidepid/other uid) does not veto a cmdline
      // match — stop must not be trapped by procfs policy.
      try {
        const exe = readlinkSync(`/proc/${pid}/exe`).replace(
          / \(deleted\)$/,
          '',
        );
        // Script wrappers: exe is the interpreter (sh/node/python…),
        // identity is the script path in cmdline (already matched).
        const scriptArg = args[1];
        const scriptWrapper =
          scriptArg !== undefined &&
          (expectedNames.has(basename(scriptArg)) ||
            scriptArg === identity.binaryPath) &&
          /^(sh|bash|dash|ash|zsh|ksh|node|nodejs|python[\d.]*|perl|ruby|env)$/.test(
            basename(exe),
          );
        if (
          exe !== '' &&
          !expectedNames.has(basename(exe)) &&
          exe !== identity.binaryPath &&
          !scriptWrapper
        ) {
          return false;
        }
      } catch {
        /* exe link unreadable; cmdline identity stands */
      }
      return true;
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
    const args = out.trim().split(/\s+/).filter(Boolean);
    return args.length === 0 || argsMatch(args);
  } catch {
    return true;
  }
}

/**
 * Translate upstream sui-fork's protocol-version panic into a named,
 * actionable error. The pinned engine supports protocol versions up
 * to a fixed maximum; testnet/devnet upgrade ahead of mainnet (and
 * devnet resets onto the newest protocol), so their latest checkpoint
 * can be unbootable with the pinned binary even though the network
 * itself is supported. Measured 2026-12-12 with sui-fork 1.85.3
 * (max protocol 145): mainnet protocol 145 boots; testnet epoch 1310
 * protocol 146 panics at latest but a pin in epoch 1309 (protocol
 * 144) boots; devnet's then-current incarnation was protocol 146
 * from epoch 0, so no checkpoint in it booted. Returns null when the
 * log tail is not this panic.
 */
export function explainProtocolVersionPanic(
  logTail: string,
  network: Network,
  checkpoint?: number,
): string | null {
  const m =
    /Network protocol version is ProtocolVersion\((\d+)\), but the maximum supported version by the binary is (\d+)/.exec(
      logTail,
    );
  if (!m) return null;
  const [, networkPv, binaryMax] = m;
  const pinHint =
    network === 'devnet'
      ? 'Devnet resets onto the newest protocol, so an older pin may ' +
        'not exist in the current incarnation (pre-reset checkpoints ' +
        'are gone); devnet forks resume when the engine pin moves to ' +
        `a build supporting protocol ${networkPv}.`
      : `Pin a ${network} checkpoint from before the protocol-${networkPv} ` +
        `upgrade (checkpoint numbers are network-specific), or wait ` +
        `for an engine pin supporting protocol ${networkPv}.`;
  return (
    `SuiForge: cannot fork ${network}` +
    (checkpoint !== undefined ? ` at checkpoint ${checkpoint}` : ' at the latest checkpoint') +
    `: ${network} is at protocol version ${networkPv}, but the pinned ` +
    `sui-fork engine supports at most ${binaryMax}. This is an upstream ` +
    `engine limit, not a config error — ${network} support itself is ` +
    `real, the binary is behind that network's protocol. ${pinHint}`
  );
}


// ---------------------------------------------------------------------------
// Lifecycle lock file handling (Wave 10 filesystem adversarial pass)
//
// The lock is only ever a small regular file created O_EXCL. Reading
// it must therefore never follow a symlink, never block on a FIFO,
// and never buffer an unbounded planted file — the previous
// readFileSync(lockPath) hung stop() forever on a FIFO lock and
// followed a symlinked lock to its target. Stealing/releasing must
// only ever unlink the exact inode that was judged stale / owned:
// the previous read-check-then-rmSync sequence could delete a
// successor's fresh lock created in the check-to-rm window, letting
// two processes hold the lock at once. Rename-to-unique-trash is
// atomic; the trash inode is verified before unlinking, and a
// mismatched (successor's) lock is linked back into place.
// ---------------------------------------------------------------------------

const LIFECYCLE_LOCK_MAX_BYTES = 64 * 1024;
const LIFECYCLE_LOCK_STALE_MS = 5_000;

/** StateDirs whose lifecycle lock this async context already holds
 *  (snapshot/revert hold it across stop -> copy -> restart, whose
 *  inner start/stop must reenter rather than deadlock on our own
 *  pid). Keyed by resolved stateDir so the seedless replacement
 *  Engine restartEngine() constructs reenters the same hold. */
interface LifecycleLockHold {
  key: string;
  /** Engine instances allowed to reenter this hold. Instance-scoped,
   *  not just async-context-scoped: a second Engine on the same
   *  dataDir whose operation happens to be initiated inside the
   *  holder's async context must still wait, exactly as another
   *  process would. */
  engines: WeakSet<object>;
}
const lifecycleLockContext =
  new AsyncLocalStorage<readonly LifecycleLockHold[]>();

interface LifecycleLockRead {
  kind: 'missing' | 'owner' | 'corrupt' | 'nonregular' | 'directory';
  dev?: number;
  ino?: number;
  mtimeMs?: number;
  pid?: unknown;
  token?: unknown;
}

function readLifecycleLock(lockPath: string): LifecycleLockRead {
  const lst = lstatOrNull(lockPath);
  if (lst === null) return { kind: 'missing' };
  const base = { dev: lst.dev, ino: lst.ino, mtimeMs: lst.mtimeMs };
  if (lst.isDirectory()) return { kind: 'directory', ...base };
  if (!lst.isFile()) return { kind: 'nonregular', ...base };
  if (lst.size > LIFECYCLE_LOCK_MAX_BYTES) return { kind: 'corrupt', ...base };
  const nofollow =
    (fsConstants as Record<string, number | undefined>).O_NOFOLLOW ?? 0;
  const nonblock =
    (fsConstants as Record<string, number | undefined>).O_NONBLOCK ?? 0;
  let fd: number;
  try {
    fd = openSync(lockPath, fsConstants.O_RDONLY | nofollow | nonblock);
  } catch {
    // Raced swap (e.g. symlink now): report from the lstat we have;
    // the caller's stale rules decide, and the next loop re-reads.
    return { kind: 'corrupt', ...base };
  }
  try {
    const fst = fstatSync(fd);
    if (!fst.isFile() || fst.dev !== lst.dev || fst.ino !== lst.ino) {
      return { kind: 'corrupt', ...base };
    }
    const chunks: Buffer[] = [];
    let total = 0;
    for (;;) {
      const buf = Buffer.alloc(
        Math.min(8192, LIFECYCLE_LOCK_MAX_BYTES + 1 - total),
      );
      const read = readSync(fd, buf, 0, buf.length, null);
      if (read === 0) break;
      chunks.push(buf.subarray(0, read));
      total += read;
      if (total > LIFECYCLE_LOCK_MAX_BYTES) {
        return { kind: 'corrupt', ...base };
      }
    }
    try {
      const owner = JSON.parse(Buffer.concat(chunks).toString('utf8')) as {
        pid?: unknown;
        token?: unknown;
      };
      return { kind: 'owner', ...base, pid: owner.pid, token: owner.token };
    } catch {
      return { kind: 'corrupt', ...base };
    }
  } finally {
    closeSync(fd);
  }
}

/**
 * Atomically move the lock at `lockPath` aside and unlink it, but
 * only if it is still the exact inode (`dev`/`ino`) the caller
 * judged stale or owned. Returns true when the path is clear (or
 * already was) and the caller may retry/create; false when a
 * different (successor's) lock was moved and has been restored, so
 * the caller must re-read and wait. Residual: if a third lock is
 * created in the rename-to-restore instant, linking the successor's
 * lock back fails and its trash copy is unlinked — the successor
 * still believes it holds the lock; that needs an active same-user
 * swapper racing two contenders, and is strictly narrower than the
 * previous unconditional rmSync window.
 */
function unlinkLifecycleLockIf(
  lockPath: string,
  dev: number,
  ino: number,
): boolean {
  const trash =
    `${lockPath}.trash-${process.pid}-` +
    randomBytes(6).toString('hex');
  try {
    renameSync(lockPath, trash);
  } catch (err) {
    // Vanished (retry create) or otherwise unmovable (re-read).
    return (err as NodeJS.ErrnoException).code === 'ENOENT';
  }
  const tst = lstatOrNull(trash);
  if (tst !== null && tst.dev === dev && tst.ino === ino) {
    rmSync(trash, { force: true });
    return true;
  }
  // We moved a successor's lock: put it back before doing anything
  // else. link() fails if yet another lock appeared meanwhile.
  try {
    linkSync(trash, lockPath);
  } catch {
    /* see residual note above */
  }
  rmSync(trash, { force: true });
  return false;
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
  private lifecycleQueue: Promise<void> = Promise.resolve();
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

  private async runCli(
    args: string[],
    timeoutMs = 15_000,
  ): Promise<{ stdout: string; stderr: string }> {
    const binary = this.binary();
    try {
      // Re-verified from the executed fd immediately pre-exec: a binary
      // swapped after resolveBinary is refused, never run (Wave 9).
      return await execVerifiedBinary(binary, args, { timeoutMs });
    } catch (err) {
      if (err instanceof EngineTrustError) throw err;
      const e = err as Error & { stdout?: string; stderr?: string };
      const detail = (e.stderr || e.stdout || e.message).trim();
      throw new Error(
        `SuiForge: \`sui-fork ${args.join(' ')}\` failed: ${detail}`,
      );
    }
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
        if (typeof v === 'string' && /^\d+$/.test(v.trim()))
          return Number(v.trim());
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
      !Number.isSafeInteger(status.epoch) ||
      status.epoch < 0 ||
      !Number.isSafeInteger(status.checkpoint) ||
      !Number.isSafeInteger(status.forkedAtCheckpoint) ||
      status.forkedAtCheckpoint <= 0 ||
      status.checkpoint < status.forkedAtCheckpoint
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
      isValidEnginePid(state.pid) &&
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

  /**
   * Rewrite state.json. `manifest` says what may be claimed about the
   * seed manifest, which is a boot-time property:
   *  - 'cfg': this process just spawned the fork with cfg seeds on a
   *    fresh dataDir (or a verified same-config restart).
   *  - 'preserve': adopt/warp/advance rewrite — keep the recorded
   *    manifest only when the previous record demonstrably belongs to
   *    this fork instance (same pid, same pin, rpc/data identity);
   *    otherwise the manifest is UNKNOWN (null), never the merely
   *    requested cfg seeds. Claiming cfg here laundered unapplied
   *    seeds into a "verified" manifest; preserving on pin+dataDir
   *    alone carried a previous fork's manifest into a fresh spawn
   *    with changed seeds.
   *  - 'unknown': spawned onto pre-existing data whose manifest could
   *    not be verified.
   */
  private writeState(
    status: ForkStatus,
    pid: number,
    manifest: 'cfg' | 'preserve' | 'unknown' = 'preserve',
  ): void {
    ensureSafeDir(this.stateDir);
    const prev = readState(this.stateDir);
    const prevBelongs =
      prev !== null &&
      prev.pid === pid &&
      prev.forkedAtCheckpoint === status.forkedAtCheckpoint &&
      (prev.rpcUrl === this.rpcUrl || prev.dataDir === this.cfg.dataDir);
    const stringArray = (v: unknown): string[] | null =>
      Array.isArray(v) && v.every((x) => typeof x === 'string')
        ? (v as string[])
        : null;
    const prevSeeds =
      prevBelongs && prev
        ? {
            seedAddresses: stringArray(prev.seedAddresses),
            seedObjects: stringArray(prev.seedObjects),
          }
        : null;
    const seeds =
      manifest === 'cfg'
        ? {
            seedAddresses: this.cfg.seedAddresses as string[] | null,
            seedObjects: this.cfg.seedObjects as string[] | null,
          }
        : manifest === 'preserve' &&
            prevSeeds &&
            prevSeeds.seedAddresses !== null &&
            prevSeeds.seedObjects !== null
          ? prevSeeds
          : { seedAddresses: null, seedObjects: null };
    // Pin-time preservation (GAP 4): rewrites carry the *current*
    // (possibly warped) Clock; the pinned checkpoint's own timestamp
    // must survive. Only a previous record for this fork instance (or,
    // on a fresh spawn, this dataDir+pin) may contribute, and min()
    // is the safe direction (warp only moves the Clock forward).
    const pinCandidates: number[] = [];
    if (status.timestampMs > 0) pinCandidates.push(status.timestampMs);
    const prevPinEligible =
      prev !== null &&
      prev.forkedAtCheckpoint === status.forkedAtCheckpoint &&
      (prevBelongs ||
        (manifest === 'cfg' && prev.dataDir === this.cfg.dataDir));
    if (prevPinEligible && prev) {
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
      pinTimestampMs,
      dataDir: this.cfg.dataDir,
      binaryPath: this.lastResolved?.path,
      binarySource: this.lastResolved?.source,
      binarySha256: this.lastResolved?.sha256,
      binaryPinned: this.lastResolved?.pinned,
      seedAddresses: seeds.seedAddresses,
      seedObjects: seeds.seedObjects,
      // Original fork start, preserved across rewrites for the same
      // fork instance (not the rewrite time, not a previous fork's).
      startedAt:
        prevBelongs && prev && typeof prev.startedAt === 'string'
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

  /** Log tail plus, when the tail is the upstream protocol-version
   *  panic, the named-network explanation (see below). */
  private startFailureDetail(): string {
    const tail = this.logTail();
    const explained = explainProtocolVersionPanic(
      tail,
      this.cfg.network,
      this.cfg.checkpoint,
    );
    return explained ? `${explained}\nEngine log tail:\n${tail}` : `Engine log tail:\n${tail}`;
  }

  private logTail(lines = 40): string {
    // Bounded tail read: engine.log appends across every start and is
    // never rotated, so reading it whole on a start failure is an
    // unbounded-memory footgun exactly when things are already wrong.
    try {
      const path = join(this.stateDir, 'engine.log');
      const size = statSync(path).size;
      const want = Math.min(size, 64 * 1024);
      const fd = openSync(path, 'r');
      try {
        const buf = Buffer.alloc(want);
        const read = readSync(fd, buf, 0, want, size - want);
        return buf
          .subarray(0, read)
          .toString('utf8')
          .trimEnd()
          .split('\n')
          .slice(-lines)
          .join('\n');
      } finally {
        closeSync(fd);
      }
    } catch {
      return '';
    }
  }

  /**
   * Serialize lifecycle operations on this instance: warp/advance
   * racing stop could resurrect state.json after stop removed it,
   * and start racing stop could spawn onto a port/dataDir still
   * being torn down.
   */
  private enqueue<T>(fn: () => Promise<T>): Promise<T> {
    const result = this.lifecycleQueue.then(fn, fn);
    this.lifecycleQueue = result.then(
      () => undefined,
      () => undefined,
    );
    return result;
  }

  /**
   * Cross-process lifecycle lock (<stateDir>/.lifecycle.lock, O_EXCL):
   * two `suiforge start` processes (or two Engine instances) on the
   * same project must not both probe "not running" and both spawn on
   * the same port/dataDir — the loser could adopt the winner's fork
   * under its own dead pid, or corrupt shared data. The second waits,
   * then adopts/stops the settled result. A lock whose owner pid is
   * dead (or a corrupt lock older than 5s) is stolen; steal and
   * release unlink only the exact inode judged stale/owned (rename
   * to a unique trash name, verify, unlink), never a successor's
   * fresh lock. A non-regular lock (symlink/FIFO/device — never a
   * legitimate lock, and previously a stop() hang / symlink follow)
   * is stolen immediately; a directory in its place is a loud error,
   * never recursively deleted. Scope is one stateDir: two different
   * projects racing one port remain possible and the loser now fails
   * on checkpoint/identity checks instead of silently adopting (see
   * startOnce). Reentrant within one async context (see
   * runExclusive): snapshot/revert hold the lock across
   * stop -> copy -> restart so another process cannot start an
   * engine on the dataDir mid-copy.
   */
  private async withLifecycleLock<T>(
    createDir: boolean,
    fn: () => Promise<T>,
  ): Promise<T> {
    const contextKey = resolve(this.stateDir);
    if (
      lifecycleLockContext
        .getStore()
        ?.some((hold) => hold.key === contextKey && hold.engines.has(this))
    ) {
      return fn();
    }
    const dirStat = lstatOrNull(this.stateDir);
    if (!dirStat && !createDir) return fn();
    if (dirStat && (dirStat.isSymbolicLink() || !dirStat.isDirectory())) {
      // Planted stateDir: start/writeState refuse it via ensureSafeDir;
      // stop must not be trapped by it, so run unlocked and let the
      // pid-identity checks in stopInternal do the guarding.
      if (!createDir) return fn();
      ensureSafeDir(this.stateDir); // throws the precise refusal
    }
    ensureSafeDir(this.stateDir);
    const lockPath = join(this.stateDir, '.lifecycle.lock');
    const token = randomBytes(16).toString('hex');
    const deadline =
      Date.now() + Math.max(30_000, this.cfg.startTimeoutMs + 10_000);
    let owned: { dev: number; ino: number } | null = null;
    for (;;) {
      try {
        const fd = openSync(lockPath, 'wx', 0o600);
        try {
          const fst = fstatSync(fd);
          owned = { dev: fst.dev, ino: fst.ino };
          writeSync(
            fd,
            JSON.stringify({ pid: process.pid, token, at: Date.now() }),
          );
        } catch (err) {
          closeSync(fd);
          if (owned) {
            unlinkLifecycleLockIf(lockPath, owned.dev, owned.ino);
            owned = null;
          }
          throw err;
        }
        closeSync(fd);
        break;
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code !== 'EEXIST') throw err;
        const current = readLifecycleLock(lockPath);
        if (current.kind === 'missing') continue;
        if (current.kind === 'directory') {
          throw new Error(
            `SuiForge: ${lockPath} is a directory, not a lifecycle ` +
              'lock file; refusing to delete it recursively. Remove ' +
              'it manually if no suiforge process is running.',
          );
        }
        let steal = false;
        if (current.kind === 'nonregular') {
          // A symlink/FIFO/device can never become a legitimate lock
          // (owners create a regular file O_EXCL and write via fd),
          // so there is no fresh-owner window to protect.
          steal = true;
        } else if (current.kind === 'owner') {
          // Our own pid means another Engine instance (or an outer
          // hold in another async context) in this process: alive by
          // definition, wait for it.
          steal =
            isValidEnginePid(current.pid) &&
            current.pid !== process.pid &&
            !pidAlive(current.pid);
          if (
            !steal &&
            (typeof current.pid !== 'number' ||
              !Number.isSafeInteger(current.pid) ||
              current.pid <= 1)
          ) {
            // Parseable but nonsensical owner: same stale rule as a
            // corrupt lock, never an indefinite trap.
            steal =
              Date.now() - (current.mtimeMs ?? 0) >
              LIFECYCLE_LOCK_STALE_MS;
          }
        } else {
          // Corrupt/partial/oversized lock (owner between open and
          // write, or a crashed/planted writer): steal only once it
          // is clearly not fresh.
          steal =
            Date.now() - (current.mtimeMs ?? 0) > LIFECYCLE_LOCK_STALE_MS;
        }
        if (steal) {
          // Only unlink the exact lock inode we judged stale; if a
          // successor's lock was moved instead it is restored and we
          // loop to re-read and wait on it.
          unlinkLifecycleLockIf(
            lockPath,
            current.dev as number,
            current.ino as number,
          );
          continue;
        }
        if (Date.now() > deadline) {
          throw new Error(
            `SuiForge: another suiforge lifecycle operation (pid ${String(current.pid)}) ` +
              `holds ${lockPath}; refusing to race it on the same port/dataDir. ` +
              'Wait for it to finish, or remove the lock if that process is gone.',
          );
        }
        await sleep(50);
      }
    }
    const hold: LifecycleLockHold = {
      key: contextKey,
      engines: new WeakSet([this]),
    };
    const held = [...(lifecycleLockContext.getStore() ?? []), hold];
    try {
      return await lifecycleLockContext.run(held, fn);
    } finally {
      if (owned) {
        // Release only our exact lock inode; a successor's lock at
        // the same path is restored untouched, never deleted.
        try {
          unlinkLifecycleLockIf(lockPath, owned.dev, owned.ino);
        } catch {
          /* lock already gone/stolen; nothing to release */
        }
      }
    }
  }

  /**
   * Run `fn` holding this stateDir's cross-process lifecycle lock,
   * so a multi-step dataDir operation (snapshot/revert: stop, copy,
   * restart) is atomic against other processes' start/stop/warp on
   * the same dataDir. Inner lifecycle operations in the same async
   * context reenter the hold instead of deadlocking. When the
   * stateDir does not exist yet there is nothing to race and `fn`
   * runs directly (its own validation will refuse).
   */
  async runExclusive<T>(fn: () => Promise<T>): Promise<T> {
    return this.withLifecycleLock(false, fn);
  }

  /**
   * Allow this instance to reenter a lifecycle-lock hold that
   * `other` (same stateDir) currently holds in this async context.
   * Used when snapshot/revert restart swaps in a seedless Engine on
   * the same dataDir: the replacement must not deadlock on the
   * hold its predecessor took. No-op when no such hold is active.
   */
  inheritLifecycleHoldFrom(other: Engine): void {
    const contextKey = resolve(this.stateDir);
    for (const hold of lifecycleLockContext.getStore() ?? []) {
      if (hold.key === contextKey && hold.engines.has(other)) {
        hold.engines.add(this);
      }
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
    this.startInFlight = this.enqueue(() =>
      this.withLifecycleLock(true, () => this.startOnce()),
    ).finally(() => {
      this.startInFlight = null;
    });
    return this.startInFlight;
  }

  /** A planted state.json link/non-file refuses lifecycle writes
   *  loudly instead of being silently treated as "no state" (which
   *  let adopt succeed while the record pointed elsewhere). */
  private assertStatePathSafe(): void {
    const st = lstatOrNull(this.statePath);
    if (st && (st.isSymbolicLink() || !st.isFile())) {
      throw new Error(
        `SuiForge: refusing to use ${this.statePath}: it is ` +
          `${st.isSymbolicLink() ? 'a symlink' : 'not a regular file'}. ` +
          'Remove the planted link and retry.',
      );
    }
  }

  private async startOnce(): Promise<ForkStatus> {
    this.assertStatePathSafe();
    // A planted symlink *inside* the dataDir (cloned repo / tarball:
    // e.g. data/seed_manifest.json -> ../../Published.toml) must
    // refuse before the engine is spawned writing through it — the
    // same no-links-in-the-data-tree rule snapshot/revert already
    // enforce, applied at the point the engine starts trusting the
    // tree. A missing dataDir is created later; a non-directory or
    // linked one refuses here with the precise error.
    if (lstatOrNull(this.cfg.dataDir) !== null) {
      assertSafeDir(this.cfg.dataDir);
      assertSafeTreeSync(this.cfg.dataDir);
    }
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
      // Seeds/network are boot-time properties: adopting a fork that
      // was started with a different manifest must refuse, not
      // silently run/report the requested-but-unapplied config.
      const prev = readState(this.stateDir);
      const prevBelongs =
        prev !== null &&
        existing.pid !== undefined &&
        prev.pid === existing.pid &&
        prev.forkedAtCheckpoint === existing.forkedAtCheckpoint &&
        (prev.rpcUrl === this.rpcUrl || prev.dataDir === this.cfg.dataDir);
      if (
        prevBelongs &&
        prev &&
        typeof prev.network === 'string' &&
        prev.network !== this.cfg.network
      ) {
        throw new Error(
          `SuiForge: a fork is already running at ${this.rpcUrl} on network ` +
            `${prev.network}, not ${this.cfg.network}. Stop it first ` +
            '(`suiforge stop`) or choose another port.',
        );
      }
      const requestedSeeds =
        this.cfg.seedAddresses.length + this.cfg.seedObjects.length;
      if (requestedSeeds > 0) {
        const stringArray = (v: unknown): string[] | null =>
          Array.isArray(v) && v.every((x) => typeof x === 'string')
            ? (v as string[])
            : null;
        const actualAddrs = prevBelongs && prev ? stringArray(prev.seedAddresses) : null;
        const actualObjs = prevBelongs && prev ? stringArray(prev.seedObjects) : null;
        if (actualAddrs === null || actualObjs === null) {
          throw new Error(
            `SuiForge: a fork is already running at ${this.rpcUrl} but its ` +
              'seed manifest cannot be verified from state.json, so the ' +
              'requested seeds cannot be shown to be applied. Stop it ' +
              'first (`suiforge stop`) and start fresh, or omit the seeds ' +
              'to adopt the running fork as-is.',
          );
        }
        const eq = (a: string[], b: string[]): boolean => {
          const sa = new Set(a.map((x) => x.toLowerCase()));
          const sb = new Set(b.map((x) => x.toLowerCase()));
          return sa.size === sb.size && [...sa].every((x) => sb.has(x));
        };
        if (
          !eq(this.cfg.seedAddresses, actualAddrs) ||
          !eq(this.cfg.seedObjects, actualObjs)
        ) {
          throw new Error(
            `SuiForge: a fork is already running at ${this.rpcUrl} with a ` +
              `different seed manifest (addresses [${actualAddrs.join(', ')}], ` +
              `objects [${actualObjs.join(', ')}]) than requested ` +
              `(addresses [${this.cfg.seedAddresses.join(', ')}], objects ` +
              `[${this.cfg.seedObjects.join(', ')}]). Seeds are fixed at ` +
              'fork start — stop it first (`suiforge stop`) to apply the ' +
              'new manifest.',
          );
        }
      }
      existing.resumed = true;
      if (existing.pid !== undefined) this.writeState(existing, existing.pid);
      return existing;
    }

    // Fresh spawn onto existing data: the engine resumes the fork in
    // dataDir, so a changed checkpoint/network/seed config does NOT
    // re-fork in place. Refuse when the recorded manifest provably
    // differs; when data exists but no manifest is recorded, spawn
    // but record the manifest as unknown (below), never as cfg.
    const prevState = readState(this.stateDir);
    let dataNonEmpty = false;
    try {
      dataNonEmpty = readdirSync(this.cfg.dataDir).length > 0;
    } catch {
      dataNonEmpty = false;
    }
    let manifestClaim: 'cfg' | 'unknown' = dataNonEmpty ? 'unknown' : 'cfg';
    if (prevState && prevState.dataDir === this.cfg.dataDir) {
      if (
        isValidEnginePid(prevState.pid) &&
        pidAlive(prevState.pid) &&
        (await pidLooksLikeEngine(prevState.pid, {
          binaryPath:
            typeof prevState.binaryPath === 'string'
              ? prevState.binaryPath
              : undefined,
          rpcAddr:
            typeof prevState.rpcAddr === 'string'
              ? prevState.rpcAddr
              : undefined,
          dataDir: this.cfg.dataDir,
        }))
      ) {
        throw new Error(
          `SuiForge: engine pid ${prevState.pid} for ${this.cfg.dataDir} is ` +
            'still alive but not answering status; refusing to spawn a ' +
            'second engine on the same dataDir. Stop it first (`suiforge stop`).',
        );
      }
      if (dataNonEmpty) {
        const stringArray = (v: unknown): string[] | null =>
          Array.isArray(v) && v.every((x) => typeof x === 'string')
            ? (v as string[])
            : null;
        const prevAddrs = stringArray(prevState.seedAddresses);
        const prevObjs = stringArray(prevState.seedObjects);
        const eq = (a: string[], b: string[] | null): boolean =>
          b !== null &&
          new Set(a.map((x) => x.toLowerCase())).size ===
            new Set(b.map((x) => x.toLowerCase())).size &&
          a.every((x) =>
            b.some((y) => y.toLowerCase() === x.toLowerCase()),
          );
        const differs =
          (typeof prevState.network === 'string' &&
            prevState.network !== this.cfg.network) ||
          (this.cfg.checkpoint !== undefined &&
            typeof prevState.forkedAtCheckpoint === 'number' &&
            prevState.forkedAtCheckpoint !== this.cfg.checkpoint) ||
          (prevAddrs !== null && !eq(this.cfg.seedAddresses, prevAddrs)) ||
          (prevObjs !== null && !eq(this.cfg.seedObjects, prevObjs));
        if (differs) {
          throw new Error(
            `SuiForge: ${this.cfg.dataDir} already holds a fork (network ` +
              `${String(prevState.network ?? 'unknown')}, forked at ` +
              `${String(prevState.forkedAtCheckpoint ?? 'unknown')}) whose ` +
              'checkpoint/network/seed manifest differs from the requested ' +
              'config; spawning would resume it, not re-fork. Move the ' +
              'data directory aside (or restore the matching config) and retry.',
          );
        }
        if (prevAddrs !== null && prevObjs !== null) manifestClaim = 'cfg';
      }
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
      child = spawnVerifiedBinary(binary, args, {
        detached: true,
        stdio: ['ignore', logFd, logFd],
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
    let probeAnswered = false;
    try {
    while (Date.now() < deadline) {
      const spawnError = this.childError as Error | null;
      if (spawnError) {
        throw new Error(
          `SuiForge: failed to spawn engine binary ${binary.path}: ` +
            `${spawnError.message}. ${this.startFailureDetail()}`,
        );
      }
      const exit = this.childExit as
        | { code: number | null; signal: string | null }
        | null;
      if (exit) {
        throw new Error(
          `SuiForge: sui-fork exited during start (code ${exit.code}, ` +
            `signal ${exit.signal}). ${this.startFailureDetail()}`,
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
              `${spawnError.message}. ${this.startFailureDetail()}`,
          );
        }
        probeAnswered = true;
        if (!pid) {
          throw new Error(
            `SuiForge: failed to spawn engine binary ${binary.path}. ` +
              `${this.startFailureDetail()}`,
          );
        }
        if (Date.now() > deadline) break; // answered, but too late
        if (
          this.cfg.checkpoint !== undefined &&
          status.forkedAtCheckpoint !== this.cfg.checkpoint
        ) {
          // Resumed existing data / lost a port race: this is not the
          // fork that was requested. Cleanup below kills our child;
          // never write state claiming the requested pin.
          throw new Error(
            `SuiForge: engine at ${this.rpcUrl} is forked at checkpoint ` +
              `${status.forkedAtCheckpoint}, not the requested ` +
              `${this.cfg.checkpoint} (existing dataDir resumed, or ` +
              'another fork holds the port). Move the data directory ' +
              'aside or choose another port.',
          );
        }
        status.pid = pid;
        if (dataNonEmpty) status.resumed = true;
        this.writeState(status, pid, manifestClaim);
        return status;
      } catch (err) {
        if (err instanceof EngineTrustError) throw err;
        // Errors after a successful probe (checkpoint mismatch,
        // writeState refusal) are terminal, not probe retries.
        if (probeAnswered) throw err;
        if (this.childError || this.childExit) continue; // loop head throws precisely
        lastError = err as Error;
        const wait = Math.min(250, Math.max(0, deadline - Date.now()));
        if (wait > 0) await sleep(wait);
      }
    }
    } catch (err) {
      // Any post-spawn failure (trust refusal on a swapped binary,
      // writeState refusal, wrong pin) must not orphan the detached
      // child with no state.json to stop it by.
      await this.stopInternal().catch(() => undefined);
      throw err;
    }
    await this.stopInternal().catch(() => undefined);
    throw new Error(
      `SuiForge: sui-fork did not answer status at ${this.rpcUrl} within ` +
        `${this.cfg.startTimeoutMs}ms (${lastError?.message ?? 'no response'}). ` +
        `${this.startFailureDetail()}`,
    );
  }

  /**
   * Kill the engine pid recorded in state.json (or the child this instance
   * spawned). SIGTERM first, SIGKILL after a grace period. Idempotent when
   * nothing is running; removes state.json on success.
   */
  async stop(): Promise<void> {
    // Queued behind any start/warp in flight on this instance, and
    // lock-serialized against other processes on this stateDir.
    return this.enqueue(() =>
      this.withLifecycleLock(false, () => this.stopInternal()),
    );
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
      isValidEnginePid(state.pid) &&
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
          `SuiForge: a fork answers at ${this.rpcUrl} but no valid pid is ` +
            `recorded in ${this.statePath}; refusing to guess which ` +
            'process to kill.',
        );
      }
      // Corrupt/stale state with no fork answering: clear it so the
      // next start/doctor is not haunted by an invalid pid record.
      if (
        state &&
        (state.rpcUrl === this.rpcUrl || state.dataDir === this.cfg.dataDir)
      ) {
        rmSync(this.statePath, { force: true });
      }
      return;
    }

    if (pidAlive(pid)) {
      const looksLikeEngine =
        ownChild !== null ||
        (await pidLooksLikeEngine(pid, {
          binaryPath:
            state && typeof state.binaryPath === 'string'
              ? state.binaryPath
              : this.lastResolved?.path,
          rpcAddr:
            state && typeof state.rpcAddr === 'string'
              ? state.rpcAddr
              : this.rpcAddr,
          dataDir:
            state && typeof state.dataDir === 'string'
              ? state.dataDir
              : this.cfg.dataDir,
        }));
      if (!looksLikeEngine) {
        // Stale state: pid was reused by an unrelated process. Never
        // kill it — but if a fork still answers, reporting "stopped"
        // after deleting state would orphan it silently. Fail loud.
        const running = await this.status().then(
          () => true,
          (err) => {
            if (err instanceof EngineTrustError) throw err;
            return false;
          },
        );
        if (running) {
          throw new Error(
            `SuiForge: recorded pid ${pid} in ${this.statePath} is not the ` +
              `engine process, but a fork still answers at ${this.rpcUrl}; ` +
              'refusing to kill an unrelated process or claim the fork ' +
              'stopped. Find the engine pid and stop it manually.',
          );
        }
        rmSync(this.statePath, { force: true });
        this.child = null;
        this.childExit = null;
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
    return this.enqueue(() =>
      this.withLifecycleLock(false, () => this.warpOnce(seconds)),
    );
  }

  private async warpOnce(
    seconds: number,
  ): Promise<{ digest?: string; status: ForkStatus }> {
    if (!Number.isFinite(seconds) || seconds <= 0) {
      throw new Error(
        `SuiForge: warp seconds must be a positive number, got ${JSON.stringify(seconds)}`,
      );
    }
    this.assertStatePathSafe();
    const durationMs = Math.max(1, Math.round(seconds * 1000));
    if (!Number.isSafeInteger(durationMs)) {
      // 1e308s used to pass --duration-ms Infinity to the engine CLI.
      throw new Error(
        `SuiForge: warp seconds ${JSON.stringify(seconds)} is too large ` +
          '(duration must fit in a safe integer number of milliseconds)',
      );
    }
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
    return this.enqueue(() =>
      this.withLifecycleLock(false, async () => {
        this.assertStatePathSafe();
        await this.runCli(
          ['--json', 'advance-checkpoint', '--rpc-addr', this.rpcAddr],
          60_000,
        );
        const status = await this.status();
        if (status.pid !== undefined) this.writeState(status, status.pid);
        return status;
      }),
    );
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
    // Stream with a hard cap: arrayBuffer() would buffer an unbounded
    // chunked body whole before the size check could refuse it.
    const body = (response as { body?: unknown }).body as
      | { getReader?: () => unknown }
      | undefined;
    if (body && typeof body.getReader === 'function') {
      const reader = body.getReader() as {
        read(): Promise<{ done: boolean; value?: Uint8Array }>;
        cancel(): Promise<void>;
      };
      const chunks: Buffer[] = [];
      let total = 0;
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value) {
          total += value.length;
          if (total > maxBytes) {
            await reader.cancel().catch(() => undefined);
            throw new Error(
              `SuiForge: engine pull refused ${what}: body exceeds the ` +
                `${maxBytes}-byte cap.`,
            );
          }
          chunks.push(Buffer.from(value));
        }
      }
      return Buffer.concat(chunks);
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
    // binary SuiForge then refuses to execute. Clear only the write
    // bits — never loosen a deliberately restrictive 0700 dest to 0755.
    for (const dir of [dest, dirname(dest)]) {
      // Parent only when it is the managed .suiforge dir: the ambient
      // gate checks it too, and pull must not install a binary it
      // then refuses. Never chmod an arbitrary parent.
      if (dir !== dest && basename(dir) !== '.suiforge') continue;
      const st = lstatOrNull(dir);
      if (!st || st.isSymbolicLink() || !st.isDirectory()) continue;
      const mode = st.mode & 0o777;
      const tightened = mode & ~0o022;
      if (tightened !== mode) chmodSync(dir, tightened);
    }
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
      // Probe only the bytes just verified+installed: re-hash from the
      // executed fd so a swap between install and probe cannot run.
      const { stdout: out } = await execVerifiedBinary(
        { path, source: 'project', sha256: binarySha256, pinned: true, trust: 'pinned' },
        ['--version'],
        { timeoutMs: 10_000 },
      );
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
