/**
 * Lazy loaders for the sibling areas (engine / sdk / report / runner).
 *
 * The CLI imports them per the CLI reference, but dynamically: `help`, `init`
 * and the config half of `doctor` must work offline and instantly, without
 * loading the Sui SDK or requiring the engine binary to exist. The
 * structural types below mirror the contracts exactly; if a sibling
 * contract changes, this file is the one place the CLI adapts.
 */

export type BinarySource = 'explicit' | 'env' | 'project' | 'home' | 'path';

export interface ResolvedBinary {
  path: string;
  source: BinarySource;
  sha256: string;
  pinned: boolean;
  /** 'pinned' | 'untrusted-by-pin' (user-named; stamp caps YELLOW). */
  trust: 'pinned' | 'untrusted-by-pin';
}

export interface EnginePin {
  tag: string;
  manifestDigest: string;
  layerDigest: string;
  binarySha256: string;
}

export interface ForkConfig {
  network?: string;
  checkpoint?: number;
  port?: number;
  dataDir: string;
  seedAddresses?: string[];
  seedObjects?: string[];
  binaryPath?: string;
  binarySource?: BinarySource;
  binarySha256?: string;
}

export interface ForkStatus {
  epoch: number;
  checkpoint: number;
  timestampMs: number;
  forkedAtCheckpoint: number;
  rpcUrl: string;
  pid?: number;
  resumed?: boolean;
}

export interface EngineInstance {
  readonly rpcUrl: string;
  readonly config: ForkConfig;
  readonly resolvedBinary: ResolvedBinary | null;
  start(): Promise<ForkStatus>;
  stop(): Promise<void>;
  status(): Promise<ForkStatus>;
  warp(seconds: number): Promise<{ digest?: string; status: ForkStatus }>;
  advanceCheckpoint(): Promise<ForkStatus>;
  isRunning(): Promise<boolean>;
}

export interface EngineModule {
  ENGINE_PIN: EnginePin;
  enginePinFor(): EnginePin | null;
  isValidEnginePid(pid: unknown): boolean;
  ENGINE_PINS: Record<'linux-x64' | 'linux-arm64', EnginePin>;
  MainnetRefusalError: new (message?: string) => Error;
  EngineTrustError: new (message?: string) => Error;
  assertLoopbackRpc(url: string): void;
  normalizeLoopbackRpcUrl(url: string): string;
  /** Re-verify + execute a resolved binary (TOCTOU-safe exec gate). */
  execVerifiedBinary(
    binary: ResolvedBinary,
    args: string[],
    opts?: { timeoutMs?: number; env?: Record<string, string | undefined> },
  ): Promise<{ stdout: string; stderr: string }>;
  Engine: new (cfg: ForkConfig) => EngineInstance;
  /** Discovery only — NOT authorisation. Use resolveBinary to execute. */
  findBinary(explicit?: string): string | null;
  resolveBinary(
    explicit?: string,
    opts?: {
      source?: BinarySource;
      cwd?: string;
      env?: Record<string, string | undefined>;
      expectedSha256?: string;
    },
  ): ResolvedBinary | null;
  engineEnv(
    source?: Record<string, string | undefined>,
  ): Record<string, string>;
  pullEngine(destDir: string): Promise<{
    path: string;
    version: string;
    digest: string;
    tag: string;
    manifestDigest: string;
    layerDigest: string;
    binarySha256: string;
    sidecarPath: string;
    platform: string;
    arch: string;
    pinned: true;
  }>;
  readState(stateDir: string): Record<string, unknown> | null;
  checkEngineHealth(opts?: {
    binaryPath?: string;
    binarySource?: BinarySource;
    binarySha256?: string;
    cwd?: string;
    env?: Record<string, string | undefined>;
    port?: number;
    timeoutMs?: number;
  }): Promise<{ name: string; ok: boolean; warn?: boolean; detail: string }[]>;
}

export interface TaintEntry {
  kind:
    | 'impersonate'
    | 'warp'
    | 'deal'
    | 'advance'
    | 'snapshot'
    | 'revert'
    | 'execute'
    | 'epoch'
    | 'randomness'
    | 'validator-read'
    | 'denylist-read'
    | 'bridge-read'
  | 'dependency-unknown';
  phase: 'setup' | 'exploit';
  detail: string;
  at: string;
  strategy?: 'whale-transfer' | 'treasurycap-mint';
  seq?: number;
  phaseSeq?: number;
}

export interface JournalEntry {
  kind: string;
  digest?: string;
  detail: string;
  at: string;
  gasUsed?: string;
  phase?: 'setup' | 'exploit';
  sender?: string;
  impersonated?: boolean;
  status?: string;
  targets?: string[];
  objectInputs?: unknown[];
  objectChanges?: unknown[];
  balanceChanges?: unknown[];
  checkpointBefore?: number;
  checkpointAfter?: number;
  strategy?: 'whale-transfer' | 'treasurycap-mint';
  customClient?: boolean;
  seq?: number;
  phaseSeq?: number;
  phaseFrom?: 'setup' | 'exploit';
  phaseTo?: 'setup' | 'exploit';
}

/** STATE_COMPLETENESS indicator (mirrors src/sdk/state-completeness). */
export interface StateCompleteness {
  indicator: 'STATE_COMPLETENESS';
  status: 'seeded-enumerated' | 'incomplete' | 'unknown';
  manifestKnown: boolean;
  seedAddresses: string[] | null;
  seedObjects: string[] | null;
  seededAddressesEnumeratedNonEmpty: boolean | null;
  seededObjectsVerified: boolean | null;
  seedVerification: { address: string; empty: boolean; unverifiable: boolean }[] | null;
  unseededReads: { kind: string; address?: string; objectId?: string; seedStatus: 'unseeded' | 'unknown'; detail: string; at: string; count: number }[];
  dynamicFieldLimits: { kind: string; parentId?: string; detail: string; at: string; count: number }[];
  unknownSeedStatusReads: { kind: string; address?: string; objectId?: string; count: number }[];
  warnings: string[];
}

/** The slice of the SDK Fork the CLI itself touches; user code gets the whole object. */
export interface ForkHandle {
  rpcUrl: string;
  /** Frozen snapshot copies from the SDK Fork (read-only). */
  taint: readonly TaintEntry[];
  journal: readonly JournalEntry[];
  /** Latched true if a custom RPC client was injected/assigned. */
  customClientUsed?: boolean;
  seedVerification?: readonly { address: string; empty: boolean; unverifiable: boolean }[] | null;
  /** STATE_COMPLETENESS snapshot (SFR-05/06); see report RunRecord. */
  stateCompleteness?: StateCompleteness;
  declareSeedManifest?(manifest: { seedAddresses?: readonly string[]; seedObjects?: readonly string[] }): void;
  status(): Promise<ForkStatus>;
  verifySeedObjects(seedObjects: readonly string[]): Promise<unknown>;
  close(): Promise<void>;
  [key: string]: unknown;
}

export interface SdkModule {
  createFork(opts: {
    network?: string;
    checkpoint?: number;
    port?: number;
    dataDir?: string;
    seedAddresses?: string[];
    seedObjects?: string[];
    binaryPath?: string;
    binarySource?: BinarySource;
    binarySha256?: string;
    rpcUrl?: string;
    whale?: string;
    start?: boolean;
  }): Promise<ForkHandle>;
}

export interface TestProvenance {
  testId: string;
  testName: string;
  snapshotId: string | null;
  journalIndexRange: [number, number];
  taintIndexRange: [number, number];
  journalSeqRange: [number, number] | null;
  taintSeqRange: [number, number] | null;
  reverted: boolean;
  attached: boolean;
  isolation: { requested: boolean; available: boolean; achieved: boolean; reason?: string };
  complete?: boolean;
}

export interface PhaseProvenance {
  transitions: { from: 'setup' | 'exploit' | null; to: 'setup' | 'exploit'; seq: number | null; at: string | null }[];
  transitionCount: number;
  flipFlopCount: number;
  exploitTransitionCorroborated: boolean;
  setupDependent: {
    cheatcodes: number;
    executions: number;
    actions: unknown[];
    executionDigests: string[];
  };
  privilegedActions: unknown[];
}

export interface Stamp {
  color: 'GREEN' | 'YELLOW' | 'RED';
  reasons: string[];
  summary: string;
  counts?: {
    setupCheatcodes: number;
    exploitSteps: number;
    exploitDigests: string[];
    phaseTransitions: number;
    phaseFlipFlops: number;
    setupExecutions: number;
    setupDependentActions: number;
    privilegedActions: number;
  };
  phaseProvenance?: PhaseProvenance;
  scope?: 'aggregate' | 'per-test';
  perTest?: { testId: string; testName: string; stamp: Stamp; provenance: TestProvenance }[];
}

export interface RunRecord {
  schemaVersion?: number;
  suiforgeVersion?: string;
  forkedAtCheckpoint?: number;
  requestedCheckpoint?: number | null;
  configSnapshot?: { whale?: string; port?: number; network?: string };
  id: string;
  startedAt: string;
  network: string;
  checkpoint: number;
  /** Pinned checkpoint's own timestamp (epoch ms), captured pre-warp at
   *  acquire; null/absent = unknown (stamp fails closed to YELLOW). */
  pinTimestampMs?: number | null;
  engineVersion?: string;
  engineBinaryPath?: string;
  engineBinarySource?: BinarySource;
  engineBinarySha256?: string;
  engineBinaryPinned?: boolean;
  engineBinaryTrust?: 'pinned' | 'untrusted-by-pin';
  /** ACTUAL seed manifest of the fork that ran; null = unknown
   *  (attach without a verifiable state.json manifest). Never the
   *  merely-requested config when the two could differ. */
  seedAddresses: string[] | null;
  seedObjects: string[] | null;
  seedManifestVerified?: boolean;
  /** Custom RPC client used: evidence client-asserted, stamp ≤ YELLOW. */
  customClientUsed?: boolean;
  seedVerification?: { address: string; empty: boolean; unverifiable: boolean }[] | null;
  /** STATE_COMPLETENESS; materialised by writeRunRecord when absent. */
  stateCompleteness?: StateCompleteness;
  requestedSeedAddresses?: string[];
  requestedSeedObjects?: string[];
  journal: JournalEntry[];
  taint: TaintEntry[];
  tests: { name: string; ok: boolean; detail?: string; warning?: string; gasUsed?: string | number; durationMs?: number; provenance?: TestProvenance; stamp?: Stamp }[];
  /** Wave 9 disclosure; absent on legacy records. */
  attached?: boolean;
  isolationEnabled?: boolean;
  testProvenance?: TestProvenance[];
  balances?: { address: string; coinType: string; before: string; after: string }[];
  command: string;
  phaseProvenance?: PhaseProvenance;
  stamp?: Stamp;
  /** Hash-chain + record digest (schema v2; computed by
   *  writeRunRecord, verified by readRunRecord/generateReport).
   *  Absent on pre-v2 records = unverified-legacy. */
  integrity?: {
    algorithm: 'sha256';
    version: 1;
    journalChain: string[];
    taintChain: string[];
    journalHead: string;
    taintHead: string;
    recordDigest: string;
  };
  /** Optional Ed25519 signature (Wave 10); absent = unsigned. */
  signature?: {
    algorithm: 'ed25519';
    version: 1;
    publicKey: string;
    publicKeyEncoding: 'spki-der-base64';
    fingerprint: string;
    signedAt: string;
    signature: string;
  };
}

export interface RecordSigningOptions {
  signingKey?: string | Buffer | unknown;
  signingKeyPath?: string;
  signingKeyEnv?: string;
  env?: Record<string, string | undefined>;
  signedAt?: string | Date;
}

export interface VerifyRecordSignatureOptions {
  requireSigned?: boolean;
  expectedFingerprint?: string;
  expectedPublicKey?: string;
}

export interface ReportModule {
  FIDELITY_FOOTER: string;
  writeRunRecord(
    dir: string,
    rec: RunRecord,
    opts?: RecordSigningOptions,
  ): string;
  readRunRecord(path: string, opts?: VerifyRecordSignatureOptions): RunRecord;
  generateReport(rec: RunRecord): string;
  recordSigningOptionsFromEnv(
    env?: Record<string, string | undefined>,
  ): RecordSigningOptions | undefined;
  verifyRecordSignature(
    rec: RunRecord,
    opts?: VerifyRecordSignatureOptions,
  ): {
    status: 'signed-verified' | 'unsigned' | 'failed';
    ok: boolean;
    verified: boolean;
    signed: boolean;
    reasons: string[];
    fingerprint?: string;
    signedAt?: string;
  };
}

export interface RunnerModule {
  runForkTests(opts: {
    dir: string;
    fork: unknown;
    isolation?: boolean;
    attached?: boolean;
  }): Promise<{ name: string; ok: boolean; detail?: string; gasUsed?: string | number; durationMs?: number; warning?: string; provenance?: TestProvenance }[]>;
  formatResults?(results: { name: string; ok: boolean; detail?: string }[]): string;
}

export interface StampModule {
  computeStamp(taint: unknown, opts?: Record<string, unknown>): Stamp;
  formatStamp(stamp: Stamp): string;
  stampOptionsForPin(
    pinTimestampMs: number | null | undefined,
    judgedAtMs: number,
  ): Record<string, unknown>;
}

export interface SuiCompilerInfo {
  path: string;
  source: 'explicit' | 'env' | 'path' | 'dev-fallback';
  version: string | null;
  raw: string | null;
  error?: string;
}

export interface MoveModule {
  SUI_COMPILER_PIN: string;
  findSuiBinary(
    explicit?: string,
    opts?: { env?: Record<string, string | undefined> },
  ): string | null;
  probeSuiCompiler(
    explicit?: string,
    opts?: {
      timeoutMs?: number;
      env?: Record<string, string | undefined>;
      allowDevFallback?: boolean;
    },
  ): Promise<SuiCompilerInfo | null>;
}

// Specifiers kept as plain strings so this file type-checks independently
// of sibling build order; at runtime they resolve to the real modules.
const ENGINE_SPEC: string = '../engine/index.js';
const SDK_SPEC: string = '../sdk/index.js';
const REPORT_SPEC: string = '../report/index.js';
const RUNNER_SPEC: string = '../runner/index.js';
const STAMP_SPEC: string = '../stamp/index.js';
const MOVE_SPEC: string = '../move/index.js';

export async function loadEngine(): Promise<EngineModule> {
  return (await import(ENGINE_SPEC)) as EngineModule;
}
export async function loadSdk(): Promise<SdkModule> {
  return (await import(SDK_SPEC)) as SdkModule;
}
export async function loadReport(): Promise<ReportModule> {
  return (await import(REPORT_SPEC)) as ReportModule;
}
export async function loadRunner(): Promise<RunnerModule> {
  return (await import(RUNNER_SPEC)) as RunnerModule;
}

export async function loadStamp(): Promise<StampModule> {
  return (await import(STAMP_SPEC)) as StampModule;
}

/** Lazy: move pulls @mysten/sui; doctor must not pay that for help/init. */
export async function loadMove(): Promise<MoveModule> {
  return (await import(MOVE_SPEC)) as MoveModule;
}
