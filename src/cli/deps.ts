/**
 * Lazy loaders for the sibling areas (engine / sdk / report / runner).
 *
 * The CLI imports them per CONTRACTS.md, but dynamically: `help`, `init`
 * and the config half of `doctor` must work offline and instantly, without
 * loading the Sui SDK or requiring the engine binary to exist. The
 * structural types below mirror the contracts exactly; if a sibling
 * contract changes, this file is the one place the CLI adapts.
 */

export interface ForkConfig {
  network?: string;
  checkpoint?: number;
  port?: number;
  dataDir: string;
  seedAddresses?: string[];
  seedObjects?: string[];
  binaryPath?: string;
}

export interface ForkStatus {
  epoch: number;
  checkpoint: number;
  timestampMs: number;
  forkedAtCheckpoint: number;
  rpcUrl: string;
  pid?: number;
}

export interface EngineInstance {
  readonly rpcUrl: string;
  readonly config: ForkConfig;
  start(): Promise<ForkStatus>;
  stop(): Promise<void>;
  status(): Promise<ForkStatus>;
  warp(seconds: number): Promise<{ digest?: string; status: ForkStatus }>;
  advanceCheckpoint(): Promise<ForkStatus>;
  isRunning(): Promise<boolean>;
}

export interface EngineModule {
  ENGINE_PIN: { tag: string; manifestDigest: string; layerDigest: string };
  MainnetRefusalError: new (message?: string) => Error;
  assertLoopbackRpc(url: string): void;
  Engine: new (cfg: ForkConfig) => EngineInstance;
  findBinary(explicit?: string): string | null;
  pullEngine(
    destDir: string,
  ): Promise<{ path: string; version: string; digest: string }>;
  readState(stateDir: string): Record<string, unknown> | null;
}

export interface TaintEntry {
  kind: 'impersonate' | 'warp' | 'deal' | 'advance' | 'snapshot' | 'revert' | 'execute';
  phase: 'setup' | 'exploit';
  detail: string;
  at: string;
}

export interface JournalEntry {
  kind: string;
  digest?: string;
  detail: string;
  at: string;
}

/** The slice of the SDK Fork the CLI itself touches; user code gets the whole object. */
export interface ForkHandle {
  rpcUrl: string;
  taint: TaintEntry[];
  journal: JournalEntry[];
  status(): Promise<ForkStatus>;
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
    rpcUrl?: string;
    whale?: string;
    start?: boolean;
  }): Promise<ForkHandle>;
}

export interface RunRecord {
  id: string;
  startedAt: string;
  network: string;
  checkpoint: number;
  engineVersion?: string;
  seedAddresses: string[];
  seedObjects: string[];
  journal: JournalEntry[];
  taint: TaintEntry[];
  tests: { name: string; ok: boolean; detail?: string }[];
  balances?: { address: string; coinType: string; before: string; after: string }[];
  command: string;
  stamp?: Stamp;
}

export interface ReportModule {
  FIDELITY_FOOTER: string;
  writeRunRecord(dir: string, rec: RunRecord): string;
  generateReport(rec: RunRecord): string;
}

export interface RunnerModule {
  runForkTests(opts: {
    dir: string;
    fork: unknown;
    isolation?: boolean;
  }): Promise<{ name: string; ok: boolean; detail?: string; gasUsed?: string; durationMs?: number; warning?: string }[]>;
  formatResults?(results: { name: string; ok: boolean; detail?: string }[]): string;
}

export interface Stamp { color: 'GREEN'|'YELLOW'|'RED'; reasons: string[]; summary: string }
export interface StampModule {
  computeStamp(taint: unknown, opts?: Record<string, unknown>): Stamp;
  formatStamp(stamp: Stamp): string;
}

// Specifiers kept as plain strings so this file type-checks independently
// of sibling build order; at runtime they resolve to the real modules.
const ENGINE_SPEC: string = '../engine/index.js';
const SDK_SPEC: string = '../sdk/index.js';
const REPORT_SPEC: string = '../report/index.js';
const RUNNER_SPEC: string = '../runner/index.js';
const STAMP_SPEC: string = '../stamp/index.js';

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
