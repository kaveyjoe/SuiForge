// Mainnet-equivalence stamp (Builder H).
//
// Answers one question from the taint journal alone: does a passing fork
// PoC prove the same thing on mainnet? See DECISION §3 (fidelity contract)
// //
//   GREEN   exploit phase is plain `execute` only — permissionless, own
//           funded account, no cheatcodes, and no *detected* randomness/
//           system/epoch dependence. Transitive epoch/randomness reads
//           inside a called package are undetectable from the PTB (GAP
//           11), so GREEN is evidence at the pin, not a mainnet guarantee.
//   YELLOW  cheatcodes confined to setup, and/or a stale pin, and/or no
//           exploit steps recorded, and/or a validator/system-state
//           (0x5) or DenyList (0x403) read inside the exploit.
//           Canonical permissionless
//           exploit steps recorded, and/or a custom RPC client (evidence
//           client-asserted, not engine-verified), and/or a validator/system-state
//           (0x5) read inside the exploit. Canonical permissionless
//           protocols pass 0x5 as an ordinary argument (Navi
//           withdraw_v2, Haedal stake, Suilend rebalance — measured in
//           3 acceptance proofs), so that read is not manufactured
//           consent; but the fork validator set is fictional, so
//           staking rates/rewards/amounts may differ. Real path, but
//           the starting state, amounts, or timing may differ.
//   RED     a privileged step inside the exploit itself (impersonation,
//           deal, warp, advance, epoch, randomness, bridge-read 0x9:
//           the fork bridge committee/limiter is fictional).
//           Proves the payout path only, not permissionless exploitability.
//
// The stamp is deliberately fail-closed: an entry whose phase is not
// explicitly "setup" is treated as exploit-phase, an unrecognised
// exploit-phase kind is RED (GREEN means exploit `execute` only), and a
// malformed entry is RED. A stamp must never claim more than the journal
// proves — that is the lie DECISION §3 says we never tell.
//
// Adversarial rules (audit/29-stamp.md):
//  - Privilege riding on an `execute` detail counts in its phase. In
//    particular the SDK logs an impersonated actor's execution as
//    kind `execute`, detail "impersonated execute as 0x…" — creating the
//    actor in setup and spending it in exploit is RED, not YELLOW.
//  - Phase flipping cannot launder a cheatcode: a setup-labelled
//    cheatcode/unknown/marker interleaved between exploit steps is RED.
//    (Setup after the last exploit step stays YELLOW — it cannot have
//    affected the proven sequence; it may belong to a later test.)
//  - Pin freshness must be positively verifiable: future/negative/
//    infinite/unparseable pin ages are YELLOW, and when both pin-age
//    sources are supplied the staler one wins.
//  - Entry/option fields are read exactly once (getter-flip safe), and
//    attacker-controlled strings are flattened before they reach reasons
//    so a crafted kind/detail cannot forge a 🟢 line in the output.
//  - Network (Wave 9): only a mainnet fork can carry GREEN, because
//    GREEN is a mainnet-equivalence claim. A testnet/devnet fork is
//    capped at YELLOW with the network named in summary + reason; an
//    unknown/invalid network fails closed to YELLOW. Omitting the
//    option is the legacy call (historically mainnet-only) and keeps
//    the legacy summary verbatim — the CLI and report always pass it.

import { isNetwork, type Network } from '../network.js';

export type StampColor = 'GREEN' | 'YELLOW' | 'RED';

export interface Stamp {
  color: StampColor;
  /** One human-readable reason per trigger, deduped. Empty for GREEN. */
  reasons: string[];
  summary: string;
  /** Fork network the stamp was judged for, when supplied and valid. */
  network?: Network;
  /** Structured provenance counts (Wave 7): must match the journal. */
  counts?: {
    setupCheatcodes: number;
    exploitSteps: number;
    exploitDigests: string[];
  };
  /**
   * What sequence this stamp grades (Wave 9). Absent on legacy stamps
   * computed without per-test provenance: those grade the whole
   * journal as one sequence and cannot prove test boundaries.
   * 'aggregate' stamps cover every test in the run and are NOT a
   * claim that the steps formed one continuous sequence — see
   * `perTest` for the authoritative per-test stamps.
   */
  scope?: 'aggregate' | 'per-test';
  /** Per-test stamps (aggregate stamps with provenance only). */
  perTest?: PerTestStamp[];
}

/**
 * Per-test provenance (Wave 9): which slice of the global journal/taint
 * one test produced, and whether its state was reverted afterwards.
 * Plain JSON, additive-only fields — designed to sit inside a run
 * record (and a future record hash-chain) without reinterpreting the
 * journal/taint arrays themselves. Index ranges are [start, end)
 * into the record's journal/taint arrays; seq ranges are the inclusive
 * [min, max] shared journal/taint `seq` values in that slice, or null
 * when the slice carries no seq values.
 */
export interface TestProvenance {
  testId: string;
  testName: string;
  snapshotId: string | null;
  journalIndexRange: [number, number];
  taintIndexRange: [number, number];
  journalSeqRange: [number, number] | null;
  taintSeqRange: [number, number] | null;
  /** Harness revert of this test's snapshot succeeded. */
  reverted: boolean;
  attached: boolean;
  isolation: {
    /** Isolation was requested (CLI: no --no-isolation). */
    requested: boolean;
    /** snapshot()/revert() were usable in principle. */
    available: boolean;
    /** Snapshot taken AND revert succeeded for this test. */
    achieved: boolean;
    /** Why isolation was not achieved, when it was requested. */
    reason?: string;
  };
  /** False when the journal/taint array identity changed mid-test. */
  complete?: boolean;
}

export interface PerTestStamp {
  testId: string;
  testName: string;
  stamp: Stamp;
  provenance: TestProvenance;
}

/** Structured journal entry as consumed by the stamp (Wave 7 provenance). */
export interface StampJournalEntry {
  kind?: unknown;
  phase?: unknown;
  digest?: unknown;
  impersonated?: unknown;
  detail?: unknown;
  /** ISO timestamp; orders journal executions against taint entries. */
  at?: unknown;
  /** Shared journal/taint sequence number (preferred ordering key). */
  seq?: unknown;
  /** MoveCall targets `pkg::module::fn` (fidelity detection). */
  targets?: unknown;
  /** Object inputs (fidelity detection: 0x5/0x7/0x8/0x9/0x403). */
  objectInputs?: unknown;
  /** True = evidence came through a custom RPC client (YELLOW cap). */
  customClient?: unknown;
}

/**
 * Taint journal entry. Mirrors the SDK's TaintEntry, but `kind` may exceed
 * the SDK union ('randomness', 'validator-read', 'epoch', ...) — those
 * extra kinds are exactly the ones this module must not wave through.
 */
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
    // eslint-disable-next-line @typescript-eslint/ban-types
    | (string & {});
  phase: 'setup' | 'exploit' | (string & {});
  detail: string;
  at: string;
  /** Deal funding strategy: real whale transfer vs manufactured supply. */
  strategy?: 'whale-transfer' | 'treasurycap-mint';
  /** Shared journal/taint sequence number (preferred ordering key). */
  seq?: number;
}

export interface StampOptions {
  /**
   * Timestamp of the pinned checkpoint itself (NOT when the fork was
   * started or the pin was written into config — age is judged as
   * now − checkpointTimestamp): ISO string, epoch-ms number, or numeric
   * string. Present-but-null means "pin time unknown" and fails closed
   * to YELLOW.
   */
  pinnedAt?: string | number | null;
  /** "Now" as epoch-ms, for tests / reproducible reports. Defaults to Date.now(). */
  now?: number;
  /** Pin age beyond which the stamp is YELLOW. Defaults to 24h. */
  staleAfterMs?: number;
  /**
   * Age of the pinned checkpoint itself, if the caller knows it (e.g. from
   * the checkpoint timestamp). Takes precedence over `pinnedAt`.
   */
  checkpointAgeMs?: number;
  /**
   * Structured execution journal (Wave 7). Exploit-phase executions with
   * digests count as exploit steps even when they are (correctly) absent
   * from the taint journal — an ephemeral actor's permissionless PTB is
   * not a cheatcode, but it IS a proven step. Without this, the stamp
   * falsely reported "nothing is proven yet" over executed digests.
   * Omitting it is the legacy taint-only call: exploit-step counting
   * then sees taint entries only, and the no-steps reason says so
   * explicitly instead of claiming nothing was proven. New callers
   * should always pass the journal.
   */
  journal?: readonly StampJournalEntry[] | null;
  /** Actual forked-at checkpoint, when known. Absent/0 = pin unverified. */
  forkedAtCheckpoint?: number | null;
  /** Checkpoint the record claims as pinned; mismatch with the actual
   *  forked-at checkpoint is YELLOW (the pin claim is not the fork). */
  pinnedCheckpoint?: number | null;
  /** Checkpoint the config requested; a fork elsewhere is YELLOW. */
  requestedCheckpoint?: number | null;
  /** Explicit false/null = seed manifest unknown/unverified: YELLOW.
   *  Undefined = legacy caller that does not supply it (no downgrade). */
  seedManifestVerified?: boolean | null;
  /** Explicit false = engine binary is not the pinned build: YELLOW. */
  engineBinaryPinned?: boolean | null;
  /**
   * Fork network ('mainnet' | 'testnet' | 'devnet'). Non-mainnet caps
   * the stamp at YELLOW (GREEN is a mainnet-equivalence claim; a
   * testnet/devnet run proves nothing about mainnet) and the summary
   * names the network. Null/invalid = network unknown: YELLOW,
   * fail-closed. Undefined = legacy caller (no network judgement,
   * legacy summary) — new callers must always pass it.
   */
  network?: string | null;
  /**
   * Explicit true = the run attached to a fork this process did not
   * boot. Pre-attach state/cheatcodes are not in this run's journal,
   * so the starting state is unproven: YELLOW, never GREEN.
   * Undefined = legacy caller/record that does not record it (no
   * downgrade; report layers label it unknown instead).
   */
  attached?: boolean | null;
  /**
   * Per-test provenance (Wave 9). When supplied, the returned stamp
   * is the AGGREGATE over all tests (scope 'aggregate', per-test
   * stamps attached) and is downgraded to at most YELLOW when
   * exploit steps from separately-reverted tests would otherwise
   * read as one GREEN continuous sequence. Omit for the legacy
   * whole-journal stamp.
   */
  provenance?: readonly TestProvenance[] | null;
  /** Internal: require one continuous state (revert between exploit
   *  steps downgrades). Set for per-test/aggregate provenance stamps. */
  requireContinuousState?: boolean;
  /**
   * True = a custom RPC client was injected/assigned during the run
   * (opts.client / fork.client = …): YELLOW cap. A custom client can
   * fabricate digests/balances without touching the fork engine, so
   * the evidence is client-asserted, not engine-verified — GREEN
   * (engine evidence at the pin) must not be claimed for it. YELLOW,
   * not RED: RED means privileged exploit steps; a custom client may
   * be a benign wrapper around the real loopback endpoint, exactly
   * like an unpinned engine binary or unknown seed manifest, which
   * are also unverified-provenance YELLOW. A journal 'custom-client'
   * entry or customClient:true execute triggers the same cap even
   * when this option is absent/false — evidence wins over the flag.
   */
  customClientUsed?: boolean | null;
}

export const DEFAULT_STALE_AFTER_MS = 24 * 60 * 60 * 1000;

/**
 * Stamp options for stale-pin judging (GAP 4), shared by the CLI record
 * writer and report regeneration so the two can never disagree.
 * `pinTimestampMs` is the pinned checkpoint's own timestamp; age is
 * judged against `judgedAtMs` (the run's startedAt, so regeneration is
 * deterministic). Unknown/invalid pin time fails closed: the returned
 * `pinnedAt: null` arm stamps YELLOW "cannot verify the pin is fresh".
 */
export function stampOptionsForPin(
  pinTimestampMs: number | null | undefined,
  judgedAtMs: number,
): StampOptions {
  return typeof pinTimestampMs === 'number' &&
    Number.isFinite(pinTimestampMs) &&
    pinTimestampMs > 0
    ? { pinnedAt: pinTimestampMs, now: judgedAtMs }
    : { pinnedAt: null, now: judgedAtMs };
}

export const STAMP_SUMMARIES: Record<StampColor, string> = {
  GREEN:
    'permissionless exploit at pinned checkpoint, no cheatcodes and no detected randomness/system/epoch dependence (transitive reads inside called packages are undetectable — see fidelity footer)',
  YELLOW:
    'real path, but setup cheatcodes/stale pin/validator-system read — amounts/timing may differ; re-pin + rerun',
  RED: 'payout path only — privileged exploit steps, not proven permissionless',
};

/** Cheatcodes that make an exploit privileged (RED in exploit phase). */
const EXPLOIT_RED_KINDS = new Set([
  'impersonate',
  'deal',
  'warp',
  'advance',
  'epoch',
  'randomness',
  // Bridge 0x9: committee/limiter/treasury state on the fork is
  // fictional (no bridge committee, no cross-chain messages), so a
  // bridge-dependent exploit proves the payout path only — RED like
  // randomness/epoch, unlike the canonical-argument reads below.
  'bridge-read',
]);

/**
 * Kinds that downgrade to YELLOW even inside the exploit.
 * `validator-read` (0x5 SuiSystemState): canonical protocols require
 * it as a permissionless argument, so RED ("not proven
 * permissionless") was a misclassification measured on Navi/Haedal/
 * Suilend benign runs. It is not GREEN either: the fork validator
 * set is fictional, so rates/rewards/amounts may differ (N2).
 * Randomness and epoch stay RED — no canonical permissionless
 * argument excuses frozen randomness or a fictional epoch transition.
 * `denylist-read` (0x403 DenyList) grades the same YELLOW way: the
 * object is real seeded state at the pin and regulated-coin paths
 * pass it permissionlessly, but deny-list updates/activation are
 * frozen at the pin (no epoch advance), so who is denied may differ
 * from mainnet today. `bridge-read` (0x9) is RED instead: the fork
 * bridge committee/limiter is fictional, not merely frozen.
 */
const EXPLOIT_YELLOW_KINDS = new Set(['validator-read', 'denylist-read']);

/**
 * Cheatcodes tolerated in setup at YELLOW. The contract names
 * impersonate/deal/warp/advance; epoch/randomness/validator-read/
 * denylist-read/bridge-read in setup also taint the starting state,
 * so they are YELLOW there too rather than silently GREEN.
 */
const SETUP_YELLOW_KINDS = new Set([
  'impersonate',
  'deal',
  'warp',
  'advance',
  'epoch',
  'randomness',
  'validator-read',
  'denylist-read',
  'bridge-read',
]);

/** Housekeeping: never downgrades, and never counts as an exploit step. */
const NEUTRAL_KINDS = new Set(['snapshot', 'revert']);

/**
 * Detail markers for taint that rides on an `execute` entry instead of
 * having its own kind. A colon/`=` (or the SDK's own detail phrasing) is
 * required so that an ordinary detail merely mentioning
 * randomness/validators/impersonation in prose does not false-positive —
 * but every privileged kind has a marker, not just randomness/validator:
 * the SDK records an impersonated actor's execution as kind `execute`
 * with detail "impersonated execute as 0x…", and that must not stamp
 * GREEN/YELLOW just because `as()` happened to be called in setup.
 */
const DETAIL_MARKERS: { pattern: RegExp; marker: string; kind: string }[] = [
  {
    pattern: /\bimpersonated[\s_-]+execute\b/i,
    marker: 'impersonated execute',
    kind: 'impersonate',
  },
  {
    pattern: /\bimpersonat(?:e|ed|ion)\s*[:=：](?!\s*false\b)/i,
    marker: 'impersonate:',
    kind: 'impersonate',
  },
  { pattern: /\bdeal\s*[:=：]/i, marker: 'deal:', kind: 'deal' },
  { pattern: /^\s*deal\s+\d/i, marker: 'deal <amount>', kind: 'deal' },
  {
    pattern: /\bdeal\s+(?:via|from)\b/i,
    marker: 'deal via/from',
    kind: 'deal',
  },
  { pattern: /\bwarp\s*[:=：]/i, marker: 'warp:', kind: 'warp' },
  { pattern: /\bwarp(?:ed)?\s*[+]\s*\d/i, marker: 'warp +<n>', kind: 'warp' },
  { pattern: /\bwarped\s+\d/i, marker: 'warped <n>', kind: 'warp' },
  {
    pattern: /\bwarp(?:ed)?\s+by\s+\d/i,
    marker: 'warped by <n>',
    kind: 'warp',
  },
  {
    pattern: /\bclock\s+(?:warp|warped|advance|advanced)\b/i,
    marker: 'clock warp/advance',
    kind: 'warp',
  },
  { pattern: /\badvance\s*[:=：]/i, marker: 'advance:', kind: 'advance' },
  {
    pattern: /\badvancecheckpoint\b/i,
    marker: 'advanceCheckpoint',
    kind: 'advance',
  },
  {
    pattern: /\badvanced\s+(?:the\s+)?checkpoint\b/i,
    marker: 'advanced checkpoint',
    kind: 'advance',
  },
  { pattern: /\bepoch\s*[:=：]/i, marker: 'epoch:', kind: 'epoch' },
  {
    pattern: /\bepoch\s+(?:advance|advanced|transition)\b/i,
    marker: 'epoch transition',
    kind: 'epoch',
  },
  {
    pattern: /\badvance[ds]?\s+(?:the\s+)?epoch\b/i,
    marker: 'advance epoch',
    kind: 'epoch',
  },
  {
    pattern: /\brandomness\s*[:=：]/i,
    marker: 'randomness:',
    kind: 'randomness',
  },
  {
    pattern: /\bvalidator[-_ ]read\s*[:=：]/i,
    marker: 'validator-read:',
    kind: 'validator-read',
  },
  {
    pattern: /\bdeny[-_ ]?list[-_ ]read\s*[:=：]/i,
    marker: 'denylist-read:',
    kind: 'denylist-read',
  },
  {
    pattern: /\bbridge[-_ ]read\s*[:=：]/i,
    marker: 'bridge-read:',
    kind: 'bridge-read',
  },
];

/**
 * Taint kinds carried by a taint detail string (the marker set
 * above), deduped. Exported so the report watermark uses exactly the
 * stamp's marker vocabulary — stamp RED and watermark must never
 * disagree (GAP 11). Note `validator-read`/`denylist-read` are in
 * the vocabulary but grade YELLOW in the exploit phase, so
 * watermark callers must exclude them (see src/report); `bridge-read`
 * is RED and watermarks. Name kept for API compatibility.
 */
export function privilegedMarkerKinds(detail: unknown): string[] {
  if (typeof detail !== 'string') return [];
  const kinds: string[] = [];
  for (const { pattern, kind } of DETAIL_MARKERS) {
    if (pattern.test(detail) && !kinds.includes(kind)) kinds.push(kind);
  }
  return kinds;
}

/** Pin timestamps this far in the future are clock skew, not a lie. */
const FUTURE_PIN_SKEW_MS = 5 * 60_000;

const RED_WHY: Record<string, string> = {
  impersonate:
    'sender consent was manufactured (signature check skipped) — not proven permissionless',
  deal: 'funds were arranged mid-exploit — the attacker balance is not proven obtainable',
  warp: 'the clock was moved mid-exploit — timing is not proven reachable on mainnet',
  advance:
    'the checkpoint was advanced mid-exploit — ordering/timing is not proven reachable on mainnet',
  epoch:
    'epoch transition inside the exploit — the fork does not advance epochs honestly and rewards/validator rotation are fictional (DECISION §3 N2/N3)',
  randomness:
    'randomness was read/set inside the exploit — 0x8 on the fork has no DKG and is frozen/predictable (DECISION §3 N4)',
  'bridge-read':
    'bridge state was read/used inside the exploit — the fork Bridge (0x9) committee/limiter is fictional and no cross-chain messages arrive, so bridge-dependent amounts/approvals are not proven reachable on mainnet (DECISION §3 N11)',
};

const EXPLOIT_YELLOW_WHY: Record<string, string> = {
  'validator-read':
    'validator/system state read inside exploit — canonical protocols pass 0x5 permissionlessly, but fork validator set is fictional so staking rates/rewards/amounts may differ; re-pin + rerun',
  'denylist-read':
    'deny-list state read inside exploit — DenyList 0x403 is real seeded state at the pin and regulated-coin paths pass it permissionlessly, but deny-list updates/activation are frozen at the pin so who is denied may differ from mainnet today; re-pin + rerun',
};

const SETUP_WHY: Record<string, string> = {
  impersonate:
    'another account was impersonated in setup — starting positions may not be obtainable permissionlessly',
  deal: 'funds were arranged in setup — amounts may differ from what an attacker can obtain',
  'deal:whale-transfer':
    'setup deal was a real whale-funded transfer (funds real, sender consent manufactured by impersonation) — amounts may differ from what an attacker can obtain',
  'deal:treasurycap-mint':
    'setup deal minted new supply via TreasuryCap (supply manufactured) — amounts may differ from what an attacker can obtain',
  warp: 'the clock was moved in setup — timing may differ from mainnet',
  advance: 'the checkpoint was advanced in setup — state/timing may differ from the pin',
  epoch:
    'an epoch transition was used in setup — rewards/validator rotation on the fork are fictional (DECISION §3 N2/N3)',
  randomness:
    'randomness was read/set in setup — 0x8 on the fork has no DKG and is frozen/predictable (DECISION §3 N4)',
  'validator-read':
    'validator state was read in setup — the fork validator set is fictional (DECISION §3 N2)',
  'denylist-read':
    'deny-list state was read in setup — DenyList 0x403 is real at the pin but its updates/activation are frozen there, so who is denied may differ from mainnet today',
  'bridge-read':
    'bridge state was read/used in setup — the fork Bridge (0x9) committee/limiter is fictional and no cross-chain messages arrive (DECISION §3 N11)',
};

interface Trigger {
  severity: 'RED' | 'YELLOW';
  text: string;
  count: number;
}

function normalizeKind(kind: unknown): string {
  return typeof kind === 'string'
    ? kind.trim().toLowerCase().replace(/_/g, '-')
    : '';
}

function cleanDetail(detail: unknown): string {
  if (typeof detail !== 'string') return '';
  const oneLine = detail.replace(/\s+/g, ' ').trim();
  return oneLine.length > 120 ? `${oneLine.slice(0, 117)}...` : oneLine;
}

/** Flatten an attacker-controlled string for display in a reason line. */
function displayString(value: string): string {
  const oneLine = value.replace(/\s+/g, ' ').trim();
  return oneLine.length > 60 ? `${oneLine.slice(0, 57)}...` : oneLine;
}

/** Describe an unparseable pin value without ever throwing on it. */
function describeValue(value: unknown): string {
  if (typeof value === 'string') return JSON.stringify(displayString(value));
  return `<${typeof value}>`;
}

function formatAge(ms: number): string {
  if (ms < 60_000) return `${Math.round(ms / 1000)}s`;
  if (ms < 3_600_000) return `${(ms / 60_000).toFixed(1)}m`;
  if (ms < 48 * 3_600_000) return `${(ms / 3_600_000).toFixed(1)}h`;
  return `${(ms / 86_400_000).toFixed(1)}d`;
}

/** Epoch-ms for a pinnedAt value, or null if absent/unparseable. */
function parsePinnedAt(pinnedAt: unknown): number | null {
  if (pinnedAt === undefined || pinnedAt === null) return null;
  if (typeof pinnedAt === 'number') {
    return Number.isFinite(pinnedAt) ? pinnedAt : null;
  }
  if (typeof pinnedAt !== 'string') return null;
  const trimmed = pinnedAt.trim();
  if (trimmed === '') return null;
  if (/^-?\d+(\.\d+)?$/.test(trimmed)) return Number(trimmed);
  const parsed = Date.parse(trimmed);
  return Number.isNaN(parsed) ? null : parsed;
}

interface NormalizedEntry {
  kind: string;
  phase: 'setup' | 'exploit';
  detailSuffix: string;
  /** Privileged kinds carried by the detail text: kind -> marker label. */
  markers: Map<string, string>;
  malformed: boolean;
  /** Counts as an exploit step (exploit-phase, not snapshot/revert). */
  isExploitStep: boolean;
  strategy?: string;
  atMs: number | null;
  seq: number | null;
  detailRaw: string;
}

const ENTRY_KEYS = new Set(['kind', 'phase', 'detail', 'at', 'strategy', 'seq']);

function normalizeEntry(raw: unknown): NormalizedEntry {
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) {
    return {
      kind: '',
      phase: 'exploit',
      detailSuffix: '',
      markers: new Map(),
      malformed: true,
      isExploitStep: true,
      atMs: null,
      seq: null,
      detailRaw: '',
    };
  }
  const entry = raw as Record<string, unknown>;
  // Read each field exactly once: a getter that flips between reads must
  // not be able to show the marker check a clean detail and the reason
  // builder a dirty one (or vice versa).
  const kindRaw = entry.kind;
  const phaseRaw = entry.phase;
  const detailRaw = entry.detail;
  const atRaw = entry.at;
  const strategyRaw = entry.strategy;
  const seqRaw = entry.seq;
  const kind = normalizeKind(kindRaw);
  // Fail closed: only an explicit "setup" phase is setup. "Setup",
  // " setup", null, ['setup'], … are all exploit-phase.
  const phase = phaseRaw === 'setup' ? 'setup' : 'exploit';
  const detail = cleanDetail(detailRaw);
  // Malformed = cannot positively verify what this entry was: a
  // non-string detail could hide a marker, a missing/unparseable `at`
  // breaks journal ordering, and unknown extra fields (e.g.
  // `impersonated: true` on an execute) are privilege the kind/phase
  // pair does not disclose. The SDK/journal producers emit exactly
  // {kind, phase, detail, at} with an ISO timestamp.
  const malformed =
    typeof detailRaw !== 'string' ||
    typeof atRaw !== 'string' ||
    Number.isNaN(Date.parse(atRaw)) ||
    Object.keys(entry).some((key) => !ENTRY_KEYS.has(key)) ||
    (strategyRaw !== undefined &&
      strategyRaw !== 'whale-transfer' &&
      strategyRaw !== 'treasurycap-mint') ||
    (seqRaw !== undefined &&
      (typeof seqRaw !== 'number' || !Number.isInteger(seqRaw) || seqRaw < 0));
  const markers = new Map<string, string>();
  if (typeof detailRaw === 'string') {
    for (const { pattern, marker, kind: markerKind } of DETAIL_MARKERS) {
      if (pattern.test(detailRaw) && !markers.has(markerKind)) {
        markers.set(markerKind, marker);
      }
    }
  }
  return {
    kind,
    phase,
    detailSuffix: detail ? ` (${detail})` : '',
    markers,
    malformed,
    isExploitStep: phase === 'exploit' && !NEUTRAL_KINDS.has(kind),
    strategy: typeof strategyRaw === 'string' ? strategyRaw : undefined,
    atMs:
      typeof atRaw === 'string' && !Number.isNaN(Date.parse(atRaw))
        ? Date.parse(atRaw)
        : null,
    seq:
      typeof seqRaw === 'number' && Number.isInteger(seqRaw) && seqRaw >= 0
        ? seqRaw
        : null,
    detailRaw: typeof detailRaw === 'string' ? detailRaw : '',
  };
}

function computeStampInner(
  taint: readonly TaintEntry[] | null | undefined,
  opts: StampOptions = {},
): Stamp {
  // Keyed by trigger identity so repeated entries dedupe to one reason.
  const triggers = new Map<string, Trigger>();
  const add = (key: string, severity: 'RED' | 'YELLOW', text: string) => {
    const existing = triggers.get(key);
    if (existing) existing.count += 1;
    else triggers.set(key, { severity, text, count: 1 });
  };
  let setupCheatcodes = 0;
  let exploitStepsTotal = 0;
  const exploitDigests = new Set<string>();
  // Network snapshot, read exactly once (getter-flip safe). Added as a
  // trigger BEFORE any early finish() so even a malformed-journal RED
  // on a testnet fork names its network.
  const networkRaw =
    opts !== null && typeof opts === 'object'
      ? (opts as Record<string, unknown>).network
      : undefined;
  const network: Network | undefined = isNetwork(networkRaw)
    ? networkRaw
    : undefined;
  if (networkRaw !== undefined && network === undefined) {
    add(
      'yellow:network-unknown',
      'YELLOW',
      `fork network ${describeValue(networkRaw)} is not a known network ` +
        '(mainnet | testnet | devnet) — cannot claim mainnet equivalence; rerun with the network recorded',
    );
  } else if (network !== undefined && network !== 'mainnet') {
    add(
      'yellow:non-mainnet-network',
      'YELLOW',
      `fork network is ${network}, not mainnet — this run proves ` +
        `nothing about mainnet state and cannot carry a GREEN ` +
        `mainnet-equivalence stamp (capped at YELLOW)`,
    );
  }
  const finish = (): Stamp => {
    const ordered = [...triggers.values()].sort((a, b) =>
      a.severity === b.severity ? 0 : a.severity === 'RED' ? -1 : 1,
    );
    const reasons = ordered.map((t) =>
      t.count > 1 ? `${t.text} (×${t.count})` : t.text,
    );
    const color: StampColor = ordered.some((t) => t.severity === 'RED')
      ? 'RED'
      : ordered.length > 0
        ? 'YELLOW'
        : 'GREEN';
    return {
      color,
      reasons,
      // Summary names the network whenever one was supplied; the
      // legacy no-network call keeps the historical summary verbatim.
      summary:
        network !== undefined
          ? `${network} fork — ${STAMP_SUMMARIES[color]}`
          : networkRaw !== undefined
            ? `unknown-network fork — ${STAMP_SUMMARIES[color]}`
            : STAMP_SUMMARIES[color],
      ...(network !== undefined ? { network } : {}),
      counts: {
        setupCheatcodes,
        exploitSteps: exploitStepsTotal,
        exploitDigests: [...exploitDigests],
      },
    };
  };

  if (taint !== null && taint !== undefined && !Array.isArray(taint)) {
    // A non-array journal proves nothing. Return RED rather than throw:
    // a caller that catches and defaults must never end up GREEN, and a
    // report must still render with an honest stamp.
    add(
      'red:malformed-journal',
      'RED',
      'malformed taint journal (not an array of entries) — cannot verify the exploit was permissionless',
    );
    return finish();
  }
  // Array.from, not .map: holes in a sparse journal must surface as
  // malformed entries, not be skipped.
  const entries = Array.from(taint ?? [], normalizeEntry);

  // Structured journal (Wave 7 provenance). An ephemeral actor's
  // execute is journal-only (not taint), so the phase-flip guard MUST
  // consult these too — otherwise a setup cheatcode interleaved
  // between two ordinary researcher txs stamps YELLOW instead of RED
  // (verified gap, post-0.1.1). Wave 8: the journal is graded
  // fail-closed like the taint log, not filtered to clean-looking
  // exploit executes. A journal-only deal/warp, an impersonated
  // execute-error, a non-boolean `impersonated`, an unrecognised
  // kind, or a malformed entry must never stamp GREEN just because
  // the taint log is clean (all verified GREEN before this fix).
  // Every field is snapshotted exactly once (getter-flip safe: the
  // old code read phase twice and seq/at up to four times, so a
  // flipping getter could validate as one value and store another).
  const journalRawEarly = (opts as Record<string, unknown> | undefined)?.journal;
  interface JournalEntryNorm {
    kind: string;
    /** Fail-closed like taint: only explicit 'setup' is setup. */
    phase: 'setup' | 'exploit';
    phaseRecorded: boolean;
    digest: string | null;
    /** true / false / 'unrecorded' (absent) / 'invalid' (truthy non-boolean). */
    impersonated: boolean | 'unrecorded' | 'invalid';
    atMs: number | null;
    seq: number | null;
    malformed: boolean;
    detailSuffix: string;
    markers: Map<string, string>;
    /** Fidelity kinds evidenced by targets/objectInputs. */
    fidelityKinds: Set<string>;
    /** Evidence via custom RPC client: true / false / invalid truthy. */
    customClient: boolean | 'invalid';
    index: number;
  }
  const JOURNAL_NEUTRAL_KINDS = new Set([
    'snapshot', 'revert', 'phase', 'create', 'attach', 'close',
    'resolve-objects', 'dynamic-field-closure',
    // Move compilation provenance (git-dependency fetch warning /
    // SUIFORGE_OFFLINE refusal): not an execution and not a cheatcode,
    // so it must neither downgrade the stamp nor be marker-graded
    // from the manifest paths/URLs its detail carries.
    'move-build',
  ]);
  const JOURNAL_EXEC_KINDS = new Set([
    'execute', 'execute-error', 'move-publish', 'move-upgrade',
  ]);
  // Journal kinds that are themselves privileged steps. 'ephemeral'
  // is funded by a deal and 'deal-merge' is part of one, so both
  // grade as deal when the accompanying taint entry is absent.
  const JOURNAL_PRIVILEGED_KIND: Record<string, string> = {
    impersonate: 'impersonate', deal: 'deal', 'deal-merge': 'deal',
    ephemeral: 'deal', warp: 'warp', advance: 'advance',
    epoch: 'epoch', randomness: 'randomness',
    'validator-read': 'validator-read',
    'denylist-read': 'denylist-read', 'bridge-read': 'bridge-read',
  };
  const journalEntries: JournalEntryNorm[] = [];
  if (journalRawEarly !== undefined && journalRawEarly !== null && !Array.isArray(journalRawEarly)) {
    add('red:malformed-journal-opt', 'RED',
      'malformed execution journal (not an array of entries) — cannot verify the exploit was permissionless');
  }
  if (Array.isArray(journalRawEarly)) {
    // Array.from: holes surface as malformed, not skipped.
    Array.from(journalRawEarly).forEach((raw, index) => {
      if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) {
        journalEntries.push({
          kind: '', phase: 'exploit', phaseRecorded: false, digest: null,
          impersonated: 'unrecorded', atMs: null, seq: null,
          malformed: true, detailSuffix: '', markers: new Map(), fidelityKinds: new Set(),
          customClient: false, index,
        });
        return;
      }
      const j = raw as Record<string, unknown>;
      const kindRaw = j.kind;
      const phaseRaw = j.phase;
      const digestRaw = j.digest;
      const impersonatedRaw = j.impersonated;
      const atRaw = j.at;
      const seqRaw = j.seq;
      const detailRaw = j.detail;
      const markers = new Map<string, string>();
      if (typeof detailRaw === 'string') {
        for (const { pattern, marker, kind: markerKind } of DETAIL_MARKERS) {
          if (pattern.test(detailRaw) && !markers.has(markerKind)) {
            markers.set(markerKind, marker);
          }
        }
      }
      const targetsRaw = j.targets;
      const objectInputsRaw = j.objectInputs;
      const customClientRaw = j.customClient;
      const fidelityKinds = new Set<string>();
      if (Array.isArray(targetsRaw)) {
        for (const t of Array.from(targetsRaw)) {
          if (typeof t !== 'string') continue;
          const m = /^0x0*([0-9a-fA-F]+)::([A-Za-z0-9_]+)::([A-Za-z0-9_]+)$/.exec(t.trim());
          if (!m) continue;
          const pkg = (m[1] ?? '').toLowerCase();
          const mod = (m[2] ?? '').toLowerCase();
          const fn = (m[3] ?? '').toLowerCase();
          if (pkg === '2' && mod === 'random') fidelityKinds.add('randomness');
          else if (pkg === '2' && mod === 'tx_context' && fn.includes('epoch')) fidelityKinds.add('epoch');
          else if (pkg === '2' && mod === 'validator') fidelityKinds.add('validator-read');
          else if (pkg === '2' && (mod === 'deny_list' || mod === 'coin_regulation' ||
                   (mod === 'coin' && fn.startsWith('deny_list')))) fidelityKinds.add('denylist-read');
          // Bridge package 0xb (any module: bridge/limiter/committee/…)
          // and the 0x2::bridge type module.
          else if (pkg === 'b' || (pkg === '2' && mod === 'bridge')) fidelityKinds.add('bridge-read');
        }
      }
      if (Array.isArray(objectInputsRaw)) {
        for (const o of Array.from(objectInputsRaw)) {
          const id = o !== null && typeof o === 'object' ? (o as Record<string, unknown>).id : null;
          if (typeof id !== 'string') continue;
          const short = id.trim().toLowerCase().replace(/^0x0+/, '0x');
          if (short === '0x8') fidelityKinds.add('randomness');
          else if (short === '0x7') fidelityKinds.add('epoch');
          else if (short === '0x5') fidelityKinds.add('validator-read');
          else if (short === '0x403') fidelityKinds.add('denylist-read');
          else if (short === '0x9') fidelityKinds.add('bridge-read');
        }
      }
      journalEntries.push({
        kind: normalizeKind(kindRaw),
        phase: phaseRaw === 'setup' ? 'setup' : 'exploit',
        phaseRecorded: phaseRaw === 'setup' || phaseRaw === 'exploit',
        digest:
          typeof digestRaw === 'string' && digestRaw !== '' ? digestRaw : null,
        impersonated:
          impersonatedRaw === true || impersonatedRaw === false
            ? impersonatedRaw
            : impersonatedRaw === undefined || impersonatedRaw === null
              ? 'unrecorded'
              : impersonatedRaw
                ? 'invalid'
                : false,
        atMs:
          typeof atRaw === 'string' && !Number.isNaN(Date.parse(atRaw))
            ? Date.parse(atRaw)
            : null,
        seq:
          typeof seqRaw === 'number' && Number.isInteger(seqRaw) && seqRaw >= 0
            ? seqRaw
            : null,
        malformed:
          (seqRaw !== undefined &&
            (typeof seqRaw !== 'number' || !Number.isInteger(seqRaw) || seqRaw < 0)) ||
          (digestRaw !== undefined && digestRaw !== null &&
            (typeof digestRaw !== 'string' || digestRaw === '')),
        detailSuffix: cleanDetail(detailRaw) ? ` (${cleanDetail(detailRaw)})` : '',
        markers,
        fidelityKinds,
        customClient:
          customClientRaw === true
            ? true
            : customClientRaw === undefined || customClientRaw === null ||
                customClientRaw === false
              ? false
              : 'invalid',
        index,
      });
    });
  }
  const journalExecs = journalEntries.filter(
    (e) => e.phase === 'exploit' && e.digest !== null && JOURNAL_EXEC_KINDS.has(e.kind),
  );

  // Duplicate seq values break the shared-counter contract (the SDK
  // assigns each taint/journal entry a unique seq): ordering between
  // the duplicates is unprovable, so a setup cheatcode tied with an
  // exploit step cannot be verified as setup. Fail closed.
  {
    const seenSeq = new Set<number>();
    let duplicateSeq = false;
    for (const seq of [
      ...entries.map((e) => e.seq),
      ...journalEntries.map((e) => e.seq),
    ]) {
      if (seq === null) continue;
      if (seenSeq.has(seq)) duplicateSeq = true;
      seenSeq.add(seq);
    }
    if (duplicateSeq) {
      add('red:duplicate-seq', 'RED',
        'duplicate seq values in the taint/journal provenance — entry ordering cannot be verified, so a setup-labelled cheatcode cannot be verified as setup');
    }
  }

  // Unified exploit-step markers from BOTH sources. The old guard
  // required interleaving within one source (taint array position,
  // or journal-before AND journal-after), so journal-exec ->
  // setup-deal -> taint-exec (and the mirror) stamped YELLOW, and
  // reordering the taint array hid interleaving its own seq/at
  // proved. Ordering key: shared seq when both sides carry it, else
  // timestamps, else same-source array position. A cross-source
  // timestamp tie with no seq is genuinely ambiguous (legacy
  // records) and proves neither side — current SDK entries always
  // carry seq, so the ambiguity cannot arise from a live run.
  interface OrderKey { seq: number | null; atMs: number | null; source: 'taint' | 'journal'; index: number }
  // Interleaving proven by ANY ordering counts (Track 8): a forged
  // seq cannot outvote timestamps that place the cheatcode between
  // exploit steps, and vice versa.
  const provenBefore = (a: OrderKey, b: OrderKey): boolean =>
    (a.seq !== null && b.seq !== null && a.seq < b.seq) ||
    (a.atMs !== null && b.atMs !== null && a.atMs < b.atMs) ||
    (a.source === b.source && a.index < b.index &&
      !(a.seq !== null && b.seq !== null && a.seq > b.seq) &&
      !(a.atMs !== null && b.atMs !== null && a.atMs > b.atMs));
  const provenAfter = (a: OrderKey, b: OrderKey): boolean =>
    (a.seq !== null && b.seq !== null && a.seq > b.seq) ||
    (a.atMs !== null && b.atMs !== null && a.atMs > b.atMs) ||
    (a.source === b.source && a.index > b.index &&
      !(a.seq !== null && b.seq !== null && a.seq < b.seq) &&
      !(a.atMs !== null && b.atMs !== null && a.atMs < b.atMs));
  const exploitMarkers: OrderKey[] = [
    ...entries.flatMap((entry, i) =>
      entry.isExploitStep
        ? [{ seq: entry.seq, atMs: entry.atMs, source: 'taint' as const, index: i }]
        : [],
    ),
    ...journalExecs.map((e) => ({
      seq: e.seq, atMs: e.atMs, source: 'journal' as const, index: e.index,
    })),
  ];
  const isInterleaved = (key: OrderKey): boolean =>
    exploitMarkers.some((m) => provenBefore(m, key)) &&
    exploitMarkers.some((m) => provenAfter(m, key));

  let exploitSteps = 0;
  const countedTaintDigests = new Set<string>();

  entries.forEach((entry, i) => {
    const { kind, phase, detailSuffix } = entry;
    const interleaved =
      phase === 'setup' &&
      isInterleaved({ seq: entry.seq, atMs: entry.atMs, source: 'taint', index: i });
    if (entry.isExploitStep) {
      // Count each proven transaction once: duplicate taint entries
      // carrying the same digest are one step, and that digest is
      // part of counts.exploitDigests even without a journal.
      const digestMatch = /\bdigest=([^\s)]+)/.exec(entry.detailRaw);
      const digest = digestMatch && digestMatch[1] !== 'unknown' ? digestMatch[1] : null;
      if (digest) {
        if (!countedTaintDigests.has(digest)) exploitSteps += 1;
        countedTaintDigests.add(digest);
        exploitDigests.add(digest);
      } else {
        exploitSteps += 1;
      }
    }

    if (entry.malformed) {
      add(
        'red:malformed',
        'RED',
        'malformed taint entry in the journal — cannot verify the exploit was permissionless',
      );
    }

    // Privileged kinds for this entry: its own kind (if a cheatcode)
    // plus any detail markers, each counted once per entry.
    const cheatKinds = new Map<string, string | null>();
    if (
      EXPLOIT_RED_KINDS.has(kind) ||
      EXPLOIT_YELLOW_KINDS.has(kind) ||
      SETUP_YELLOW_KINDS.has(kind)
    ) {
      cheatKinds.set(kind, null);
    }
    for (const [markerKind, marker] of entry.markers) {
      if (!cheatKinds.has(markerKind)) cheatKinds.set(markerKind, marker);
    }
    if (phase === 'setup' && !interleaved) setupCheatcodes += cheatKinds.size;
    for (const [cheatKind, marker] of cheatKinds) {
      const via = marker ? ` (detail marker "${marker}")` : '';
      if (phase === 'exploit' && EXPLOIT_YELLOW_KINDS.has(cheatKind)) {
        add(
          `yellow:exploit:${cheatKind}`,
          'YELLOW',
          `exploit-phase ${cheatKind}${via} — ${EXPLOIT_YELLOW_WHY[cheatKind]}${detailSuffix}`,
        );
      } else if (phase === 'exploit') {
        add(
          `red:${cheatKind}`,
          'RED',
          `exploit-phase ${cheatKind}${via} — ${RED_WHY[cheatKind]}${detailSuffix}`,
        );
      } else if (interleaved && EXPLOIT_YELLOW_KINDS.has(cheatKind)) {
        // A setup-labelled YELLOW-kind read (0x5/0x403) interleaved
        // in the exploit grades exactly like an exploit-phase one:
        // YELLOW, never laundered to GREEN and never inflated to RED.
        add(
          `yellow:exploit:${cheatKind}`,
          'YELLOW',
          `setup-labelled ${cheatKind}${via} after exploit steps began — ${EXPLOIT_YELLOW_WHY[cheatKind]}${detailSuffix}`,
        );
      } else if (interleaved) {
        add(
          `red:interleaved:${cheatKind}`,
          'RED',
          `setup-labelled ${cheatKind}${via} after exploit steps began — phase flip cannot launder a mid-exploit cheatcode; ${RED_WHY[cheatKind]}${detailSuffix}`,
        );
      } else {
        const whyKey =
          cheatKind === 'deal' && entry.strategy
            ? `deal:${entry.strategy}`
            : cheatKind;
        add(
          `yellow:setup:${whyKey}`,
          'YELLOW',
          `setup-phase ${cheatKind}${via} — ${SETUP_WHY[whyKey] ?? SETUP_WHY[cheatKind]}${detailSuffix}`,
        );
      }
    }

    const known =
      NEUTRAL_KINDS.has(kind) ||
      kind === 'execute' ||
      EXPLOIT_RED_KINDS.has(kind) ||
      EXPLOIT_YELLOW_KINDS.has(kind);
    if (!known) {
      // GREEN means exploit `execute` only; anything we cannot classify
      // cannot be verified permissionless. The kind string is flattened
      // so it cannot forge a stamp line in the rendered reasons.
      const shown = displayString(kind) || '(missing)';
      if (phase === 'exploit') {
        add(
          `red:unknown:${shown}`,
          'RED',
          `unrecognised exploit-phase kind "${shown}" — cannot verify it is permissionless${detailSuffix}`,
        );
      } else if (interleaved) {
        add(
          `red:interleaved:unknown:${shown}`,
          'RED',
          `setup-labelled unrecognised kind "${shown}" after exploit steps began — cannot verify it is permissionless${detailSuffix}`,
        );
      } else {
        if (!interleaved) setupCheatcodes += 1;
        add(
          `yellow:setup:unknown:${shown}`,
          'YELLOW',
          `unrecognised setup-phase kind "${shown}" — starting state may differ from mainnet${detailSuffix}`,
        );
      }
    }

  });

  // Grade the journal itself (Wave 8). Legitimate runs record each
  // privileged step in BOTH logs (taint + journal deal/warp/advance,
  // impersonated execute in both), so a journal entry already
  // represented in taint (same privileged kind + phase, or same
  // digest) is not double-counted or double-reasoned; a journal-only
  // privileged step grades exactly like its taint counterpart.
  const taintKindPhase = new Set(entries.map((e) => `${e.kind}:${e.phase}`));
  const taintMarkerKindPhase = new Set<string>();
  for (const e of entries) {
    for (const markerKind of e.markers.keys()) {
      taintMarkerKindPhase.add(`${markerKind}:${e.phase}`);
    }
  }
  const representedInTaint = (kind: string, phase: string): boolean =>
    taintKindPhase.has(`${kind}:${phase}`) ||
    taintMarkerKindPhase.has(`${kind}:${phase}`);
  for (const e of journalEntries) {
    if (e.malformed) {
      add('red:malformed-journal-entry', 'RED',
        'malformed execution-journal entry — cannot verify the exploit was permissionless');
    }
    // Custom RPC client (injected opts.client / fork.client assignment,
    // or an execute flagged customClient): evidence is client-asserted,
    // not engine-verified. YELLOW cap in ANY phase — the whole run's
    // reads/digests may be fabricated, so GREEN must not be claimed;
    // not RED, which is reserved for privileged exploit steps.
    if (e.kind === 'custom-client' || e.customClient === true) {
      add('yellow:custom-client', 'YELLOW',
        'custom RPC client used — execution/read evidence is client-asserted, not engine-verified (a custom client can fabricate digests/balances without touching the fork engine); stamp capped at YELLOW, rerun with the stock client for GREEN');
      // The disclosure entry itself is fully graded by the YELLOW cap;
      // a flagged EXECUTE entry still grades below (impersonation /
      // fidelity markers on it must stay RED).
      if (e.kind === 'custom-client') continue;
    }
    if (e.customClient === 'invalid') {
      add('yellow:custom-client', 'YELLOW',
        'custom RPC client flag on a journal entry is malformed — cannot verify the evidence was engine-verified; stamp capped at YELLOW, rerun with the stock client for GREEN');
    }
    const privilegedKind = JOURNAL_PRIVILEGED_KIND[e.kind];
    const interleaved =
      e.phase === 'setup' &&
      isInterleaved({ seq: e.seq, atMs: e.atMs, source: 'journal', index: e.index });
    if (JOURNAL_EXEC_KINDS.has(e.kind)) {
      if (!e.phaseRecorded) {
        add('yellow:journal-phase-unrecorded', 'YELLOW',
          'execution-journal entry has no recorded phase — cannot verify it was setup or exploit; re-run with current suiforge');
      }
      if (e.kind === 'execute' && e.digest === null) {
        add('yellow:journal-execute-no-digest', 'YELLOW',
          'execution-journal execute entry has no digest — that step is not proven');
      }
      if (e.impersonated === 'invalid') {
        add('red:journal-impersonated-invalid', 'RED',
          `exploit-phase execute with non-boolean impersonated flag${e.digest ? ` (digest ${displayString(e.digest)})` : ''} — cannot verify sender consent was not manufactured`);
      } else if (e.impersonated === true) {
        if (e.phase === 'exploit') {
          // Dedupe against the taint impersonated-execute entry for
          // the same digest: one reason, already counted as a step.
          if (!(e.digest && countedTaintDigests.has(e.digest) &&
                representedInTaint('impersonate', 'exploit'))) {
            add('red:journal-impersonated', 'RED',
              `exploit-phase impersonated execute${e.digest ? ` (digest ${displayString(e.digest)})` : ''} — ${RED_WHY.impersonate}`);
          }
        } else if (interleaved) {
          add('red:journal-interleaved-impersonated', 'RED',
            `setup-labelled impersonated execute after exploit steps began — phase flip cannot launder a mid-exploit cheatcode; ${RED_WHY.impersonate}`);
        } else if (
          !representedInTaint('impersonate', 'setup') &&
          // A setup deal's execute is impersonated by construction and
          // its taint reason already says consent was manufactured.
          !representedInTaint('deal', 'setup')
        ) {
          setupCheatcodes += 1;
          add('yellow:setup:impersonate', 'YELLOW',
            `setup-phase impersonate — ${SETUP_WHY.impersonate}${e.detailSuffix}`);
        }
      } else if (e.impersonated === 'unrecorded' && e.kind !== 'move-publish' && e.kind !== 'move-upgrade') {
        add('yellow:journal-impersonated-unrecorded', 'YELLOW',
          'execution-journal execute entry does not record whether the sender was impersonated — cannot verify it was permissionless; re-run with current suiforge');
      }
      for (const fk of e.fidelityKinds) {
        if (!e.markers.has(fk)) e.markers.set(fk, 'journal target/object input');
      }
      // Detail markers riding on a journal execute grade like taint.
      for (const [markerKind, marker] of e.markers) {
        if (markerKind === 'impersonate' && e.impersonated === true) continue;
        if (representedInTaint(markerKind, e.phase)) continue;
        const via = ` (detail marker "${marker}")`;
        if ((e.phase === 'exploit' || interleaved) && EXPLOIT_YELLOW_KINDS.has(markerKind)) {
          // Interleaved setup-labelled YELLOW-kind read (0x5/0x403)
          // grades like an exploit-phase one: YELLOW, not RED.
          add(`yellow:exploit:${markerKind}`, 'YELLOW',
            `${e.phase === 'exploit' ? 'exploit-phase' : 'setup-labelled'} ${markerKind}${via}${e.phase === 'exploit' ? '' : ' after exploit steps began'} — ${EXPLOIT_YELLOW_WHY[markerKind]}${e.detailSuffix}`);
        } else if (e.phase === 'exploit' || interleaved) {
          add(`red:${markerKind}`, 'RED',
            `exploit-phase ${markerKind}${via} — ${RED_WHY[markerKind]}${e.detailSuffix}`);
        } else {
          setupCheatcodes += 1;
          add(`yellow:setup:${markerKind}`, 'YELLOW',
            `setup-phase ${markerKind}${via} — ${SETUP_WHY[markerKind]}${e.detailSuffix}`);
        }
      }
    } else if (privilegedKind) {
      if (representedInTaint(privilegedKind, e.phase) && !interleaved) {
        // Already graded from taint; do not double-count.
      } else if (e.phase === 'exploit' && EXPLOIT_YELLOW_KINDS.has(privilegedKind)) {
        add(`yellow:exploit:${privilegedKind}`, 'YELLOW',
          `exploit-phase ${privilegedKind} — ${EXPLOIT_YELLOW_WHY[privilegedKind]}${e.detailSuffix}`);
      } else if (e.phase === 'exploit') {
        add(`red:${privilegedKind}`, 'RED',
          `exploit-phase ${privilegedKind} — ${RED_WHY[privilegedKind]}${e.detailSuffix}`);
      } else if (interleaved && EXPLOIT_YELLOW_KINDS.has(privilegedKind)) {
        add(`yellow:exploit:${privilegedKind}`, 'YELLOW',
          `setup-labelled ${privilegedKind} after exploit steps began — ${EXPLOIT_YELLOW_WHY[privilegedKind]}${e.detailSuffix}`);
      } else if (interleaved) {
        add(`red:interleaved:${privilegedKind}`, 'RED',
          `setup-labelled ${privilegedKind} after exploit steps began — phase flip cannot launder a mid-exploit cheatcode; ${RED_WHY[privilegedKind]}${e.detailSuffix}`);
      } else {
        setupCheatcodes += 1;
        add(`yellow:setup:${privilegedKind}`, 'YELLOW',
          `setup-phase ${privilegedKind} — ${SETUP_WHY[privilegedKind]}${e.detailSuffix}`);
      }
    } else if (!JOURNAL_NEUTRAL_KINDS.has(e.kind)) {
      const shown = displayString(e.kind) || '(missing)';
      if (e.phase === 'exploit' || interleaved) {
        add(`red:journal-unknown:${shown}`, 'RED',
          `unrecognised exploit-phase journal kind "${shown}" — cannot verify it is permissionless${e.detailSuffix}`);
      } else {
        setupCheatcodes += 1;
        add(`yellow:journal-unknown:${shown}`, 'YELLOW',
          `unrecognised setup-phase journal kind "${shown}" — starting state may differ from mainnet${e.detailSuffix}`);
      }
    }
  }

  // Wave 7 provenance: structured journal executions are proven steps.
  // An impersonated execute appears in BOTH taint (digest in detail)
  // and journal — count it once (countedTaintDigests, exploit only).
  const journalRaw = journalRawEarly;
  for (const e of journalExecs) {
    const digest = e.digest as string;
    if (!countedTaintDigests.has(digest) && !exploitDigests.has(digest)) {
      exploitSteps += 1;
    }
    exploitDigests.add(digest);
  }
  exploitStepsTotal = exploitSteps;
  if (exploitSteps === 0) {
    // Journal-aware counting is proven (Wave 7); the legacy taint-only
    // call cannot see ephemeral executes (journal-only), so its
    // wording must not claim nothing was proven — it must name the
    // blind spot and the fix.
    add(
      'yellow:no-exploit',
      'YELLOW',
      Array.isArray(journalRaw)
        ? 'no exploit-phase steps recorded — nothing is proven yet'
        : 'no exploit-phase steps recorded in the taint journal — nothing is proven yet from taint alone (pass opts.journal for journal-aware exploit-step counting; ephemeral executes are journal-only)',
    );
  }

  // Continuity (Wave 9, provenance stamps only): a revert between
  // exploit steps means the steps did not run in one continuous
  // state — tx2 did not see tx1's writes. The aggregate/per-test
  // stamp must not read that as one GREEN sequence. Legacy
  // whole-journal stamps (no provenance) keep the historical
  // snapshot/revert-neutral grading for backward compatibility.
  if ((opts as Record<string, unknown> | undefined)?.requireContinuousState === true) {
    const revertKeys: OrderKey[] = [
      ...entries.flatMap((entry, i) =>
        entry.kind === 'revert'
          ? [{ seq: entry.seq, atMs: entry.atMs, source: 'taint' as const, index: i }]
          : [],
      ),
      ...journalEntries
        .filter((e) => e.kind === 'revert')
        .map((e) => ({ seq: e.seq, atMs: e.atMs, source: 'journal' as const, index: e.index })),
    ];
    if (revertKeys.some((k) => isInterleaved(k))) {
      add('yellow:revert-between-exploit-steps', 'YELLOW',
        'a state revert sits between exploit steps — the steps ran in separately-reverted states, not one continuous sequence; per-test stamps are authoritative');
    }
  }

  // Stale pin. Snapshot each option exactly once (getter-flip safe).
  // checkpointAgeMs (the checkpoint's own age) and pinnedAt (the pinned
  // checkpoint's timestamp) are both checked when both are supplied: the staler
  // source wins, so a fresh-looking value cannot mask a stale one.
  // Freshness must be positively verifiable — unparseable, negative,
  // infinite, or far-future pin ages are YELLOW, never silently GREEN.
  const optsObj: Record<string, unknown> =
    opts !== null && typeof opts === 'object'
      ? (opts as Record<string, unknown>)
      : {};
  if (opts !== undefined && (opts === null || typeof opts !== 'object')) {
    add(
      'yellow:pin-options',
      'YELLOW',
      'stamp options are malformed — cannot verify the pin is fresh; re-pin + rerun',
    );
  }
  const staleAfterRaw = optsObj.staleAfterMs;
  const nowRaw = optsObj.now;
  const checkpointAgeRaw = optsObj.checkpointAgeMs;
  const pinnedAtRaw = optsObj.pinnedAt;

  const staleAfterMs =
    typeof staleAfterRaw === 'number' &&
    Number.isFinite(staleAfterRaw) &&
    staleAfterRaw >= 0
      ? staleAfterRaw
      : DEFAULT_STALE_AFTER_MS;
  let now = Date.now();
  if (nowRaw !== undefined) {
    if (typeof nowRaw === 'number' && Number.isFinite(nowRaw) && nowRaw > 0) {
      now = nowRaw;
    } else {
      add(
        'yellow:pin-now',
        'YELLOW',
        'stamp "now" is malformed — cannot verify the pin is fresh; re-pin + rerun',
      );
    }
  }

  const pinAges: number[] = [];
  if (checkpointAgeRaw !== undefined) {
    if (
      typeof checkpointAgeRaw === 'number' &&
      Number.isFinite(checkpointAgeRaw) &&
      checkpointAgeRaw >= 0
    ) {
      pinAges.push(checkpointAgeRaw);
    } else if (checkpointAgeRaw === Number.POSITIVE_INFINITY) {
      pinAges.push(Number.POSITIVE_INFINITY);
    } else {
      add(
        'yellow:pin-age-invalid',
        'YELLOW',
        `checkpoint age ${describeValue(checkpointAgeRaw)} is invalid — cannot verify the pin is fresh; re-pin + rerun`,
      );
    }
  }
  if (pinnedAtRaw !== undefined) {
    const pinnedMs = parsePinnedAt(pinnedAtRaw);
    if (pinnedMs === null) {
      add(
        'yellow:pin-unparseable',
        'YELLOW',
        `pin time ${describeValue(pinnedAtRaw)} is unparseable — cannot verify the pin is fresh; re-pin + rerun`,
      );
    } else if (pinnedMs - now > FUTURE_PIN_SKEW_MS) {
      add(
        'yellow:pin-future',
        'YELLOW',
        `pin time is ${formatAge(pinnedMs - now)} in the future — cannot verify the pin is fresh; re-pin + rerun`,
      );
    } else {
      pinAges.push(Math.max(0, now - pinnedMs));
    }
  }
  const forkedAtRaw = optsObj.forkedAtCheckpoint;
  if (
    forkedAtRaw !== undefined &&
    !(typeof forkedAtRaw === 'number' && Number.isSafeInteger(forkedAtRaw) && forkedAtRaw > 0)
  ) {
    add('yellow:pin-unknown', 'YELLOW',
      'actual forked-at checkpoint was not recorded — pin provenance is unverified; re-pin + rerun');
  }
  if (checkpointAgeRaw === undefined && pinnedAtRaw === undefined) {
    add('yellow:pin-unverified', 'YELLOW',
      'pin freshness was not supplied — cannot verify the pin is fresh; re-pin + rerun');
  }
  const pinAgeMs = pinAges.length > 0 ? Math.max(...pinAges) : null;
  if (pinAgeMs !== null && pinAgeMs > staleAfterMs) {
    add(
      'yellow:stale-pin',
      'YELLOW',
      `stale pin: pinned checkpoint is ${
        Number.isFinite(pinAgeMs) ? formatAge(pinAgeMs) : 'infinitely'
      } old (> ${formatAge(staleAfterMs)}) — ${network ?? 'mainnet'} state has moved; re-pin + rerun`,
    );
  }

  const pinnedCpRaw = optsObj.pinnedCheckpoint;
  const requestedCpRaw = optsObj.requestedCheckpoint;
  const validCp = (v: unknown): v is number =>
    typeof v === 'number' && Number.isSafeInteger(v) && v > 0;
  if (pinnedCpRaw !== undefined && pinnedCpRaw !== null) {
    if (!validCp(pinnedCpRaw)) {
      add('yellow:pin-checkpoint-invalid', 'YELLOW',
        'pinned checkpoint in the record is invalid — pin provenance is unverified; re-pin + rerun');
    } else if (validCp(forkedAtRaw) && pinnedCpRaw !== forkedAtRaw) {
      add('yellow:pin-mismatch', 'YELLOW',
        `record claims pinned checkpoint ${pinnedCpRaw} but the fork actually ran at ${forkedAtRaw} — amounts/state are those of the forked-at checkpoint; re-pin + rerun`);
    }
  }
  if (requestedCpRaw !== undefined && requestedCpRaw !== null) {
    if (!validCp(requestedCpRaw)) {
      add('yellow:requested-checkpoint-invalid', 'YELLOW',
        'requested checkpoint in the record is invalid — pin provenance is unverified; re-pin + rerun');
    } else if (validCp(forkedAtRaw) && requestedCpRaw !== forkedAtRaw) {
      add('yellow:requested-mismatch', 'YELLOW',
        `config requested checkpoint ${requestedCpRaw} but the fork actually ran at ${forkedAtRaw}; re-pin + rerun`);
    }
  }
  if (optsObj.seedManifestVerified === false || optsObj.seedManifestVerified === null) {
    add('yellow:seed-manifest-unknown', 'YELLOW',
      'seed manifest is unknown/unverified — seed-bounded reads (balances, enumeration) cannot be trusted (N8); restart the fork for a verified manifest and rerun');
  } else if (optsObj.seedManifestVerified !== undefined && optsObj.seedManifestVerified !== true) {
    add('yellow:seed-manifest-unknown', 'YELLOW',
      'seed manifest verification flag is malformed — seed-bounded reads cannot be trusted (N8); rerun');
  }
  if (optsObj.customClientUsed === true) {
    add('yellow:custom-client', 'YELLOW',
      'custom RPC client used — execution/read evidence is client-asserted, not engine-verified (a custom client can fabricate digests/balances without touching the fork engine); stamp capped at YELLOW, rerun with the stock client for GREEN');
  } else if (
    optsObj.customClientUsed !== undefined &&
    optsObj.customClientUsed !== false &&
    optsObj.customClientUsed !== null
  ) {
    add('yellow:custom-client', 'YELLOW',
      'custom RPC client flag is malformed — cannot verify the evidence was engine-verified; stamp capped at YELLOW, rerun with the stock client for GREEN');
  }
  if (optsObj.engineBinaryPinned === false) {
    add('yellow:engine-unpinned', 'YELLOW',
      'engine binary is not the pinned build — execution fidelity is that of a user-named binary; rerun with the pinned engine');
  }
  if (optsObj.attached === true) {
    add('yellow:attached', 'YELLOW',
      'attached to a fork this process did not boot — pre-attach state and any pre-attach cheatcodes are not in this run\'s journal, so the starting state is unproven; rerun on an owned fork for a GREEN-eligible stamp');
  } else if (optsObj.attached !== undefined && optsObj.attached !== false && optsObj.attached !== null) {
    add('yellow:attached-malformed', 'YELLOW',
      'attached flag in the record is malformed — cannot verify the fork was owned; rerun');
  }
  if (journalRawEarly === null) {
    add('yellow:journal-absent', 'YELLOW',
      'execution journal was not recorded — exploit steps cannot be cross-checked against the taint log; rerun');
  }

  return finish();
}

// ---------------------------------------------------------------------------
// Per-test provenance stamps (Wave 9)
// ---------------------------------------------------------------------------

function isIndexRange(v: unknown, len: number): v is [number, number] {
  return (
    Array.isArray(v) && v.length === 2 &&
    Number.isSafeInteger(v[0]) && Number.isSafeInteger(v[1]) &&
    (v[0] as number) >= 0 && (v[1] as number) >= (v[0] as number) &&
    (v[1] as number) <= len
  );
}

function seqRangeOf(entries: readonly unknown[]): [number, number] | null {
  let lo: number | null = null;
  let hi: number | null = null;
  for (const e of entries) {
    const seq = e !== null && typeof e === 'object'
      ? (e as Record<string, unknown>).seq : undefined;
    if (typeof seq === 'number' && Number.isInteger(seq) && seq >= 0) {
      lo = lo === null ? seq : Math.min(lo, seq);
      hi = hi === null ? seq : Math.max(hi, seq);
    }
  }
  return lo === null || hi === null ? null : [lo, hi];
}

function seqRangeMatches(
  claimed: unknown,
  entries: readonly unknown[],
): boolean {
  const actual = seqRangeOf(entries);
  if (claimed === null || claimed === undefined) return actual === null;
  return (
    Array.isArray(claimed) && claimed.length === 2 &&
    actual !== null && claimed[0] === actual[0] && claimed[1] === actual[1]
  );
}

/**
 * Stamp each test from its own journal/taint slice. Malformed
 * provenance (out-of-bounds/overlapping ranges, seq-range mismatch,
 * incomplete capture) fails closed: that test stamps at most YELLOW
 * with the reason named — a forged slice must never launder a test
 * to GREEN while the aggregate (full journal) disagrees.
 */
export function computePerTestStamps(
  taint: readonly TaintEntry[] | null | undefined,
  journal: readonly StampJournalEntry[] | null | undefined,
  provenance: readonly TestProvenance[],
  opts: StampOptions = {},
): { perTest: PerTestStamp[]; problems: string[] } {
  const taintArr = Array.isArray(taint) ? taint : [];
  const journalArr = Array.isArray(journal) ? journal : [];
  const problems: string[] = [];
  const seenJournal: [number, number][] = [];
  const seenTaint: [number, number][] = [];
  const overlaps = (ranges: [number, number][], r: [number, number]) =>
    r[1] > r[0] && ranges.some(([a, b]) => r[0] < b && a < r[1]);
  const perTest: PerTestStamp[] = [];
  for (const raw of Array.from(provenance ?? [])) {
    const prov = (raw ?? {}) as TestProvenance;
    const testId = typeof prov.testId === 'string' && prov.testId ? prov.testId : '(unknown test)';
    const testName = typeof prov.testName === 'string' && prov.testName ? prov.testName : testId;
    const issues: string[] = [];
    const jRange = prov.journalIndexRange;
    const tRange = prov.taintIndexRange;
    if (!isIndexRange(jRange, journalArr.length)) issues.push('journal index range is invalid or out of bounds');
    if (!isIndexRange(tRange, taintArr.length)) issues.push('taint index range is invalid or out of bounds');
    if (issues.length === 0) {
      if (overlaps(seenJournal, jRange) || overlaps(seenTaint, tRange)) {
        issues.push('provenance ranges overlap another test');
      }
      seenJournal.push(jRange);
      seenTaint.push(tRange);
      if (!seqRangeMatches(prov.journalSeqRange, journalArr.slice(jRange[0], jRange[1]))) {
        issues.push('journal seq range does not match the journal slice');
      }
      if (!seqRangeMatches(prov.taintSeqRange, taintArr.slice(tRange[0], tRange[1]))) {
        issues.push('taint seq range does not match the taint slice');
      }
    }
    if (prov.complete === false) issues.push('provenance capture was incomplete (journal/taint identity changed mid-test)');
    const sliceTaint = isIndexRange(tRange, taintArr.length) ? taintArr.slice(tRange[0], tRange[1]) : [];
    const sliceJournal = isIndexRange(jRange, journalArr.length) ? journalArr.slice(jRange[0], jRange[1]) : [];
    const stamp = computeStampInner(sliceTaint, {
      ...opts,
      journal: sliceJournal,
      provenance: undefined,
      requireContinuousState: true,
    });
    stamp.scope = 'per-test';
    if (issues.length > 0) {
      problems.push(`${testName}: ${issues.join('; ')}`);
      if (stamp.color === 'GREEN') stamp.color = 'YELLOW';
      stamp.summary = STAMP_SUMMARIES[stamp.color];
      stamp.reasons = [
        ...stamp.reasons,
        `per-test provenance for ${displayString(testName)} cannot be verified (${issues.join('; ')}) — slice stamp is not GREEN-eligible`,
      ];
    }
    perTest.push({ testId, testName, stamp, provenance: prov });
  }
  return { perTest, problems };
}

/**
 * Mainnet-equivalence stamp. Without `opts.provenance` this is the
 * legacy whole-journal stamp (backward compatible: old records and
 * old callers grade exactly as before, snapshot/revert neutral).
 * With provenance, the result is the aggregate stamp over ALL tests
 * (scope 'aggregate', per-test stamps in `perTest`): exploit steps
 * contributed by two or more tests separated by a harness revert
 * downgrade the aggregate to at most YELLOW — separately-reverted
 * states must never aggregate into one GREEN sequence. A single
 * contributing test (or shared-state tests with no revert between
 * them) keeps its colour, still labelled aggregate.
 */
export function computeStamp(
  taint: readonly TaintEntry[] | null | undefined,
  opts: StampOptions = {},
): Stamp {
  const provenance = (opts as Record<string, unknown> | undefined)?.provenance;
  if (provenance === undefined || provenance === null) {
    return computeStampInner(taint, opts);
  }
  const journal = Array.isArray(opts.journal) ? opts.journal : [];
  const taintArr = Array.isArray(taint) ? taint : [];
  // Counts from the full journal (must match the record as a whole).
  const full = computeStampInner(taint, {
    ...opts,
    provenance: undefined,
    requireContinuousState: true,
  });
  if (!Array.isArray(provenance)) {
    full.scope = 'aggregate';
    full.perTest = [];
    if (full.color === 'GREEN') full.color = 'YELLOW';
    full.summary = STAMP_SUMMARIES[full.color];
    full.reasons = [
      ...full.reasons,
      'per-test provenance is malformed (not an array) — test boundaries cannot be verified, so the aggregate is not GREEN-eligible',
    ];
    return full;
  }
  const { perTest, problems } = computePerTestStamps(taint, journal, provenance, opts);
  // Entries outside every test slice (pre-run harness steps, or —
  // in a forged record — entries a slice tried to exclude) are
  // graded as their own segment, so segmentation cannot hide them.
  const covered = (ranges: unknown[], len: number) => {
    const set = new Set<number>();
    for (const r of ranges) {
      if (isIndexRange(r, len)) for (let i = r[0]; i < r[1]; i++) set.add(i);
    }
    return set;
  };
  const coveredJournal = covered(provenance.map((p) => p?.journalIndexRange), journal.length);
  const coveredTaint = covered(provenance.map((p) => p?.taintIndexRange), taintArr.length);
  const outsideTaint = taintArr.filter((_, i) => !coveredTaint.has(i));
  const outsideJournal = journal.filter((_, i) => !coveredJournal.has(i));
  const outside = computeStampInner(outsideTaint, {
    ...opts,
    journal: outsideJournal,
    provenance: undefined,
    requireContinuousState: true,
  });
  // The outside segment's "no exploit steps" is not a downgrade when
  // tests did prove steps (pre-run create/attach entries live there);
  // its other reasons (setup cheatcode before the run, malformed
  // entries, attached, stale pin) still count.
  const outsideReasons = outside.reasons.filter(
    (r) => !/^no exploit-phase steps recorded/.test(r),
  );
  const outsideColor: StampColor =
    outside.color === 'RED' ? 'RED' : outsideReasons.length > 0 ? 'YELLOW' : 'GREEN';

  const contributing = perTest.filter(
    (p) => (p.stamp.counts?.exploitSteps ?? 0) > 0 || p.stamp.color === 'RED',
  );
  // A revert after any contributing test but the last (in provenance
  // order) separates the contributing sequences into distinct states.
  const separated = contributing.slice(0, -1).some((p) => p.provenance?.reverted === true);
  const rank: Record<StampColor, number> = { GREEN: 0, YELLOW: 1, RED: 2 };
  let color: StampColor = outsideColor;
  for (const p of contributing) {
    if (rank[p.stamp.color] > rank[color]) color = p.stamp.color;
  }
  const reasons: string[] = [];
  if (contributing.length > 1 && separated) {
    if (color === 'GREEN') color = 'YELLOW';
    reasons.push(
      `aggregate across ${contributing.length} separately-reverted tests (${contributing.map((p) => displayString(p.testName)).join(', ')}) — not one continuous sequence; the aggregate is not GREEN-eligible and per-test stamps are authoritative`,
    );
  }
  if (problems.length > 0) {
    if (color === 'GREEN') color = 'YELLOW';
    reasons.push(
      `per-test provenance cannot be fully verified (${problems.map((x) => displayString(x)).join('; ')}) — aggregate is not GREEN-eligible`,
    );
  }
  if (contributing.length === 0 && (outside.counts?.exploitSteps ?? 0) === 0) {
    if (color === 'GREEN') color = 'YELLOW';
    reasons.push('no exploit-phase steps recorded in any test — nothing is proven yet');
  }
  for (const r of outsideReasons) {
    if (!reasons.includes(r)) reasons.push(r);
  }
  for (const p of contributing) {
    for (const r of p.stamp.reasons) {
      const prefixed = `[${displayString(p.testName)}] ${r}`;
      if (!reasons.includes(prefixed)) reasons.push(prefixed);
    }
  }
  return {
    color,
    reasons,
    summary: STAMP_SUMMARIES[color],
    counts: full.counts,
    scope: 'aggregate',
    perTest,
  };
}

const STAMP_EMOJI: Record<StampColor, string> = {
  GREEN: '🟢',
  YELLOW: '🟡',
  RED: '🔴',
};

export function formatStamp(stamp: Stamp): string {
  // Snapshot fields exactly once; fail closed on a malformed stamp:
  // never render an unknown colour green, and a GREEN stamp carrying
  // downgrade reasons is contradictory — render it YELLOW.
  const rawColor =
    stamp !== null && typeof stamp === 'object' ? stamp.color : undefined;
  const rawSummary =
    stamp !== null && typeof stamp === 'object' ? stamp.summary : undefined;
  const rawReasons =
    stamp !== null && typeof stamp === 'object' ? stamp.reasons : undefined;
  const rawNetwork =
    stamp !== null && typeof stamp === 'object'
      ? (stamp as unknown as Record<string, unknown>).network
      : undefined;
  const reasons = Array.isArray(rawReasons)
    ? rawReasons
        .filter((r): r is string => typeof r === 'string' && r.trim() !== '')
        .map((r) => r.replace(/\s+/g, ' ').trim())
    : [];
  let color: StampColor =
    rawColor === 'GREEN' || rawColor === 'YELLOW' ? rawColor : 'RED';
  if (color === 'GREEN' && reasons.length > 0) color = 'YELLOW';
  // A stored/forged GREEN naming a non-mainnet (or invalid) network is
  // a contradiction — GREEN is mainnet equivalence. Render YELLOW.
  if (color === 'GREEN' && rawNetwork !== undefined && rawNetwork !== 'mainnet') {
    color = 'YELLOW';
  }
  const summary =
    typeof rawSummary === 'string' && rawSummary.trim() !== '' && color === rawColor
      ? rawSummary.replace(/\s+/g, ' ').trim()
      : isNetwork(rawNetwork)
        ? `${rawNetwork} fork — ${STAMP_SUMMARIES[color]}`
        : STAMP_SUMMARIES[color];
  const head = `${STAMP_EMOJI[color]} ${color} — ${summary}`;
  return reasons.length === 0
    ? head
    : [head, ...reasons.map((r) => `  - ${r}`)].join('\n');
}
