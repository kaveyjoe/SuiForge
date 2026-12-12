// Mainnet-equivalence stamp (Builder H).
//
// Answers one question from the taint journal alone: does a passing fork
// PoC prove the same thing on mainnet? See DECISION §3 (fidelity contract)
// //
//   GREEN   exploit phase is plain `execute` only — permissionless, own
//           funded account, no cheatcodes, and no *detected* randomness/
//           system/epoch dependence. Transitive dependence is checked
//           post-execution (effects/object changes, system-package
//           events) and by called-package linkage (Wave 10); traceless
//           reads (ctx.epoch() inside a package) remain undetectable,
//           and unknown package linkage is disclosed, not capped —
//           so GREEN is evidence at the pin, not a mainnet guarantee.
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
//  - Execution tiers (Wave 10, SFR-04): every execute is classified
//    asserted-sender impersonation / fresh attacker-controlled /
//    permissionless entry / real signed tx (see EXECUTION_TIER_INFO).
//    GREEN is eligible only for fresh-attacker, permissionless-entry
//    and real-signed exploit steps; asserted-sender steps are never
//    permissionless evidence (exploit RED, setup YELLOW), and a tier
//    claim contradicting the impersonated/signed fields fails closed.
//    A prior test's un-reverted cheatcodes contaminate later tests'
//    starting state: a later clean test caps at YELLOW, never GREEN
//    (verified misleading-GREEN repro, Wave 10 Engineer 4).
//  - Network (Wave 9): only a mainnet fork can carry GREEN, because
//    GREEN is a mainnet-equivalence claim. A testnet/devnet fork is
//    capped at YELLOW with the network named in summary + reason; an
//    unknown/invalid network fails closed to YELLOW. Omitting the
//    option is the legacy call (historically mainnet-only) and keeps
//    the legacy summary verbatim — the CLI and report always pass it.
//  - Phase provenance (Wave 10 SFR-02): when a journal is supplied,
//    GREEN requires a journalled phase transition to exploit proven
//    before the first exploit step (or an entry phaseSeq pointing at
//    one) — phase labels alone never make GREEN. A setup-labelled
//    privileged action whose label contradicts the transition
//    timeline (and carries no bound-phase phaseSeq proof) grades as
//    exploit-phase. Flip-flop count, setup-dependent evidence and
//    every privileged action are disclosed in counts/phaseProvenance
//    and the summary, GREEN and YELLOW included. Omitting the journal
//    entirely remains the documented legacy taint-only call.

import { isNetwork, type Network } from '../network.js';

export type StampColor = 'GREEN' | 'YELLOW' | 'RED';

export interface Stamp {
  color: StampColor;
  /** One human-readable reason per trigger, deduped. Empty for GREEN. */
  reasons: string[];
  /**
   * Non-downgrading disclosures (Wave 10): facts a reviewer must see
   * that do not by themselves cap the colour — currently
   * dependency-provenance unknown for opaque package calls whose
   * linkage could not be established. Distinct from reasons:
   * GREEN + disclosures is coherent, GREEN + reasons is not.
   */
  disclosures?: string[];
  summary: string;
  /** Fork network the stamp was judged for, when supplied and valid. */
  network?: Network;
  /** Structured provenance counts (Wave 7): must match the journal. */
  counts?: {
    setupCheatcodes: number;
    exploitSteps: number;
    exploitDigests: string[];
    /** Wave 10 SFR-02 phase provenance counts (additive). */
    phaseTransitions: number;
    /** exploit->setup returns after exploit began. */
    phaseFlipFlops: number;
    setupExecutions: number;
    setupDependentActions: number;
    privilegedActions: number;
  };
  /** Wave 10 SFR-02: explicit phase/privilege provenance. */
  phaseProvenance?: PhaseProvenance;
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
  /**
   * Execution-tier counts over journal execute entries (Wave 10,
   * SFR-04). Present when a journal was supplied; taint-only legacy
   * stamps omit it rather than inventing tiers. See
   * EXECUTION_TIER_INFO for what each tier proves.
   */
  executionTiers?: ExecutionTierSummary;
}

/**
 * Execution tiers (SFR-04): how sender consent was established for an
 * execute, weakest to strongest evidence. Impersonation must never be
 * read as permissionless entry: only fresh-attacker-controlled,
 * permissionless-entry and real-signed-tx exploit steps are
 * GREEN-eligible, and real-signed-tx is the highest evidence.
 */
export type ExecutionTier =
  | 'asserted-sender-impersonation'
  | 'fresh-attacker-controlled'
  | 'permissionless-entry'
  | 'real-signed-tx';

/** Tier of an entry that records no tier (pre-Wave-10 journal). */
export type ExecutionTierOrLegacy = ExecutionTier | 'unrecorded-legacy';

export interface ExecutionTierInfo {
  label: string;
  /** Evidence strength rank; higher is stronger. */
  rank: number;
  /** Exploit steps in this tier may carry GREEN (other rules permitting). */
  greenEligible: boolean;
  /** What the tier proves / does not prove, for report tables. */
  meaning: string;
}

export const EXECUTION_TIER_INFO: Record<ExecutionTier, ExecutionTierInfo> = {
  'asserted-sender-impersonation': {
    label: 'asserted-sender impersonation',
    rank: 0,
    greenEligible: false,
    meaning:
      'sender asserted with empty signatures; signature verification ' +
      'skipped and consent manufactured (multisig/zkLogin/sponsor/' +
      'timelock bypassed). Proves the payout path only — never ' +
      'permissionless entry, never GREEN-eligible.',
  },
  'fresh-attacker-controlled': {
    label: 'fresh attacker-controlled',
    rank: 1,
    greenEligible: true,
    meaning:
      'fresh ephemeral address no one else controls, executed with ' +
      'empty signatures on the fork: no third-party consent was ' +
      'manufactured, and an attacker could hold a key for such an ' +
      'address on mainnet — but this step itself was not signed, ' +
      'and owned-object/capability inputs mean entry ' +
      'permissionlessness is not established by the journal alone.',
  },
  'permissionless-entry': {
    label: 'permissionless entry',
    rank: 2,
    greenEligible: true,
    meaning:
      'fresh attacker-controlled sender whose recorded object inputs ' +
      'are shared/system objects only (no owned capability object): ' +
      'the entry was reachable without holding a privileged object. ' +
      'Still empty-signature fork execution, not a signed tx; ' +
      'transitive sender checks inside called packages are ' +
      'undetectable from the PTB.',
  },
  'real-signed-tx': {
    label: 'real signed tx',
    rank: 3,
    greenEligible: true,
    meaning:
      'real Ed25519 keypair signed the exact tx bytes (verified ' +
      'locally before submission) and the signature was submitted ' +
      'to the fork RPC — empty-signature impersonation was not ' +
      'used. Highest evidence: sender consent is cryptographic, ' +
      'exactly as on mainnet.',
  },
};

export const EXECUTION_TIERS = Object.keys(
  EXECUTION_TIER_INFO,
) as ExecutionTier[];

export function isExecutionTier(value: unknown): value is ExecutionTier {
  return (
    typeof value === 'string' &&
    Object.prototype.hasOwnProperty.call(EXECUTION_TIER_INFO, value)
  );
}

export interface ExecutionTierSummary {
  /** Exploit-phase execute entries per tier (legacy = no tier recorded). */
  exploit: Record<ExecutionTierOrLegacy, number>;
  /** Setup-phase execute entries per tier. */
  setup: Record<ExecutionTierOrLegacy, number>;
  /** Strongest tier among exploit executes, or null when none recorded. */
  highestExploitTier: ExecutionTierOrLegacy | null;
  /** Exploit executes in a GREEN-eligible tier. */
  greenEligibleExploitSteps: number;
  /** Exploit executes in the asserted-sender tier (never permissionless). */
  assertedExploitSteps: number;
}

export interface ExecutionTierClassification {
  tier: ExecutionTierOrLegacy;
  greenEligible: boolean;
  /**
   * Set when the recorded fields contradict each other or the tier
   * claim is unverifiable (unknown tier, tier vs impersonated flag,
   * signed claim without signed evidence). Fail-closed grading.
   */
  problem?: string;
  /** Grading severity for `problem` in the exploit phase. */
  problemSeverity?: 'RED' | 'YELLOW';
}

/**
 * Classify one journal execute entry into its execution tier from the
 * recorded fields alone. Fail-closed: impersonated=true is always
 * asserted-sender whatever tier is claimed; a claimed tier that
 * contradicts impersonated/signed/signer is a problem, never an
 * upgrade; an unknown tier string is a problem. Absent tier +
 * impersonated=false is legacy-unrecorded (historical grading kept,
 * labelled honestly — it does not prove which non-impersonated tier).
 */
export function classifyExecutionTier(entry: {
  executionTier?: unknown;
  impersonated?: unknown;
  signed?: unknown;
  signatureScheme?: unknown;
  signer?: unknown;
  sender?: unknown;
}): ExecutionTierClassification {
  const claimed = entry?.executionTier;
  const impersonated = entry?.impersonated;
  if (claimed !== undefined && claimed !== null && !isExecutionTier(claimed)) {
    return {
      tier: impersonated === true ? 'asserted-sender-impersonation' : 'unrecorded-legacy',
      greenEligible: false,
      problem: `unrecognised execution tier ${describeValue(claimed)} — cannot verify sender consent was not manufactured`,
      problemSeverity: 'RED',
    };
  }
  if (impersonated === true) {
    return {
      tier: 'asserted-sender-impersonation',
      greenEligible: false,
      ...(claimed !== undefined && claimed !== null &&
      claimed !== 'asserted-sender-impersonation'
        ? {
            problem:
              `execution tier claims ${claimed} but impersonated=true — ` +
              'asserted-sender impersonation is never permissionless evidence',
            problemSeverity: 'RED',
          }
        : {}),
    };
  }
  if (claimed === 'asserted-sender-impersonation') {
    return {
      tier: 'asserted-sender-impersonation',
      greenEligible: false,
      ...(impersonated === false
        ? {
            problem:
              'execution tier is asserted-sender-impersonation but ' +
              'impersonated=false — contradictory provenance, graded ' +
              'as impersonation (never permissionless)',
            problemSeverity: 'RED',
          }
        : {}),
    };
  }
  if (claimed === 'real-signed-tx') {
    const schemeOk =
      typeof entry.signatureScheme === 'string' &&
      entry.signatureScheme.toLowerCase() === 'ed25519';
    const signerOk =
      typeof entry.signer === 'string' && entry.signer !== '' &&
      (typeof entry.sender !== 'string' || entry.sender === '' ||
        entry.signer.toLowerCase() === entry.sender.toLowerCase());
    if (entry.signed !== true || !schemeOk || !signerOk) {
      return {
        tier: 'real-signed-tx',
        greenEligible: false,
        problem:
          'execution tier claims real-signed-tx without recorded ' +
          'signed Ed25519 evidence (signed/signatureScheme/signer) — ' +
          'signed-tier evidence is unverified',
        problemSeverity: 'YELLOW',
      };
    }
    return { tier: 'real-signed-tx', greenEligible: true };
  }
  if (entry.signed === true && claimed !== undefined && claimed !== null) {
    return {
      tier: claimed as ExecutionTier,
      greenEligible: false,
      problem:
        `signed=true but execution tier claims ${claimed} — ` +
        'contradictory provenance',
      problemSeverity: 'YELLOW',
    };
  }
  if (claimed === 'fresh-attacker-controlled' || claimed === 'permissionless-entry') {
    return impersonated === false
      ? { tier: claimed, greenEligible: true }
      : {
          tier: claimed,
          greenEligible: false,
          problem:
            `execution tier claims ${claimed} but the impersonated ` +
            'flag is not recorded false — cannot verify it was not impersonation',
          problemSeverity: 'YELLOW',
        };
  }
  // No tier claimed.
  if (entry.signed === true) {
    return {
      tier: 'unrecorded-legacy',
      greenEligible: false,
      problem: 'signed=true without a recorded execution tier — signed-tier evidence is unverified',
      problemSeverity: 'YELLOW',
    };
  }
  return {
    tier: 'unrecorded-legacy',
    greenEligible: impersonated === false,
  };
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

export interface PhaseTransition {
  from: 'setup' | 'exploit' | null;
  to: 'setup' | 'exploit';
  seq: number | null;
  at: string | null;
}
export interface PrivilegedAction {
  kind: string;
  /** Labelled phase (fail-closed: only explicit setup is setup). */
  phase: 'setup' | 'exploit';
  /** Phase derived from the transition timeline at this entry, if any. */
  timelinePhase: 'setup' | 'exploit' | null;
  source: 'taint' | 'journal';
  seq: number | null;
  digest: string | null;
  detail: string;
  grade: 'setup-yellow' | 'exploit-yellow' | 'exploit-red' | 'interleaved-red' | 'contradicted-red';
}
export interface PhaseProvenance {
  transitions: PhaseTransition[];
  transitionCount: number;
  /** exploit->setup returns (flip-flops back to setup). */
  flipFlopCount: number;
  /** True when an exploit transition (or phaseSeq proof) corroborates
   *  the first exploit step; false when labels stand alone. */
  exploitTransitionCorroborated: boolean;
  setupDependent: {
    cheatcodes: number;
    executions: number;
    actions: PrivilegedAction[];
    executionDigests: string[];
  };
  privilegedActions: PrivilegedAction[];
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
  /** Post-execution object changes (transitive system-object touch). */
  objectChanges?: unknown;
  /** Event types emitted (transitive system-package events). */
  events?: unknown;
  /** Called-package linkage provenance (Wave 10). */
  dependencyProvenance?: unknown;
  /** True = evidence came through a custom RPC client (YELLOW cap). */
  customClient?: unknown;
  /** Seq of the phase transition that established this entry's bound
   *  phase (-1 = initial setup). SDK-stamped, token-gated. */
  phaseSeq?: unknown;
  /** Phase-transition entries only: phase before / after the flip. */
  phaseFrom?: unknown;
  phaseTo?: unknown;
  /** Execution tier (SFR-04); see classifyExecutionTier. */
  executionTier?: unknown;
  /** True = a real signature was submitted with the tx bytes. */
  signed?: unknown;
  /** Signature scheme for signed executes ('ed25519'). */
  signatureScheme?: unknown;
  /** Signer address for signed executes; must equal sender. */
  signer?: unknown;
  sender?: unknown;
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
    | 'dependency-unknown'
    // eslint-disable-next-line @typescript-eslint/ban-types
    | (string & {});
  phase: 'setup' | 'exploit' | (string & {});
  detail: string;
  at: string;
  /** Deal funding strategy: real whale transfer vs manufactured supply. */
  strategy?: 'whale-transfer' | 'treasurycap-mint';
  /** Shared journal/taint sequence number (preferred ordering key). */
  seq?: number;
  /** See StampJournalEntry.phaseSeq. */
  phaseSeq?: number;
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
  /**
   * Explicit false = engine binary is not the pinned build
   * (untrusted-by-pin: user-named, pin does not vouch for it):
   * YELLOW cap. Null/malformed = pin status unknown: also YELLOW,
   * fail-closed like seedManifestVerified. Undefined = legacy
   * caller that does not supply it (no downgrade).
   */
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
  /** Internal (per-test slices): phase timeline state carried into the
   *  slice from transitions before it in the full journal. */
  initialPhase?: 'setup' | 'exploit';
  /** Internal: an exploit transition before this slice corroborates it. */
  phaseCorroboratedBefore?: boolean;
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

/**
 * Summary for a colour under the caller's network option, mirroring
 * computeStampInner: a supplied network is named, an unknown network
 * is named as such, and the legacy no-network call keeps the bare
 * summary verbatim. Aggregate/per-test downgrade paths must use this
 * (not STAMP_SUMMARIES directly) or a testnet/devnet aggregate loses
 * its network naming (SFR-10).
 */
function summaryForColor(color: StampColor, networkRaw: unknown): string {
  return isNetwork(networkRaw)
    ? `${networkRaw} fork — ${STAMP_SUMMARIES[color]}`
    : networkRaw !== undefined
      ? `unknown-network fork — ${STAMP_SUMMARIES[color]}`
      : STAMP_SUMMARIES[color];
}

export const STAMP_SUMMARIES: Record<StampColor, string> = {
  GREEN:
    'permissionless exploit at pinned checkpoint, no cheatcodes and no detected randomness/system/epoch dependence (transitive dependence checked via post-execution effects/events and package linkage; traceless reads such as ctx.epoch() inside a package remain undetectable — see fidelity footer)',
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
const EXPLOIT_YELLOW_KINDS = new Set([
  'validator-read',
  'denylist-read',
  // Called-package linkage reaches 0x3/0xb: capability proven,
  // execution path unproven — YELLOW cap, never RED (Wave 10).
  'dependency-unknown',
]);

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
  'dependency-unknown',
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
  {
    pattern: /\bdependency[-_ ]unknown\s*[:=：]/i,
    marker: 'dependency-unknown:',
    kind: 'dependency-unknown',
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
  'dependency-unknown':
    'called-package linkage reaches a system/bridge package (0x3/0xb) — transitive validator/bridge dependence is possible but this execution taking that path is unproven; capped at YELLOW, not RED',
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
  'dependency-unknown':
    'a setup-phase package linkage reaches a system/bridge package (0x3/0xb) — transitive dependence of the starting state is possible but unproven',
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
  phaseSeq: number | null;
  phaseSeqInvalid: boolean;
}

const ENTRY_KEYS = new Set(['kind', 'phase', 'detail', 'at', 'strategy', 'seq', 'phaseSeq']);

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
      phaseSeq: null,
      phaseSeqInvalid: false,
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
  const phaseSeqRaw = entry.phaseSeq;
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
  const atMsParsed = typeof atRaw === 'string' ? Date.parse(atRaw) : NaN;
  const malformed =
    typeof detailRaw !== 'string' ||
    typeof atRaw !== 'string' ||
    Number.isNaN(atMsParsed) ||
    Object.keys(entry).some((key) => !ENTRY_KEYS.has(key)) ||
    (strategyRaw !== undefined &&
      strategyRaw !== 'whale-transfer' &&
      strategyRaw !== 'treasurycap-mint') ||
    (seqRaw !== undefined &&
      (typeof seqRaw !== 'number' || !Number.isInteger(seqRaw) || seqRaw < 0)) ||
    (phaseSeqRaw !== undefined &&
      (typeof phaseSeqRaw !== 'number' || !Number.isInteger(phaseSeqRaw) || phaseSeqRaw < -1));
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
    atMs: Number.isNaN(atMsParsed) ? null : atMsParsed,
    seq:
      typeof seqRaw === 'number' && Number.isInteger(seqRaw) && seqRaw >= 0
        ? seqRaw
        : null,
    detailRaw: typeof detailRaw === 'string' ? detailRaw : '',
    phaseSeq:
      typeof phaseSeqRaw === 'number' && Number.isInteger(phaseSeqRaw) && phaseSeqRaw >= -1
        ? phaseSeqRaw
        : null,
    phaseSeqInvalid:
      phaseSeqRaw !== undefined &&
      !(typeof phaseSeqRaw === 'number' && Number.isInteger(phaseSeqRaw) && phaseSeqRaw >= -1),
  };
}

export function phaseProvenanceSuffix(counts: Stamp['counts']): string {
  if (!counts) return '';
  const setup = counts.setupCheatcodes + (counts.setupExecutions ?? 0);
  if (setup === 0 && (counts.phaseFlipFlops ?? 0) === 0) return '';
  return (
    `; phase provenance: ${counts.phaseTransitions ?? 0} transition(s), ` +
    `${counts.phaseFlipFlops ?? 0} flip-flop(s); setup-dependent evidence: ` +
    `${counts.setupCheatcodes} setup cheatcode(s), ${counts.setupExecutions ?? 0} ` +
    'setup execution(s) (separated from exploit evidence)'
  );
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
  const disclosures = new Set<string>();
  let setupCheatcodes = 0;
  let exploitStepsTotal = 0;
  // Execution-tier summary (SFR-04), filled during journal grading;
  // null until a journal array has actually been parsed.
  let executionTiers: ExecutionTierSummary | null = null;
  const exploitDigests = new Set<string>();
  // Wave 10 SFR-02 provenance state (filled as journal/taint grade).
  const privilegedActions: PrivilegedAction[] = [];
  const setupExecutionDigests = new Set<string>();
  let setupExecutionsExtra = 0;
  let phaseTransitionsList: PhaseTransition[] = [];
  let phaseFlipFlops = 0;
  let exploitTransitionCorroborated = false;
  const buildCounts = () => ({
    setupCheatcodes,
    exploitSteps: exploitStepsTotal,
    exploitDigests: [...exploitDigests],
    phaseTransitions: phaseTransitionsList.length,
    phaseFlipFlops,
    setupExecutions: setupExecutionDigests.size + setupExecutionsExtra,
    setupDependentActions:
      privilegedActions.filter((a) => a.grade === 'setup-yellow').length +
      setupExecutionDigests.size + setupExecutionsExtra,
    privilegedActions: privilegedActions.length,
  });
  const buildPhaseProvenance = (): PhaseProvenance => ({
    transitions: phaseTransitionsList,
    transitionCount: phaseTransitionsList.length,
    flipFlopCount: phaseFlipFlops,
    exploitTransitionCorroborated,
    setupDependent: {
      cheatcodes: setupCheatcodes,
      executions: setupExecutionDigests.size + setupExecutionsExtra,
      actions: privilegedActions.filter((a) => a.grade === 'setup-yellow'),
      executionDigests: [...setupExecutionDigests],
    },
    privilegedActions: [...privilegedActions],
  });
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
        (network !== undefined
          ? `${network} fork — ${STAMP_SUMMARIES[color]}`
          : networkRaw !== undefined
            ? `unknown-network fork — ${STAMP_SUMMARIES[color]}`
            : STAMP_SUMMARIES[color]) + phaseProvenanceSuffix(buildCounts()),
      ...(disclosures.size > 0 ? { disclosures: [...disclosures] } : {}),
      ...(network !== undefined ? { network } : {}),
      counts: buildCounts(),
      phaseProvenance: buildPhaseProvenance(),
      ...(executionTiers ? { executionTiers } : {}),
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
    /** Execution-tier classification (SFR-04). */
    tier: ExecutionTierClassification;
    /** Sensitive linkage (0x3/0xb) in dependencyProvenance. */
    sensitiveLinkage: boolean;
    /** Opaque called packages with unknown/unrecorded linkage. */
    unknownDependencyPackages: string[];
    index: number;
    detailRaw: string;
    atRaw: string | null;
    phaseSeq: number | null;
    phaseSeqInvalid: boolean;
    phaseFrom: unknown;
    phaseTo: unknown;
  }
  const JOURNAL_NEUTRAL_KINDS = new Set([
    'snapshot', 'revert', 'phase', 'create', 'attach', 'close',
    'resolve-objects', 'dynamic-field-closure',
    // Move compilation provenance (git-dependency fetch warning /
    // SUIFORGE_OFFLINE refusal): not an execution and not a cheatcode,
    // so it must neither downgrade the stamp nor be marker-graded
    // from the manifest paths/URLs its detail carries.
    'move-build',
    // Registering a real keypair actor is not an execution and not a
    // cheatcode (funding it via signed-ephemeral/deal grades as deal).
    'signed-actor',
  ]);
  const JOURNAL_EXEC_KINDS = new Set([
    'execute', 'execute-error', 'move-publish', 'move-upgrade',
  ]);
  // Journal kinds that are themselves privileged steps. 'ephemeral'
  // is funded by a deal and 'deal-merge' is part of one, so both
  // grade as deal when the accompanying taint entry is absent.
  const JOURNAL_PRIVILEGED_KIND: Record<string, string> = {
    impersonate: 'impersonate', deal: 'deal', 'deal-merge': 'deal',
    ephemeral: 'deal', 'signed-ephemeral': 'deal',
    warp: 'warp', advance: 'advance',
    epoch: 'epoch', randomness: 'randomness',
    'validator-read': 'validator-read',
    'denylist-read': 'denylist-read', 'bridge-read': 'bridge-read',
    'dependency-unknown': 'dependency-unknown',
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
          customClient: false, index, detailRaw: '', atRaw: null,
          phaseSeq: null, phaseSeqInvalid: false, phaseFrom: undefined, phaseTo: undefined,
          tier: { tier: 'unrecorded-legacy', greenEligible: false },
          sensitiveLinkage: false,
          unknownDependencyPackages: [],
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
      const phaseSeqRaw = j.phaseSeq;
      const phaseFromRaw = j.phaseFrom;
      const phaseToRaw = j.phaseTo;
      const targetsRaw = j.targets;
      const objectInputsRaw = j.objectInputs;
      const customClientRaw = j.customClient;
      const tierClassification = classifyExecutionTier({
        executionTier: j.executionTier,
        impersonated: impersonatedRaw,
        signed: j.signed,
        signatureScheme: j.signatureScheme,
        signer: j.signer,
        sender: j.sender,
      });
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
      // Transitive evidence (Wave 10): system objects in
      // post-execution object changes and system-package events
      // grade like the direct touch — the journal already carried
      // objectChanges, the stamp simply never looked (verified
      // GREEN over a mutated 0x8/0x9 in effects).
      const objectChangesRaw = j.objectChanges;
      if (Array.isArray(objectChangesRaw)) {
        for (const o of Array.from(objectChangesRaw)) {
          const id = o !== null && typeof o === 'object'
            ? ((o as Record<string, unknown>).id ??
               (o as Record<string, unknown>).objectId)
            : null;
          if (typeof id !== 'string') continue;
          const short = id.trim().toLowerCase().replace(/^0x0+/, '0x');
          if (short === '0x8') fidelityKinds.add('randomness');
          else if (short === '0x7') fidelityKinds.add('epoch');
          else if (short === '0x5') fidelityKinds.add('validator-read');
          else if (short === '0x403') fidelityKinds.add('denylist-read');
          else if (short === '0x9') fidelityKinds.add('bridge-read');
          // 0x6 Clock excluded: canonical argument, checkpoint-sealed.
        }
      }
      const eventsRaw = j.events;
      if (Array.isArray(eventsRaw)) {
        for (const ev of Array.from(eventsRaw)) {
          const type = typeof ev === 'string'
            ? ev
            : ev !== null && typeof ev === 'object'
              ? ((ev as Record<string, unknown>).type ??
                 (ev as Record<string, unknown>).eventType)
              : null;
          if (typeof type !== 'string') continue;
          const m = /^0x0*([0-9a-fA-F]+)::([A-Za-z0-9_]+)::/.exec(type.trim());
          if (!m) continue;
          const pkg = (m[1] ?? '').toLowerCase();
          const mod = (m[2] ?? '').toLowerCase();
          if (pkg === '2' && mod === 'random') fidelityKinds.add('randomness');
          else if (pkg === '3') fidelityKinds.add('validator-read');
          else if (pkg === 'b' || (pkg === '2' && mod === 'bridge')) fidelityKinds.add('bridge-read');
          else if (pkg === '2' && (mod === 'deny_list' || mod === 'coin_regulation')) fidelityKinds.add('denylist-read');
          else if (pkg === '2' && (mod === 'authenticator_state' || mod === 'jwk')) fidelityKinds.add('epoch');
        }
      }
      // Dependency provenance: sensitive linkage caps YELLOW;
      // unknown/unrecorded linkage for opaque calls is disclosed.
      const depProvRaw = j.dependencyProvenance;
      const depProv = depProvRaw !== null && typeof depProvRaw === 'object' && !Array.isArray(depProvRaw)
        ? (depProvRaw as Record<string, unknown>)
        : null;
      const sensitiveLinkage =
        depProv !== null &&
        Array.isArray(depProv.sensitiveDependencies) &&
        depProv.sensitiveDependencies.length > 0;
      const opaqueTargets: string[] = [];
      if (Array.isArray(targetsRaw)) {
        for (const t of Array.from(targetsRaw)) {
          if (typeof t !== 'string') continue;
          const m = /^(0x[0-9a-fA-F]+)::/.exec(t.trim());
          if (!m) continue;
          const short = (m[1] ?? '').toLowerCase().replace(/^0x0+/, '0x');
          if (!['0x1', '0x2', '0x3', '0xb'].includes(short) &&
              !opaqueTargets.includes(m[1] as string)) {
            opaqueTargets.push(m[1] as string);
          }
        }
      }
      const unknownDependencyPackages: string[] = [];
      if (opaqueTargets.length > 0) {
        if (depProv === null) {
          // Legacy journal: linkage never recorded for an opaque call.
          unknownDependencyPackages.push(...opaqueTargets);
        } else if (depProv.status === 'unknown') {
          const unknown = Array.isArray(depProv.unknownPackages)
            ? depProv.unknownPackages.filter(
                (x): x is string => typeof x === 'string',
              )
            : [];
          unknownDependencyPackages.push(
            ...(unknown.length > 0 ? unknown : opaqueTargets),
          );
        } else if (depProv.status !== 'linkage-checked' &&
                   depProv.status !== 'framework-only') {
          unknownDependencyPackages.push(...opaqueTargets);
        }
      }
      const journalDetail = cleanDetail(detailRaw);
      const journalAtParsed = typeof atRaw === 'string' ? Date.parse(atRaw) : NaN;
      const journalAtMs = Number.isNaN(journalAtParsed) ? null : journalAtParsed;
      journalEntries.push({
        sensitiveLinkage,
        unknownDependencyPackages,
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
        atMs: journalAtMs,
        seq:
          typeof seqRaw === 'number' && Number.isInteger(seqRaw) && seqRaw >= 0
            ? seqRaw
            : null,
        malformed:
          (seqRaw !== undefined &&
            (typeof seqRaw !== 'number' || !Number.isInteger(seqRaw) || seqRaw < 0)) ||
          (phaseSeqRaw !== undefined &&
            (typeof phaseSeqRaw !== 'number' || !Number.isInteger(phaseSeqRaw) || phaseSeqRaw < -1)) ||
          (digestRaw !== undefined && digestRaw !== null &&
            (typeof digestRaw !== 'string' || digestRaw === '')),
        detailSuffix: journalDetail ? ` (${journalDetail})` : '',
        markers,
        fidelityKinds,
        customClient:
          customClientRaw === true
            ? true
            : customClientRaw === undefined || customClientRaw === null ||
                customClientRaw === false
              ? false
              : 'invalid',
        tier: tierClassification,
        index,
        detailRaw: typeof detailRaw === 'string' ? detailRaw : '',
        atRaw: typeof atRaw === 'string' ? atRaw : null,
        phaseSeq:
          typeof phaseSeqRaw === 'number' && Number.isInteger(phaseSeqRaw) && phaseSeqRaw >= -1
            ? phaseSeqRaw : null,
        phaseSeqInvalid:
          phaseSeqRaw !== undefined &&
          !(typeof phaseSeqRaw === 'number' && Number.isInteger(phaseSeqRaw) && phaseSeqRaw >= -1),
        phaseFrom: phaseFromRaw,
        phaseTo: phaseToRaw,
      });
    });
  }
  if (Array.isArray(journalRawEarly)) {
    const emptyCounts = (): Record<ExecutionTierOrLegacy, number> => ({
      'asserted-sender-impersonation': 0,
      'fresh-attacker-controlled': 0,
      'permissionless-entry': 0,
      'real-signed-tx': 0,
      'unrecorded-legacy': 0,
    });
    const summary: ExecutionTierSummary = {
      exploit: emptyCounts(),
      setup: emptyCounts(),
      highestExploitTier: null,
      greenEligibleExploitSteps: 0,
      assertedExploitSteps: 0,
    };
    for (const e of journalEntries) {
      // Tier evidence lives on execute entries; move-publish/upgrade
      // announcement entries duplicate the underlying execute.
      if (e.kind !== 'execute' && e.kind !== 'execute-error') continue;
      summary[e.phase][e.tier.tier] += 1;
      if (e.phase === 'exploit') {
        if (e.tier.greenEligible) summary.greenEligibleExploitSteps += 1;
        if (e.tier.tier === 'asserted-sender-impersonation') {
          summary.assertedExploitSteps += 1;
        }
        const rank = (t: ExecutionTierOrLegacy) =>
          t === 'unrecorded-legacy' ? -1 : EXECUTION_TIER_INFO[t].rank;
        if (
          summary.highestExploitTier === null ||
          rank(e.tier.tier) > rank(summary.highestExploitTier)
        ) {
          summary.highestExploitTier = e.tier.tier;
        }
      }
    }
    executionTiers = summary;
  }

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

  // ---- Wave 10 SFR-02: phase-transition timeline -------------------
  // Transitions are journal entries kind 'phase' (legacy detail
  // `phase=<to>`, current `phase <from>-><to>` + phaseFrom/phaseTo).
  // A transition whose detail/structured fields/entry phase disagree,
  // or whose `from` breaks the chain, is malformed provenance: RED,
  // and excluded from the timeline (never trusted to corroborate).
  const journalSupplied = Array.isArray(journalRawEarly);
  const initialPhaseOpt = (opts as Record<string, unknown> | undefined)?.initialPhase;
  const initialPhase: 'setup' | 'exploit' =
    initialPhaseOpt === 'exploit' ? 'exploit' : 'setup';
  if ((opts as Record<string, unknown> | undefined)?.phaseCorroboratedBefore === true) {
    exploitTransitionCorroborated = true;
  }
  interface TransitionNorm extends PhaseTransition { key: OrderKey }
  const transitions: TransitionNorm[] = [];
  {
    let prevPhase: 'setup' | 'exploit' = initialPhase;
    for (const e of journalEntries) {
      if (e.kind !== 'phase') continue;
      const m = /^\s*phase(?:=|\s+)(setup|exploit)(?:\s*->\s*(setup|exploit))?\s*$/.exec(e.detailRaw);
      const detailFrom = m && m[2] ? (m[1] as 'setup' | 'exploit') : null;
      const detailTo = m ? ((m[2] ?? m[1]) as 'setup' | 'exploit') : null;
      const structFrom =
        e.phaseFrom === 'setup' || e.phaseFrom === 'exploit' ? e.phaseFrom : null;
      const structTo =
        e.phaseTo === 'setup' || e.phaseTo === 'exploit' ? e.phaseTo : null;
      const structInvalid =
        (e.phaseFrom !== undefined && structFrom === null) ||
        (e.phaseTo !== undefined && structTo === null);
      const from = structFrom ?? detailFrom;
      const to = structTo ?? detailTo;
      const agree =
        !structInvalid && to !== null &&
        (detailTo === null || structTo === null || detailTo === structTo) &&
        (detailFrom === null || structFrom === null || detailFrom === structFrom) &&
        e.phaseRecorded && e.phase === to;
      if (!agree || to === null) {
        add('red:phase-transition-malformed', 'RED',
          `malformed phase-transition journal entry${e.detailSuffix} — detail, phaseFrom/phaseTo and entry phase do not agree, so phase provenance cannot be verified`);
        continue;
      }
      if (from !== null && from !== prevPhase) {
        add('red:phase-transition-chain', 'RED',
          `phase transition ${from}->${to} contradicts the journalled phase timeline (phase was ${prevPhase}) — phase provenance cannot be verified`);
        continue;
      }
      if (prevPhase === 'exploit' && to === 'setup') phaseFlipFlops += 1;
      transitions.push({
        from: from ?? prevPhase, to, seq: e.seq, at: e.atRaw,
        key: { seq: e.seq, atMs: e.atMs, source: 'journal', index: e.index },
      });
      prevPhase = to;
    }
    phaseTransitionsList = transitions.map(({ from, to, seq, at }) => ({ from, to, seq, at }));
  }
  const transitionBySeq = new Map<number, TransitionNorm>();
  for (const t of transitions) if (t.seq !== null) transitionBySeq.set(t.seq, t);

  interface PhaseAssessment {
    timelinePhase: 'setup' | 'exploit' | null;
    proofValid: boolean;
    contradicted: boolean;
    /** Grading phase for privilege: bound-phase proof wins; otherwise
     *  exploit if either the label or the timeline says exploit. */
    effectivePhase: 'setup' | 'exploit';
    /** Counts as a proven exploit step (labels alone never count
     *  when a journal was supplied). */
    countedExploitStep: boolean;
  }
  const assessPhase = (
    label: 'setup' | 'exploit',
    phaseSeq: number | null,
    key: OrderKey,
  ): PhaseAssessment => {
    if (!journalSupplied) {
      // Legacy taint-only call: no timeline exists to corroborate or
      // contradict; historical grading stands (documented limitation).
      return {
        timelinePhase: null, proofValid: false, contradicted: false,
        effectivePhase: label, countedExploitStep: label === 'exploit',
      };
    }
    let timelinePhase: 'setup' | 'exploit' = initialPhase;
    for (const t of transitions) {
      if (provenBefore(t.key, key)) timelinePhase = t.to;
    }
    let proofValid = false;
    if (phaseSeq === -1 && label === 'setup') proofValid = true;
    else if (phaseSeq !== null && phaseSeq >= 0) {
      const t = transitionBySeq.get(phaseSeq);
      if (t && t.to === label && provenBefore(t.key, key)) proofValid = true;
    }
    const contradicted = !proofValid && timelinePhase !== label;
    return {
      timelinePhase,
      proofValid,
      contradicted,
      effectivePhase: proofValid
        ? label
        : label === 'exploit' || timelinePhase === 'exploit'
          ? 'exploit'
          : 'setup',
      countedExploitStep:
        label === 'exploit' && (proofValid || timelinePhase === 'exploit'),
    };
  };
  const taintAssessments = entries.map((entry, i) =>
    assessPhase(entry.phase, entry.phaseSeq,
      { seq: entry.seq, atMs: entry.atMs, source: 'taint', index: i }));
  const journalAssessments = new Map<number, PhaseAssessment>(
    journalEntries.map((e) => [e.index, assessPhase(e.phase, e.phaseSeq,
      { seq: e.seq, atMs: e.atMs, source: 'journal', index: e.index })]),
  );
  const privilegedIds = new Set<string>();
  const recordPrivileged = (a: PrivilegedAction) => {
    const id = `${a.source}|${a.seq ?? ''}|${a.kind}|${a.digest ?? ''}|${a.detail}`;
    if (!privilegedIds.has(id)) {
      privilegedIds.add(id);
      privilegedActions.push(a);
    }
  };
  // Journal executions that count as proven exploit steps: labelled
  // exploit AND corroborated, or labelled setup while the timeline
  // proves exploit (a hidden exploit step, graded with a mismatch
  // reason in the journal loop — never silently dropped).
  const journalExecs = journalEntries.filter((e) => {
    if (e.digest === null || !JOURNAL_EXEC_KINDS.has(e.kind)) return false;
    const a = journalAssessments.get(e.index);
    return a?.countedExploitStep ||
      (e.phase === 'setup' && a?.contradicted && a.timelinePhase === 'exploit');
  });
  if (journalExecs.length > 0) exploitTransitionCorroborated = true;

  // exploit steps, and vice versa. A marker m is proven before a key k
  // iff (m.seq < k.seq) or (m.atMs < k.atMs) or (same source, earlier
  // index, and neither seq nor atMs contradicts: m.seq <= k.seq and
  // m.atMs <= k.atMs, nulls never contradict); proven-after mirrors it.
  //
  // Wave 10: this is indexed, not scanned. The naive form rescanned
  // every exploit marker for every setup entry — O(setup x exploit),
  // measured ~3.5x per doubling (10k entries: ~150-500 ms; 20k:
  // ~520 ms on a shared host) while exec-only journals scale linearly.
  // Equivalence: the seq/atMs clauses reduce to the global min/max
  // marker seq/atMs. The same-source clause only adds markers the
  // seq/atMs clauses do not already prove, i.e. markers with
  // seq in {null, k.seq} and atMs in {null, k.atMs} (when k.seq is
  // null the seq side is unconstrained, likewise atMs) — so per source
  // we index marker indices by seq, by atMs, and by (seq, atMs) pair,
  // keeping only the min/max index per bucket. Queries are O(1).
  const exploitMarkers: OrderKey[] = [
    ...entries.flatMap((entry, i) =>
      entry.isExploitStep
        ? [{ seq: entry.seq, atMs: entry.atMs, source: 'taint' as const, index: i }]
        : [],
    ),
    ...journalEntries
      .filter((e) => e.phase === 'exploit' && e.digest !== null && JOURNAL_EXEC_KINDS.has(e.kind))
      .map((e) => ({
        seq: e.seq, atMs: e.atMs, source: 'journal' as const, index: e.index,
      })),
  ];
  interface MarkerIndex {
    minSeq: number | null;
    maxSeq: number | null;
    minAtMs: number | null;
    maxAtMs: number | null;
    /** Per source: min/max marker index overall and per bucket. */
    bySource: Record<'taint' | 'journal', {
      minIndex: number | null;
      maxIndex: number | null;
      bySeq: Map<number | null, { min: number; max: number }>;
      byAtMs: Map<number | null, { min: number; max: number }>;
      byPair: Map<string, { min: number; max: number }>;
    }>;
  }
  const markerIndex: MarkerIndex = {
    minSeq: null, maxSeq: null, minAtMs: null, maxAtMs: null,
    bySource: {
      taint: { minIndex: null, maxIndex: null, bySeq: new Map(), byAtMs: new Map(), byPair: new Map() },
      journal: { minIndex: null, maxIndex: null, bySeq: new Map(), byAtMs: new Map(), byPair: new Map() },
    },
  };
  const pairKey = (seq: number | null, atMs: number | null): string =>
    `${seq === null ? '' : seq}|${atMs === null ? '' : atMs}`;
  for (const m of exploitMarkers) {
    if (m.seq !== null) {
      markerIndex.minSeq = markerIndex.minSeq === null ? m.seq : Math.min(markerIndex.minSeq, m.seq);
      markerIndex.maxSeq = markerIndex.maxSeq === null ? m.seq : Math.max(markerIndex.maxSeq, m.seq);
    }
    if (m.atMs !== null) {
      markerIndex.minAtMs = markerIndex.minAtMs === null ? m.atMs : Math.min(markerIndex.minAtMs, m.atMs);
      markerIndex.maxAtMs = markerIndex.maxAtMs === null ? m.atMs : Math.max(markerIndex.maxAtMs, m.atMs);
    }
    const src = markerIndex.bySource[m.source];
    src.minIndex = src.minIndex === null ? m.index : Math.min(src.minIndex, m.index);
    src.maxIndex = src.maxIndex === null ? m.index : Math.max(src.maxIndex, m.index);
    for (const [map, bucket] of [
      [src.bySeq, m.seq],
      [src.byAtMs, m.atMs],
      [src.byPair, pairKey(m.seq, m.atMs)],
    ] as const) {
      const cur = (map as Map<unknown, { min: number; max: number }>).get(bucket);
      if (cur) {
        cur.min = Math.min(cur.min, m.index);
        cur.max = Math.max(cur.max, m.index);
      } else {
        (map as Map<unknown, { min: number; max: number }>).set(bucket, {
          min: m.index, max: m.index,
        });
      }
    }
  }
  // Same-source marginal marker (see equivalence note above) strictly
  // before/after key.index, or false when none exists.
  const sameSourceMarginal = (key: OrderKey, dir: 'before' | 'after'): boolean => {
    const src = markerIndex.bySource[key.source];
    const hit = (range: { min: number; max: number } | undefined): boolean =>
      range !== undefined &&
      (dir === 'before' ? range.min < key.index : range.max > key.index);
    if (key.seq === null && key.atMs === null) {
      return dir === 'before'
        ? src.minIndex !== null && src.minIndex < key.index
        : src.maxIndex !== null && src.maxIndex > key.index;
    }
    if (key.seq === null) {
      return hit(src.byAtMs.get(null)) || hit(src.byAtMs.get(key.atMs));
    }
    if (key.atMs === null) {
      return hit(src.bySeq.get(null)) || hit(src.bySeq.get(key.seq));
    }
    return (
      hit(src.byPair.get(pairKey(null, null))) ||
      hit(src.byPair.get(pairKey(null, key.atMs))) ||
      hit(src.byPair.get(pairKey(key.seq, null))) ||
      hit(src.byPair.get(pairKey(key.seq, key.atMs)))
    );
  };
  const provenBeforeExists = (key: OrderKey): boolean =>
    (key.seq !== null && markerIndex.minSeq !== null && markerIndex.minSeq < key.seq) ||
    (key.atMs !== null && markerIndex.minAtMs !== null && markerIndex.minAtMs < key.atMs) ||
    sameSourceMarginal(key, 'before');
  const provenAfterExists = (key: OrderKey): boolean =>
    (key.seq !== null && markerIndex.maxSeq !== null && markerIndex.maxSeq > key.seq) ||
    (key.atMs !== null && markerIndex.maxAtMs !== null && markerIndex.maxAtMs > key.atMs) ||
    sameSourceMarginal(key, 'after');
  const isInterleaved = (key: OrderKey): boolean =>
    provenBeforeExists(key) && provenAfterExists(key);

  let exploitSteps = 0;
  const countedTaintDigests = new Set<string>();

  entries.forEach((entry, i) => {
    const { kind, phase, detailSuffix } = entry;
    const assessment = taintAssessments[i] as PhaseAssessment;
    const interleaved =
      phase === 'setup' &&
      isInterleaved({ seq: entry.seq, atMs: entry.atMs, source: 'taint', index: i });
    // Label/timeline contradiction without bound-phase proof: the
    // label cannot launder the action into setup, and an exploit
    // label alone cannot prove an exploit step (SFR-02).
    const contradictedSetup =
      assessment.contradicted && phase === 'setup' && assessment.timelinePhase === 'exploit';
    if (assessment.contradicted && phase === 'exploit' && kind === 'execute') {
      add('yellow:phase-label-uncorroborated', 'YELLOW',
        'exploit-labelled execute is not corroborated by a journalled phase transition to exploit proven before it (phase timeline was setup) — the label alone does not prove an exploit step; tag the phase with fork.phase(\"exploit\") and rerun');
    }
    if (entry.phaseSeqInvalid) {
      add('red:phase-seq-invalid', 'RED',
        'taint entry carries a malformed phaseSeq — bound-phase provenance cannot be verified');
    } else if (entry.phaseSeq !== null && journalSupplied && !assessment.proofValid) {
      add('red:phase-seq-unproven', 'RED',
        'taint entry phaseSeq does not point at a journalled phase transition establishing its labelled phase — bound-phase provenance cannot be verified');
    }
    if (entry.isExploitStep && assessment.countedExploitStep) {
      exploitTransitionCorroborated = true;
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

    if (kind === 'execute' && assessment.effectivePhase === 'setup' && phase === 'setup') {
      const dm = /\bdigest=([^\s)]+)/.exec(entry.detailRaw);
      const d = dm && dm[1] !== 'unknown' ? dm[1] : null;
      if (d) setupExecutionDigests.add(d);
      else if (setupExecutionDigests.size === 0) setupExecutionsExtra += 1;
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
    if (phase === 'setup' && !interleaved && !contradictedSetup) setupCheatcodes += cheatKinds.size;
    for (const [cheatKind, marker] of cheatKinds) {
      const via = marker ? ` (detail marker "${marker}")` : '';
      recordPrivileged({
        kind: cheatKind, phase, timelinePhase: assessment.timelinePhase,
        source: 'taint', seq: entry.seq,
        digest: (/\bdigest=([^\s)]+)/.exec(entry.detailRaw)?.[1] ?? null) === 'unknown'
          ? null : (/\bdigest=([^\s)]+)/.exec(entry.detailRaw)?.[1] ?? null),
        detail: cleanDetail(entry.detailRaw),
        grade: contradictedSetup
          ? (EXPLOIT_YELLOW_KINDS.has(cheatKind) ? 'exploit-yellow' : 'contradicted-red')
          : assessment.effectivePhase === 'exploit'
            ? (EXPLOIT_YELLOW_KINDS.has(cheatKind) ? 'exploit-yellow' : 'exploit-red')
            : interleaved
              ? (EXPLOIT_YELLOW_KINDS.has(cheatKind) ? 'exploit-yellow' : 'interleaved-red')
              : 'setup-yellow',
      });
      if (contradictedSetup && EXPLOIT_YELLOW_KINDS.has(cheatKind)) {
        add(
          `yellow:exploit:${cheatKind}`,
          'YELLOW',
          `setup-labelled ${cheatKind}${via} contradicts the journalled phase timeline (phase was exploit, no bound-phase proof) — ${EXPLOIT_YELLOW_WHY[cheatKind]}${detailSuffix}`,
        );
      } else if (contradictedSetup) {
        add(
          `red:contradicted:${cheatKind}`,
          'RED',
          `setup-labelled ${cheatKind}${via} contradicts the journalled phase timeline (phase was exploit, no bound-phase proof) — phase relabelling cannot launder a mid-exploit cheatcode; ${RED_WHY[cheatKind]}${detailSuffix}`,
        );
      } else if (phase === 'exploit' && EXPLOIT_YELLOW_KINDS.has(cheatKind)) {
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
      } else if (interleaved || contradictedSetup) {
        add(
          `red:interleaved:unknown:${shown}`,
          'RED',
          `setup-labelled unrecognised kind "${shown}" ${contradictedSetup ? 'contradicts the journalled phase timeline (phase was exploit)' : 'after exploit steps began'} — cannot verify it is permissionless${detailSuffix}`,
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
    if (
      e.kind === 'custom-client' ||
      e.kind === 'raw-client' ||
      e.customClient === true
    ) {
      add('yellow:custom-client', 'YELLOW',
        e.kind === 'raw-client'
          ? 'raw RPC client access (fork.rawClient()) — anything executed/read through it bypassed Actor.execute journal/taint, so this run is not clean GREEN engine evidence; stamp capped at YELLOW, rerun with instrumented reads / Actor.execute for GREEN'
          : 'custom RPC client used — execution/read evidence is client-asserted, not engine-verified (a custom client can fabricate digests/balances without touching the fork engine); stamp capped at YELLOW, rerun with the stock client for GREEN');
      // The disclosure entry itself is fully graded by the YELLOW cap;
      // a flagged EXECUTE entry still grades below (impersonation /
      // fidelity markers on it must stay RED).
      if (e.kind === 'custom-client' || e.kind === 'raw-client') continue;
    }
    if (e.customClient === 'invalid') {
      add('yellow:custom-client', 'YELLOW',
        'custom RPC client flag on a journal entry is malformed — cannot verify the evidence was engine-verified; stamp capped at YELLOW, rerun with the stock client for GREEN');
    }
    // Sensitive linkage / unknown provenance (Wave 10). Only
    // execution entries carry dependency provenance.
    if (JOURNAL_EXEC_KINDS.has(e.kind)) {
      if (e.sensitiveLinkage &&
          !representedInTaint('dependency-unknown', e.phase)) {
        add('yellow:dependency-unknown', 'YELLOW',
          `${e.phase}-phase dependency-unknown — ${EXPLOIT_YELLOW_WHY['dependency-unknown']}${e.detailSuffix}`);
      }
      for (const pkg of e.unknownDependencyPackages) {
        disclosures.add(
          `dependency-provenance unknown for opaque package call ${displayString(pkg)} ` +
            `(${e.phase} phase) — package linkage could not be established from the fork, ` +
            'so transitive system/bridge linkage is unverified; post-execution ' +
            'effects/events were still checked and traceless reads (e.g. ' +
            'ctx.epoch()) remain undetectable',
        );
      }
    }
    const privilegedKind = JOURNAL_PRIVILEGED_KIND[e.kind];
    const assessment = journalAssessments.get(e.index) as PhaseAssessment;
    const interleaved =
      e.phase === 'setup' &&
      isInterleaved({ seq: e.seq, atMs: e.atMs, source: 'journal', index: e.index });
    const contradictedSetup =
      assessment.contradicted && e.phase === 'setup' && assessment.timelinePhase === 'exploit';
    if (e.phaseSeqInvalid) {
      add('red:phase-seq-invalid', 'RED',
        'journal entry carries a malformed phaseSeq — bound-phase provenance cannot be verified');
    } else if (e.phaseSeq !== null && journalSupplied && !assessment.proofValid && e.kind !== 'phase') {
      add('red:phase-seq-unproven', 'RED',
        'journal entry phaseSeq does not point at a journalled phase transition establishing its labelled phase — bound-phase provenance cannot be verified');
    }
    if (JOURNAL_EXEC_KINDS.has(e.kind) && e.digest !== null &&
        e.phase === 'setup' && assessment.effectivePhase === 'setup') {
      setupExecutionDigests.add(e.digest);
    }
    const recordJournalPrivileged = (kind: string) => recordPrivileged({
      kind, phase: e.phase, timelinePhase: assessment.timelinePhase,
      source: 'journal', seq: e.seq, digest: e.digest,
      detail: cleanDetail(e.detailRaw),
      grade: contradictedSetup
        ? (EXPLOIT_YELLOW_KINDS.has(kind) ? 'exploit-yellow' : 'contradicted-red')
        : assessment.effectivePhase === 'exploit'
          ? (EXPLOIT_YELLOW_KINDS.has(kind) ? 'exploit-yellow' : 'exploit-red')
          : interleaved
            ? (EXPLOIT_YELLOW_KINDS.has(kind) ? 'exploit-yellow' : 'interleaved-red')
            : 'setup-yellow',
    });
    if (JOURNAL_EXEC_KINDS.has(e.kind)) {
      if (assessment.contradicted && e.phase === 'exploit') {
        add('yellow:phase-label-uncorroborated', 'YELLOW',
          'exploit-labelled execute is not corroborated by a journalled phase transition to exploit proven before it (phase timeline was setup) — the label alone does not prove an exploit step; tag the phase with fork.phase(\"exploit\") and rerun');
      }
      if (contradictedSetup) {
        add('yellow:phase-label-contradicted', 'YELLOW',
          'setup-labelled execute contradicts the journalled phase timeline (phase was exploit, no bound-phase proof) — counted as an exploit-timeline step, not setup evidence');
      }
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
        recordJournalPrivileged('impersonate');
        if (e.phase === 'exploit' || contradictedSetup) {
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
      // Execution-tier enforcement (SFR-04): a tier claim that
      // contradicts impersonated/signed, an unknown tier, or an
      // asserted-sender tier hiding behind impersonated=false must
      // never grade as permissionless. RED problems grade RED in
      // exploit (YELLOW in plain setup, RED when interleaved, like
      // impersonation); unverified signed claims cap at YELLOW.
      if (e.tier.problem) {
        const redProblem = e.tier.problemSeverity === 'RED';
        if ((e.phase === 'exploit' || interleaved) && redProblem) {
          add('red:execution-tier', 'RED',
            `exploit-phase execution-tier violation${e.digest ? ` (digest ${displayString(e.digest)})` : ''} — ${e.tier.problem}`);
        } else if (e.phase === 'exploit' || interleaved) {
          add('yellow:execution-tier', 'YELLOW',
            `exploit-phase execution-tier claim unverified — ${e.tier.problem}; stamp capped at YELLOW`);
        } else {
          setupCheatcodes += 1;
          add('yellow:setup:execution-tier', 'YELLOW',
            `setup-phase execution-tier violation — ${e.tier.problem}`);
        }
      } else if (
        e.tier.tier === 'asserted-sender-impersonation' &&
        e.impersonated !== true && e.phase === 'exploit'
      ) {
        // Asserted tier with unrecorded impersonated flag: the tier
        // itself proves manufactured consent — RED, not the YELLOW
        // unrecorded-flag cap.
        add('red:execution-tier-asserted', 'RED',
          `exploit-phase asserted-sender impersonation execute${e.digest ? ` (digest ${displayString(e.digest)})` : ''} — ${RED_WHY.impersonate}`);
      }
      for (const fk of e.fidelityKinds) {
        if (!e.markers.has(fk)) e.markers.set(fk, 'journal provenance evidence');
      }
      // Detail markers riding on a journal execute grade like taint.
      for (const [markerKind, marker] of e.markers) {
        if (markerKind === 'impersonate' && e.impersonated === true) continue;
        recordJournalPrivileged(markerKind);
        if (representedInTaint(markerKind, e.phase) && !contradictedSetup) continue;
        const via = ` (detail marker "${marker}")`;
        if ((assessment.effectivePhase === 'exploit' || interleaved) && EXPLOIT_YELLOW_KINDS.has(markerKind)) {
          // Interleaved setup-labelled YELLOW-kind read (0x5/0x403)
          // grades like an exploit-phase one: YELLOW, not RED.
          add(`yellow:exploit:${markerKind}`, 'YELLOW',
            `${e.phase === 'exploit' ? 'exploit-phase' : 'setup-labelled'} ${markerKind}${via}${e.phase === 'exploit' ? '' : ' after exploit steps began'} — ${EXPLOIT_YELLOW_WHY[markerKind]}${e.detailSuffix}`);
        } else if (assessment.effectivePhase === 'exploit' || interleaved) {
          add(`red:${markerKind}`, 'RED',
            `exploit-phase ${markerKind}${via} — ${RED_WHY[markerKind]}${e.detailSuffix}`);
        } else {
          setupCheatcodes += 1;
          add(`yellow:setup:${markerKind}`, 'YELLOW',
            `setup-phase ${markerKind}${via} — ${SETUP_WHY[markerKind]}${e.detailSuffix}`);
        }
      }
    } else if (privilegedKind) {
      recordJournalPrivileged(privilegedKind);
      if (representedInTaint(privilegedKind, e.phase) && !interleaved && !contradictedSetup) {
        // Already graded from taint; do not double-count.
      } else if (contradictedSetup && EXPLOIT_YELLOW_KINDS.has(privilegedKind)) {
        add(`yellow:exploit:${privilegedKind}`, 'YELLOW',
          `setup-labelled ${privilegedKind} contradicts the journalled phase timeline (phase was exploit, no bound-phase proof) — ${EXPLOIT_YELLOW_WHY[privilegedKind]}${e.detailSuffix}`);
      } else if (contradictedSetup) {
        add(`red:contradicted:${privilegedKind}`, 'RED',
          `setup-labelled ${privilegedKind} contradicts the journalled phase timeline (phase was exploit, no bound-phase proof) — phase relabelling cannot launder a mid-exploit cheatcode; ${RED_WHY[privilegedKind]}${e.detailSuffix}`);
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
      if (assessment.effectivePhase === 'exploit' || interleaved) {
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
  // pinnedCheckpoint 0 is the record's unpinned/unknown sentinel
  // (checkpoint: 0), which report regeneration maps to null; treat
  // it as absent here too so CLI and regenerated stamps agree
  // exactly. Other invalid values still fail closed below, and an
  // unrecorded forked-at checkpoint already downgrades above.
  if (pinnedCpRaw !== undefined && pinnedCpRaw !== null && pinnedCpRaw !== 0) {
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
      'engine binary is untrusted-by-pin (not the pinned build) — execution fidelity is that of a user-named binary; stamp capped at YELLOW, rerun with the pinned engine for GREEN');
  } else if (
    optsObj.engineBinaryPinned !== undefined &&
    optsObj.engineBinaryPinned !== true
  ) {
    // Null / malformed ("false", 0, …): pin status unknown. Before
    // Wave 10 this graded GREEN — a record could drop or garble the
    // flag and launder a user-named binary into a GREEN stamp.
    add('yellow:engine-unpinned', 'YELLOW',
      'engine binary pin status is unknown/malformed — treated as untrusted-by-pin; stamp capped at YELLOW, rerun with the pinned engine for GREEN');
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
/** Phase timeline state just before journal index `idx` (valid
 *  transitions only, same agreement rules as the stamp timeline). */
function timelinePhaseBeforeIndex(
  journalArr: readonly StampJournalEntry[],
  idx: number,
): 'setup' | 'exploit' {
  let phase: 'setup' | 'exploit' = 'setup';
  for (let i = 0; i < Math.min(idx, journalArr.length); i++) {
    const raw = journalArr[i] as Record<string, unknown> | null;
    if (raw === null || typeof raw !== 'object') continue;
    const kind = typeof raw.kind === 'string' ? raw.kind.trim().toLowerCase().replace(/_/g, '-') : '';
    if (kind !== 'phase') continue;
    const detail = typeof raw.detail === 'string' ? raw.detail : '';
    const m = /^\s*phase(?:=|\s+)(setup|exploit)(?:\s*->\s*(setup|exploit))?\s*$/.exec(detail);
    const detailTo = m ? ((m[2] ?? m[1]) as 'setup' | 'exploit') : null;
    const structTo = raw.phaseTo === 'setup' || raw.phaseTo === 'exploit' ? raw.phaseTo : null;
    const to = structTo ?? detailTo;
    if (to !== null && raw.phase === to &&
        (detailTo === null || structTo === null || detailTo === structTo)) {
      phase = to;
    }
  }
  return phase;
}

export function computePerTestStamps(
  taint: readonly TaintEntry[] | null | undefined,
  journal: readonly StampJournalEntry[] | null | undefined,
  provenance: readonly TestProvenance[],
  opts: StampOptions = {},
): { perTest: PerTestStamp[]; problems: string[] } {
  const taintArr = Array.isArray(taint) ? taint : [];
  const journalArr = Array.isArray(journal) ? journal : [];
  const problems: string[] = [];
  // Merged disjoint interval sets (sorted by start): overlap check and
  // insert are O(log P + merge) instead of rescanning every previous
  // range per test — O(P^2) for P tests (Wave 10). Semantics identical:
  // a range overlaps iff it intersects any previously seen range.
  interface IntervalSet { ranges: [number, number][] }
  const newIntervalSet = (): IntervalSet => ({ ranges: [] });
  const intervalOverlaps = (set: IntervalSet, r: [number, number]): boolean => {
    if (r[1] <= r[0]) return false;
    const ranges = set.ranges;
    let lo = 0;
    let hi = ranges.length;
    while (lo < hi) {
      const mid = (lo + hi) >> 1;
      if ((ranges[mid] as [number, number])[1] <= r[0]) lo = mid + 1;
      else hi = mid;
    }
    const cand = ranges[lo];
    return cand !== undefined && r[0] < cand[1] && cand[0] < r[1];
  };
  const intervalAdd = (set: IntervalSet, r: [number, number]): void => {
    if (r[1] <= r[0]) return;
    const ranges = set.ranges;
    let start = r[0];
    let end = r[1];
    let lo = 0;
    let hi = ranges.length;
    while (lo < hi) {
      const mid = (lo + hi) >> 1;
      if ((ranges[mid] as [number, number])[1] < start) lo = mid + 1;
      else hi = mid;
    }
    let remove = 0;
    while (lo + remove < ranges.length) {
      const cur = ranges[lo + remove] as [number, number];
      if (cur[0] > end) break;
      start = Math.min(start, cur[0]);
      end = Math.max(end, cur[1]);
      remove++;
    }
    ranges.splice(lo, remove, [start, end]);
  };
  const seenJournal = newIntervalSet();
  const seenTaint = newIntervalSet();
  const perTest: PerTestStamp[] = [];
  // Cross-test contamination (Wave 10, SFR-04 verify-first CONFIRMED):
  // cheatcodes in an earlier test whose state was NOT reverted leak
  // into every later test's starting state. Grading a later test from
  // its slice alone laundered setup impersonation in test 1 into an
  // aggregate + per-test GREEN for test 2 (isolation off / revert
  // failed / attached). A reverted test's own cheatcodes are wiped
  // by its revert, but pre-existing leaks captured in its snapshot
  // are not — so contamination accumulates from every un-reverted
  // prior segment, and from un-sliced (outside) entries before the
  // test, which have no revert proof at all.
  const PRIVILEGE_KINDS = new Set([
    'impersonate', 'deal', 'deal-merge', 'ephemeral', 'signed-ephemeral',
    'warp', 'advance', 'epoch', 'randomness', 'validator-read',
    'denylist-read', 'bridge-read',
  ]);
  const slicePrivilege = (
    taintSlice: readonly unknown[],
    journalSlice: readonly unknown[],
  ): string[] => {
    const kinds = new Set<string>();
    for (const e of taintSlice) {
      if (e === null || typeof e !== 'object') { kinds.add('malformed'); continue; }
      const kind = normalizeKind((e as Record<string, unknown>).kind);
      if (PRIVILEGE_KINDS.has(kind)) kinds.add(kind);
      else if (kind === 'execute') {
        for (const mk of privilegedMarkerKinds((e as Record<string, unknown>).detail)) kinds.add(mk);
      } else if (kind !== 'snapshot' && kind !== 'revert' && kind !== '') {
        kinds.add(kind);
      }
    }
    for (const e of journalSlice) {
      if (e === null || typeof e !== 'object') { kinds.add('malformed'); continue; }
      const j = e as Record<string, unknown>;
      const kind = normalizeKind(j.kind);
      if (PRIVILEGE_KINDS.has(kind)) kinds.add(kind);
      if ((kind === 'execute' || kind === 'execute-error') &&
          (j.impersonated === true || j.executionTier === 'asserted-sender-impersonation')) {
        kinds.add('impersonate');
      }
    }
    return [...kinds];
  };
  // Privilege in entries outside every test slice, by index, so a
  // test only inherits outside privilege recorded before it starts.
  const coveredIdx = (key: 'journalIndexRange' | 'taintIndexRange', len: number) => {
    const set = new Set<number>();
    for (const raw of Array.from(provenance ?? [])) {
      const r = (raw as TestProvenance | null)?.[key];
      if (isIndexRange(r, len)) for (let i = r[0]; i < r[1]; i++) set.add(i);
    }
    return set;
  };
  const coveredJ = coveredIdx('journalIndexRange', journalArr.length);
  const coveredT = coveredIdx('taintIndexRange', taintArr.length);
  const outsidePrivilegeBefore = (jStart: number, tStart: number): string[] =>
    slicePrivilege(
      taintArr.filter((_, i) => i < tStart && !coveredT.has(i)),
      journalArr.filter((_, i) => i < jStart && !coveredJ.has(i)),
    );
  const contamination: { testName: string; kinds: string[] }[] = [];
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
      if (intervalOverlaps(seenJournal, jRange) || intervalOverlaps(seenTaint, tRange)) {
        issues.push('provenance ranges overlap another test');
      }
      intervalAdd(seenJournal, jRange);
      intervalAdd(seenTaint, tRange);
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
    const carriedPhase = isIndexRange(jRange, journalArr.length)
      ? timelinePhaseBeforeIndex(journalArr, jRange[0])
      : 'setup';
    const stamp = computeStampInner(sliceTaint, {
      ...opts,
      journal: sliceJournal,
      provenance: undefined,
      requireContinuousState: true,
      initialPhase: carriedPhase,
      phaseCorroboratedBefore: carriedPhase === 'exploit',
    });
    stamp.scope = 'per-test';
    // Inherit un-reverted prior privilege as setup-equivalent taint:
    // this test's own steps may be permissionless, but its starting
    // state was arranged by cheatcodes, so GREEN is not available.
    const inherited = new Map<string, string[]>();
    for (const c of contamination) inherited.set(c.testName, c.kinds);
    if (isIndexRange(jRange, journalArr.length) && isIndexRange(tRange, taintArr.length)) {
      const outside = outsidePrivilegeBefore(jRange[0], tRange[0]);
      if (outside.length > 0) inherited.set('pre-test (outside any test slice)', outside);
    }
    if (inherited.size > 0 && (stamp.counts?.exploitSteps ?? 0) > 0 && stamp.color === 'GREEN') {
      stamp.color = 'YELLOW';
      stamp.summary = STAMP_SUMMARIES[stamp.color];
      const from = [...inherited.entries()]
        .map(([name, kinds]) => `${displayString(name)} (${kinds.map(displayString).join(', ')})`)
        .join('; ');
      stamp.reasons = [
        ...stamp.reasons,
        `starting state inherits un-reverted cheatcodes from ${from} — ` +
          'state was not reverted between tests, so this test is not ' +
          'GREEN-eligible (setup-equivalent taint; impersonation/deal ' +
          'in an earlier test never becomes permissionless by splitting tests)',
      ];
    }
    // Record this test's privilege for later tests unless its state
    // was reverted (harness revert succeeded). Forged reverted=true
    // is the record-forgery limitation, disclosed in reports.
    if ((prov as TestProvenance)?.reverted !== true) {
      const kinds = slicePrivilege(sliceTaint, sliceJournal);
      if (kinds.length > 0) contamination.push({ testName, kinds });
    }
    if (issues.length > 0) {
      problems.push(`${testName}: ${issues.join('; ')}`);
      if (stamp.color === 'GREEN') stamp.color = 'YELLOW';
      stamp.summary = STAMP_SUMMARIES[stamp.color] + phaseProvenanceSuffix(stamp.counts);
      stamp.summary = summaryForColor(stamp.color, (opts as Record<string, unknown> | undefined)?.network);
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
    full.summary = STAMP_SUMMARIES[full.color] + phaseProvenanceSuffix(full.counts);
    full.summary = summaryForColor(full.color, (opts as Record<string, unknown> | undefined)?.network);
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
  // Interval union, not per-index Set fills: forged provenance with P
  // overlapping full-length ranges cost O(P x N) index inserts before
  // (Wave 10); union + sweep is O(P log P + N) with identical output.
  const outsideOf = <T,>(arr: readonly T[], ranges: unknown[]): T[] => {
    const valid = ranges
      .filter((r): r is [number, number] => isIndexRange(r, arr.length) && r[1] > r[0])
      .sort((a, b) => a[0] - b[0] || a[1] - b[1]);
    const merged: [number, number][] = [];
    for (const r of valid) {
      const last = merged[merged.length - 1];
      if (last && r[0] <= last[1]) last[1] = Math.max(last[1], r[1]);
      else merged.push([r[0], r[1]]);
    }
    const out: T[] = [];
    let ri = 0;
    for (let i = 0; i < arr.length; i++) {
      while (ri < merged.length && (merged[ri] as [number, number])[1] <= i) ri++;
      const r = merged[ri];
      if (r && r[0] <= i && i < r[1]) continue;
      out.push(arr[i] as T);
    }
    return out;
  };
  const coveredJournal = new Set<number>();
  for (const p of provenance) {
    const r = p?.journalIndexRange;
    if (isIndexRange(r, journal.length)) for (let i=r[0];i<r[1];i++) coveredJournal.add(i);
  }
  const firstOutsideIdx = journal.findIndex((_, i) => !coveredJournal.has(i));
  const outsideCarried = firstOutsideIdx >= 0
    ? timelinePhaseBeforeIndex(journal, firstOutsideIdx)
    : 'setup';
  const outsideTaint = outsideOf(taintArr, provenance.map((p) => p?.taintIndexRange));
  const outsideJournal = outsideOf(journal, provenance.map((p) => p?.journalIndexRange));
  const outside = computeStampInner(outsideTaint, {
    ...opts,
    journal: outsideJournal,
    provenance: undefined,
    requireContinuousState: true,
    initialPhase: outsideCarried,
    phaseCorroboratedBefore: outsideCarried === 'exploit',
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
  const seenReasons = new Set(reasons);
  for (const r of outsideReasons) {
    if (!seenReasons.has(r)) {
      seenReasons.add(r);
      reasons.push(r);
    }
  }
  for (const p of contributing) {
    for (const r of p.stamp.reasons) {
      const prefixed = `[${displayString(p.testName)}] ${r}`;
      if (!seenReasons.has(prefixed)) {
        seenReasons.add(prefixed);
        reasons.push(prefixed);
      }
    }
  }
  const networkRaw = (opts as Record<string, unknown> | undefined)?.network;
  return {
    color,
    reasons,
    summary: summaryForColor(color, networkRaw) + phaseProvenanceSuffix(full.counts),
    ...(isNetwork(networkRaw) ? { network: networkRaw } : full.network !== undefined ? { network: full.network } : {}),
    counts: full.counts,
    phaseProvenance: full.phaseProvenance,
    scope: 'aggregate',
    perTest,
    ...(full.executionTiers ? { executionTiers: full.executionTiers } : {}),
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
  // A stored/forged GREEN whose own tier summary records asserted-
  // sender exploit steps is a contradiction: impersonation is never
  // permissionless evidence. Render RED.
  const rawTiers =
    stamp !== null && typeof stamp === 'object'
      ? (stamp as unknown as Record<string, unknown>).executionTiers
      : undefined;
  const assertedSteps =
    rawTiers !== null && typeof rawTiers === 'object'
      ? (rawTiers as Record<string, unknown>).assertedExploitSteps
      : undefined;
  if (color === 'GREEN' && typeof assertedSteps === 'number' && assertedSteps > 0) {
    color = 'RED';
  }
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
  const rawDisclosures =
    stamp !== null && typeof stamp === 'object'
      ? (stamp as unknown as Record<string, unknown>).disclosures
      : undefined;
  const disclosures = Array.isArray(rawDisclosures)
    ? rawDisclosures
        .filter((d): d is string => typeof d === 'string' && d.trim() !== '')
        .map((d) => d.replace(/\s+/g, ' ').trim())
    : [];
  const head = `${STAMP_EMOJI[color]} ${color} — ${summary}`;
  const rawCounts =
    stamp !== null && typeof stamp === 'object'
      ? (stamp as unknown as Record<string, unknown>).counts
      : undefined;
  const suffix =
    rawCounts !== null && typeof rawCounts === 'object' &&
    !summary.includes('phase provenance:')
      ? phaseProvenanceSuffix(rawCounts as Stamp['counts'])
      : '';
  const disclosure = suffix ? `phase provenance disclosure${suffix}` : '';
  // Execution-tier line (SFR-04): only when recorded (non-legacy)
  // tiers exist among exploit executes, so legacy stamps render
  // exactly as before.
  const tierLines: string[] = [];
  const exploitTiers =
    rawTiers !== null && typeof rawTiers === 'object'
      ? (rawTiers as Record<string, unknown>).exploit
      : undefined;
  if (exploitTiers !== null && typeof exploitTiers === 'object') {
    const parts = EXECUTION_TIERS.flatMap((tier) => {
      const n = (exploitTiers as Record<string, unknown>)[tier];
      return typeof n === 'number' && n > 0 ? [`${tier} ×${n}`] : [];
    });
    if (parts.length > 0) {
      tierLines.push(
        `  - execution tiers (exploit): ${parts.join(', ')} — ` +
          'GREEN-eligible only: fresh-attacker-controlled, ' +
          'permissionless-entry, real-signed-tx (highest evidence); ' +
          'asserted-sender impersonation is never permissionless',
      );
    }
  }
  return [
    head,
    ...(disclosure ? [`  - ${disclosure}`] : []),
    ...tierLines,
    ...reasons.map((r) => `  - ${r}`),
    ...disclosures.map((d) => `  ~ disclosure: ${d}`),
  ].join('\n');
}
