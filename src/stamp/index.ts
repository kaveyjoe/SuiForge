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
//           (0x5) read inside the exploit. Canonical permissionless
//           protocols pass 0x5 as an ordinary argument (Navi
//           withdraw_v2, Haedal stake, Suilend rebalance — measured in
//           3 acceptance proofs), so that read is not manufactured
//           consent; but the fork validator set is fictional, so
//           staking rates/rewards/amounts may differ. Real path, but
//           the starting state, amounts, or timing may differ.
//   RED     a privileged step inside the exploit itself (impersonation,
//           deal, warp, advance, epoch, randomness).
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

export type StampColor = 'GREEN' | 'YELLOW' | 'RED';

export interface Stamp {
  color: StampColor;
  /** One human-readable reason per trigger, deduped. Empty for GREEN. */
  reasons: string[];
  summary: string;
  /** Structured provenance counts (Wave 7): must match the journal. */
  counts?: {
    setupCheatcodes: number;
    exploitSteps: number;
    exploitDigests: string[];
  };
}

/** Structured journal entry as consumed by the stamp (Wave 7 provenance). */
export interface StampJournalEntry {
  kind?: unknown;
  phase?: unknown;
  digest?: unknown;
  impersonated?: unknown;
  detail?: unknown;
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
    // eslint-disable-next-line @typescript-eslint/ban-types
    | (string & {});
  phase: 'setup' | 'exploit' | (string & {});
  detail: string;
  at: string;
  /** Deal funding strategy: real whale transfer vs manufactured supply. */
  strategy?: 'whale-transfer' | 'treasurycap-mint';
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
 */
const EXPLOIT_YELLOW_KINDS = new Set(['validator-read']);

/**
 * Cheatcodes tolerated in setup at YELLOW. The contract names
 * impersonate/deal/warp/advance; epoch/randomness/validator-read in setup
 * also taint the starting state, so they are YELLOW there too rather than
 * silently GREEN.
 */
const SETUP_YELLOW_KINDS = new Set([
  'impersonate',
  'deal',
  'warp',
  'advance',
  'epoch',
  'randomness',
  'validator-read',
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
    pattern: /\bimpersonated\s+execute\b/i,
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
  { pattern: /\bwarp\s*[:=：]/i, marker: 'warp:', kind: 'warp' },
  { pattern: /\bwarp(?:ed)?\s*[+]\s*\d/i, marker: 'warp +<n>', kind: 'warp' },
  { pattern: /\bwarped\s+\d/i, marker: 'warped <n>', kind: 'warp' },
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
];

/**
 * Taint kinds carried by a taint detail string (the marker set
 * above), deduped. Exported so the report watermark uses exactly the
 * stamp's marker vocabulary — stamp RED and watermark must never
 * disagree (GAP 11). Note `validator-read` is in the vocabulary but
 * grades YELLOW in the exploit phase, so watermark callers must
 * exclude it (see src/report). Name kept for API compatibility.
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
};

const EXPLOIT_YELLOW_WHY: Record<string, string> = {
  'validator-read':
    'validator/system state read inside exploit — canonical protocols pass 0x5 permissionlessly, but fork validator set is fictional so staking rates/rewards/amounts may differ; re-pin + rerun',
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
}

const ENTRY_KEYS = new Set(['kind', 'phase', 'detail', 'at', 'strategy']);

function normalizeEntry(raw: unknown): NormalizedEntry {
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) {
    return {
      kind: '',
      phase: 'exploit',
      detailSuffix: '',
      markers: new Map(),
      malformed: true,
      isExploitStep: true,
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
      strategyRaw !== 'treasurycap-mint');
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
  };
}

export function computeStamp(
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
      summary: STAMP_SUMMARIES[color],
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

  // Phase-flip guard: a setup-labelled cheatcode interleaved between
  // exploit steps was part of the exploit whatever its label says.
  let lastExploitIdx = -1;
  entries.forEach((entry, i) => {
    if (entry.isExploitStep) lastExploitIdx = i;
  });

  let exploitSteps = 0;
  let exploitStarted = false;

  entries.forEach((entry, i) => {
    const { kind, phase, detailSuffix } = entry;
    const interleaved =
      phase === 'setup' && exploitStarted && i < lastExploitIdx;
    if (entry.isExploitStep) exploitSteps += 1;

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
        // A setup-labelled 0x5 read interleaved in the exploit grades
        // exactly like an exploit-phase one: YELLOW, never laundered
        // to GREEN and never inflated to RED.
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
        add(
          `yellow:setup:unknown:${shown}`,
          'YELLOW',
          `unrecognised setup-phase kind "${shown}" — starting state may differ from mainnet${detailSuffix}`,
        );
      }
    }

    if (entry.isExploitStep) exploitStarted = true;
  });

  // Wave 7 provenance: structured journal executions are proven steps.
  const journalRaw = (opts as Record<string, unknown> | undefined)?.journal;
  if (Array.isArray(journalRaw)) {
    for (const raw of journalRaw) {
      if (raw === null || typeof raw !== 'object') continue;
      const j = raw as Record<string, unknown>;
      const jKind = normalizeKind(j.kind);
      const jPhase = j.phase === 'setup' ? 'setup' : j.phase === 'exploit' ? 'exploit' : null;
      const jDigest = typeof j.digest === 'string' && j.digest !== '' ? j.digest : null;
      if (jPhase === 'exploit' && jDigest && (jKind === 'execute' || jKind === 'execute-error')) {
        exploitSteps += 1;
        exploitDigests.add(jDigest);
        if (j.impersonated === true) {
          add('red:journal-impersonated', 'RED',
            `exploit-phase impersonated execute (digest ${displayString(jDigest)}) — ${RED_WHY.impersonate}`);
        }
      }
    }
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
      } old (> ${formatAge(staleAfterMs)}) — mainnet state has moved; re-pin + rerun`,
    );
  }

  return finish();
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
  const reasons = Array.isArray(rawReasons)
    ? rawReasons
        .filter((r): r is string => typeof r === 'string' && r.trim() !== '')
        .map((r) => r.replace(/\s+/g, ' ').trim())
    : [];
  let color: StampColor =
    rawColor === 'GREEN' || rawColor === 'YELLOW' ? rawColor : 'RED';
  if (color === 'GREEN' && reasons.length > 0) color = 'YELLOW';
  const summary =
    typeof rawSummary === 'string' && rawSummary.trim() !== '' && color === rawColor
      ? rawSummary.replace(/\s+/g, ' ').trim()
      : STAMP_SUMMARIES[color];
  const head = `${STAMP_EMOJI[color]} ${color} — ${summary}`;
  return reasons.length === 0
    ? head
    : [head, ...reasons.map((r) => `  - ${r}`)].join('\n');
}
