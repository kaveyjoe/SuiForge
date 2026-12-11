// Mainnet-equivalence stamp (Builder H).
//
// Answers one question from the taint journal alone: does a passing fork
// PoC prove the same thing on mainnet? See DECISION §3 (fidelity contract)
// and CONTRACTS.md §H.
//
//   GREEN   exploit phase is plain `execute` only — permissionless, own
//           funded account, no cheatcodes. Fork pass = mainnet pass at pin.
//   YELLOW  cheatcodes confined to setup, and/or a stale pin, and/or no
//           exploit steps recorded. Real path, but the starting state,
//           amounts, or timing may differ from mainnet today.
//   RED     a privileged step inside the exploit itself (impersonation,
//           deal, warp, advance, epoch, randomness, validator reads).
//           Proves the payout path only, not permissionless exploitability.
//
// The stamp is deliberately fail-closed: an entry whose phase is not
// explicitly "setup" is treated as exploit-phase, an unrecognised
// exploit-phase kind is RED (GREEN means exploit `execute` only), and a
// malformed entry is RED. A stamp must never claim more than the journal
// proves — that is the lie DECISION §3 says we never tell.

export type StampColor = 'GREEN' | 'YELLOW' | 'RED';

export interface Stamp {
  color: StampColor;
  /** One human-readable reason per trigger, deduped. Empty for GREEN. */
  reasons: string[];
  summary: string;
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
}

export interface StampOptions {
  /** When the fork was pinned: ISO string, epoch-ms number, or numeric string. */
  pinnedAt?: string | number;
  /** "Now" as epoch-ms, for tests / reproducible reports. Defaults to Date.now(). */
  now?: number;
  /** Pin age beyond which the stamp is YELLOW. Defaults to 24h. */
  staleAfterMs?: number;
  /**
   * Age of the pinned checkpoint itself, if the caller knows it (e.g. from
   * the checkpoint timestamp). Takes precedence over `pinnedAt`.
   */
  checkpointAgeMs?: number;
}

export const DEFAULT_STALE_AFTER_MS = 24 * 60 * 60 * 1000;

export const STAMP_SUMMARIES: Record<StampColor, string> = {
  GREEN:
    'fork pass = mainnet pass at pinned checkpoint (permissionless exploit, no cheatcodes)',
  YELLOW:
    'real path, but setup cheatcodes/stale pin — amounts/timing may differ; re-pin + rerun',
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
  'validator-read',
]);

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
 * having its own kind. The trailing colon is required so that an ordinary
 * detail merely mentioning randomness/validators does not false-positive.
 */
const DETAIL_MARKERS: { marker: string; kind: string }[] = [
  { marker: 'randomness:', kind: 'randomness' },
  { marker: 'validator-read:', kind: 'validator-read' },
  { marker: 'validator_read:', kind: 'validator-read' },
];

const RED_WHY: Record<string, string> = {
  impersonate:
    'sender consent was manufactured (signature check skipped) — not proven permissionless',
  deal: 'funds were manufactured mid-exploit — the attacker balance is not proven obtainable',
  warp: 'the clock was moved mid-exploit — timing is not proven reachable on mainnet',
  advance:
    'the checkpoint was advanced mid-exploit — ordering/timing is not proven reachable on mainnet',
  epoch:
    'epoch transition inside the exploit — the fork does not advance epochs honestly and rewards/validator rotation are fictional (DECISION §3 N2/N3)',
  randomness:
    'randomness was read/set inside the exploit — 0x8 on the fork has no DKG and is frozen/predictable (DECISION §3 N4)',
  'validator-read':
    'validator state was read inside the exploit — the fork validator set is fictional (DECISION §3 N2)',
};

const SETUP_WHY: Record<string, string> = {
  impersonate:
    'another account was impersonated in setup — starting positions may not be obtainable permissionlessly',
  deal: 'balances were manufactured in setup — amounts may differ from what an attacker can obtain',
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

function formatAge(ms: number): string {
  if (ms < 60_000) return `${Math.round(ms / 1000)}s`;
  if (ms < 3_600_000) return `${(ms / 60_000).toFixed(1)}m`;
  if (ms < 48 * 3_600_000) return `${(ms / 3_600_000).toFixed(1)}h`;
  return `${(ms / 86_400_000).toFixed(1)}d`;
}

/** Epoch-ms for a pinnedAt value, or null if absent/unparseable. */
function parsePinnedAt(pinnedAt: string | number | undefined): number | null {
  if (pinnedAt === undefined || pinnedAt === null) return null;
  if (typeof pinnedAt === 'number') {
    return Number.isFinite(pinnedAt) ? pinnedAt : null;
  }
  const trimmed = pinnedAt.trim();
  if (trimmed === '') return null;
  if (/^-?\d+(\.\d+)?$/.test(trimmed)) return Number(trimmed);
  const parsed = Date.parse(trimmed);
  return Number.isNaN(parsed) ? null : parsed;
}

export function computeStamp(
  taint: readonly TaintEntry[] | null | undefined,
  opts: StampOptions = {},
): Stamp {
  if (taint !== null && taint !== undefined && !Array.isArray(taint)) {
    throw new TypeError('computeStamp: taint must be an array of TaintEntry');
  }
  const entries: readonly unknown[] = taint ?? [];

  // Keyed by trigger identity so repeated entries dedupe to one reason.
  const triggers = new Map<string, Trigger>();
  const add = (key: string, severity: 'RED' | 'YELLOW', text: string) => {
    const existing = triggers.get(key);
    if (existing) existing.count += 1;
    else triggers.set(key, { severity, text, count: 1 });
  };

  let exploitSteps = 0;

  for (const raw of entries) {
    if (raw === null || typeof raw !== 'object') {
      add(
        'red:malformed',
        'RED',
        'malformed taint entry in the journal — cannot verify the exploit was permissionless',
      );
      exploitSteps += 1;
      continue;
    }
    const entry = raw as Partial<TaintEntry>;
    const kind = normalizeKind(entry.kind);
    // Fail closed: only an explicit "setup" phase is setup.
    const phase = entry.phase === 'setup' ? 'setup' : 'exploit';
    const detail = cleanDetail(entry.detail);
    const detailSuffix = detail ? ` (${detail})` : '';

    if (phase === 'exploit' && !NEUTRAL_KINDS.has(kind)) {
      exploitSteps += 1;
    }

    // Detail markers (randomness:/validator-read:) taint the phase they
    // appear in, whatever kind carries them. Deduped against the explicit
    // kind trigger of the same name.
    const detailLower = typeof entry.detail === 'string'
      ? entry.detail.toLowerCase()
      : '';
    for (const { marker, kind: markerKind } of DETAIL_MARKERS) {
      if (!detailLower.includes(marker)) continue;
      if (phase === 'exploit') {
        add(
          `red:${markerKind}`,
          'RED',
          `exploit-phase ${markerKind} (detail marker "${marker}") — ${RED_WHY[markerKind]}${detailSuffix}`,
        );
      } else {
        add(
          `yellow:setup:${markerKind}`,
          'YELLOW',
          `setup-phase ${markerKind} (detail marker "${marker}") — ${SETUP_WHY[markerKind]}${detailSuffix}`,
        );
      }
    }

    if (NEUTRAL_KINDS.has(kind) || kind === 'execute') {
      // Plain execution is the permissionless path; snapshot/revert is
      // housekeeping. Neither downgrades in either phase.
      continue;
    }

    if (phase === 'exploit') {
      if (EXPLOIT_RED_KINDS.has(kind)) {
        add(
          `red:${kind}`,
          'RED',
          `exploit-phase ${kind} — ${RED_WHY[kind]}${detailSuffix}`,
        );
      } else {
        // GREEN means exploit `execute` only; anything we cannot classify
        // cannot be verified permissionless.
        add(
          `red:unknown:${kind || '(missing kind)'}`,
          'RED',
          `unrecognised exploit-phase kind "${kind || '(missing)'}" — cannot verify it is permissionless${detailSuffix}`,
        );
      }
    } else if (SETUP_YELLOW_KINDS.has(kind)) {
      add(
        `yellow:setup:${kind}`,
        'YELLOW',
        `setup-phase ${kind} — ${SETUP_WHY[kind]}${detailSuffix}`,
      );
    } else {
      add(
        `yellow:setup:unknown:${kind || '(missing kind)'}`,
        'YELLOW',
        `unrecognised setup-phase kind "${kind || '(missing)'}" — starting state may differ from mainnet${detailSuffix}`,
      );
    }
  }

  if (exploitSteps === 0) {
    add(
      'yellow:no-exploit',
      'YELLOW',
      'no exploit-phase steps recorded — nothing is proven yet',
    );
  }

  // Stale pin. checkpointAgeMs (checkpoint's own age) wins over pinnedAt
  // (when we pinned it); either is compared against staleAfterMs.
  const staleAfterMs =
    opts.staleAfterMs !== undefined &&
    Number.isFinite(opts.staleAfterMs) &&
    opts.staleAfterMs >= 0
      ? opts.staleAfterMs
      : DEFAULT_STALE_AFTER_MS;
  const now =
    opts.now !== undefined && Number.isFinite(opts.now) ? opts.now : Date.now();

  let pinAgeMs: number | null = null;
  if (
    opts.checkpointAgeMs !== undefined &&
    Number.isFinite(opts.checkpointAgeMs)
  ) {
    pinAgeMs = opts.checkpointAgeMs;
  } else if (opts.pinnedAt !== undefined) {
    const pinnedMs = parsePinnedAt(opts.pinnedAt);
    if (pinnedMs === null) {
      add(
        'yellow:pin-unparseable',
        'YELLOW',
        `pin time ${JSON.stringify(opts.pinnedAt)} is unparseable — cannot verify the pin is fresh; re-pin + rerun`,
      );
    } else {
      pinAgeMs = now - pinnedMs;
    }
  }
  // A future pin (clock skew) is not stale; only age beyond the budget is.
  if (pinAgeMs !== null && pinAgeMs > staleAfterMs) {
    add(
      'yellow:stale-pin',
      'YELLOW',
      `stale pin: pinned checkpoint is ${formatAge(pinAgeMs)} old (> ${formatAge(staleAfterMs)}) — mainnet state has moved; re-pin + rerun`,
    );
  }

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

  return { color, reasons, summary: STAMP_SUMMARIES[color] };
}

const STAMP_EMOJI: Record<StampColor, string> = {
  GREEN: '🟢',
  YELLOW: '🟡',
  RED: '🔴',
};

export function formatStamp(stamp: Stamp): string {
  // Fail closed on a malformed stamp: never render an unknown colour green.
  const color: StampColor =
    stamp && (stamp.color === 'GREEN' || stamp.color === 'YELLOW')
      ? stamp.color
      : 'RED';
  const summary =
    stamp && typeof stamp.summary === 'string' && stamp.summary !== ''
      ? stamp.summary
      : STAMP_SUMMARIES[color];
  const reasons = Array.isArray(stamp?.reasons)
    ? stamp.reasons.filter((r) => typeof r === 'string' && r !== '')
    : [];
  const head = `${STAMP_EMOJI[color]} ${color} — ${summary}`;
  return reasons.length === 0
    ? head
    : [head, ...reasons.map((r) => `  - ${r}`)].join('\n');
}
