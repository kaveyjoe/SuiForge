/**
 * SuiForge taint journal: the phase-tagged record of every privileged
 * cheatcode used against a fork, and the input to the mainnet-equivalence
 * stamp (src/stamp).
 *
 * Model: a run has two phases. 'setup' arranges the starting state
 * (funding an attacker, moving the clock, impersonating a position
 * holder); 'exploit' is the sequence claimed to be permissionless on
 * mainnet. Every cheatcode is recorded under the phase current at the
 * time, so the stamp can tell "cheatcodes only arranged the start"
 * (YELLOW) from "the payout path itself needed privilege" (RED).
 *
 * Entry shape is exactly the SDK/stamp TaintEntry: { kind, phase, detail,
 * at } — no extra keys, so entries() can be dropped into a run record or
 * handed to computeStamp() as-is.
 *
 * Integrity: the journal is append-only from the outside. entries(),
 * record() and setupCheatcodes() return copies, so a caller cannot
 * rewrite history (e.g. flip an exploit-phase warp to setup) after the
 * fact. Validation is fail-closed and loud: an unknown kind or phase
 * throws at record time instead of being silently dropped or laundered
 * into a clean-looking journal.
 */

import { privilegedMarkerKinds } from '../stamp/index.js';

export type Phase = 'setup' | 'exploit';

/**
 * Recordable kinds. The first seven are the SDK cheatcodes/execution;
 * 'epoch', 'randomness' and 'bridge-read' (0x9, fictional bridge
 * committee/limiter) are extra privileged steps the stamp treats as
 * RED in exploit, and 'validator-read' (0x5) / 'denylist-read'
 * (0x403, real seeded state, updates frozen at the pin) grade
 * YELLOW in exploit (canonical protocols pass them permissionlessly;
 * the fictional validator set / frozen deny-list may skew amounts
 * or who is denied) — they are recordable here so those steps have
 * somewhere honest to go instead of being shoehorned into 'execute'.
 */
export type TaintKind =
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
  // Linkage capability (0x3/0xb reachable), path unproven: YELLOW.
  | 'dependency-unknown';

export interface TaintEntry {
  kind: TaintKind;
  phase: Phase;
  detail: string;
  /** ISO-8601 timestamp of when the step was recorded. */
  at: string;
  /** Deal funding strategy (Wave 7): real transfer vs manufactured supply. */
  strategy?: 'whale-transfer' | 'treasurycap-mint';
  /** Shared journal/taint sequence number (SDK entries carry one;
   *  preserved through serialize/deserialize so ordering survives). */
  seq?: number;
}

/** Wire format of serialize() / toJSON(). Versioned for forward compat. */
export interface SerializedTaintJournal {
  version: 1;
  phase: Phase;
  entries: TaintEntry[];
}

export interface TaintJournalOptions {
  /** Starting phase. Default 'setup' — a run begins by arranging state. */
  phase?: Phase;
  /**
   * Clock override for tests / reproducible reports. May return a Date,
   * epoch-ms, or an ISO string. Default: () => new Date().
   */
  now?: () => Date | number | string;
}

export const TAINT_KINDS: readonly TaintKind[] = [
  'impersonate',
  'warp',
  'deal',
  'advance',
  'snapshot',
  'revert',
  'execute',
  'epoch',
  'randomness',
  'validator-read',
  'denylist-read',
  'bridge-read',
  'dependency-unknown',
];

/**
 * Cheatcode/taint kinds: in setup they taint the starting state (stamp
 * YELLOW); in exploit all but 'validator-read'/'denylist-read' make
 * the exploit privileged (stamp RED) — those two stay YELLOW there
 * (see TaintKind). 'execute' is the permissionless path itself and
 * 'snapshot'/'revert' are fork housekeeping — neither is a cheatcode
 * in either phase. Mirrors src/stamp exactly; if the two ever
 * disagree, the stamp is the one shown to reviewers, so keep them in sync.
 */
export const CHEATCODE_KINDS: readonly TaintKind[] = [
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
];

const KIND_SET = new Set<string>(TAINT_KINDS);
const CHEATCODE_SET = new Set<string>(CHEATCODE_KINDS);

/**
 * Detail markers for taint riding on an 'execute' entry rather than
 * having its own kind. This uses the stamp's exact marker vocabulary
 * (privilegedMarkerKinds) — the previous local subset
 * (randomness:/validator-read: only) meant an exploit-phase
 * 'impersonated execute as 0x…' entry reported
 * privilegedExploit() === false while the stamp graded it RED.
 */

function assertPhase(p: unknown): Phase {
  if (p !== 'setup' && p !== 'exploit') {
    throw new TypeError(
      `SuiForge: phase must be 'setup' or 'exploit', got ${JSON.stringify(p)}`,
    );
  }
  return p;
}

/** Canonicalise a kind (' Validator_Read ' -> 'validator-read') or throw. */
function normalizeKind(kind: unknown): TaintKind {
  const normalized =
    typeof kind === 'string'
      ? kind.trim().toLowerCase().replace(/_/g, '-')
      : '';
  if (!KIND_SET.has(normalized)) {
    throw new TypeError(
      `SuiForge: unknown taint kind ${JSON.stringify(kind)}; ` +
        `expected one of ${TAINT_KINDS.join(', ')}`,
    );
  }
  return normalized as TaintKind;
}

function hasDetailMarker(detail: string): boolean {
  return privilegedMarkerKinds(detail).length > 0;
}

/** YELLOW-in-exploit kinds (canonical-argument system reads). */
const YELLOW_CHEATCODE_SET = new Set<string>([
  'validator-read',
  'denylist-read',
  'dependency-unknown',
]);

/** RED-in-exploit kinds (all cheatcodes except the YELLOW reads). */
const RED_CHEATCODE_SET = new Set<string>(
  CHEATCODE_KINDS.filter((k) => !YELLOW_CHEATCODE_SET.has(k)),
);

/** Is this entry stamp-RED privilege if it sits in the exploit phase? */
function isRedCheatcode(entry: TaintEntry): boolean {
  const detail = entry.detail.toLowerCase();
  return (
    RED_CHEATCODE_SET.has(entry.kind) ||
    privilegedMarkerKinds(entry.detail).some((k) => !YELLOW_CHEATCODE_SET.has(k))
  );
}

/** Is this entry a cheatcode (by kind, or by detail marker on execute)? */
function isCheatcode(entry: TaintEntry): boolean {
  return CHEATCODE_SET.has(entry.kind) || hasDetailMarker(entry.detail);
}

function copy(entry: TaintEntry): TaintEntry {
  const out: TaintEntry = {
    kind: entry.kind,
    phase: entry.phase,
    detail: entry.detail,
    at: entry.at,
  };
  if (entry.strategy) out.strategy = entry.strategy;
  if (entry.seq !== undefined) out.seq = entry.seq;
  return out;
}

/** Validate one deserialized entry strictly; returns a clean copy. */
function parseEntry(raw: unknown, index: number): TaintEntry {
  const where = `taint entry ${index}`;
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new TypeError(`SuiForge: ${where} must be an object`);
  }
  const e = raw as Record<string, unknown>;
  for (const key of Object.keys(e)) {
    if (key !== 'kind' && key !== 'phase' && key !== 'detail' && key !== 'at' && key !== 'strategy' && key !== 'seq') {
      throw new TypeError(`SuiForge: ${where} has unknown field ${JSON.stringify(key)}`);
    }
  }
  // Snapshot every field exactly once: a getter that flips between
  // validation and storage must not smuggle an unvalidated value in
  // (verified: detail validated 'clean', stored 'impersonated…').
  const kindRaw = e.kind;
  const phaseRaw = e.phase;
  const detailRaw = e.detail;
  const atRaw = e.at;
  const strategyRaw = e.strategy;
  const seqRaw = e.seq;
  let kind: TaintKind;
  let phase: Phase;
  try {
    kind = normalizeKind(kindRaw);
    phase = assertPhase(phaseRaw);
  } catch (err) {
    throw new TypeError(`SuiForge: ${where}: ${(err as Error).message}`);
  }
  if (typeof detailRaw !== 'string') {
    throw new TypeError(`SuiForge: ${where}.detail must be a string`);
  }
  if (typeof atRaw !== 'string' || Number.isNaN(Date.parse(atRaw))) {
    throw new TypeError(`SuiForge: ${where}.at must be an ISO-8601 timestamp string`);
  }
  if (
    strategyRaw !== undefined &&
    strategyRaw !== 'whale-transfer' &&
    strategyRaw !== 'treasurycap-mint'
  ) {
    throw new TypeError(`SuiForge: ${where}.strategy is invalid`);
  }
  if (
    seqRaw !== undefined &&
    (typeof seqRaw !== 'number' || !Number.isInteger(seqRaw) || seqRaw < 0)
  ) {
    throw new TypeError(`SuiForge: ${where}.seq is invalid`);
  }
  const out: TaintEntry = { kind, phase, detail: detailRaw, at: atRaw };
  if (strategyRaw) out.strategy = strategyRaw as TaintEntry['strategy'];
  if (seqRaw !== undefined) out.seq = seqRaw as number;
  return out;
}

export class TaintJournal {
  // #private storage (not TS-only `private`): the log and phase are
  // not reachable/mutable at runtime through the instance.
  #currentPhase: Phase;
  readonly #log: TaintEntry[] = [];
  readonly #now: () => Date | number | string;
  /** Next seq, once any entry carries one (restored SDK journal). */
  #nextSeq: number | null = null;

  constructor(opts: TaintJournalOptions = {}) {
    const phaseOpt = opts.phase;
    const nowOpt = opts.now;
    this.#currentPhase =
      phaseOpt === undefined ? 'setup' : assertPhase(phaseOpt);
    if (nowOpt !== undefined && typeof nowOpt !== 'function') {
      throw new TypeError('SuiForge: TaintJournal now option must be a function');
    }
    this.#now = nowOpt ?? (() => new Date());
  }

  /** Phase subsequent record() calls are tagged with. */
  get phase(): Phase {
    return this.#currentPhase;
  }

  /** Switch phase (setup -> exploit once the claimed sequence begins). */
  setPhase(p: Phase): void {
    this.#currentPhase = assertPhase(p);
  }

  /**
   * Append one step under the current phase. Returns a copy of the entry.
   * Throws on an unknown kind or non-string detail — a step that cannot
   * be classified must stop the run, not vanish from the journal.
   */
  record(kind: TaintKind, detail = '', opts?: { strategy?: TaintEntry['strategy']; seq?: number }): TaintEntry {
    const normalizedKind = normalizeKind(kind);
    if (typeof detail !== 'string') {
      throw new TypeError(
        `SuiForge: taint detail must be a string, got ${JSON.stringify(detail)}`,
      );
    }
    const rawAt = this.#now();
    const at =
      rawAt instanceof Date
        ? rawAt.toISOString()
        : typeof rawAt === 'number'
          ? new Date(rawAt).toISOString()
          : rawAt;
    if (typeof at !== 'string' || Number.isNaN(Date.parse(at))) {
      throw new TypeError(
        `SuiForge: TaintJournal clock returned an invalid time: ${JSON.stringify(rawAt)}`,
      );
    }
    // Snapshot opts fields once (getter-flip safe).
    const strategy = opts?.strategy;
    const seqOpt = opts?.seq;
    if (
      strategy !== undefined &&
      strategy !== 'whale-transfer' &&
      strategy !== 'treasurycap-mint'
    ) {
      throw new TypeError('SuiForge: taint strategy is invalid');
    }
    if (
      seqOpt !== undefined &&
      (typeof seqOpt !== 'number' || !Number.isInteger(seqOpt) || seqOpt < 0)
    ) {
      throw new TypeError('SuiForge: taint seq is invalid');
    }
    const entry: TaintEntry = {
      kind: normalizedKind,
      phase: this.#currentPhase,
      detail,
      at,
    };
    if (strategy) entry.strategy = strategy;
    // Preserve shared-seq ordering: explicit seq wins; a journal
    // restored from seq-carrying entries continues the counter so
    // new entries never tie with or precede restored ones.
    if (seqOpt !== undefined) {
      entry.seq = seqOpt;
      this.#nextSeq = Math.max(this.#nextSeq ?? 0, seqOpt + 1);
    } else if (this.#nextSeq !== null) {
      entry.seq = this.#nextSeq++;
    }
    this.#log.push(Object.freeze(entry));
    return copy(entry);
  }

  /** All entries in record order. Copies — mutating them changes nothing. */
  entries(): TaintEntry[] {
    return this.#log.map(copy);
  }

  /**
   * True iff any RED cheatcode (impersonate/deal/warp/advance/epoch/
   * randomness/bridge-read, incl. detail markers) was recorded in
   * the exploit phase — the stamp-RED condition. A validator-read
   * (0x5) or denylist-read (0x403) in exploit is YELLOW, not
   * privileged: canonical protocols pass them permissionlessly.
   * Plain exploit 'execute'
   * and snapshot/revert housekeeping are likewise not privileged.
   */
  privilegedExploit(): boolean {
    if (this.#log.some((e) => e.phase === 'exploit' && isRedCheatcode(e))) {
      return true;
    }
    // Phase-flip parity with the stamp: a setup-labelled RED
    // cheatcode interleaved between exploit steps is privileged
    // whatever its label says.
    const isStep = (e: TaintEntry) =>
      e.phase === 'exploit' && e.kind !== 'snapshot' && e.kind !== 'revert';
    const firstStep = this.#log.findIndex(isStep);
    const lastStep = this.#log.map(isStep).lastIndexOf(true);
    return this.#log.some(
      (e, i) =>
        e.phase === 'setup' && isRedCheatcode(e) && i > firstStep && i < lastStep,
    );
  }

  /**
   * Cheatcode entries recorded in setup (stamp-YELLOW triggers), in
   * record order, as copies. Empty means the starting state was arranged
   * without privilege.
   */
  setupCheatcodes(): TaintEntry[] {
    // Interleaved setup-labelled cheatcodes are exploit privilege
    // (see privilegedExploit), not setup cheatcodes — matching the
    // stamp's counts.setupCheatcodes.
    const isStep = (e: TaintEntry) =>
      e.phase === 'exploit' && e.kind !== 'snapshot' && e.kind !== 'revert';
    const firstStep = this.#log.findIndex(isStep);
    const lastStep = this.#log.map(isStep).lastIndexOf(true);
    return this.#log
      .filter(
        (e, i) =>
          e.phase === 'setup' &&
          isCheatcode(e) &&
          !(i > firstStep && i < lastStep),
      )
      .map(copy);
  }

  /** Serializable snapshot: { version, phase, entries }. */
  toJSON(): SerializedTaintJournal {
    return { version: 1, phase: this.#currentPhase, entries: this.entries() };
  }

  /** JSON string of toJSON(); round-trips through deserialize(). */
  serialize(): string {
    return JSON.stringify(this.toJSON());
  }

  /**
   * Rebuild a journal from serialize() output. Also accepts the parsed
   * object, a bare TaintEntry[] (the run-record `taint` field), or an
   * object with only `entries`. When no phase is stored, it is inferred
   * from the last entry (default 'setup' when empty) so continuing to
   * record cannot launder new cheatcodes into an earlier phase.
   * Malformed input throws — a journal that cannot be parsed must never
   * degrade into an empty, clean-looking one.
   */
  static deserialize(
    data: string | SerializedTaintJournal | TaintEntry[] | { entries: unknown; phase?: unknown; version?: unknown },
    opts: Pick<TaintJournalOptions, 'now'> = {},
  ): TaintJournal {
    let parsed: unknown = data;
    if (typeof data === 'string') {
      try {
        parsed = JSON.parse(data);
      } catch {
        throw new TypeError('SuiForge: cannot deserialize taint journal: invalid JSON');
      }
    }

    let rawEntries: unknown;
    let rawPhase: unknown;
    if (Array.isArray(parsed)) {
      rawEntries = parsed;
    } else if (parsed !== null && typeof parsed === 'object') {
      const obj = parsed as Record<string, unknown>;
      const versionRaw = obj.version;
      if (versionRaw !== undefined && versionRaw !== 1) {
        throw new TypeError(
          `SuiForge: unsupported taint journal version ${JSON.stringify(versionRaw)}`,
        );
      }
      rawEntries = obj.entries;
      rawPhase = obj.phase;
    } else {
      throw new TypeError(
        'SuiForge: cannot deserialize taint journal: expected a JSON string, ' +
          '{ version, phase, entries } object, or TaintEntry array',
      );
    }
    if (!Array.isArray(rawEntries)) {
      throw new TypeError('SuiForge: taint journal entries must be an array');
    }

    const entries = Array.from(rawEntries as unknown[], (raw, i) => parseEntry(raw, i));
    const phase =
      rawPhase !== undefined
        ? assertPhase(rawPhase)
        : entries.length > 0
          ? entries[entries.length - 1].phase
          : 'setup';

    const journal = new TaintJournal({ phase, now: opts.now });
    journal.#log.push(...entries.map((e) => Object.freeze(e)));
    const seqs = entries.flatMap((e) => (e.seq !== undefined ? [e.seq] : []));
    if (seqs.length > 0) journal.#nextSeq = Math.max(...seqs) + 1;
    return journal;
  }
}
