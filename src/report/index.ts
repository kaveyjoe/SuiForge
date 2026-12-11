// SuiForge report export.
//
// Turns a RunRecord (written by the CLI/runner into .suiforge/runs/<id>.json)
// into a submission-ready Markdown report in Bibek's format: title, summary,
// pinned checkpoint, exact rerun command, journal table, cheatcode-taint
// split (setup vs exploit, watermarked when the exploit phase itself used
// privileged cheatcodes), balance-change table, auto-drafted
// proves / does-not-prove, angles-tried scaffold, and the mandatory
// fidelity footer.
//
// Types are declared structurally here (identical shapes to src/sdk) so the
// report layer has no runtime dependency on the SDK and can render records
// produced by any SuiForge version.

import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { ensureSafeDir, safeWriteFileSync } from '../fs/safe-write.js';
import {
  computeStamp,
  formatStamp,
  privilegedMarkerKinds,
  stampOptionsForPin,
  type Stamp,
  type TestProvenance,
} from '../stamp/index.js';
import {
  explorerCheckpointUrl,
  graphqlUrlForNetwork,
  isNetwork,
  networkCaveat,
} from '../network.js';
export type { Stamp, TestProvenance };

/** Cheatcode / action kinds recorded in the taint log (mirrors src/sdk). */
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
  | 'bridge-read';

export interface TaintEntry {
  kind: TaintKind | string;
  phase: 'setup' | 'exploit';
  detail: string;
  at: string;
  strategy?: 'whale-transfer' | 'treasurycap-mint';
  seq?: number;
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
  objectInputs?: { id: string; versionBefore?: string; digestBefore?: string }[];
  objectChanges?: {
    id: string;
    versionBefore?: string;
    versionAfter?: string;
    digestBefore?: string;
    digestAfter?: string;
    change?: string;
  }[];
  balanceChanges?: { address?: string; coinType?: string; amount?: string }[];
  checkpointBefore?: number;
  checkpointAfter?: number;
  strategy?: 'whale-transfer' | 'treasurycap-mint';
  /** True = evidence via custom RPC client (client-asserted). */
  customClient?: boolean;
  seq?: number;
}

export interface TestResult {
  name: string;
  ok: boolean;
  detail?: string;
  warning?: string;
  gasUsed?: string | number;
  durationMs?: number;
  /** Per-test provenance (Wave 9); absent on legacy records. */
  provenance?: TestProvenance;
  /** Stored per-test stamp; reports recompute, never trust this. */
  stamp?: Stamp;
}

export interface BalanceChange {
  address: string;
  coinType: string;
  /** Raw base units, decimal string. */
  before: string;
  /** Raw base units, decimal string. */
  after: string;
}

/**
 * Current run-record schema. v2 (Wave 9) adds the mandatory-on-write
 * `integrity` hash-chain (see {@link RecordIntegrity}); v0/v1 records
 * without one remain readable as unverified-legacy. Bumping the
 * version also means an older suiforge refuses a v2 record outright
 * instead of silently ignoring its chain and rendering it clean.
 */
export const RUN_RECORD_SCHEMA_VERSION = 2;

/**
 * Tamper-evidence for a run record (Wave 9, schema v2).
 *
 * `journalChain[i]` / `taintChain[i]` is a sha256 hash-chain over the
 * journal / taint entries in order: each link hashes the previous
 * link, the entry index, and the canonical serialization of the
 * entry, starting from a genesis link bound to the run id +
 * startedAt + schema version. Editing, deleting, inserting, or
 * reordering an entry breaks every link from that point on.
 * `journalHead` / `taintHead` are the final links (the genesis link
 * for an empty log), so truncating a chain array is also detected.
 *
 * `recordDigest` is a sha256 over the canonical serialization of the
 * WHOLE record except this `integrity` object — journal, taint, seed
 * manifest (actual + requested), pin fields (checkpoint /
 * forkedAtCheckpoint / requestedCheckpoint / pinTimestampMs), tests,
 * balances, command, stored stamp, engine provenance, title/summary,
 * everything — plus both chain heads and entry counts. No
 * stamp-relevant field can be edited after writing without breaking
 * verification.
 *
 * Honest boundary: this is tamper-EVIDENCE, not authenticity. There
 * is no signing key, so anyone can forge a wholly new record with a
 * self-consistent chain and digest. Verification detects edits made
 * after the digest was computed only against a digest/head the
 * reviewer trusts out-of-band (e.g. quoted in the original report,
 * a commit, or a submission). It never proves the run happened.
 */
export interface RecordIntegrity {
  algorithm: 'sha256';
  /** Integrity format version (independent of record schema). */
  version: 1;
  /** Cumulative hash-chain link per journal entry, in order. */
  journalChain: string[];
  /** Cumulative hash-chain link per taint entry, in order. */
  taintChain: string[];
  /** Final journal link (genesis when the journal is empty). */
  journalHead: string;
  /** Final taint link (genesis when the taint log is empty). */
  taintHead: string;
  /** sha256 over the whole record (minus `integrity`) + chain heads. */
  recordDigest: string;
}

export type RecordIntegrityStatus = 'verified' | 'legacy' | 'failed';

export interface RecordIntegrityVerification {
  status: RecordIntegrityStatus;
  /** True only for 'verified'. Legacy is NOT ok-as-verified. */
  ok: boolean;
  /** True for pre-v2 records with no chain: readable, unverified. */
  legacy: boolean;
  /** Human-readable failure reasons; empty unless 'failed'. */
  reasons: string[];
  /** Stored digest/head values when present and well-formed. */
  recordDigest?: string;
  journalHead?: string;
  taintHead?: string;
}

export interface RunRecord {
  /** Record schema version; absent = v0 (pre-Wave-7), still readable. */
  schemaVersion?: number;
  suiforgeVersion?: string;
  id: string;
  startedAt: string;
  /** Fork network: 'mainnet' | 'testnet' | 'devnet' (validated on
   *  write; legacy/forged values render fail-closed, never GREEN). */
  network: string;
  checkpoint: number;
  /** Actual forked-at checkpoint (may differ from requested when unpinned). */
  forkedAtCheckpoint?: number;
  requestedCheckpoint?: number | null;
  /** Config snapshot needed to rerun from the record alone. */
  configSnapshot?: { whale?: string; port?: number; network?: string };
  /** Pinned checkpoint's own timestamp (epoch ms); null/absent = unknown,
   *  stamp fails closed to YELLOW on regeneration (GAP 4). */
  pinTimestampMs?: number | null;
  engineVersion?: string;
  /** Verified engine binary provenance (GAP 5): never quote the pin for
   *  a binary that is not the pinned build. */
  engineBinaryPath?: string;
  engineBinarySource?: string;
  engineBinarySha256?: string;
  engineBinaryPinned?: boolean;
  /** ACTUAL seed manifest of the fork that ran; null = unknown
   *  (attach without a verifiable state.json manifest). Never the
   *  merely-requested config when the two could differ. */
  seedAddresses: string[] | null;
  seedObjects: string[] | null;
  seedManifestVerified?: boolean;
  /** True = a custom RPC client was injected/assigned during the run
   *  (opts.client / fork.client = …). Evidence is then client-asserted,
   *  not engine-verified; the stamp is capped at YELLOW and the report
   *  discloses it prominently. Absent = stock client (legacy records);
   *  a journal 'custom-client' entry discloses it even if this field
   *  is absent/false — journal evidence wins over the flag. */
  customClientUsed?: boolean;
  /** Seeded-address enumeration outcome at boot; absent = legacy/unchecked. */
  seedVerification?: { address: string; empty: boolean; unverifiable: boolean }[] | null;
  requestedSeedAddresses?: string[];
  requestedSeedObjects?: string[];
  journal: JournalEntry[];
  taint: TaintEntry[];
  tests: TestResult[];
  /**
   * Wave 9 disclosure (additive, schema stays v1; old readers ignore
   * unknown fields). Absent = legacy record that did not record
   * attach/isolation/provenance — rendered as unknown, and its stamp
   * regenerates under the legacy whole-journal rules.
   */
  attached?: boolean;
  /** Isolation requested for the run (CLI: no --no-isolation). */
  isolationEnabled?: boolean;
  /** Per-test provenance slices into journal/taint (see stamp). */
  testProvenance?: TestProvenance[];
  balances?: BalanceChange[];
  /** Exact command that reruns this PoC, quoted verbatim in the report. */
  command: string;
  /** Optional human title; falls back to the run id. */
  stamp?: Stamp;
  title?: string;
  /** Optional human summary; an auto-draft is generated when absent. */
  summary?: string;
  /**
   * Hash-chain + record digest (schema v2, written by
   * writeRunRecord; any caller-supplied value is recomputed, never
   * trusted). Absent on pre-v2 records = unverified-legacy.
   */
  integrity?: RecordIntegrity;
}

/**
 * Mandatory fidelity wording (DECISION.md §3). Printed verbatim in every
 * report; also intended for the README and CLI banner. Do not soften.
 */
export const FIDELITY_FOOTER: string = [
  '## Fork fidelity — what "exact" means here',
  '',
  'SuiForge is an execution-and-state fork, not a network fork. "Exact" only ' +
    'ever with its object: exact state, exact execution — not exact network, ' +
    'time, randomness, or economics.',
  '',
  'Guaranteed: real Mysten Move execution (Simulacrum) at the pinned ' +
    "checkpoint's protocol version; byte-identical starting objects " +
    '(ID, version, digest, owner, contents) fetched at that checkpoint, ' +
    'never "latest"; persistent multi-transaction local writes, each sealed ' +
    'in a local checkpoint; mainnet ownership/capability semantics given an ' +
    'asserted sender (impersonation skips signature verification only, input ' +
    'checks are preserved); deterministic replay given checkpoint + seed ' +
    'manifest + engine digest.',
  '',
  'Explicit non-guarantees:',
  '',
  '- **N1 Consensus/ordering:** no Mysticeti — serial, author-chosen ' +
    'ordering. Shared-object races, congestion cancellation and equivocation ' +
    'are unreproducible; absence of a race on the fork proves nothing.',
  '- **N2 Validator set is fictional** (one local test validator): validator ' +
    'reads, staking rewards/exchange rates and total stake are fork ' +
    'artifacts. This hits liquid-staking protocols immediately.',
  '- **N3 No epoch advance** in the stock engine: warping past epoch end ' +
    'does not move `ctx.epoch()`, rotate validators/JWKs, activate the ' +
    'deny-list, change the reference gas price, or distribute rewards.',
  '- **N4 Randomness (`0x8`) has no DKG:** frozen/predictable/operator-set. ' +
    'A fork "win" proves the payout path, not exploitability.',
  '- **N5 SUI-denominated costs are indicative only** (reference gas price / ' +
    'storage fund are committee economics).',
  '- **N6 Owned-object locking / fast-path timing** is not reproduced.',
  '- **N7 Impersonation manufactures consent** (multisig threshold, zkLogin ' +
    'proof, sponsor, timelock bypassed) — impersonated addresses are listed ' +
    'in the taint log above.',
  '- **N8 Enumeration/balances are seed-bounded:** unseeded addresses can ' +
    'enumerate silently empty; only seeded state is authoritative.',
  '- **N9 Post-fork versions, digests and checkpoints are fork-local ' +
    'artifacts**, not mainnet identifiers.',
  '- **N10 Reproducibility depends on upstream checkpoint retention** and ' +
    'binary/protocol-version match; aged pins may need an archive provider.',
  '- **N11 External systems are not forked:** bridges, Walrus epoch/' +
    'committee, oracle keepers, Seal key servers, anything off-chain.',
  '- **N12 The fork keeps mainnet chain identity** (replay footgun) — ' +
    'SuiForge therefore refuses non-loopback transaction endpoints.',
  '',
  'The lie we never tell: "If your PoC works here, it works on mainnet, for ' +
    'the same amounts, across epochs, with the same randomness and ordering."',
].join('\n');

/**
 * Cheatcode kinds that manufacture privilege a permissionless mainnet
 * attacker does not have (stamp RED in exploit). `snapshot`/`revert` are
 * local harness operations and `execute` is an ordinary transaction, so
 * neither watermarks a report on its own. `validator-read` (0x5) and
 * `denylist-read` (0x403) are deliberately absent: canonical
 * protocols pass SuiSystemState/DenyList permissionlessly and the
 * DenyList is real seeded state (updates frozen at the pin), so
 * they stamp YELLOW, not RED, and must not watermark a benign run
 * as not-permissionless. `bridge-read` (0x9) is present: the fork
 * bridge committee/limiter is fictional, so it stamps RED.
 */
export const PRIVILEGED_TAINT_KINDS: ReadonlySet<string> = new Set([
  'impersonate', 'deal', 'warp', 'advance', 'epoch', 'randomness',
  'bridge-read',
]);
/** YELLOW-in-exploit fidelity reads: never watermark on their own. */
const YELLOW_TAINT_KINDS: ReadonlySet<string> = new Set([
  'validator-read', 'denylist-read',
]);
const NEUTRAL_TAINT_KINDS: ReadonlySet<string> = new Set(['execute','snapshot','revert']);

function normalizeKind(kind: unknown): string {
  return typeof kind === 'string'
    ? kind.trim().toLowerCase().replace(/_/g, '-')
    : '';
}

/**
 * Taint entries that used privileged cheatcodes in the exploit —
 * including setup-labelled entries interleaved between exploit steps
 * (phase flip) and entries whose phase is not exactly 'setup'
 * (fail-closed, exactly like the stamp). Kinds are normalised the
 * same way the stamp normalises them ('validator_read'/'denylist_read'
 * are the YELLOW 0x5/0x403 reads, not a watermark; 'DEAL' is a deal;
 * 'bridge_read' watermarks). The previous
 * exact-string version missed interleaved/phase-variant privilege,
 * so a RED stamp could render with no watermark and a summary
 * claiming "none privileged" (verified Wave 8).
 */
export function privilegedExploitSteps(rec: RunRecord): TaintEntry[] {
  const taint = Array.isArray(rec?.taint) ? rec.taint : [];
  const isStep = (t: TaintEntry) =>
    t !== null && typeof t === 'object' &&
    t.phase !== 'setup' &&
    !['snapshot', 'revert'].includes(normalizeKind(t.kind));
  const firstStep = taint.findIndex(isStep);
  const lastStep = taint.map(isStep).lastIndexOf(true);
  const fromTaint = taint.filter((t, i) => {
    if (t === null || typeof t !== 'object') return true; // malformed: fail closed
    const kind = normalizeKind(t.kind);
    const interleaved = t.phase === 'setup' && i > firstStep && i < lastStep;
    if (t.phase === 'setup' && !interleaved) return false;
    if (YELLOW_TAINT_KINDS.has(kind)) return false; // YELLOW, see above
    if (!NEUTRAL_TAINT_KINDS.has(kind)) return true; // fail-closed
    return (
      kind === 'execute' &&
      privilegedMarkerKinds(t.detail).some((k) => !YELLOW_TAINT_KINDS.has(k))
    );
  });
  // Journal-only privilege (impersonated flag / markers / system
  // targets on an exploit or unphased execute) watermarks too: a RED
  // stamp must never render without the watermark, and "no privileged
  // cheatcodes" must never print over an impersonated journal entry.
  const fromJournal: TaintEntry[] = [];
  for (const j of Array.isArray(rec.journal) ? rec.journal : []) {
    if (j === null || typeof j !== 'object') continue;
    if (j.kind !== 'execute' && j.kind !== 'execute-error') continue;
    if (j.phase === 'setup') continue;
    const kinds = new Set<string>();
    if (j.impersonated === true) kinds.add('impersonate');
    for (const k of privilegedMarkerKinds(j.detail)) {
      if (!YELLOW_TAINT_KINDS.has(k)) kinds.add(k);
    }
    for (const t of Array.isArray(j.targets) ? j.targets : []) {
      if (typeof t !== 'string') continue;
      const m = /^0x0*([0-9a-fA-F]+)::([A-Za-z0-9_]+)::([A-Za-z0-9_]+)$/.exec(t.trim());
      if (!m) continue;
      const pkg = (m[1] ?? '').toLowerCase(), mod = (m[2] ?? '').toLowerCase(), fn = (m[3] ?? '').toLowerCase();
      if (pkg === '2' && mod === 'random') kinds.add('randomness');
      else if (pkg === '2' && mod === 'tx_context' && fn.includes('epoch')) kinds.add('epoch');
      else if (pkg === 'b' || (pkg === '2' && mod === 'bridge')) kinds.add('bridge-read');
      // denylist targets (0x2::deny_list etc.) are YELLOW: no watermark.
    }
    for (const o of Array.isArray(j.objectInputs) ? j.objectInputs : []) {
      const id = o !== null && typeof o === 'object' ? o.id : null;
      if (typeof id !== 'string') continue;
      const short = (id as string).trim().toLowerCase().replace(/^0x0+/, '0x');
      if (short === '0x7') kinds.add('epoch');
      else if (short === '0x8') kinds.add('randomness');
      else if (short === '0x9') kinds.add('bridge-read');
      // 0x403 DenyList input is YELLOW (denylist-read): no watermark.
    }
    for (const kind of kinds) {
      fromJournal.push({
        kind,
        phase: 'exploit',
        detail: `journal ${j.phase === 'exploit' ? 'exploit' : 'unphased'} execute digest=${j.digest ?? '?'} evidences ${kind}`,
        at: typeof j.at === 'string' ? j.at : '',
      });
    }
  }
  return [...fromTaint, ...fromJournal];
}

/**
 * True when the exploit as recorded relied on privileged cheatcodes
 * or cannot be verified permissionless. Defined by the stamp itself
 * (RED) so the watermark can never disagree with the stamp —
 * journal-only impersonation/deals and malformed provenance
 * watermark too, not just taint-log privilege.
 */
export function hasPrivilegedExploitSteps(rec: RunRecord): boolean {
  if (privilegedExploitSteps(rec).length > 0) return true;
  const stamp = computeStamp(
    Array.isArray(rec?.taint) ? rec.taint : [],
    {
      checkpointAgeMs: 0,
      forkedAtCheckpoint: 1,
      journal: Array.isArray(rec?.journal) ? rec.journal : [],
      network: typeof rec?.network === 'string' ? rec.network : null,
      // Wave 9: segmented grading — an isolated test's setup must
      // not watermark another test's exploit, and vice versa.
      ...(Array.isArray(rec?.testProvenance)
        ? { provenance: rec.testProvenance }
        : {}),
      ...(typeof rec?.attached === 'boolean' ? { attached: rec.attached } : {}),
    },
  );
  return stamp.color === 'RED';
}

// ---------------------------------------------------------------------------
// Record integrity: canonical serialization + sha256 hash-chain (Wave 9)
// ---------------------------------------------------------------------------

const INTEGRITY_DOMAIN = 'suiforge:run-record-integrity:v1';
const HEX64 = /^[0-9a-f]{64}$/;

function sha256Hex(text: string): string {
  return createHash('sha256').update(text, 'utf8').digest('hex');
}

/**
 * Canonical serialization of a JSON-shaped value, stable across a
 * JSON round-trip: object keys sorted (UTF-16 code-unit order),
 * `undefined`/function/symbol object properties omitted and array
 * elements nulled (exactly like JSON.stringify), NaN/±Infinity
 * nulled, -0 rendered 0, numbers via JSON.stringify (shortest
 * round-trip form), strings via JSON.stringify, `toJSON()` honoured
 * once (so a Date hashes as its ISO string, as persisted), sparse
 * array holes nulled. Two records that are equal as JSON therefore
 * canonicalize identically regardless of key order or whitespace in
 * the file, and a record hashes the same before writing and after
 * reading back. Throws on values JSON cannot represent (BigInt,
 * cycles) — such a record cannot be persisted honestly either.
 */
export function canonicalRecordJson(value: unknown): string {
  const seen = new Set<object>();
  const canon = (v: unknown, key: string): string | undefined => {
    if (v !== null && (typeof v === 'object' || typeof v === 'function')) {
      const toJSON = (v as { toJSON?: unknown }).toJSON;
      if (typeof toJSON === 'function') {
        v = (toJSON as (k: string) => unknown).call(v, key);
      }
    }
    if (v === null) return 'null';
    switch (typeof v) {
      case 'string':
        return JSON.stringify(v);
      case 'boolean':
        return v ? 'true' : 'false';
      case 'number':
        return Number.isFinite(v) ? JSON.stringify(v === 0 ? 0 : v) : 'null';
      case 'undefined':
      case 'function':
      case 'symbol':
        return undefined;
      case 'bigint':
        throw new TypeError(
          'canonicalRecordJson: BigInt is not JSON-representable; ' +
            'store it as a decimal string',
        );
      case 'object': {
        if (seen.has(v)) {
          throw new TypeError('canonicalRecordJson: circular structure');
        }
        seen.add(v);
        try {
          if (Array.isArray(v)) {
            const parts: string[] = [];
            for (let i = 0; i < v.length; i++) {
              parts.push(canon(v[i], String(i)) ?? 'null');
            }
            return `[${parts.join(',')}]`;
          }
          const obj = v as Record<string, unknown>;
          const parts: string[] = [];
          for (const k of Object.keys(obj).sort()) {
            const rendered = canon(obj[k], k);
            if (rendered !== undefined) {
              parts.push(`${JSON.stringify(k)}:${rendered}`);
            }
          }
          return `{${parts.join(',')}}`;
        } finally {
          seen.delete(v);
        }
      }
      default:
        return undefined;
    }
  };
  return canon(value, '') ?? 'null';
}

function chainFor(
  label: 'journal' | 'taint',
  entries: readonly unknown[],
  genesisSeed: string,
): { chain: string[]; head: string } {
  let prev = sha256Hex(`${INTEGRITY_DOMAIN}:${label}:genesis\0${genesisSeed}`);
  const chain: string[] = [];
  entries.forEach((entry, i) => {
    prev = sha256Hex(
      `${INTEGRITY_DOMAIN}:${label}:entry\0${prev}\0${i}\0${canonicalRecordJson(entry)}`,
    );
    chain.push(prev);
  });
  return { chain, head: prev };
}

/**
 * Compute the integrity block for a record (ignoring any existing
 * `integrity` field). Pure and deterministic: the same record as
 * JSON always yields the same block, before or after a file
 * round-trip. Throws if journal/taint are present but not arrays, or
 * the record contains non-JSON values (BigInt/cycles).
 */
export function computeRecordIntegrity(
  rec: RunRecord,
): RecordIntegrity {
  const r = (rec ?? {}) as unknown as Record<string, unknown>;
  for (const field of ['journal', 'taint'] as const) {
    if (r[field] !== undefined && !Array.isArray(r[field])) {
      throw new TypeError(
        `computeRecordIntegrity: "${field}" must be an array`,
      );
    }
  }
  const journal = Array.isArray(r.journal) ? r.journal : [];
  const taint = Array.isArray(r.taint) ? r.taint : [];
  // Genesis binds both chains to this run's identity, so a chain
  // lifted from another record does not verify here.
  const genesisSeed = canonicalRecordJson({
    id: r.id ?? null,
    startedAt: r.startedAt ?? null,
    schemaVersion: r.schemaVersion ?? null,
  });
  const j = chainFor('journal', journal, genesisSeed);
  const t = chainFor('taint', taint, genesisSeed);
  const { integrity: _ignored, ...covered } = r;
  const recordDigest = sha256Hex(
    `${INTEGRITY_DOMAIN}:record\0${canonicalRecordJson({
      record: covered,
      journalHead: j.head,
      taintHead: t.head,
      journalCount: journal.length,
      taintCount: taint.length,
    })}`,
  );
  return {
    algorithm: 'sha256',
    version: 1,
    journalChain: j.chain,
    taintChain: t.chain,
    journalHead: j.head,
    taintHead: t.head,
    recordDigest,
  };
}

const INTEGRITY_KEYS = new Set([
  'algorithm', 'version', 'journalChain', 'taintChain',
  'journalHead', 'taintHead', 'recordDigest',
]);

/**
 * Verify a record's integrity block. Never throws.
 *
 * - No `integrity` field on a pre-v2 record: 'legacy' — readable for
 *   backward compatibility, but unverified; callers must say so and
 *   must not present it as chain-verified.
 * - No `integrity` field on a schema-v2 record, a malformed block,
 *   or any chain/digest mismatch (edited, deleted, inserted, or
 *   reordered journal/taint entry; edited pin/seed-manifest/tests/
 *   any other covered field): 'failed', with reasons.
 * - Otherwise 'verified': internally consistent with the stored
 *   digest. That detects post-write edits only against a trusted
 *   digest — see {@link RecordIntegrity} for the honest boundary.
 */
export function verifyRecordIntegrity(
  rec: RunRecord,
): RecordIntegrityVerification {
  const fail = (reasons: string[]): RecordIntegrityVerification => ({
    status: 'failed', ok: false, legacy: false, reasons,
  });
  try {
    const r = (rec ?? {}) as unknown as Record<string, unknown>;
    const raw = r.integrity;
    if (raw === undefined) {
      const schema = r.schemaVersion;
      if (typeof schema === 'number' && schema >= 2) {
        return fail([
          `schema v${schema} record has no integrity block — ` +
            'the hash-chain was deleted or never written; refusing to ' +
            'treat it as a legacy record',
        ]);
      }
      return { status: 'legacy', ok: false, legacy: true, reasons: [] };
    }
    if (!isRecordObj(raw)) {
      return fail(['integrity block is not an object']);
    }
    const reasons: string[] = [];
    for (const k of Object.keys(raw)) {
      if (!INTEGRITY_KEYS.has(k)) {
        reasons.push(`integrity block has unknown field "${k}"`);
      }
    }
    if (raw.algorithm !== 'sha256') {
      reasons.push(
        `integrity algorithm ${JSON.stringify(raw.algorithm)} is not "sha256"`,
      );
    }
    if (raw.version !== 1) {
      reasons.push(
        `integrity version ${JSON.stringify(raw.version)} is not supported (1)`,
      );
    }
    for (const field of ['journalChain', 'taintChain'] as const) {
      const v = raw[field];
      if (!Array.isArray(v) || v.some((x) => typeof x !== 'string' || !HEX64.test(x))) {
        reasons.push(`integrity "${field}" must be an array of sha256 hex links`);
      }
    }
    for (const field of ['journalHead', 'taintHead', 'recordDigest'] as const) {
      if (typeof raw[field] !== 'string' || !HEX64.test(raw[field] as string)) {
        reasons.push(`integrity "${field}" must be a sha256 hex digest`);
      }
    }
    if (reasons.length > 0) return fail(reasons);

    const stored = raw as unknown as RecordIntegrity;
    const expected = computeRecordIntegrity(rec);
    const checkChain = (
      label: 'journal' | 'taint',
      storedChain: string[],
      expectedChain: string[],
      storedHead: string,
      expectedHead: string,
    ) => {
      if (storedChain.length !== expectedChain.length) {
        reasons.push(
          `${label} chain has ${storedChain.length} link(s) for ` +
            `${expectedChain.length} entr${expectedChain.length === 1 ? 'y' : 'ies'} — ` +
            'an entry was deleted or inserted after writing',
        );
      }
      const n = Math.min(storedChain.length, expectedChain.length);
      for (let i = 0; i < n; i++) {
        if (storedChain[i] !== expectedChain[i]) {
          reasons.push(
            `${label} chain mismatch at entry ${i + 1} — that entry (or ` +
              'an earlier one) was edited, deleted, inserted, or reordered ' +
              'after writing',
          );
          break;
        }
      }
      if (storedHead !== expectedHead) {
        reasons.push(
          `${label} chain head mismatch — the ${label} log does not match ` +
            'the head recorded at write time',
        );
      }
    };
    checkChain('journal', stored.journalChain, expected.journalChain,
      stored.journalHead, expected.journalHead);
    checkChain('taint', stored.taintChain, expected.taintChain,
      stored.taintHead, expected.taintHead);
    if (stored.recordDigest !== expected.recordDigest) {
      reasons.push(
        'record digest mismatch — a covered field (journal, taint, seed ' +
          'manifest, pin, tests, balances, command, stored stamp, or any ' +
          'other record field) was edited after writing',
      );
    }
    if (reasons.length > 0) {
      return {
        ...fail(reasons),
        recordDigest: stored.recordDigest,
        journalHead: stored.journalHead,
        taintHead: stored.taintHead,
      };
    }
    return {
      status: 'verified',
      ok: true,
      legacy: false,
      reasons: [],
      recordDigest: stored.recordDigest,
      journalHead: stored.journalHead,
      taintHead: stored.taintHead,
    };
  } catch (err) {
    return fail([
      `integrity verification could not be computed (${(err as Error).message})`,
    ]);
  }
}

/**
 * Persist a run record as `<dir>/<id>.json` (dir is normally
 * `.suiforge/runs`). Returns the written path. The schema version
 * and the integrity hash-chain/digest are computed here and always
 * overwrite any caller-supplied values — a stale or forged chain
 * from the caller is never persisted as-is. The caller's object is
 * not mutated; read the record back (readRunRecord) to obtain the
 * persisted, verified form for report generation.
 */
export function writeRunRecord(dir: string, rec: RunRecord): string {
  // The id becomes a filename; refuse anything that could escape `dir`.
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(rec.id) || rec.id.includes('..')) {
    throw new Error(
      `writeRunRecord: unsafe run id ${JSON.stringify(rec.id)} ` +
        '(allowed: letters, digits, dot, dash, underscore; no "..")',
    );
  }
  // GAP 6: a planted symlink for the runs dir or the record leaf must
  // not redirect the write, and an existing record is never silently
  // overwritten (ids are unique by construction; create-only).
  ensureSafeDir(dir);
  const path = join(dir, `${rec.id}.json`);
  // schemaVersion is authoritative: a caller-supplied future version
  // must not produce a record readRunRecord then refuses.
  rec = validateRunRecord({ ...rec, schemaVersion: RUN_RECORD_SCHEMA_VERSION }, 'writeRunRecord');
  // Compute integrity over the validated record exactly as it will
  // be persisted (defaults materialised), so read-back verification
  // recomputes over identical JSON. Throws on non-JSON values
  // (BigInt/cycles) before any file is created.
  rec = { ...rec, integrity: computeRecordIntegrity(rec) };
  safeWriteFileSync(path, JSON.stringify(rec, null, 2) + '\n', {
    mode: 'create',
    anchor: dir,
  });
  return path;
}

const isRecordObj = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === 'object' && !Array.isArray(v);
const isSafeCp = (v: unknown): v is number =>
  typeof v === 'number' && Number.isSafeInteger(v) && v >= 0;

/**
 * Validate a parsed run record's SHAPE (shared by read + write).
 * Forged or corrupted fields must be rejected here, not rendered:
 * cmdReport and generateReport consumers trust this shape. Schema
 * v1+ records must carry journal/taint/tests — deleting the taint
 * log from such a record is tampering, not an empty (clean) log.
 * An absent seed manifest stays unknown (null), never defaults to
 * [] ("seeded nothing"). This does NOT verify the integrity
 * hash-chain (writeRunRecord validates before computing it);
 * readRunRecord and generateReport verify it and fail closed.
 */
export function validateRunRecord(parsed: unknown, where: string): RunRecord {
  if (!isRecordObj(parsed)) {
    throw new Error(`${where}: does not contain a run record object`);
  }
  const rec = parsed as Partial<RunRecord> & Record<string, unknown>;
  for (const field of ['id', 'startedAt', 'network', 'command'] as const) {
    if (typeof rec[field] !== 'string' || rec[field] === '') {
      throw new Error(`${where}: missing string field "${field}"`);
    }
  }
  // Schema-v1 records are written only by validated paths, so their
  // network must be a known network; a forged v1 record naming some
  // other chain must not render as a mainnet proof. Legacy v0 records
  // stay readable and render fail-closed (stamp capped, no explorer
  // link) instead of being rejected outright.
  if (
    typeof rec.schemaVersion === 'number' &&
    rec.schemaVersion >= 1 &&
    !isNetwork(rec.network)
  ) {
    throw new Error(
      `${where}: "network" must be one of mainnet | testnet | devnet, got ${JSON.stringify(rec.network)}`,
    );
  }
  if (Number.isNaN(Date.parse(rec.startedAt as string))) {
    throw new Error(`${where}: "startedAt" is not a parseable timestamp`);
  }
  if (!isSafeCp(rec.checkpoint)) {
    throw new Error(`${where}: invalid "checkpoint"`);
  }
  if (
    rec.schemaVersion !== undefined &&
    (typeof rec.schemaVersion !== 'number' ||
      !Number.isInteger(rec.schemaVersion) ||
      rec.schemaVersion < 0 ||
      rec.schemaVersion > RUN_RECORD_SCHEMA_VERSION)
  ) {
    throw new Error(
      `${where}: schemaVersion ${JSON.stringify(rec.schemaVersion)} ` +
        `is newer than supported (${RUN_RECORD_SCHEMA_VERSION}); upgrade suiforge`,
    );
  }
  for (const field of ['forkedAtCheckpoint', 'requestedCheckpoint'] as const) {
    const v = rec[field];
    if (v !== undefined && v !== null && !isSafeCp(v)) {
      throw new Error(`${where}: invalid "${field}"`);
    }
  }
  if (
    rec.pinTimestampMs !== undefined &&
    rec.pinTimestampMs !== null &&
    (typeof rec.pinTimestampMs !== 'number' ||
      !Number.isFinite(rec.pinTimestampMs) ||
      rec.pinTimestampMs < 0 ||
      rec.pinTimestampMs > 8.64e15)
  ) {
    throw new Error(`${where}: invalid "pinTimestampMs"`);
  }
  for (const field of [
    'suiforgeVersion', 'engineVersion', 'engineBinaryPath',
    'engineBinarySource', 'engineBinarySha256', 'title', 'summary',
  ] as const) {
    if (rec[field] !== undefined && typeof rec[field] !== 'string') {
      throw new Error(`${where}: field "${field}" must be a string`);
    }
  }
  for (const field of ['seedManifestVerified', 'engineBinaryPinned', 'customClientUsed'] as const) {
    if (rec[field] !== undefined && typeof rec[field] !== 'boolean') {
      throw new Error(`${where}: field "${field}" must be a boolean`);
    }
  }
  if (rec.configSnapshot !== undefined) {
    if (!isRecordObj(rec.configSnapshot)) {
      throw new Error(`${where}: "configSnapshot" must be an object`);
    }
    const cs = rec.configSnapshot as Record<string, unknown>;
    if (cs.whale !== undefined && typeof cs.whale !== 'string') {
      throw new Error(`${where}: "configSnapshot.whale" must be a string`);
    }
    if (cs.network !== undefined && typeof cs.network !== 'string') {
      throw new Error(`${where}: "configSnapshot.network" must be a string`);
    }
    if (cs.network !== undefined && !isNetwork(cs.network)) {
      throw new Error(
        `${where}: "configSnapshot.network" must be one of mainnet | testnet | devnet`,
      );
    }
    if (cs.network !== undefined && cs.network !== rec.network) {
      throw new Error(
        `${where}: "configSnapshot.network" (${JSON.stringify(cs.network)}) ` +
          `disagrees with record "network" (${JSON.stringify(rec.network)})`,
      );
    }
    if (
      cs.port !== undefined &&
      (typeof cs.port !== 'number' || !Number.isInteger(cs.port) || cs.port < 0 || cs.port > 65535)
    ) {
      throw new Error(`${where}: "configSnapshot.port" must be a valid port`);
    }
  }
  for (const field of ['seedAddresses', 'seedObjects', 'requestedSeedAddresses', 'requestedSeedObjects'] as const) {
    const v = rec[field];
    if (v === undefined) continue;
    if (v === null && (field === 'seedAddresses' || field === 'seedObjects')) continue;
    if (!Array.isArray(v) || v.some((x) => typeof x !== 'string')) {
      throw new Error(`${where}: field "${field}" must be an array of strings${field.startsWith('seed') ? ' or null (unknown)' : ''}`);
    }
  }
  for (const field of ['journal', 'taint', 'tests', 'balances'] as const) {
    const v = rec[field];
    if (v === undefined) {
      if (field !== 'balances') {
        throw new Error(`${where}: record is missing "${field}" — refusing to render a partial record as clean`);
      }
      continue;
    }
    if (!Array.isArray(v) || v.some((x) => !isRecordObj(x))) {
      throw new Error(`${where}: field "${field}" must be an array of objects`);
    }
  }
  for (const t of (rec.tests as TestResult[] | undefined) ?? []) {
    if (typeof t.name !== 'string' || typeof t.ok !== 'boolean') {
      throw new Error(`${where}: each test needs a string "name" and boolean "ok"`);
    }
  }
  for (const b of (rec.balances as BalanceChange[] | undefined) ?? []) {
    if ([b.address, b.coinType, b.before, b.after].some((x) => typeof x !== 'string')) {
      throw new Error(`${where}: each balance needs string address/coinType/before/after`);
    }
  }
  for (const field of ['attached', 'isolationEnabled'] as const) {
    if (rec[field] !== undefined && typeof rec[field] !== 'boolean') {
      throw new Error(`${where}: field "${field}" must be a boolean`);
    }
  }
  const validateProvenance = (prov: unknown, where2: string): void => {
    if (!isRecordObj(prov)) throw new Error(`${where}: ${where2} must be an object`);
    if (typeof prov.testId !== 'string' || prov.testId === '' ||
        typeof prov.testName !== 'string' || prov.testName === '') {
      throw new Error(`${where}: ${where2} needs string testId/testName`);
    }
    if (prov.snapshotId !== null && typeof prov.snapshotId !== 'string') {
      throw new Error(`${where}: ${where2}.snapshotId must be a string or null`);
    }
    for (const f of ['journalIndexRange', 'taintIndexRange'] as const) {
      const r = prov[f];
      if (!Array.isArray(r) || r.length !== 2 ||
          !r.every((x) => Number.isSafeInteger(x) && (x as number) >= 0) ||
          (r[1] as number) < (r[0] as number)) {
        throw new Error(`${where}: ${where2}.${f} must be [start, end) non-negative integers`);
      }
    }
    for (const f of ['journalSeqRange', 'taintSeqRange'] as const) {
      const r = prov[f];
      if (r !== null && (!Array.isArray(r) || r.length !== 2 ||
          !r.every((x) => Number.isSafeInteger(x) && (x as number) >= 0) ||
          (r[1] as number) < (r[0] as number))) {
        throw new Error(`${where}: ${where2}.${f} must be null or [min, max] non-negative integers`);
      }
    }
    if (typeof prov.reverted !== 'boolean' || typeof prov.attached !== 'boolean') {
      throw new Error(`${where}: ${where2} needs boolean reverted/attached`);
    }
    if (!isRecordObj(prov.isolation) ||
        typeof prov.isolation.requested !== 'boolean' ||
        typeof prov.isolation.available !== 'boolean' ||
        typeof prov.isolation.achieved !== 'boolean' ||
        (prov.isolation.reason !== undefined && typeof prov.isolation.reason !== 'string')) {
      throw new Error(`${where}: ${where2}.isolation is malformed`);
    }
    if (prov.complete !== undefined && typeof prov.complete !== 'boolean') {
      throw new Error(`${where}: ${where2}.complete must be a boolean`);
    }
  };
  if (rec.testProvenance !== undefined) {
    if (!Array.isArray(rec.testProvenance)) {
      throw new Error(`${where}: field "testProvenance" must be an array`);
    }
    rec.testProvenance.forEach((prov, i) => validateProvenance(prov, `testProvenance[${i}]`));
  }
  for (const t of (rec.tests as TestResult[] | undefined) ?? []) {
    if (t.provenance !== undefined) validateProvenance(t.provenance, `tests[].provenance (${t.name})`);
    if (t.warning !== undefined && typeof t.warning !== 'string') {
      throw new Error(`${where}: each test "warning" must be a string`);
    }
  }
  if (
    rec.seedManifestVerified === true &&
    (!Array.isArray(rec.seedAddresses) || !Array.isArray(rec.seedObjects))
  ) {
    throw new Error(
      `${where}: record claims a verified seed manifest but records it as unknown (null/absent)`,
    );
  }
  for (const field of ['seedAddresses', 'seedObjects'] as const) {
    const v = rec[field];
    if (Array.isArray(v) && v.some((x) => !/^0x[0-9a-fA-F]{1,64}$/.test(x as string))) {
      throw new Error(`${where}: field "${field}" entries must be valid addresses/object ids`);
    }
  }
  // Integrity block shape (hash verification itself is readRunRecord /
  // generateReport: writeRunRecord validates before it computes the
  // chain, so validate must accept a not-yet-chained record).
  if (rec.integrity !== undefined) {
    const ig = rec.integrity as unknown;
    if (
      !isRecordObj(ig) ||
      ig.algorithm !== 'sha256' ||
      ig.version !== 1 ||
      !Array.isArray(ig.journalChain) ||
      !Array.isArray(ig.taintChain) ||
      [...(ig.journalChain as unknown[]), ...(ig.taintChain as unknown[])].some(
        (x) => typeof x !== 'string' || !HEX64.test(x),
      ) ||
      [ig.journalHead, ig.taintHead, ig.recordDigest].some(
        (x) => typeof x !== 'string' || !HEX64.test(x as string),
      )
    ) {
      throw new Error(`${where}: malformed "integrity" block`);
    }
  }
  // Tolerate older/partial records: default the list fields. An
  // absent seed manifest is UNKNOWN (null), not [] — deleting the
  // manifest must not render as "seeded nothing" or stamp GREEN.
  if (rec.seedAddresses === undefined) rec.seedAddresses = null;
  if (rec.seedObjects === undefined) rec.seedObjects = null;  rec.journal ??= [];
  rec.taint ??= [];
  rec.tests ??= [];
  return rec as RunRecord;
}

/**
 * Read a run record previously written by {@link writeRunRecord}.
 * Shape-validates, then verifies the integrity hash-chain: a
 * tampered record (edited/deleted/reordered journal or taint entry,
 * edited pin/seed-manifest/tests, deleted chain on a v2 record) is
 * refused outright, never returned as clean. Pre-v2 records without
 * a chain are returned as unverified-legacy (generateReport marks
 * them as such); use verifyRecordIntegrity to distinguish.
 */
export function readRunRecord(path: string): RunRecord {
  let parsed: unknown;
  try {
    parsed = JSON.parse(readFileSync(path, 'utf8'));
  } catch (err) {
    throw new Error(`readRunRecord: ${path} is not valid JSON (${(err as Error).message})`);
  }
  const rec = validateRunRecord(parsed, `readRunRecord: ${path}`);
  const integrity = verifyRecordIntegrity(rec);
  if (integrity.status === 'failed') {
    throw new Error(
      `readRunRecord: ${path} FAILED record-integrity verification — ` +
        `${integrity.reasons.join('; ')}. The record was edited after ` +
        'writing (or its chain was forged inconsistently); refusing to ' +
        'render it. Re-run the PoC to produce a fresh record.',
    );
  }
  return rec;
}

// ---------------------------------------------------------------------------
// Markdown rendering
// ---------------------------------------------------------------------------

function cell(value: unknown): string {
  return String(value ?? '')
    .replace(/\\/g, '\\\\')
    .replace(/\|/g, '\\|')
    .replace(/</g, '&lt;')
    .replace(/\r?\n/g, '<br>');
}

function code(value: unknown): string {
  // One line, no table break: a forged seed/sender/digest containing
  // a newline or pipe must not inject a fake heading/stamp line.
  return '`' + String(value ?? '').replace(/[`|]/g, "'").replace(/\s+/g, ' ') + '`';
}

/** Inline prose value: single line, markdown/HTML neutralised. */
function inline(value: unknown): string {
  return String(value ?? '')
    .replace(/\s+/g, ' ')
    .replace(/([\\`*_\[\]<>#|])/g, '\\$1');
}

/** Display a checkpoint-ish field only if it really is one. */
function cpText(value: unknown): string {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0
    ? String(value)
    : 'unknown (invalid in record)';
}

function delta(before: string, after: string): string {
  try {
    const d = BigInt(after) - BigInt(before);
    return (d > 0n ? '+' : '') + d.toString();
  } catch {
    return 'n/a';
  }
}

function taintTable(entries: TaintEntry[]): string {
  if (entries.length === 0) return '_None recorded._';
  const rows = entries.map(
    (t, i) =>
      `| ${i + 1} | ${cell(t.at)} | ${cell(t.kind)} | ${cell(t.detail)} |`,
  );
  return ['| # | At | Kind | Detail |', '|---|---|---|---|', ...rows].join('\n');
}

function watermark(
  steps: TaintEntry[],
  extraKinds: string[] = [],
  integrityFailed = false,
): string {
  const kinds =
    [...new Set([...steps.map((s) => normalizeKind(s?.kind) || 'malformed'), ...extraKinds])].join(', ') ||
    'unverifiable provenance';
  const lines: string[] = [];
  if (integrityFailed) {
    lines.push(
      '> ⚠️ **WATERMARK — RECORD INTEGRITY FAILURE: THIS RECORD WAS ' +
        'EDITED AFTER WRITING (OR ITS HASH-CHAIN IS INCONSISTENT).**',
      '>',
      '> The journal/taint hash-chain or record digest does not verify, ' +
        'so nothing in this record — journal, taint, pin, seed manifest, ' +
        'tests, or stamp — can be trusted as written. The stamp is forced ' +
        'RED. Re-run the PoC to produce a fresh record; do not file from ' +
        'this one. See "Record integrity" below.',
    );
  }
  if (steps.length > 0 || extraKinds.length > 0 || !integrityFailed) {
    if (lines.length > 0) lines.push('>', '');
    lines.push(
      '> ⚠️ **WATERMARK — PRIVILEGED EXPLOIT STEPS: THIS PoC AS RECORDED IS ' +
        'NOT PERMISSIONLESS.**',
      '>',
      `> The exploit phase itself used privileged cheatcodes (${kinds}) — ` +
        'capabilities a mainnet attacker does not have. Until those steps are ' +
        'removed or replaced with permissionless equivalents and the run is ' +
        'repeated clean, this report demonstrates a mechanism, not a ' +
        'permissionless mainnet exploit. See "Cheatcode taint" below.',
    );
  }
  return lines.join('\n');
}

/** One-line integrity status rendered directly under the stamp. */
function integrityLine(v: RecordIntegrityVerification): string {
  if (v.status === 'verified') {
    return (
      `Record integrity: **verified** against the sha256 hash-chain + ` +
      `record digest stored in the record (digest \`${v.recordDigest}\`). ` +
      'This detects edits made after that digest was computed only if ' +
      'the digest is trusted out-of-band (quoted in the original ' +
      'report/commit/submission): there is no signing key, so a wholly ' +
      'forged record with a self-consistent chain is still possible. ' +
      'Verification proves internal consistency, not that the run happened.'
    );
  }
  if (v.status === 'legacy') {
    return (
      'Record integrity: **unverified-legacy** — this record predates ' +
      'the hash-chain (pre-schema-v2) and carries no chain or digest, ' +
      'so edits to its journal/taint/pin/seed-manifest/tests cannot be ' +
      'detected. The stamp above is graded exactly as before, but the ' +
      'record itself is unverified; re-run with current suiforge for a ' +
      'chain-verified record.'
    );
  }
  return (
    'Record integrity: **FAILED** — ' +
    `${v.reasons.map((x) => x.replace(/\s+/g, ' ')).join('; ')}. ` +
    'The stamp is forced RED and this record must not be filed from.'
  );
}

/**
 * Render a run record as a submission-ready Markdown report.
 * Pure function of the record; identical input => identical output.
 */
export function generateReport(rec: RunRecord): string {
  // Deep-snapshot through JSON first (when representable): the
  // integrity check, stamp, watermark, and rendering then all see
  // exactly one version of the record — a flipping getter cannot
  // show verification a clean journal and rendering a dirty one
  // (or vice versa). Non-JSON records (BigInt/cycles) fall through
  // to the original object; if they carry an integrity block,
  // verification fails closed below.
  try {
    const text = JSON.stringify(rec);
    if (text !== undefined) {
      const parsed: unknown = JSON.parse(text);
      if (parsed !== null && typeof parsed === 'object' && !Array.isArray(parsed)) {
        rec = parsed as RunRecord;
      }
    }
  } catch {
    /* keep original; integrity verification fails closed */
  }
  const integrity = verifyRecordIntegrity(rec);
  const integrityFailed = integrity.status === 'failed';
  // Snapshot every field exactly once and sanitise entry shapes: a
  // forged/malformed record (null entries, flipping getters, wrong
  // types) must render an honest RED report, never crash (verified:
  // null taint/journal entries threw) and never show the watermark
  // check a different record than the stamp check.
  const r = (rec ?? {}) as unknown as Record<string, unknown>;
  const journalRaw = r.journal;
  const taintRaw = r.taint;
  const testsRaw = r.tests;
  const balancesRaw = r.balances;
  const asArray = (v: unknown): unknown[] => (Array.isArray(v) ? Array.from(v) : []);
  const asEntry = (v: unknown): Record<string, unknown> =>
    v !== null && typeof v === 'object' && !Array.isArray(v)
      ? { ...(v as Record<string, unknown>) }
      : { kind: '(malformed entry)', phase: 'exploit', detail: '', at: '' };
  const journal = asArray(journalRaw).map(asEntry) as unknown as JournalEntry[];
  const taint = asArray(taintRaw).map(asEntry) as unknown as TaintEntry[];
  const tests = asArray(testsRaw).map(asEntry) as unknown as TestResult[];
  const balances = asArray(balancesRaw).map(asEntry) as unknown as BalanceChange[];
  const titleRaw = r.title;
  const idRaw = r.id;
  const summaryRaw = r.summary;
  const networkRaw = r.network;
  const checkpointRaw = r.checkpoint;
  const checkpoint =
    typeof checkpointRaw === 'number' && Number.isSafeInteger(checkpointRaw) && checkpointRaw >= 0
      ? checkpointRaw
      : 0;
  const pinTimestampMsRaw = r.pinTimestampMs;
  const startedAtRaw = r.startedAt;
  const forkedAtRaw = r.forkedAtCheckpoint;
  const commandRaw = r.command;
  const schemaVersionRaw = r.schemaVersion;
  const seedAddressesRaw = r.seedAddresses;
  const seedObjectsRaw = r.seedObjects;
  const seedManifestVerifiedRaw = r.seedManifestVerified;
  const requestedCheckpointRaw = r.requestedCheckpoint;
  const engineBinaryPinnedRaw = r.engineBinaryPinned;
  const attachedRaw = r.attached;
  const isolationEnabledRaw = r.isolationEnabled;
  const testProvenanceRaw = r.testProvenance;
  const hasProvenance = Array.isArray(testProvenanceRaw);
  const customClientUsedRaw = r.customClientUsed;
  // Journal evidence wins over the record flag: a record claiming
  // customClientUsed:false over a 'custom-client' journal entry (or a
  // customClient:true execute) still discloses and caps at YELLOW.
  const customClientUsed =
    customClientUsedRaw === true ||
    journal.some(
      (j) => normalizeKind(j.kind) === 'custom-client' || j.customClient === true,
    );
  const setupTaint = taint.filter((t) => t.phase === 'setup');
  // Fail-closed split, like the stamp: anything not exactly 'setup'
  // is shown in the exploit table, never silently dropped.
  const exploitTaint = taint.filter((t) => t.phase !== 'setup');
  const privileged = privilegedExploitSteps({ ...rec, taint, journal });
  const passed = tests.filter((t) => t.ok === true).length;
  const digests = new Set(
    journal.map((j) => j.digest).filter((d) => typeof d === 'string' && d !== ''),
  ).size;
  const changedBalances = balances.filter((b) => delta(b.before, b.after) !== '0' && delta(b.before, b.after) !== 'n/a');

  const out: string[] = [];

  // Title + watermark first: a reviewer must see the caveat before the claim.
  out.push(`# SuiForge PoC Report — ${String(titleRaw ?? idRaw ?? '(unknown run)').replace(/\s+/g, ' ')}`);
  out.push('');
  // Never trust a stored stamp: recompute from journal + pin age (GAP 4).
  // Age is judged at the run's startedAt, not regeneration time, so this
  // stays a pure function of the record: regenerating next month neither
  // downgrades a fresh run nor upgrades a stale one. Records written
  // before pinTimestampMs existed regenerate YELLOW-unknown (fail-closed).
  const schemaV1 =
    typeof schemaVersionRaw === 'number' && schemaVersionRaw >= 1;
  // Actual forked-at only, any schema: `checkpoint` may be merely
  // the requested config pin (old writeRecord fell back to it).
  const forkedAt = typeof forkedAtRaw === 'number' ? forkedAtRaw : null;
  const manifestVerified =
    Array.isArray(seedAddressesRaw) &&
    Array.isArray(seedObjectsRaw) &&
    (schemaV1
      ? seedManifestVerifiedRaw === true
      : seedManifestVerifiedRaw !== false);
  const computedStamp = computeStamp(
    Array.isArray(taintRaw) ? taint : ('missing' as unknown as TaintEntry[]),
    {
      ...stampOptionsForPin(
        typeof pinTimestampMsRaw === 'number' ? pinTimestampMsRaw : null,
        typeof startedAtRaw === 'string' ? Date.parse(startedAtRaw) : Number.NaN,
      ),
      journal: Array.isArray(journalRaw) ? journal : null,
      forkedAtCheckpoint: forkedAt,
      pinnedCheckpoint: checkpoint > 0 ? checkpoint : null,
      requestedCheckpoint:
        typeof requestedCheckpointRaw === 'number' ? requestedCheckpointRaw : null,
      seedManifestVerified: manifestVerified,
      engineBinaryPinned:
        engineBinaryPinnedRaw === false
          ? false
          : engineBinaryPinnedRaw === true
            ? true
            : undefined,
      network: typeof networkRaw === 'string' ? networkRaw : null,
      // Wave 9: attached + per-test provenance when the record
      // carries them; absent (legacy record) grades as before and
      // is labelled unknown below — never silently upgraded.
      ...(typeof attachedRaw === 'boolean' ? { attached: attachedRaw } : {}),
      ...(hasProvenance
        ? { provenance: testProvenanceRaw as TestProvenance[] }
        : {}),
      customClientUsed: customClientUsed ? true : undefined,
    },
  );
  // Integrity failure fails closed: RED + watermark, never a silent
  // GREEN/YELLOW regenerated from an edited record. Legacy records
  // keep their stamp exactly as before, marked unverified-legacy.
  const stamp: Stamp = integrityFailed
    ? {
        ...computedStamp,
        color: 'RED',
        summary:
          'record integrity verification FAILED — this record was edited ' +
          'after writing (or its hash-chain is inconsistent); nothing in ' +
          'it can be trusted as written',
        reasons: [
          `record integrity FAILED: ${integrity.reasons.join('; ')}`,
          ...computedStamp.reasons,
        ],
      }
    : computedStamp;
  const watermarked = stamp.color === 'RED';
  const journalPrivilegedKinds = journal.flatMap((j) => {
    const kind = normalizeKind(j.kind);
    if (j.phase === 'setup') return [];
    if (PRIVILEGED_TAINT_KINDS.has(kind)) return [kind];
    if ((kind === 'execute' || kind === 'execute-error') && j.impersonated) {
      return ['impersonate'];
    }
    return [];
  });
  const setupCheatcodes = stamp.counts?.setupCheatcodes ?? setupTaint.length;
  const exploitExecutions = stamp.counts?.exploitSteps ?? 0;
  const net = isNetwork(networkRaw) ? networkRaw : null;
  out.push(
    net === 'mainnet' || net === null
      ? '## Mainnet-equivalence stamp'
      : `## Fork stamp (${net} — not mainnet equivalence)`,
  );
  out.push('');
  out.push(
    hasProvenance
      ? '**Aggregate stamp** (all tests in this run; not a claim that the steps formed one continuous sequence — per-test stamps below are authoritative):'
      : '**Aggregate stamp** (legacy record: no per-test provenance was recorded, so test boundaries and attach/isolation state cannot be verified from this record; the whole journal is graded as one sequence):',
  );
  out.push('');
  out.push(formatStamp(stamp));
  out.push('');
  if (hasProvenance && stamp.perTest && stamp.perTest.length > 0) {
    out.push('### Per-test stamps');
    out.push('');
    out.push('| Test | Stamp | Isolation requested | Isolation achieved | Reverted | Snapshot | Journal seq | Taint seq |');
    out.push('|---|---|---|---|---|---|---|---|');
    const seqText = (r: unknown) =>
      Array.isArray(r) && r.length === 2 ? `${r[0]}–${r[1]}` : '—';
    for (const pt of stamp.perTest) {
      const prov = (pt.provenance ?? {}) as Partial<TestProvenance>;
      const iso = (prov.isolation ?? {}) as Partial<TestProvenance['isolation']>;
      out.push(
        `| ${cell(pt.testName)} | ${cell(pt.stamp.color)} | ` +
        `${iso.requested === true ? 'yes' : iso.requested === false ? 'no' : 'unknown'} | ` +
        `${iso.achieved === true ? 'yes' : `NO${iso.reason ? ` (${cell(iso.reason)})` : ''}`} | ` +
        `${prov.reverted === true ? 'yes' : 'no'} | ` +
        `${prov.snapshotId ? code(prov.snapshotId) : '—'} | ` +
        `${seqText(prov.journalSeqRange)} | ${seqText(prov.taintSeqRange)} |`,
      );
      for (const reason of pt.stamp.reasons) {
        out.push(`| | ${cell(`- ${reason}`)} | | | | | | |`);
      }
    }
    out.push('');
  }
  out.push(integrityLine(integrity));
  out.push('');
  out.push('GREEN = permissionless exploit on a mainnet fork, no cheatcodes in exploit phase and no detected randomness/system/epoch dependence (transitive reads inside called packages are undetectable from the PTB — see the fidelity footer). YELLOW = cheatcodes in setup only, stale pin, a validator/system-state (0x5) or DenyList (0x403) read inside the exploit (canonical protocols pass 0x5 permissionlessly, but the fork validator set is fictional — rates/rewards/amounts may differ; re-pin and rerun), a custom RPC client (evidence client-asserted, not engine-verified), an attached fork or cross-test aggregate, or a non-mainnet fork network (testnet/devnet runs prove nothing about mainnet and are capped at YELLOW). RED = privileged steps inside the exploit (impersonation/deal/warp/advance/epoch/randomness/bridge-read; payout path only, not proven permissionless).');
  out.push('');
  if (watermarked) {
    out.push(watermark(privileged, journalPrivilegedKinds, integrityFailed));
    out.push('');
  }
  if (customClientUsed) {
    out.push(
      '> ⚠️ **CUSTOM RPC CLIENT USED — evidence in this report is ' +
        'client-asserted, not engine-verified.** A custom client ' +
        '(injected via `opts.client` or assigned to `fork.client`) can ' +
        'fabricate digests, balances and effects without touching the ' +
        'fork engine, so this run cannot stamp GREEN. Rerun with the ' +
        'stock loopback client before filing.',
    );
    out.push('');
  }

  // Summary
  out.push('## Summary');
  out.push('');
  out.push(
    (typeof summaryRaw === 'string' ? summaryRaw : undefined) ??
      `Fork PoC executed against ${String(networkRaw ?? 'unknown')} state pinned at checkpoint ` +
        `${checkpoint}. ${passed}/${tests.length} test(s) passed, ` +
        `${journal.length} journal entr${journal.length === 1 ? 'y' : 'ies'} ` +
        `(${digests} with transaction digests), ` +
        `${setupCheatcodes} setup cheatcode(s), ` +
        `${exploitExecutions} exploit-phase execution(s), ` +
        `${exploitTaint.length} exploit-phase taint entr${exploitTaint.length === 1 ? 'y' : 'ies'}` +
        (integrityFailed
          ? ' — record integrity FAILED, contents untrusted (see watermark).'
          : watermarked
            ? ` of which ${Math.max(privileged.length, journalPrivilegedKinds.length, 1)} privileged (see watermark).`
            : ', none privileged.') +
        (balances.length > 0
          ? ` ${changedBalances.length}/${balances.length} tracked balance(s) changed.`
          : ''),
  );
  out.push('');

  // Pinned environment
  out.push('## Pinned environment');
  out.push('');
  out.push('| Field | Value |');
  out.push('|---|---|');
  out.push(`| Network | ${cell(networkRaw)} |`);
  if (net !== null) {
    out.push(`| GraphQL (verification) | ${cell(graphqlUrlForNetwork(net))} |`);
    if (checkpoint > 0) {
      out.push(
        `| Explorer (pinned checkpoint) | ${explorerCheckpointUrl(net, checkpoint)} |`,
      );
    }
    if (net !== 'mainnet') {
      out.push(`| Network caveat | ${cell(networkCaveat(net))} |`);
    }
  }
  out.push(`| Pinned checkpoint | ${checkpoint > 0 ? checkpoint : 'unknown (invalid in record)'} |`);
  out.push(
    `| Pin timestamp | ${
      typeof pinTimestampMsRaw === 'number' &&
      Number.isFinite(pinTimestampMsRaw) &&
      pinTimestampMsRaw > 0 &&
      pinTimestampMsRaw <= 8_640_000_000_000_000
        ? cell(new Date(pinTimestampMsRaw).toISOString())
        : 'unknown (not recorded)'
    } |`,
  );
  out.push(`| Engine | ${cell(rec.engineVersion ?? 'unknown (not recorded)')} |`);
  if (rec.engineBinarySha256 || rec.engineBinarySource) {
    out.push(
      `| Engine binary | ${cell(
        `source=${rec.engineBinarySource ?? 'unknown'} ` +
          `sha256=${rec.engineBinarySha256 ?? 'unknown'} ` +
          (rec.engineBinaryPinned
            ? '(matches compile-time pin)'
            : '(user-named, NOT the pinned build)'),
      )} |`,
    );
  }
  out.push(`| Run id | ${code(rec.id)} |`);
  out.push(`| Record schema | v${rec.schemaVersion === undefined ? 0 : typeof rec.schemaVersion === 'number' && Number.isInteger(rec.schemaVersion) ? rec.schemaVersion : 'unknown (invalid in record)'} |`);
  out.push(
    `| Record integrity | ${
      integrity.status === 'verified'
        ? `verified (sha256 chain; digest ${code(integrity.recordDigest)}; ` +
          `journal head ${code(integrity.journalHead)}; taint head ${code(integrity.taintHead)})`
        : integrity.status === 'legacy'
          ? 'unverified-legacy (pre-v2 record, no hash-chain)'
          : 'FAILED — record edited after writing; do not trust or file from it'
    } |`,
  );
  if (rec.suiforgeVersion) out.push(`| SuiForge | ${cell(rec.suiforgeVersion)} |`);
  out.push(`| Forked at (actual) | ${forkedAt === null ? 'unknown (not recorded)' : cpText(forkedAt)} |`);
  if (rec.requestedCheckpoint !== undefined && rec.requestedCheckpoint !== null)
    out.push(`| Requested checkpoint (config) | ${cpText(rec.requestedCheckpoint)} |`);
  if (rec.configSnapshot?.whale)
    out.push(`| Whale (config) | ${code(rec.configSnapshot.whale)} |`);
  if (rec.configSnapshot?.port)
    out.push(`| Port (config) | ${rec.configSnapshot.port} |`);
  out.push(`| Started at | ${cell(startedAtRaw)} |`);
  out.push(
    `| Attached fork | ${attachedRaw === true
      ? 'YES — attached to a fork this process did not boot; snapshot/revert unavailable, pre-attach state is not in this journal'
      : attachedRaw === false
        ? 'no — owned fork booted by this process'
        : 'unknown (legacy record did not record it)'} |`,
  );
  out.push(
    `| Isolation requested | ${isolationEnabledRaw === true
      ? 'yes'
      : isolationEnabledRaw === false
        ? 'no (--no-isolation / not applicable)'
        : 'unknown (legacy record did not record it)'} |`,
  );
  if (hasProvenance && stamp.perTest) {
    const achieved = stamp.perTest.filter((pt) => pt.provenance?.isolation?.achieved === true).length;
    out.push(`| Isolation achieved | ${achieved}/${stamp.perTest.length} test(s) (per-test detail in the stamp section) |`);
  }
  const seedCell = (xs: unknown): string =>
    xs === null
      ? '_unknown — attach manifest could not be verified; do not trust seed-bounded reads_'
      : Array.isArray(xs) && xs.length
        ? xs.map(code).join(', ')
        : '_none_';
  out.push(`| Seed addresses (actual) | ${seedCell(seedAddressesRaw === undefined ? null : seedAddressesRaw)} |`);
  out.push(`| Seed objects (actual) | ${seedCell(seedObjectsRaw === undefined ? null : seedObjectsRaw)} |`);
  out.push(
    `| Seed manifest verified | ${manifestVerified ? 'yes' : 'NO — unknown'} |`,
  );
  if (Array.isArray(rec.seedVerification)) {
    const bad = rec.seedVerification.filter((c) => c?.empty || c?.unverifiable);
    out.push(
      `| Seeded-address check | ${bad.length === 0 ? `${rec.seedVerification.length} enumerated non-empty` : `⚠️ ${bad.map((c) => `${c.address} ${c.unverifiable ? 'UNVERIFIABLE' : 'EMPTY'}`).join(', ')} — seed-bounded reads of these prove nothing`} |`,
    );
  }
  out.push(
    `| RPC client | ${
      customClientUsed
        ? 'CUSTOM CLIENT — evidence client-asserted, NOT engine-verified (stamp capped at YELLOW)'
        : 'stock SuiGrpcClient on loopback rpcUrl'
    } |`,
  );
  if (Array.isArray(rec.requestedSeedAddresses) || Array.isArray(rec.requestedSeedObjects)) {
    out.push(`| Seed addresses (requested) | ${seedCell(rec.requestedSeedAddresses ?? [])} |`);
    out.push(`| Seed objects (requested) | ${seedCell(rec.requestedSeedObjects ?? [])} |`);
  }
  out.push('');

  // Exact rerun command
  out.push('## Reproduce');
  out.push('');
  out.push('Rerun command (from the project root, engine pulled, suiforge.toml matching the pinned environment above):');
  out.push('');
  out.push('```bash');
  out.push((typeof commandRaw === 'string' && commandRaw ? commandRaw : 'suiforge test').replace(/```/g, "'''"));
  out.push('```');
  out.push('');
  out.push(
    'Deterministic replay requires the same pinned checkpoint, seed ' +
      'manifest and engine digest (see fidelity footer, N10).',
  );
  out.push('');

  // Test results
  out.push('## Test results');
  out.push('');
  if (tests.length === 0) {
    out.push('_No tests recorded in this run._');
  } else {
    out.push('| Test | Result | Detail |');
    out.push('|---|---|---|');
    for (const t of tests) {
      out.push(
        `| ${cell(t.name)} | ${t.ok === true ? '✅ pass' : '❌ fail'} | ${cell(t.detail ?? '')} |`,
      );
    }
  }
  out.push('');

  // Journal
  out.push('## Transaction journal');
  out.push('');
  out.push(
    'Every mutating operation in execution order. Digests are fork-local ' +
      `artifacts (N9), not ${net ?? 'mainnet'} identifiers.`,
  );
  out.push('');
  if (journal.length === 0) {
    out.push('_No journal entries recorded._');
  } else {
    out.push('| # | Phase | Kind | Sender | Digest | Targets | Gas | Detail |');
    out.push('|---|---|---|---|---|---|---|---|');
    journal.forEach((j, i) => {
      out.push(
        `| ${i + 1} | ${cell(j.phase ?? '—')} | ${cell(j.kind)} | ` +
          `${j.sender ? code(j.sender) : '—'}${j.impersonated ? ' (impersonated)' : ''} | ` +
          `${j.digest ? code(j.digest) : '—'} | ${cell((Array.isArray(j.targets) ? j.targets : []).join(', ') || '—')} | ` +
          `${cell(j.gasUsed ?? '—')} | ${cell(j.detail)} |`,
      );
      const changes = [
        ...(Array.isArray(j.objectInputs) ? j.objectInputs : []).map((o) => `input ${o?.id}@${o?.versionBefore ?? '?'}`),
        ...(Array.isArray(j.objectChanges) ? j.objectChanges : []).map(
          (o) => `${o?.change ?? 'change'} ${o?.id} v${o?.versionBefore ?? '?'}->v${o?.versionAfter ?? '?'}`,
        ),
        ...(Array.isArray(j.balanceChanges) ? j.balanceChanges : []).map(
          (b) => `balance ${b?.address ?? '?'} ${b?.coinType ?? ''} ${b?.amount ?? ''}`,
        ),
      ];
      if (changes.length > 0) {
        out.push(`| | | | | | ${cell(changes.join('; '))} | | |`);
      }
    });
  }
  out.push('');

  // Taint split
  out.push('## Cheatcode taint — setup vs exploit');
  out.push('');
  out.push(
    'Privileged setup (impersonation, dealing funds, warping time) is ' +
      'legitimate for arranging state; privileged steps inside the exploit ' +
      `phase are not available to a ${net ?? 'mainnet'} attacker and watermark the report.`,
  );
  out.push('');
  out.push('### Setup phase');
  out.push('');
  out.push(taintTable(setupTaint));
  out.push('');
  out.push('### Exploit phase');
  out.push('');
  if (watermarked) {
    out.push(watermark(privileged, journalPrivilegedKinds, integrityFailed));
    out.push('');
  } else if (exploitTaint.length > 0 || exploitExecutions > 0) {
    out.push(
      '✅ No privileged cheatcodes in the exploit phase — the steps below ' +
        'are ordinary transactions / harness operations.',
    );
    out.push('');
  } else {
    out.push(
      '✅ No cheatcodes recorded in the exploit phase. (If the exploit ran ' +
        'without phase tagging, tag it with `fork.phase("exploit")` and rerun ' +
        'so this claim is evidence, not absence of evidence.)',
    );
    out.push('');
  }
  out.push(taintTable(exploitTaint));
  out.push('');

  // Balances
  out.push('## Balance changes');
  out.push('');
  if (balances.length === 0) {
    out.push(
      '_No balances tracked in this run. Track attacker/victim balances ' +
        'before and after the exploit so impact is demonstrated, not asserted._',
    );
  } else {
    out.push('Raw base units (not decimal-adjusted).');
    out.push('');
    out.push('| Address | Coin type | Before | After | Delta |');
    out.push('|---|---|---|---|---|');
    for (const b of [...balances].sort((x, y) => (`${x.address}${x.coinType}` < `${y.address}${y.coinType}` ? -1 : `${x.address}${x.coinType}` > `${y.address}${y.coinType}` ? 1 : 0))) {
      out.push(
        `| ${code(b.address)} | ${code(b.coinType)} | ${cell(b.before)} | ` +
          `${cell(b.after)} | ${delta(b.before, b.after)} |`,
      );
    }
  }
  out.push('');

  // Proves / does not prove (auto-drafted from the record)
  out.push('## What this proves');
  out.push('');
  out.push('_Auto-drafted from the run record — the author must verify each line before submitting._');
  out.push('');
  const proves: string[] = [];
  if (integrityFailed) {
    proves.push(
      '**Nothing, until re-run:** record-integrity verification FAILED, ' +
        'so the entries below are untrusted as written (edited, deleted, ' +
        'or reordered after writing, or an inconsistent chain).',
    );
  } else if (integrity.status === 'legacy') {
    proves.push(
      'The lines below are graded from an **unverified-legacy** record ' +
        '(no hash-chain): they prove what the record says, not that the ' +
        'record was not edited after the run.',
    );
  }
  if (tests.length > 0 && passed === tests.length) {
    proves.push(
      `All ${tests.length} recorded test(s) passed against locally forked ` +
        `${inline(rec.network)} state (forked at checkpoint ${cpText(forkedAt ?? rec.checkpoint)}), ` +
        'executed by the real Mysten Move VM on the fork — not a mock, ' +
        `not devInspect/simulation, and not ${net ?? 'mainnet'} execution.`,    );
  } else if (passed > 0) {
    proves.push(
      `${passed}/${tests.length} recorded test(s) passed against locally forked ` +
        `${inline(rec.network)} state (forked at checkpoint ${cpText(forkedAt ?? rec.checkpoint)}); failing tests ` +        'are listed above and bound what can be claimed.',
    );
  } else {
    proves.push(
      'No passing test is recorded, so this run by itself proves no impact. ' +
        'Do not submit on the basis of this record alone.',
    );
  }
  if (digests > 0) {
    proves.push(
      `The sequence executed as ${digests} real fork transaction(s) with ` +
        'persistent local writes (multi-transaction state carried across steps).',
    );
  }
  for (const b of changedBalances) {
    proves.push(
      `Balance of ${code(b.address)} in ${code(b.coinType)} moved ` +
        `${b.before} → ${b.after} (delta ${delta(b.before, b.after)} base units) on the fork.`,
    );
  }
  if (!watermarked && exploitExecutions > 0) {
    proves.push(
      'The exploit phase used no privileged cheatcodes (no impersonation, ' +
        'deal, warp, advance, epoch, randomness or bridge-read) as recorded in the taint log.',
    );
  }
  for (const p of proves) out.push(`- ${p}`);
  out.push('');

  out.push('## What this does not prove');
  out.push('');
  const notProves: string[] = [];
  if (integrityFailed) {
    notProves.push(
      '**Anything at all from this record** — integrity verification ' +
        'FAILED; re-run the PoC and file from the fresh, verified record.',
    );
  } else if (integrity.status === 'legacy') {
    notProves.push(
      'That this record is unedited: it is **unverified-legacy** (no ' +
        'hash-chain), so journal/taint/pin/seed-manifest/test edits ' +
        'after the run would be undetectable.',
    );
  } else {
    notProves.push(
      'That the run happened as recorded, from the hash-chain alone: ' +
        'verification is against the digest stored in the record, with ' +
        'no signing key, so a wholly forged self-consistent record is ' +
        'possible. The chain detects post-write edits only against a ' +
        'digest trusted out-of-band.',
    );
  }
  if (watermarked) {
    notProves.push(
      '**Permissionless mainnet exploitability** — ' +
        (privileged.length > 0 || journalPrivilegedKinds.length > 0
          ? 'the exploit phase used privileged cheatcodes (' +
            `${[...new Set([...privileged.map((s) => normalizeKind(s.kind) || 'malformed'), ...journalPrivilegedKinds])].join(', ')}); `
          : 'the record cannot be trusted as written; ') +
      `**Permissionless ${net ?? 'mainnet'} exploitability** — the exploit phase used ` +
        `privileged cheatcodes (${[...new Set([...privileged.map((s) => normalizeKind(s.kind) || 'malformed'), ...journalPrivilegedKinds])].join(', ') || 'unverifiable provenance'}); ` +
        'see the watermark at the top.',
    );
  }
  if (net !== null && net !== 'mainnet') {
    notProves.push(
      `**Anything about mainnet** — this fork ran on ${net} state. ` +
        `${net} packages, balances, prices and protocol versions differ ` +
        'from mainnet; a mainnet claim needs a mainnet fork at a ' +
        'mainnet pin.',
    );
  }
  if (net === 'devnet') {
    notProves.push(
      'Reproducibility after a devnet reset: devnet wipes all state ' +
        'periodically, so this pin, its seeds and any whale may no ' +
        'longer exist upstream when a reviewer reruns.',
    );
  }
  if (customClientUsed) {
    notProves.push(
      '**That the recorded digests/balances came from the fork engine** — ' +
        'a custom RPC client was used, so the evidence is client-asserted; ' +
        'rerun with the stock client for engine-verified evidence.',
    );
  }
  notProves.push(
    'Anything about ordering races, congestion or equivocation (N1), epoch ' +
      'transitions or reward distribution (N2/N3), randomness outcomes (N4), ' +
      'or exact SUI-denominated costs (N5).',
    `State after the pinned checkpoint: ${net ?? 'mainnet'} may have moved, been ` +
      'patched, or drained since; re-pin and rerun before submitting.',
    'Behaviour of unseeded addresses/objects (N8) or of external systems ' +
      'that are not forked — bridges, oracle keepers, Walrus committee, ' +
      'off-chain services (N11).',
    `That the same amounts would move on ${net ?? 'mainnet'}: fork digests, versions ` +
      'and checkpoints are fork-local artifacts (N9).',
  );
  for (const p of notProves) out.push(`- ${p}`);
  out.push('');

  // Angles-tried scaffold
  out.push('## Angles tried');
  out.push('');
  out.push(
    '_Scaffold — fill in before submitting. A lead is not killed or ' +
      'validated from a single angle: name every angle tried and the fence ' +
      'on each; a single-angle failure is "not yet", not "invalid"._',
  );
  out.push('');
  out.push('| Angle | Tried? | Result / fence |');
  out.push('|---|---|---|');
  for (const angle of [
    'Primary entry point (as in this PoC)',
    'Alternate entry point / wrapper / PTB composition',
    'Different caller (fresh ephemeral vs existing holder vs privileged role)',
    'Hostile / different token or coin type',
    'Different state or timing (before/after epoch, oracle update, liquidity shift)',
    'Cross-contract chain (flash loan, callback, composed protocols)',
    'Boundary amounts (dust, max, exact-threshold)',
    'Repeat / second-order effect (re-arm after first exploit)',
  ]) {
    out.push(`| ${angle} | TODO | TODO |`);
  }
  out.push('');

  if (net !== null && net !== 'mainnet') {
    out.push(
      `> Network note: the fidelity footer below is the verbatim ` +
        `mainnet wording; for this ${net} fork read every "mainnet" ` +
        `reference as "${net}" — except the stamp, which is capped at ` +
        'YELLOW precisely because this run proves nothing about mainnet.',
    );
    out.push('');
  }
  // Mandatory footer, verbatim, always last.
  out.push('---');
  out.push('');
  out.push(FIDELITY_FOOTER);
  out.push('');

  return out.join('\n');
}
