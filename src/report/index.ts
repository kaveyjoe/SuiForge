// SuiForge report export.
//
// Turns a RunRecord (written by the CLI/runner into .suiforge/runs/<id>.json)
// into a submission-ready Markdown report in SuiZero format: title, summary,
// pinned checkpoint, exact rerun command, journal table, cheatcode-taint
// split (setup vs exploit, watermarked when the exploit phase itself used
// privileged cheatcodes), balance-change table, auto-drafted
// proves / does-not-prove, angles-tried scaffold, and the mandatory
// fidelity footer.
//
// Types are declared structurally here (identical shapes to src/sdk) so the
// report layer has no runtime dependency on the SDK and can render records
// produced by any SuiForge version.

import {
  createHash,
  createPrivateKey,
  createPublicKey,
  sign as cryptoSign,
  verify as cryptoVerify,
  type KeyObject,
} from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { ensureSafeDir, safeWriteFileSync } from '../fs/safe-write.js';
import {
  classifyExecutionTier,
  computeStamp,
  EXECUTION_TIERS,
  EXECUTION_TIER_INFO,
  formatStamp,
  privilegedMarkerKinds,
  stampOptionsForPin,
  type PhaseProvenance,
  type ExecutionTier,
  type Stamp,
  type TestProvenance,
} from '../stamp/index.js';
export type { ExecutionTier };
import {
  engineBinaryTrust,
  isPinnedEngineSha256,
  type EngineBinaryTrust,
} from '../engine/pins.js';
import {
  explorerCheckpointUrl,
  graphqlUrlForNetwork,
  isNetwork,
  networkCaveat,
} from '../network.js';
export type { PhaseProvenance, Stamp, TestProvenance };
import {
  stateCompletenessFromRecord,
  validateStateCompleteness,
  type StateCompleteness,
} from '../sdk/state-completeness.js';
export type {
  StateCompleteness,
  StateCompletenessStatus,
  UnseededReadWarning,
  DynamicFieldLimitHit,
} from '../sdk/state-completeness.js';
export { deriveStateCompleteness, stateCompletenessFromRecord } from '../sdk/state-completeness.js';
export type { EngineBinaryTrust };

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
  | 'bridge-read'
  | 'dependency-unknown';

export interface TaintEntry {
  kind: TaintKind | string;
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
  /** Execution tier (SFR-04); see stamp EXECUTION_TIER_INFO. */
  executionTier?: ExecutionTier | string;
  signed?: boolean;
  signatureScheme?: string;
  signer?: string;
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
  events?: { type: string }[];
  dependencyProvenance?: unknown;
  checkpointBefore?: number;
  checkpointAfter?: number;
  strategy?: 'whale-transfer' | 'treasurycap-mint';
  /** True = evidence via custom RPC client (client-asserted). */
  customClient?: boolean;
  seq?: number;
  phaseSeq?: number;
  phaseFrom?: 'setup' | 'exploit';
  phaseTo?: 'setup' | 'exploit';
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
 * Honest boundary: this is tamper-EVIDENCE, not authenticity. On
 * its own (unsigned) anyone can forge a wholly new record with a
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

/**
 * Optional Ed25519 authenticity signature (Wave 10, SFR-03).
 *
 * Additive within schema v2: absent = unsigned (valid, labelled
 * unsigned, no authenticity claim). When present, `signature` is an
 * Ed25519 signature over the canonical serialization of the whole
 * record except this block — including the `integrity` hash-chain /
 * record digest — plus the signer metadata below (algorithm,
 * version, public key, fingerprint, signedAt), domain-separated as
 * `suiforge:run-record-signature:v1`. `publicKey` is the SPKI DER
 * encoding, base64; `fingerprint` is sha256(SPKI DER) hex, the
 * value to pin out-of-band. The private key is never stored in,
 * logged with, or derivable from the record.
 *
 * Honest boundary: a verified signature proves the holder of the
 * private key corresponding to the pinned fingerprint signed this
 * exact record. It does not prove the run happened as recorded, the
 * key was uncompromised, or `signedAt` is trusted time (it is
 * signer-asserted; there is no timestamp authority / transparency
 * log). Stripping the block downgrades to unsigned — detectable
 * only by a verifier policy that requires a signature / pinned
 * fingerprint (see {@link VerifyRecordSignatureOptions}).
 */
export interface RecordSignature {
  algorithm: 'ed25519';
  /** Signature format version (independent of record schema). */
  version: 1;
  /** Ed25519 public key, SPKI DER, base64. */
  publicKey: string;
  publicKeyEncoding: 'spki-der-base64';
  /** sha256(SPKI DER) hex — pin this out-of-band. */
  fingerprint: string;
  /** Signer-asserted signing time (ISO); not trusted time. */
  signedAt: string;
  /** Ed25519 signature (64 bytes), base64. */
  signature: string;
}

export type RecordSignatureStatus = 'signed-verified' | 'unsigned' | 'failed';

export interface RecordSignatureVerification {
  status: RecordSignatureStatus;
  /**
   * True unless 'failed'. Unsigned is valid-but-unauthenticated
   * (unless the caller required a signature, which fails it);
   * use `verified` for the authenticity claim.
   */
  ok: boolean;
  /** True only for 'signed-verified'. */
  verified: boolean;
  signed: boolean;
  reasons: string[];
  fingerprint?: string;
  publicKey?: string;
  signedAt?: string;
}

/**
 * Where signing key material comes from. Exactly one source may be
 * given. Key material is used transiently and never logged, echoed
 * in errors, or written to the record/report.
 */
export interface RecordSigningOptions {
  /** Unencrypted Ed25519 private key: PKCS#8 PEM (or base64 DER),
   *  Buffer of either, or a node:crypto private KeyObject. */
  signingKey?: string | Buffer | KeyObject;
  /** Path to a file containing the PEM/base64-DER private key. */
  signingKeyPath?: string;
  /**
   * NAME of an environment variable holding the PEM/base64-DER
   * private key (CI secret injection; literal `\n` escapes in a
   * PEM are accepted). The name, never the value, belongs in config.
   */
  signingKeyEnv?: string;
  /** Environment to read `signingKeyEnv` from (default process.env). */
  env?: Record<string, string | undefined>;
  /** Signing time override (ISO string or Date; default now). */
  signedAt?: string | Date;
}

export interface VerifyRecordSignatureOptions {
  /** Fail an unsigned record instead of labelling it unsigned. */
  requireSigned?: boolean;
  /** Pinned signer fingerprint (sha256 SPKI hex, optional
   *  `sha256:` prefix); a valid signature by any other key fails. */
  expectedFingerprint?: string;
  /** Pinned signer public key (SPKI DER base64 or PEM). */
  expectedPublicKey?: string;
}

export type WriteRunRecordOptions = RecordSigningOptions;
export type ReadRunRecordOptions = VerifyRecordSignatureOptions;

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
  /**
   * Explicit trust label (Wave 10): 'pinned' only when
   * engineBinaryPinned is true AND engineBinarySha256 is a
   * compile-time pin digest; a user-supplied binary is
   * 'untrusted-by-pin' and caps the stamp at YELLOW. Written by the
   * CLI; generateReport always re-derives it from source/sha/pinned
   * and never trusts a claimed label that disagrees.
   */
  engineBinaryTrust?: EngineBinaryTrust;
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
  /**
   * STATE_COMPLETENESS indicator (Wave 10 SFR-05/06): manifest known?,
   * seeded addresses enumerated non-empty?, seeded objects verified?,
   * unseeded-read warnings + dynamic-field limits tracked during the
   * run. Materialised by writeRunRecord into EVERY record (derived
   * when the caller did not supply a fork snapshot); generateReport
   * re-derives/merges with journal evidence and never trusts a stored
   * 'seeded-enumerated' claim contradicted by the journal. Absent only
   * on legacy records, where the report derives it (unknown/incomplete,
   * never assumed clean).
   */
  stateCompleteness?: StateCompleteness;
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
  /** Wave 10 SFR-02 phase provenance as computed at write time
   *  (transitions, flip-flop count, setup-dependent evidence,
   *  privileged actions). Reports recompute it from journal/taint
   *  and never trust this stored copy. */
  phaseProvenance?: PhaseProvenance;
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
  /**
   * Optional Ed25519 signature (see {@link RecordSignature}).
   * Absent = unsigned. writeRunRecord strips any caller-supplied
   * value and only writes one it computed from configured key
   * material; readRunRecord/generateReport verify a present block
   * and fail closed on a tampered signed record.
   */
  signature?: RecordSignature;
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
  // Linkage capability, path unproven: YELLOW, never watermark.
  'dependency-unknown',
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
    // Asserted-sender tier is impersonation whatever the flag says:
    // it must watermark and never read as permissionless entry.
    if ((j as JournalEntry).executionTier === 'asserted-sender-impersonation') {
      kinds.add('impersonate');
    }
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
    // Transitive post-execution evidence (Wave 10): system objects
    // in object changes / system-package events watermark like the
    // direct touch (0x5/0x403 stay YELLOW, no watermark).
    for (const o of Array.isArray((j as any).objectChanges) ? (j as any).objectChanges : []) {
      const id = o !== null && typeof o === 'object' ? (o.id ?? o.objectId) : null;
      if (typeof id !== 'string') continue;
      const short = (id as string).trim().toLowerCase().replace(/^0x0+/, '0x');
      if (short === '0x7') kinds.add('epoch');
      else if (short === '0x8') kinds.add('randomness');
      else if (short === '0x9') kinds.add('bridge-read');
    }
    for (const ev of Array.isArray((j as any).events) ? (j as any).events : []) {
      const type = typeof ev === 'string' ? ev : ev?.type ?? ev?.eventType;
      if (typeof type !== 'string') continue;
      const m = /^0x0*([0-9a-fA-F]+)::([A-Za-z0-9_]+)::/.exec(type.trim());
      if (!m) continue;
      const pkg = (m[1] ?? '').toLowerCase(), mod = (m[2] ?? '').toLowerCase();
      if (pkg === '2' && mod === 'random') kinds.add('randomness');
      else if (pkg === 'b' || (pkg === '2' && mod === 'bridge')) kinds.add('bridge-read');
      else if (pkg === '2' && (mod === 'authenticator_state' || mod === 'jwk')) kinds.add('epoch');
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
  // `signature` is excluded too: it is computed over the record
  // (integrity included) afterwards, so including it here would be
  // circular. Unsigned records digest exactly as before Wave 10.
  const { integrity: _ignored, signature: _sig, ...covered } = r;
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
      // A record claiming a suiforge version that always writes
      // schema-v2 + hash-chain (>= 0.1.2) but carrying no integrity
      // block is not a legacy record: the chain was stripped (and
      // the schema downgraded) after writing. Fail closed instead
      // of laundering it into unverified-legacy GREEN (SFR-10).
      // Stripping the version claim too is indistinguishable from a
      // genuine pre-v2 record — the documented design limitation.
      const versionRaw = r.suiforgeVersion;
      const vm = typeof versionRaw === 'string'
        ? /^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?$/.exec(versionRaw.trim())
        : null;
      if (vm) {
        const tuple = [Number(vm[1]), Number(vm[2]), Number(vm[3])];
        const cmp = tuple[0] !== 0 ? tuple[0]
          : tuple[1] !== 1 ? tuple[1] - 1
          : tuple[2] - 2;
        // A prerelease of exactly 0.1.2 may predate the chain; a
        // release >= 0.1.2 (or any later tuple) always writes it.
        if (cmp > 0 || (cmp === 0 && vm[4] === undefined)) {
          return fail([
            `record claims suiforge ${versionRaw} (which always writes ` +
              'schema-v2 records with a hash-chain) but has no integrity ' +
              'block — the chain was deleted/stripped after writing; ' +
              'refusing to treat it as a legacy record',
          ]);
        }
      }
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

// ---------------------------------------------------------------------------
// Record signing: optional Ed25519 authenticity (Wave 10, SFR-03)
// ---------------------------------------------------------------------------

const SIGNATURE_DOMAIN = 'suiforge:run-record-signature:v1';
const SIGNATURE_KEYS = new Set([
  'algorithm', 'version', 'publicKey', 'publicKeyEncoding',
  'fingerprint', 'signedAt', 'signature',
]);

/** Env var naming a FILE containing the Ed25519 private key (CLI). */
export const SIGNING_KEY_PATH_ENV = 'SUIFORGE_SIGNING_KEY_PATH';
/** Env var naming ANOTHER env var holding the private key (CLI). */
export const SIGNING_KEY_ENV_ENV = 'SUIFORGE_SIGNING_KEY_ENV';

function parsePrivateKey(material: string | Buffer | KeyObject): KeyObject {
  let key: KeyObject;
  try {
    if (typeof material === 'object' && !Buffer.isBuffer(material)) {
      key = material;
    } else {
      let text = Buffer.isBuffer(material)
        ? material.toString('utf8')
        : material;
      text = text.trim();
      // CI secrets often carry a PEM with literal \n escapes.
      if (text.includes('-----BEGIN') && text.includes('\\n')) {
        text = text.replace(/\\n/g, '\n');
      }
      key = text.includes('-----BEGIN')
        ? createPrivateKey(text)
        : createPrivateKey({
            key: Buffer.from(text.replace(/\s+/g, ''), 'base64'),
            format: 'der',
            type: 'pkcs8',
          });
    }
  } catch {
    // Never echo key material (or a fragment of it) in the error.
    throw new Error(
      'record signing: key material is not a parseable unencrypted ' +
        'Ed25519 private key (expected PKCS#8 PEM or base64 DER)',
    );
  }
  if (key.type !== 'private' || key.asymmetricKeyType !== 'ed25519') {
    throw new Error(
      'record signing: key is not an Ed25519 private key ' +
        `(got ${key.type}/${key.asymmetricKeyType ?? 'unknown'})`,
    );
  }
  return key;
}

/**
 * Resolve configured signing options to a private KeyObject.
 * Returns null when no source is configured (unsigned). Throws —
 * without echoing any key material or env value — when more than
 * one source is given, the named env var is unset/empty, the key
 * file is unreadable, or the key is not Ed25519.
 */
export function resolveRecordSigningKey(
  opts: RecordSigningOptions = {},
): KeyObject | null {
  const sources = [
    opts.signingKey !== undefined,
    opts.signingKeyPath !== undefined,
    opts.signingKeyEnv !== undefined,
  ].filter(Boolean).length;
  if (sources === 0) return null;
  if (sources > 1) {
    throw new Error(
      'record signing: give exactly one of signingKey, ' +
        'signingKeyPath, signingKeyEnv',
    );
  }
  if (opts.signingKey !== undefined) return parsePrivateKey(opts.signingKey);
  if (opts.signingKeyPath !== undefined) {
    let material: string;
    try {
      material = readFileSync(opts.signingKeyPath, 'utf8');
    } catch {
      throw new Error(
        'record signing: signing key file could not be read ' +
          '(check signingKeyPath / SUIFORGE_SIGNING_KEY_PATH)',
      );
    }
    return parsePrivateKey(material);
  }
  const name = opts.signingKeyEnv as string;
  if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(name)) {
    throw new Error(
      'record signing: signingKeyEnv must be an environment ' +
        'variable name',
    );
  }
  const value = (opts.env ?? process.env)[name];
  if (value === undefined || value.trim() === '') {
    throw new Error(
      `record signing: environment variable ${name} (named by ` +
        'signingKeyEnv) is unset or empty',
    );
  }
  return parsePrivateKey(value);
}

/**
 * CLI wiring: signing options from the environment.
 * `SUIFORGE_SIGNING_KEY_PATH` names a key file;
 * `SUIFORGE_SIGNING_KEY_ENV` names another env var holding the key
 * (CI secret). Both set is an error; neither set = unsigned.
 * Validates the key parses (fail before the run, not after it)
 * without logging or returning the material.
 */
export function recordSigningOptionsFromEnv(
  env: Record<string, string | undefined> = process.env,
): RecordSigningOptions | undefined {
  const path = env[SIGNING_KEY_PATH_ENV];
  const envName = env[SIGNING_KEY_ENV_ENV];
  const hasPath = path !== undefined && path.trim() !== '';
  const hasEnv = envName !== undefined && envName.trim() !== '';
  if (hasPath && hasEnv) {
    throw new Error(
      `record signing: ${SIGNING_KEY_PATH_ENV} and ` +
        `${SIGNING_KEY_ENV_ENV} are both set; give exactly one`,
    );
  }
  if (!hasPath && !hasEnv) return undefined;
  const opts: RecordSigningOptions = hasPath
    ? { signingKeyPath: path }
    : { signingKeyEnv: (envName as string).trim(), env };
  resolveRecordSigningKey(opts); // preflight parse; material discarded
  return opts;
}

function spkiDer(publicKey: KeyObject): Buffer {
  return publicKey.export({ format: 'der', type: 'spki' }) as Buffer;
}

/**
 * Signer fingerprint: sha256 hex of the SPKI DER public key.
 * Accepts a public/private KeyObject, SPKI DER base64, or PEM.
 * This is the value to pin out-of-band (repo variable, release
 * notes, submission) — a fingerprint read from the record itself
 * proves nothing about who the signer should be.
 */
export function signerFingerprint(
  key: KeyObject | string,
): string {
  let pub: KeyObject;
  try {
    if (typeof key === 'string') {
      const text = key.trim();
      pub = text.includes('-----BEGIN')
        ? createPublicKey(text)
        : createPublicKey({
            key: Buffer.from(text.replace(/\s+/g, ''), 'base64'),
            format: 'der',
            type: 'spki',
          });
    } else {
      pub = key.type === 'private' ? createPublicKey(key) : key;
    }
  } catch {
    throw new Error('signerFingerprint: not a parseable public key');
  }
  if (pub.asymmetricKeyType !== 'ed25519') {
    throw new Error('signerFingerprint: key is not Ed25519');
  }
  return createHash('sha256').update(spkiDer(pub)).digest('hex');
}

function signaturePayload(
  rec: Record<string, unknown>,
  meta: Omit<RecordSignature, 'signature'>,
): Buffer {
  const { signature: _ignored, ...covered } = rec;
  return Buffer.from(
    canonicalRecordJson({
      domain: SIGNATURE_DOMAIN,
      record: covered,
      signer: meta,
    }),
    'utf8',
  );
}

/**
 * Sign a run record, returning a NEW record with a `signature`
 * block (input not mutated). Any existing signature is replaced.
 * If the record carries an integrity block it must verify (signing
 * a tampered record is refused); if it has none, one is computed
 * first so the signature binds the hash-chain/digest too.
 * Throws when no key source is configured — signing is opt-in and
 * an unsigned record must be a deliberate outcome, not a fallback.
 */
export function signRunRecord(
  rec: RunRecord,
  opts: RecordSigningOptions,
): RunRecord {
  const key = resolveRecordSigningKey(opts);
  if (key === null) {
    throw new Error(
      'signRunRecord: no signing key configured (signingKey, ' +
        'signingKeyPath, or signingKeyEnv)',
    );
  }
  const { signature: _old, ...unsigned } = rec as RunRecord &
    Record<string, unknown>;
  let covered: RunRecord = unsigned as RunRecord;
  if (covered.integrity !== undefined) {
    const v = verifyRecordIntegrity(covered);
    if (v.status === 'failed') {
      throw new Error(
        'signRunRecord: refusing to sign a record whose integrity ' +
          `verification failed (${v.reasons.join('; ')})`,
      );
    }
  } else {
    covered = { ...covered, integrity: computeRecordIntegrity(covered) };
  }
  const signedAtDate =
    opts.signedAt instanceof Date
      ? opts.signedAt
      : opts.signedAt !== undefined
        ? new Date(opts.signedAt)
        : new Date();
  if (Number.isNaN(signedAtDate.getTime())) {
    throw new Error('signRunRecord: signedAt is not a valid timestamp');
  }
  const der = spkiDer(createPublicKey(key));
  const meta: Omit<RecordSignature, 'signature'> = {
    algorithm: 'ed25519',
    version: 1,
    publicKey: der.toString('base64'),
    publicKeyEncoding: 'spki-der-base64',
    fingerprint: createHash('sha256').update(der).digest('hex'),
    signedAt: signedAtDate.toISOString(),
  };
  const signature = cryptoSign(
    null,
    signaturePayload(covered as unknown as Record<string, unknown>, meta),
    key,
  ).toString('base64');
  return { ...covered, signature: { ...meta, signature } };
}

const isCanonicalBase64 = (v: unknown, bytes: number): v is string =>
  typeof v === 'string' &&
  Buffer.from(v, 'base64').length === bytes &&
  Buffer.from(v, 'base64').toString('base64') === v;

/**
 * Verify a record's Ed25519 signature. Never throws.
 *
 * - No `signature` block: 'unsigned' — valid, labelled unsigned,
 *   no authenticity claim (`ok: true`, `verified: false`), unless
 *   `requireSigned` / a pinned fingerprint/key was given, in which
 *   case it is 'failed' (signature stripping is a downgrade a
 *   policy must catch).
 * - Present but malformed, fingerprint/public-key mismatch, wrong
 *   pinned signer, or signature does not verify over the record
 *   (any covered field edited after signing, integrity recomputed
 *   or not): 'failed'.
 * - Otherwise 'signed-verified': the holder of the private key for
 *   `fingerprint` signed this exact record. Compare the fingerprint
 *   against a value pinned out-of-band — verification against the
 *   embedded key alone only proves self-consistency of the signer.
 */
export function verifyRecordSignature(
  rec: RunRecord,
  opts: VerifyRecordSignatureOptions = {},
): RecordSignatureVerification {
  const fail = (
    reasons: string[],
    extra: Partial<RecordSignatureVerification> = {},
  ): RecordSignatureVerification => ({
    status: 'failed', ok: false, verified: false, signed: true,
    reasons, ...extra,
  });
  try {
    const r = (rec ?? {}) as unknown as Record<string, unknown>;
    const raw = r.signature;
    const expectedFp = opts.expectedFingerprint
      ?.trim().toLowerCase().replace(/^sha256:/, '');
    if (expectedFp !== undefined && !HEX64.test(expectedFp)) {
      return fail(['expectedFingerprint is not a sha256 hex fingerprint'], { signed: raw !== undefined });
    }
    let expectedKeyFp: string | undefined;
    if (opts.expectedPublicKey !== undefined) {
      try {
        expectedKeyFp = signerFingerprint(opts.expectedPublicKey);
      } catch {
        return fail(['expectedPublicKey is not a parseable Ed25519 public key'], { signed: raw !== undefined });
      }
    }
    if (raw === undefined) {
      if (opts.requireSigned || expectedFp || expectedKeyFp) {
        return fail(
          ['record is unsigned but a signed record' +
            (expectedFp || expectedKeyFp ? ' by the pinned signer' : '') +
            ' is required — the signature was stripped or never written'],
          { signed: false },
        );
      }
      return {
        status: 'unsigned', ok: true, verified: false,
        signed: false, reasons: [],
      };
    }
    if (!isRecordObj(raw)) return fail(['signature block is not an object']);
    const reasons: string[] = [];
    for (const k of Object.keys(raw)) {
      if (!SIGNATURE_KEYS.has(k)) {
        reasons.push(`signature block has unknown field "${k}"`);
      }
    }
    if (raw.algorithm !== 'ed25519') {
      reasons.push(`signature algorithm ${JSON.stringify(raw.algorithm)} is not "ed25519"`);
    }
    if (raw.version !== 1) {
      reasons.push(`signature version ${JSON.stringify(raw.version)} is not supported (1)`);
    }
    if (raw.publicKeyEncoding !== 'spki-der-base64') {
      reasons.push('signature publicKeyEncoding is not "spki-der-base64"');
    }
    if (!isCanonicalBase64(raw.publicKey, 44)) {
      reasons.push('signature publicKey is not base64 SPKI DER (44 bytes)');
    }
    if (!isCanonicalBase64(raw.signature, 64)) {
      reasons.push('signature value is not base64 Ed25519 (64 bytes)');
    }
    if (typeof raw.fingerprint !== 'string' || !HEX64.test(raw.fingerprint)) {
      reasons.push('signature fingerprint is not sha256 hex');
    }
    if (typeof raw.signedAt !== 'string' || Number.isNaN(Date.parse(raw.signedAt))) {
      reasons.push('signature signedAt is not a parseable timestamp');
    }
    if (reasons.length > 0) return fail(reasons);

    const block = raw as unknown as RecordSignature;
    const extra = {
      fingerprint: block.fingerprint,
      publicKey: block.publicKey,
      signedAt: block.signedAt,
    };
    let pub: KeyObject;
    try {
      pub = createPublicKey({
        key: Buffer.from(block.publicKey, 'base64'),
        format: 'der',
        type: 'spki',
      });
    } catch {
      return fail(['signature publicKey does not parse as SPKI'], extra);
    }
    if (pub.asymmetricKeyType !== 'ed25519') {
      return fail(['signature publicKey is not an Ed25519 key'], extra);
    }
    const actualFp = createHash('sha256')
      .update(Buffer.from(block.publicKey, 'base64')).digest('hex');
    if (actualFp !== block.fingerprint) {
      return fail(
        ['signature fingerprint does not match the embedded public key'],
        extra,
      );
    }
    if (expectedFp && expectedFp !== block.fingerprint) {
      return fail(
        [`signer fingerprint ${block.fingerprint} does not match the ` +
          `pinned fingerprint ${expectedFp} — signed by the wrong key`],
        extra,
      );
    }
    if (expectedKeyFp && expectedKeyFp !== block.fingerprint) {
      return fail(
        ['signer does not match the pinned public key — signed by ' +
          'the wrong key'],
        extra,
      );
    }
    const { signature: _value, ...meta } = block;
    const valid = cryptoVerify(
      null,
      signaturePayload(r, meta),
      pub,
      Buffer.from(block.signature, 'base64'),
    );
    if (!valid) {
      return fail(
        ['Ed25519 signature does not verify — the record (or signer ' +
          'metadata) was edited after signing'],
        extra,
      );
    }
    return {
      status: 'signed-verified', ok: true, verified: true,
      signed: true, reasons: [], ...extra,
    };
  } catch (err) {
    return fail([
      `signature verification could not be computed (${(err as Error).message})`,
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
 *
 * Optional signing (opts): with a configured Ed25519 key
 * (signingKey / signingKeyPath / signingKeyEnv — see
 * {@link RecordSigningOptions}) the persisted record carries a
 * `signature` block over the whole record including its integrity
 * chain. Any caller-supplied signature is stripped, never trusted;
 * with no key configured the record is written unsigned (valid,
 * labelled unsigned in reports). A configured-but-broken key
 * throws before any file is created — never a silent unsigned
 * fallback. Key material is never logged or persisted.
 */
export function writeRunRecord(
  dir: string,
  rec: RunRecord,
  opts: WriteRunRecordOptions = {},
): string {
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
  // Resolve/validate the signing key first: a broken key config
  // must fail before a record file exists, not downgrade to unsigned.
  const signingKey = resolveRecordSigningKey(opts);
  const { signature: _callerSig, integrity: _callerIg, ...unsignedRec } =
    rec as RunRecord & Record<string, unknown>;
  rec = validateRunRecord(
    { ...unsignedRec, schemaVersion: RUN_RECORD_SCHEMA_VERSION },
    'writeRunRecord',
  );
  rec = validateRunRecord({ ...rec, schemaVersion: RUN_RECORD_SCHEMA_VERSION }, 'writeRunRecord');
  // STATE_COMPLETENESS in every record: derive/merge from manifest +
  // seedVerification + journal + any caller fork snapshot, so the
  // indicator is covered by the integrity digest below.
  rec = { ...rec, stateCompleteness: stateCompletenessFromRecord(rec) };
  // Compute integrity over the validated record exactly as it will
  // be persisted (defaults materialised), so read-back verification
  // recomputes over identical JSON. Throws on non-JSON values
  // (BigInt/cycles) before any file is created.
  rec = { ...rec, integrity: computeRecordIntegrity(rec) };
  if (signingKey !== null) {
    rec = signRunRecord(rec, {
      signingKey,
      ...(opts.signedAt !== undefined ? { signedAt: opts.signedAt } : {}),
    });
  }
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
  if (
    rec.engineBinaryTrust !== undefined &&
    rec.engineBinaryTrust !== 'pinned' &&
    rec.engineBinaryTrust !== 'untrusted-by-pin'
  ) {
    throw new Error(
      `${where}: field "engineBinaryTrust" must be 'pinned' | 'untrusted-by-pin'`,
    );
  }
  // A 'pinned' claim must be backed by the pin digest itself: a
  // record naming a user binary pinned=true / trust='pinned' over a
  // non-pin sha256 is inconsistent provenance, refused at WRITE time
  // so SuiForge never persists it. Reads stay permissive (an old
  // record pinned under a since-bumped pin must still render);
  // generateReport grades any such claim untrusted-by-pin/YELLOW.
  if (
    where === 'writeRunRecord' &&
    (rec.engineBinaryPinned === true || rec.engineBinaryTrust === 'pinned') &&
    !isPinnedEngineSha256(rec.engineBinarySha256)
  ) {
    throw new Error(
      `${where}: engine binary claims pinned but engineBinarySha256 ` +
        'is not a compile-time pin digest (untrusted-by-pin)',
    );
  }
  if (
    where === 'writeRunRecord' &&
    rec.engineBinaryTrust !== undefined &&
    rec.engineBinaryPinned !== undefined &&
    rec.engineBinaryTrust !== engineBinaryTrust(rec.engineBinaryPinned)
  ) {
    throw new Error(
      `${where}: engineBinaryTrust disagrees with engineBinaryPinned`,
    );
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
  if (rec.stateCompleteness !== undefined) {
    validateStateCompleteness(rec.stateCompleteness, where);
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
  // Signature block shape (cryptographic verification is
  // readRunRecord / generateReport / verifyRecordSignature).
  if (rec.signature !== undefined) {
    const sg = rec.signature as unknown;
    if (
      !isRecordObj(sg) ||
      Object.keys(sg).some((k) => !SIGNATURE_KEYS.has(k)) ||
      sg.algorithm !== 'ed25519' ||
      sg.version !== 1 ||
      sg.publicKeyEncoding !== 'spki-der-base64' ||
      !isCanonicalBase64(sg.publicKey, 44) ||
      !isCanonicalBase64(sg.signature, 64) ||
      typeof sg.fingerprint !== 'string' ||
      !HEX64.test(sg.fingerprint) ||
      typeof sg.signedAt !== 'string' ||
      Number.isNaN(Date.parse(sg.signedAt))
    ) {
      throw new Error(`${where}: malformed "signature" block`);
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
 *
 * A present Ed25519 `signature` block is verified too: a tampered
 * signed record is refused even if its hash-chain was recomputed.
 * An unsigned record remains valid (labelled unsigned in reports)
 * unless opts require a signature / pinned signer fingerprint or
 * public key — the CI attestation policy against signature
 * stripping and wrong-key signing.
 */
export function readRunRecord(
  path: string,
  opts: ReadRunRecordOptions = {},
): RunRecord {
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
  const signature = verifyRecordSignature(rec, opts);
  if (signature.status === 'failed') {
    throw new Error(
      `readRunRecord: ${path} FAILED record-signature verification — ` +
        `${signature.reasons.join('; ')}. Refusing to render it. ` +
        'Re-run the PoC to produce a fresh record.',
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
  signatureFailed = false,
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
  if (signatureFailed) {
    if (lines.length > 0) lines.push('>', '');
    lines.push(
      '> ⚠️ **WATERMARK — RECORD SIGNATURE FAILURE: THIS SIGNED ' +
        'RECORD DOES NOT VERIFY.**',
      '>',
      '> The Ed25519 signature does not verify over this record (or ' +
        'the signer metadata is malformed/mismatched), so the record ' +
        'was edited after signing or signed by another key than the ' +
        'embedded one claims. The stamp is forced RED. Re-run the PoC ' +
        'to produce a fresh record; do not file from this one. See ' +
        '"Record signature" below.',
    );
  }
  if (steps.length > 0 || extraKinds.length > 0 || (!integrityFailed && !signatureFailed)) {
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
      'report/commit/submission): unsigned (no signing key was ' +
      'configured), a wholly forged record ' +
      'with a self-consistent chain is still possible. Verification ' +
      'proves internal consistency, not that the run happened.'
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

/** One-line signature status rendered directly under integrity. */
function signatureLine(v: RecordSignatureVerification): string {
  if (v.status === 'signed-verified') {
    return (
      `Record signature: **signed (Ed25519, verified)** — signer ` +
      `fingerprint \`${v.fingerprint}\`, signed at ${v.signedAt} ` +
      '(signer-asserted time). The holder of the private key for ' +
      'that fingerprint signed this exact record (integrity chain ' +
      'included); compare the fingerprint against a value pinned ' +
      'out-of-band before trusting the signer identity. A signature ' +
      'does not prove the run happened as recorded or that the key ' +
      'was uncompromised.'
    );
  }
  if (v.status === 'unsigned') {
    return (
      'Record signature: **unsigned** — no Ed25519 signature block; ' +
      'this record is valid but unauthenticated, so anyone could ' +
      'have forged a self-consistent copy. Sign at write time ' +
      '(SUIFORGE_SIGNING_KEY_PATH / SUIFORGE_SIGNING_KEY_ENV) and ' +
      'pin the signer fingerprint out-of-band for authenticity.'
    );
  }
  return (
    'Record signature: **FAILED** — ' +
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
  const signature = verifyRecordSignature(rec);
  const signatureFailed = signature.status === 'failed';
  const recordFailed = integrityFailed || signatureFailed;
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
  const engineBinarySourceRaw = r.engineBinarySource;
  const engineBinarySha256Raw = r.engineBinarySha256;
  const engineBinaryTrustRaw = r.engineBinaryTrust;
  const engineVersionRaw = r.engineVersion;
  // Derived engine trust (Wave 10): never trust the claimed
  // pinned/trust flags alone. 'pinned' requires pinned===true AND
  // the recorded sha256 to be a compile-time pin digest; any engine
  // provenance present without that proof (user-named source, a
  // non-pin sha, pinned absent/malformed, a forged 'pinned' claim)
  // is untrusted-by-pin and caps the stamp at YELLOW. No engine
  // fields at all = legacy record: graded as before, labelled
  // unknown in the environment table.
  const hasEngineProvenance =
    engineBinaryPinnedRaw !== undefined ||
    engineBinarySourceRaw !== undefined ||
    engineBinarySha256Raw !== undefined ||
    engineBinaryTrustRaw !== undefined;
  const derivedEnginePinned: boolean | undefined = !hasEngineProvenance
    ? undefined
    : engineBinaryPinnedRaw === true &&
        engineBinaryTrustRaw !== 'untrusted-by-pin' &&
        isPinnedEngineSha256(engineBinarySha256Raw);
  const derivedEngineTrust: EngineBinaryTrust | 'unknown (legacy record)' =
    derivedEnginePinned === undefined
      ? 'unknown (legacy record)'
      : engineBinaryTrust(derivedEnginePinned);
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
      (j) => normalizeKind(j.kind) === 'custom-client' ||
      normalizeKind(j.kind) === 'raw-client' ||
      j.customClient === true,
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
      engineBinaryPinned: derivedEnginePinned,
      network: typeof networkRaw === 'string' ? networkRaw : null,
      // Wave 9: attached + per-test provenance when the record
      // carries them; absent (legacy record) grades as before and
      // is labelled unknown below — never silently upgraded.
      ...(typeof attachedRaw === 'boolean' ? { attached: attachedRaw } : {}),
      ...(hasProvenance
        ? { provenance: testProvenanceRaw as TestProvenance[] }
        : {}),
      customClientUsed, // explicit false: unknown provenance must never grade GREEN (Wave 11 G3)
    },
  );
  // Integrity failure fails closed: RED + watermark, never a silent
  // GREEN/YELLOW regenerated from an edited record. Legacy records
  // keep their stamp exactly as before, marked unverified-legacy.
  const stamp: Stamp = recordFailed
    ? {
        ...computedStamp,
        color: 'RED',
        summary:
          (integrityFailed
            ? 'record integrity verification FAILED — this record was edited ' +
              'after writing (or its hash-chain is inconsistent); '
            : '') +
          (signatureFailed
            ? 'record signature verification FAILED — this signed record ' +
              'does not verify; '
            : '') +
          'nothing in it can be trusted as written',
        reasons: [
          ...(integrityFailed
            ? [`record integrity FAILED: ${integrity.reasons.join('; ')}`]
            : []),
          ...(signatureFailed
            ? [`record signature FAILED: ${signature.reasons.join('; ')}`]
            : []),
          ...computedStamp.reasons,
        ],
      }
    : computedStamp;
  const watermarked = stamp.color === 'RED';
  const journalPrivilegedKinds = journal.flatMap((j) => {
    const kind = normalizeKind(j.kind);
    if (j.phase === 'setup') return [];
    if (PRIVILEGED_TAINT_KINDS.has(kind)) return [kind];
    if (
      (kind === 'execute' || kind === 'execute-error') &&
      (j.impersonated || j.executionTier === 'asserted-sender-impersonation')
    ) {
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
  out.push(signatureLine(signature));
  out.push('');
  // Execution tiers table (SFR-04): classification is enforced in
  // the stamp and shown here so impersonation can never be read as
  // permissionless entry. Counts come from the recomputed stamp.
  out.push('### Execution tiers');
  out.push(
    'How sender consent was established for each execute. GREEN is ' +
      'eligible only for fresh-attacker-controlled, permissionless-entry ' +
      'and real-signed-tx exploit steps (real-signed-tx is the highest ' +
      'evidence); asserted-sender impersonation is never permissionless.',
  );
  out.push('| Tier | GREEN-eligible | Exploit executes | Setup executes | What it proves |');
  out.push('|---|---|---|---|---|');
  const tierCounts = stamp.executionTiers;
  for (const tier of EXECUTION_TIERS) {
    const info = EXECUTION_TIER_INFO[tier];
    out.push(
      `| ${cell(tier)} | ${info.greenEligible ? 'yes' : 'NO'} | ` +
        `${tierCounts?.exploit[tier] ?? 0} | ${tierCounts?.setup[tier] ?? 0} | ` +
        `${cell(info.meaning)} |`,
    );
  }
  if ((tierCounts?.exploit['unrecorded-legacy'] ?? 0) > 0 ||
      (tierCounts?.setup['unrecorded-legacy'] ?? 0) > 0) {
    out.push(
      `| unrecorded-legacy | legacy grading only | ` +
        `${tierCounts?.exploit['unrecorded-legacy'] ?? 0} | ` +
        `${tierCounts?.setup['unrecorded-legacy'] ?? 0} | ` +
        'pre-tier journal: impersonated flag recorded, but which ' +
        'non-impersonated tier (fresh / permissionless / signed) is ' +
        'not proven by the record. |',
    );
  }
  if (!tierCounts) {
    out.push('');
    out.push('_No execution journal was recorded, so no tiers can be counted; tier claims in prose are not evidence._');
  }
  out.push('GREEN = permissionless exploit on a mainnet fork, no cheatcodes in exploit phase and no detected randomness/system/epoch dependence (transitive dependence is checked via post-execution effects/object changes, system-package events and called-package linkage; sensitive linkage to 0x3/0xb caps YELLOW, unknown linkage is disclosed on the stamp, and traceless reads such as ctx.epoch() inside a package remain undetectable — see the fidelity footer). YELLOW = cheatcodes in setup only, stale pin, a validator/system-state (0x5) or DenyList (0x403) read inside the exploit (canonical protocols pass 0x5 permissionlessly, but the fork validator set is fictional — rates/rewards/amounts may differ; re-pin and rerun), a custom RPC client (evidence client-asserted, not engine-verified), an attached fork or cross-test aggregate, or a non-mainnet fork network (testnet/devnet runs prove nothing about mainnet and are capped at YELLOW). RED = privileged steps inside the exploit (impersonation/deal/warp/advance/epoch/randomness/bridge-read; payout path only, not proven permissionless).');
  out.push('');
  if (watermarked) {
    out.push(watermark(privileged, journalPrivilegedKinds, integrityFailed, signatureFailed));
    out.push('');
  }
  if (customClientUsed) {
    out.push(
      '> ⚠️ **CUSTOM RPC CLIENT USED — evidence in this report is ' +
        'client-asserted, not engine-verified.** A custom client ' +
        '(injected via `opts.client`, assigned to `fork.client`, or ' +
        'handed out raw via `fork.rawClient()`) can ' +
        'fabricate digests, balances and effects without touching the ' +
        'fork engine, so this run cannot stamp GREEN. Rerun with the ' +
        'stock loopback client before filing.',
    );
    out.push('');
  }

  if (derivedEnginePinned === false) {
    out.push(
      '> ⚠️ **ENGINE BINARY UNTRUSTED-BY-PIN — this run did not use ' +
        'the compile-time pinned sui-fork build.** The binary was ' +
        'user-named (explicit path / `$SUIFORGE_ENGINE`), unknown ' +
        '(attached fork), or its recorded sha256/pinned claim does ' +
        'not match the pin, so execution fidelity is that of that ' +
        'binary and the stamp is capped at YELLOW. Rerun with the ' +
        'pinned engine (`suiforge engine pull`) before filing.',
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
        (recordFailed
          ? ' — record integrity/signature FAILED, contents untrusted (see watermark).'
          : watermarked
            ? ` of which ${Math.max(privileged.length, journalPrivilegedKinds.length, 1)} privileged (see watermark).`
            : ', none privileged.') +
        (balances.length > 0
          ? ` ${changedBalances.length}/${balances.length} tracked balance(s) changed.`
          : ''),
  );
  out.push('');
  // Wave 10 SFR-02: phase/setup disclosure is part of the summary
  // even when the author supplied their own summary text — setup-
  // dependent evidence and flip-flops must not be summarised away.
  {
    const c = stamp.counts;
    out.push(
      `**Phase provenance:** ${c?.phaseTransitions ?? 0} phase transition(s), ` +
        `${c?.phaseFlipFlops ?? 0} flip-flop(s) (exploit→setup returns); ` +
        `setup-dependent evidence separated from exploit evidence: ` +
        `${setupCheatcodes} setup cheatcode(s), ${c?.setupExecutions ?? 0} setup execution(s); ` +
        `${c?.privilegedActions ?? 0} privileged action(s) recorded individually ` +
        '(see "Phase provenance" below). ' +
        (stamp.phaseProvenance?.exploitTransitionCorroborated
          ? 'Exploit steps are corroborated by a journalled phase transition.'
          : 'No exploit step is corroborated by a journalled phase transition — phase labels alone do not prove an exploit step.'),
    );
    out.push('');
  }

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
  out.push(`| Engine | ${cell(typeof engineVersionRaw === 'string' ? engineVersionRaw : 'unknown (not recorded)')} |`);
  out.push(
    `| Engine binary | ${cell(
      `trust=${derivedEngineTrust} ` +
        `source=${typeof engineBinarySourceRaw === 'string' ? engineBinarySourceRaw : 'unknown'} ` +
        `sha256=${typeof engineBinarySha256Raw === 'string' ? engineBinarySha256Raw : 'unknown'} ` +
        (derivedEnginePinned === true
          ? '(matches compile-time pin)'
          : derivedEnginePinned === false
            ? '(untrusted-by-pin: user-named/unknown, NOT the pinned build)'
            : '(legacy record: engine provenance not recorded)'),
    )} |`,
  );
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
  out.push(
    `| Record signature | ${
      signature.status === 'signed-verified'
        ? `signed (Ed25519, verified; signer fingerprint ${code(signature.fingerprint)}; signed at ${cell(signature.signedAt)})`
        : signature.status === 'unsigned'
          ? 'unsigned (valid, unauthenticated)'
          : 'FAILED — signed record does not verify; do not trust or file from it'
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

  // STATE_COMPLETENESS (SFR-05/06): in EVERY report, derived/merged
  // from manifest + seedVerification + journal — a stored clean claim
  // contradicted by journal evidence is downgraded, and legacy records
  // derive unknown/incomplete, never assumed seeded-complete.
  const completeness = stateCompletenessFromRecord({
    ...rec,
    journal,
    seedAddresses: seedAddressesRaw === undefined ? null : seedAddressesRaw,
    seedObjects: seedObjectsRaw === undefined ? null : seedObjectsRaw,
  });
  out.push('## STATE_COMPLETENESS');
  out.push('');
  out.push(
    completeness.status === 'seeded-enumerated'
      ? '**STATE_COMPLETENESS: seeded-enumerated** — seed manifest known, every seeded address enumerated non-empty, seeded objects verified present, and no unseeded-read or dynamic-field-limit warnings were recorded during the run. This does NOT prove protocol completeness: dynamic-field children of seeded parents do not enumerate (N8), and unseeded state was simply never read.'
      : completeness.status === 'incomplete'
        ? '**⚠️ STATE_COMPLETENESS: incomplete** — seeded state is missing, unverified, or was read seed-bounded during this run (see warnings). Empty/zero results below may be false-zero/false-empty for unseeded state, not proof of drained/absent.'
        : '**⚠️ STATE_COMPLETENESS: unknown** — the seed manifest is unknown for this run, so seed-bounded empty/zero reads cannot be distinguished from true empty/zero. Do not file drain/absence claims from this record without re-running with a verified manifest.',
  );
  out.push('');
  out.push('| Check | Result |');
  out.push('|---|---|');
  out.push(`| Seed manifest known | ${completeness.manifestKnown ? 'yes' : 'NO — unknown'} |`);
  out.push(`| Seeded addresses enumerated non-empty | ${completeness.seededAddressesEnumeratedNonEmpty === null ? 'unknown (manifest unknown)' : completeness.seededAddressesEnumeratedNonEmpty ? `yes (${completeness.seedAddresses?.length ?? 0} seeded)` : 'NO — empty/unverifiable/unchecked (see warnings)'} |`);
  out.push(`| Seeded objects verified present | ${completeness.seededObjectsVerified === null ? 'unknown (manifest unknown)' : completeness.seededObjectsVerified ? `yes (${completeness.seedObjects?.length ?? 0} seeded)` : 'NO — seeded but not verified present'} |`);
  out.push(`| Seed verification | ${completeness.seedVerification ? completeness.seedVerification.map((c) => `${code(c.address)} ${c.unverifiable ? 'UNVERIFIABLE' : c.empty ? 'EMPTY' : 'non-empty'}`).join(', ') || '_none checked_' : '_not recorded_'} |`);
  out.push(`| Unseeded-read warnings tracked | ${completeness.unseededReads.length === 0 ? 'none recorded' : completeness.unseededReads.map((w) => `${cell(w.kind)} ${code(w.address ?? w.objectId ?? '?')} (${w.seedStatus}) x${w.count}`).join('; ')} |`);
  out.push(`| Dynamic-field limits hit | ${completeness.dynamicFieldLimits.length === 0 ? 'none recorded' : completeness.dynamicFieldLimits.map((l) => `${cell(l.kind)}${l.parentId ? ` parent=${code(l.parentId)}` : ''} x${l.count}`).join('; ')} |`);
  out.push(`| Unknown-seed-status reads | ${completeness.unknownSeedStatusReads.length === 0 ? 'none' : completeness.unknownSeedStatusReads.map((w) => `${cell(w.kind)} ${code(w.address ?? w.objectId ?? '?')} x${w.count}`).join('; ')} |`);
  out.push('');
  if (completeness.warnings.length > 0) {
    out.push('Warnings:');
    out.push('');
    for (const w of completeness.warnings) out.push(`- ⚠️ ${cell(w)}`);
    out.push('');
  }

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
    out.push('| # | Phase | Kind | Sender | Tier | Digest | Targets | Gas | Detail |');
    out.push('|---|---|---|---|---|---|---|---|---|');
    journal.forEach((j, i) => {
      const tier =
        j.kind === 'execute' || j.kind === 'execute-error'
          ? classifyExecutionTier(j).tier
          : null;
      out.push(
        `| ${i + 1} | ${cell(j.phase ?? '—')} | ${cell(j.kind)} | ` +
          `${j.sender ? code(j.sender) : '—'}${j.impersonated ? ' (impersonated)' : ''} | ` +
          `${tier ? cell(tier) : '—'} | ` +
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
        out.push(`| | | | | | | ${cell(changes.join('; '))} | | |`);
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
    out.push(watermark(privileged, journalPrivilegedKinds, integrityFailed, signatureFailed));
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

  // Wave 10 SFR-02: explicit phase provenance, recomputed (never the
  // stored copy): every transition, flip-flop count, setup-dependent
  // evidence separated from exploit evidence, and each privileged
  // action individually with its labelled/timeline phase and grade.
  {
    const pp = stamp.phaseProvenance;
    out.push('### Phase provenance');
    out.push('');
    out.push(
      `${pp?.transitionCount ?? 0} phase transition(s), ` +
        `${pp?.flipFlopCount ?? 0} flip-flop(s) (exploit→setup returns). ` +
        (pp?.exploitTransitionCorroborated
          ? 'Exploit transition corroborated by the journal.'
          : 'Exploit transition NOT corroborated by the journal — labels alone prove no exploit step.'),
    );
    out.push('');
    if (pp && pp.transitions.length > 0) {
      out.push('| Seq | Transition | At |');
      out.push('|---|---|---|');
      for (const t of pp.transitions) {
        out.push(`| ${t.seq ?? '—'} | ${cell(`${t.from ?? '?'}→${t.to}`)} | ${cell(t.at ?? '—')} |`);
      }
      out.push('');
    }
    out.push(
      `Setup-dependent evidence (separated from exploit evidence): ` +
        `${pp?.setupDependent.cheatcodes ?? setupCheatcodes} setup cheatcode(s), ` +
        `${pp?.setupDependent.executions ?? 0} setup execution(s)` +
        (pp && pp.setupDependent.executionDigests.length > 0
          ? ` (digests: ${pp.setupDependent.executionDigests.map((d) => code(d)).join(', ')})`
          : '') +
        '.',
    );
    out.push('');
    if (pp && pp.privilegedActions.length > 0) {
      out.push('Privileged actions, individually:');
      out.push('');
      out.push('| Seq | Source | Kind | Labelled phase | Timeline phase | Grade | Digest | Detail |');
      out.push('|---|---|---|---|---|---|---|---|');
      for (const a of pp.privilegedActions) {
        out.push(
          `| ${a.seq ?? '—'} | ${cell(a.source)} | ${cell(a.kind)} | ${cell(a.phase)} | ` +
            `${cell(a.timelinePhase ?? '—')} | ${cell(a.grade)} | ` +
            `${a.digest ? code(a.digest) : '—'} | ${cell(a.detail)} |`,
        );
      }
      out.push('');
    } else {
      out.push('No privileged actions recorded.');
      out.push('');
    }
  }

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
  if (recordFailed) {
    proves.push(
      '**Nothing, until re-run:** record ' +
        `${integrityFailed ? 'integrity' : ''}${integrityFailed && signatureFailed ? '/' : ''}${signatureFailed ? 'signature' : ''} ` +
        'verification FAILED, so the entries below are untrusted as written.',
    );
  } else if (signature.status === 'signed-verified') {
    proves.push(
      'Authenticity relative to the pinned signer: the holder of the ' +
        `Ed25519 private key for fingerprint \`${signature.fingerprint}\` ` +
        'signed this exact record (hash-chain included). This holds ' +
        'only if that fingerprint is the expected signer, pinned ' +
        'out-of-band — not merely read from this record.',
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
  const tiers = stamp.executionTiers;
  if (tiers && tiers.exploit['real-signed-tx'] > 0) {
    proves.push(
      `${tiers.exploit['real-signed-tx']} exploit step(s) were real-signed-tx tier: ` +
        'a real Ed25519 keypair signed the exact tx bytes (verified ' +
        'before submission) and the signature was submitted to the fork ' +
        'RPC — empty-signature impersonation was not used for those ' +
        'steps. This is the highest sender-consent evidence.',
    );
  }
  if (tiers && (tiers.exploit['fresh-attacker-controlled'] > 0 ||
      tiers.exploit['permissionless-entry'] > 0)) {
    proves.push(
      'Fresh-attacker / permissionless-entry exploit steps manufactured ' +
        'no third-party consent (fresh address an attacker could hold a ' +
        'key for), but they were empty-signature fork executions, not ' +
        'real signed transactions — see the execution tiers table.',
    );
  }
  for (const p of proves) out.push(`- ${p}`);
  out.push('');

  out.push('## What this does not prove');
  out.push('');
  const notProves: string[] = [];
  if (recordFailed) {
    notProves.push(
      '**Anything at all from this record** — integrity/signature ' +
        'verification FAILED; re-run the PoC and file from the fresh, ' +
        'verified record.',
    );
  } else if (signature.status === 'signed-verified') {
    notProves.push(
      'That the run happened as recorded, from the signature alone: ' +
        'it proves the key holder signed this record, not that the ' +
        'key was uncompromised, the signing machine/CI was honest, or ' +
        'signedAt is trusted time (no timestamp authority/transparency log).',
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
        'this record is **unsigned**, so a wholly forged ' +
        'self-consistent record is possible. The chain detects ' +
        'post-write edits only against a digest trusted out-of-band.',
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
  if (tiers && tiers.assertedExploitSteps > 0) {
    notProves.push(
      '**Permissionless entry from impersonation** — ' +
        `${tiers.assertedExploitSteps} exploit step(s) were ` +
        'asserted-sender impersonation (empty signatures, consent ' +
        'manufactured); those steps prove the payout path only and ' +
        'must never be described as permissionless.',
    );
  }
  if (customClientUsed) {
    notProves.push(
      '**That the recorded digests/balances came from the fork engine** — ' +
        'a custom RPC client was used, so the evidence is client-asserted; ' +
        'rerun with the stock client for engine-verified evidence.',
    );
  }
  if (completeness.status !== 'seeded-enumerated') {
    notProves.push(
      `**Empty/zero/drained claims over unseeded or unverified state** — ` +
        `STATE_COMPLETENESS is ${completeness.status} for this run (see that ` +
        'section): seed-bounded reads of unseeded addresses/objects return ' +
        'empty/zero whether or not they held funds/state at the pin.',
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
