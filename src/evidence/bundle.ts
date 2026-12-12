// SuiForge evidence bundle (Wave 11, Track E). By SuiZero.
//
// A content-addressed, immutable, offline-verifiable bundle of one
// fork run's evidence: provenance journal + taint log, stamp with
// reasons, engine identity, and the reproducible inputs (checkpoint
// pin, network, config, seeds, tx digests / tx-bytes hashes,
// SuiForge version). The bundle is a single JSON document; its
// `bundleId` is the sha256 of its canonical manifest, a hash-chain
// + Merkle root bind the journal/taint entry order, and an optional
// Ed25519 signature (reusing the Wave 10 record-signing key
// resolution in src/report) binds the whole document.
//
// Claim discipline, unchanged: this proves things about execution
// against a LOCALLY FORKED state at the pin, never mainnet
// execution. Only a mainnet fork can carry GREEN; phase labels alone
// never make GREEN (the FULL stamp — colour, reasons, summary,
// network, counts — is recomputed from the journal at verify time,
// not trusted from the bundle). Unknown provenance (attached /
// custom-client not recorded as exactly false) caps below GREEN,
// and a 'pinned' engine claim binds suiForkVersion to the pin tag.
// Bundle TEXT is parsed strictly: duplicate JSON keys and number
// literals beyond the safe-integer range are rejected, so no reader
// can see a different bundle than the verifier. Verification is
// fully OFFLINE: no network, no filesystem, no engine.
//
// Honest boundary (see docs/wave11-evidence.md): hashes give
// tamper-EVIDENCE against a trusted bundleId / signer fingerprint
// pinned out-of-band. A signature proves the holder of that key
// signed this exact bundle; it does not prove the run happened as
// recorded, the key was uncompromised, or signedAt is trusted time.

import {
  createHash,
  createPublicKey,
  sign as cryptoSign,
  type KeyObject,
} from 'node:crypto';
import {
  ENGINE_PINS,
  engineBinaryTrust,
  isPinnedEngineSha256,
  type EngineBinaryTrust,
} from '../engine/pins.js';
import { isNetwork, type Network } from '../network.js';
import {
  resolveRecordSigningKey,
  signerFingerprint,
  type RecordSignature,
  type RecordSigningOptions,
  type RunRecord,
} from '../report/index.js';
import {
  computeStamp,
  stampOptionsForPin,
  type Stamp,
  type StampColor,
  type TestProvenance,
} from '../stamp/index.js';

export type { EngineBinaryTrust, Network, Stamp, StampColor };
/** Signing options are exactly the Wave 10 record-signing options. */
export type EvidenceSigningOptions = RecordSigningOptions;
/** Signature block shape is exactly the Wave 10 record signature. */
export type EvidenceSignature = RecordSignature;

export const EVIDENCE_BUNDLE_FORMAT = 'suiforge-evidence-bundle';
export const EVIDENCE_BUNDLE_VERSION = 1;

const INTEGRITY_DOMAIN = 'suiforge:evidence-bundle-integrity:v1';
export const EVIDENCE_SIGNATURE_DOMAIN =
  'suiforge:evidence-bundle-signature:v1';
const SIGNATURE_DOMAIN = EVIDENCE_SIGNATURE_DOMAIN;
const HEX64 = /^[0-9a-f]{64}$/;

// ---------------------------------------------------------------------------
// Canonical serialization
// ---------------------------------------------------------------------------

/**
 * Normalize a value to its JSON-safe evidence form:
 *  - bigint            -> { "$bigint": "<decimal>" }
 *  - Uint8Array/Buffer -> { "$bytes": "<base64>" }
 *  - Date              -> { "$date": "<ISO>" }
 *  - plain objects / arrays are deep-copied (no aliasing of caller
 *    state into a bundle); `undefined` object properties are dropped
 *    and `undefined` array elements become null, exactly like JSON.
 * Throws (fail-closed) on cycles, functions, symbols, non-finite
 * numbers, invalid Dates, and non-plain objects (Map/Set/class
 * instances): evidence that cannot be serialized deterministically
 * must not be bundled silently lossy.
 *
 * `$bigint` / `$bytes` / `$date` are RESERVED encodings inside a
 * bundle: a config object that literally is `{ "$bigint": "1" }`
 * is indistinguishable from the bigint `1n` once bundled. That is
 * the documented price of a JSON round-trip-stable encoding.
 */
export function normalizeEvidenceValue(value: unknown): unknown {
  const seen = new Set<object>();
  const norm = (v: unknown, path: string): unknown => {
    if (v === null) return null;
    switch (typeof v) {
      case 'string':
      case 'boolean':
        return v;
      case 'number':
        if (!Number.isFinite(v)) {
          throw new TypeError(
            `normalizeEvidenceValue: non-finite number at ${path} ` +
              'is not evidence-representable',
          );
        }
        return v === 0 ? 0 : v; // -0 -> 0, JSON-stable
      case 'bigint':
        return { $bigint: v.toString(10) };
      case 'undefined':
        return undefined;
      case 'function':
      case 'symbol':
        throw new TypeError(
          `normalizeEvidenceValue: ${typeof v} at ${path} ` +
            'is not evidence-representable',
        );
      case 'object': {
        if (v instanceof Date) {
          if (Number.isNaN(v.getTime())) {
            throw new TypeError(
              `normalizeEvidenceValue: invalid Date at ${path}`,
            );
          }
          return { $date: v.toISOString() };
        }
        if (v instanceof Uint8Array) {
          return {
            $bytes: Buffer.from(
              v.buffer,
              v.byteOffset,
              v.byteLength,
            ).toString('base64'),
          };
        }
        if (seen.has(v)) {
          throw new TypeError(
            `normalizeEvidenceValue: circular structure at ${path}`,
          );
        }
        seen.add(v);
        try {
          if (Array.isArray(v)) {
            return v.map((el, i) => {
              const n = norm(el, `${path}[${i}]`);
              return n === undefined ? null : n;
            });
          }
          const proto = Object.getPrototypeOf(v) as unknown;
          if (proto !== Object.prototype && proto !== null) {
            throw new TypeError(
              `normalizeEvidenceValue: non-plain object at ${path} ` +
                '(Map/Set/class instance) is not evidence-representable; ' +
                'convert it to plain JSON first',
            );
          }
          const out: Record<string, unknown> = {};
          for (const k of Object.keys(v as Record<string, unknown>)) {
            const n = norm(
              (v as Record<string, unknown>)[k],
              `${path}.${k}`,
            );
            if (n !== undefined) {
              // defineProperty, never assignment: an own '__proto__'
              // key (e.g. from JSON text) must be BOUND by the
              // canonical form as data, not silently set the output
              // object's prototype and vanish from the digest (G8).
              // Same for 'constructor'/'prototype' — plain own data.
              Object.defineProperty(out, k, {
                value: n,
                enumerable: true,
                writable: true,
                configurable: true,
              });
            }
          }
          return out;
        } finally {
          seen.delete(v);
        }
      }
      default:
        throw new TypeError(
          `normalizeEvidenceValue: unsupported value at ${path}`,
        );
    }
  };
  const result = norm(value, '$');
  return result === undefined ? null : result;
}

/**
 * Canonical serialization: normalize (above), then JSON with object
 * keys sorted in UTF-16 code-unit order at every depth, no
 * whitespace. Deterministic across key order, process, and a JSON
 * round-trip: `canonicalEvidenceJson(x)` equals
 * `canonicalEvidenceJson(JSON.parse(JSON.stringify(normalized)))`
 * for every representable `x`, bigint/bytes/Date included (their
 * reserved encodings are plain JSON and canonicalize identically).
 */
export function canonicalEvidenceJson(value: unknown): string {
  const canon = (v: unknown): string => {
    if (v === null) return 'null';
    switch (typeof v) {
      case 'string':
        return JSON.stringify(v);
      case 'boolean':
        return v ? 'true' : 'false';
      case 'number':
        return JSON.stringify(v === 0 ? 0 : v);
      case 'object': {
        if (Array.isArray(v)) {
          return `[${v.map(canon).join(',')}]`;
        }
        const obj = v as Record<string, unknown>;
        const parts = Object.keys(obj)
          .sort()
          .map((k) => `${JSON.stringify(k)}:${canon(obj[k])}`);
        return `{${parts.join(',')}}`;
      }
      default:
        // Unreachable after normalization; fail closed anyway.
        throw new TypeError(
          `canonicalEvidenceJson: unnormalized ${typeof v} reached ` +
            'the canonicalizer',
        );
    }
  };
  return canon(normalizeEvidenceValue(value));
}

/**
 * Strict JSON-text gate, run BEFORE JSON.parse on bundle text.
 * JSON.parse is silently last-wins on duplicate object keys and
 * rounds integer literals beyond Number.MAX_SAFE_INTEGER, so a
 * first-wins or exact-integer reader could see a different bundle
 * than this verifier (parser differential, G7/G9). This scanner
 * walks the text once — strings (with escape decoding, so
 * "net\u0077ork" duplicates "network"), numbers, literals and
 * structure — and throws on:
 *  - duplicate keys within any object (decoded-key comparison);
 *  - number literals whose exact decimal magnitude exceeds
 *    Number.MAX_SAFE_INTEGER (encode exact amounts as strings or
 *    $bigint; a checkpoint/timestamp never comes close);
 *  - anything JSON.parse would reject (grammar, trailing garbage,
 *    BOM, unescaped control characters), so the gate never accepts
 *    text the parser would refuse or vice versa.
 * It builds no values: JSON.parse remains the value semantics.
 */
export function assertStrictJsonText(text: string, what = 'JSON text'): void {
  let i = 0;
  const n = text.length;
  const err = (message: string): never => {
    throw new TypeError(`${what}: ${message} at offset ${i}`);
  };
  const skipWs = (): void => {
    while (
      i < n &&
      (text[i] === ' ' || text[i] === '\t' || text[i] === '\n' || text[i] === '\r')
    ) {
      i++;
    }
  };
  const parseString = (decode: boolean): string => {
    // text[i] === '"'
    i++;
    let out = '';
    for (;;) {
      if (i >= n) err('unterminated string');
      const ch = text[i] as string;
      if (ch === '"') {
        i++;
        return out;
      }
      if (ch === '\\') {
        const esc = text[i + 1];
        const simple: Record<string, string> = {
          '"': '"', '\\': '\\', '/': '/', b: '\b', f: '\f',
          n: '\n', r: '\r', t: '\t',
        };
        if (esc !== undefined && esc in simple) {
          if (decode) out += simple[esc];
          i += 2;
        } else if (esc === 'u') {
          const hex = text.slice(i + 2, i + 6);
          if (!/^[0-9a-fA-F]{4}$/.test(hex)) err('invalid \\u escape in string');
          // Code-unit append, exactly like JSON.parse: surrogate
          // pairs combine, lone surrogates are preserved, so decoded
          // key identity matches the parser's.
          if (decode) out += String.fromCharCode(parseInt(hex, 16));
          i += 6;
        } else {
          err('invalid escape in string');
        }
        continue;
      }
      if ((ch as string).charCodeAt(0) < 0x20) {
        err('unescaped control character in string');
      }
      if (decode) out += ch;
      i++;
    }
  };
  const assertSafeNumber = (token: string): void => {
    const m = /^-?(0|[1-9][0-9]*)(?:\.([0-9]+))?(?:[eE]([+-]?[0-9]+))?$/.exec(
      token,
    );
    if (m === null) {
      err(`invalid number literal ${JSON.stringify(token)}`);
      return;
    }
    const frac = m[2] ?? '';
    const digits = ((m[1] as string) + frac).replace(/^0+/, '');
    if (digits === '') return; // exact zero, any exponent
    let exp = 0;
    if (m[3] !== undefined) {
      // Cap absurd exponents: magnitude only needs its sign/scale.
      exp =
        m[3].replace(/^[+-]/, '').length > 6
          ? (m[3].startsWith('-') ? -1 : 1) * 1_000_000_000
          : parseInt(m[3], 10);
    }
    // Exact value = digits * 10^scale; its integer-part width is
    // digits.length + scale. MAX_SAFE_INTEGER = 9007199254740991
    // (16 digits); anything wider, or 16 digits above it (counting
    // a non-zero fraction), is not exactly representable.
    const scale = exp - frac.length;
    const width = digits.length + scale;
    let unsafe = width > 16;
    if (width === 16) {
      const intPart =
        scale >= 0
          ? digits + '0'.repeat(scale)
          : digits.slice(0, 16);
      const fracNonZero = scale < 0 && /[1-9]/.test(digits.slice(16));
      unsafe =
        intPart > '9007199254740991' ||
        (intPart === '9007199254740991' && fracNonZero);
    }
    if (unsafe) {
      err(
        `unsafe number literal ${token}: magnitude exceeds ` +
          'Number.MAX_SAFE_INTEGER (9007199254740991), so exact-integer ' +
          'readers would see a different value than this verifier — ' +
          'encode exact amounts as decimal strings or $bigint',
      );
    }
  };
  const parseNumber = (): void => {
    const start = i;
    if (text[i] === '-') i++;
    if (text[i] === '0') {
      i++;
    } else if (text[i] !== undefined && text[i] >= '1' && text[i] <= '9') {
      while (i < n && text[i] >= '0' && text[i] <= '9') i++;
    } else {
      err('invalid number literal');
    }
    if (text[i] === '.') {
      i++;
      if (!(text[i] !== undefined && text[i] >= '0' && text[i] <= '9')) {
        err('invalid number literal: digit required after decimal point');
      }
      while (i < n && text[i] >= '0' && text[i] <= '9') i++;
    }
    if (text[i] === 'e' || text[i] === 'E') {
      i++;
      if (text[i] === '+' || text[i] === '-') i++;
      if (!(text[i] !== undefined && text[i] >= '0' && text[i] <= '9')) {
        err('invalid number literal: digit required in exponent');
      }
      while (i < n && text[i] >= '0' && text[i] <= '9') i++;
    }
    assertSafeNumber(text.slice(start, i));
  };
  const parseValue = (path: string): void => {
    skipWs();
    if (i >= n) err('unexpected end of JSON text');
    const ch = text[i] as string;
    if (ch === '{') {
      i++;
      const keys = new Set<string>();
      skipWs();
      if (text[i] === '}') {
        i++;
        return;
      }
      for (;;) {
        skipWs();
        if (text[i] !== '"') err(`expected object key string at ${path}`);
        const key = parseString(true);
        if (keys.has(key)) {
          err(
            `duplicate JSON object key ${JSON.stringify(key)} at ${path} — ` +
              'duplicate keys are rejected: first-wins and last-wins ' +
              'readers would see different documents',
          );
        }
        keys.add(key);
        skipWs();
        if (text[i] !== ':') err(`expected ':' after object key at ${path}`);
        i++;
        parseValue(`${path}.${key}`);
        skipWs();
        if (text[i] === ',') {
          i++;
          continue;
        }
        if (text[i] === '}') {
          i++;
          return;
        }
        err(`expected ',' or '}' at ${path}`);
      }
    }
    if (ch === '[') {
      i++;
      skipWs();
      if (text[i] === ']') {
        i++;
        return;
      }
      for (let index = 0; ; index++) {
        parseValue(`${path}[${index}]`);
        skipWs();
        if (text[i] === ',') {
          i++;
          continue;
        }
        if (text[i] === ']') {
          i++;
          return;
        }
        err(`expected ',' or ']' at ${path}`);
      }
    }
    if (ch === '"') {
      parseString(false);
      return;
    }
    if (ch === '-' || (ch >= '0' && ch <= '9')) {
      parseNumber();
      return;
    }
    for (const literal of ['true', 'false', 'null'] as const) {
      if (text.startsWith(literal, i)) {
        i += literal.length;
        return;
      }
    }
    err(`unexpected character ${JSON.stringify(ch)}`);
  };
  parseValue('$');
  skipWs();
  if (i !== n) err('trailing characters after the JSON value');
}

function sha256Hex(text: string): string {
  return createHash('sha256').update(text, 'utf8').digest('hex');
}

function sha256BytesHex(bytes: Uint8Array): string {
  return createHash('sha256').update(bytes).digest('hex');
}

/** Normalize a sha256 digest to `sha256:<lowercase hex>` or throw. */
export function normalizeSha256(value: unknown, what: string): string {
  if (typeof value !== 'string') {
    throw new TypeError(`${what} must be a sha256 hex string`);
  }
  const v = value.trim().toLowerCase();
  const hex = v.startsWith('sha256:') ? v.slice('sha256:'.length) : v;
  if (!HEX64.test(hex)) {
    throw new TypeError(
      `${what} must be 64 hex chars, optionally sha256:-prefixed`,
    );
  }
  return `sha256:${hex}`;
}

// ---------------------------------------------------------------------------
// Manifest shape
// ---------------------------------------------------------------------------

export interface EvidenceEngineIdentity {
  /** sui-fork version/tag as recorded (e.g. the pin tag). */
  suiForkVersion: string;
  /** sha256:<hex> of the engine binary that ran. */
  binarySha256: string;
  /** CPU arch the binary ran on (e.g. 'x64' | 'arm64'). */
  arch: string;
  /** OS platform (e.g. 'linux'), or null when not recorded. */
  platform: string | null;
  /**
   * 'pinned' only when binarySha256 is a compile-time pin digest
   * (src/engine/pins.ts) for this arch/platform; a user-named binary
   * is 'untrusted-by-pin' and caps the stamp at YELLOW.
   */
  pinTrust: EngineBinaryTrust;
  /** Binary provenance label (explicit/env/project/home/path), if known. */
  binarySource: string | null;
}

export interface EvidencePin {
  /** Checkpoint the run claims as pinned. */
  checkpoint: number;
  /** Checkpoint actually forked at, or null when unknown. */
  forkedAtCheckpoint: number | null;
  /** Checkpoint the config requested, or null when unpinned/unknown. */
  requestedCheckpoint: number | null;
  /** Pinned checkpoint's own timestamp (epoch ms), or null = unknown. */
  pinTimestampMs: number | null;
}

export interface EvidenceSeeds {
  addresses: string[] | null;
  objects: string[] | null;
  manifestVerified: boolean | null;
}

export interface EvidenceTransaction {
  /** Fork-local tx digest (not a mainnet identifier, N9). */
  digest: string;
  /** sha256:<hex> of the exact tx bytes, or null when not recorded. */
  txBytesHash: string | null;
  /** Index of the journal entry that recorded this transaction. */
  journalIndex: number;
}

export interface EvidenceProvenance {
  attached: boolean | null;
  isolationEnabled: boolean | null;
  customClientUsed: boolean | null;
  testProvenance: TestProvenance[] | null;
}

/** Everything the bundle claims. Covered in full by digest+signature. */
export interface EvidenceManifest {
  runId: string;
  /** Bundle creation time (ISO). Signer/creator-asserted, not trusted. */
  createdAt: string;
  runStartedAt: string | null;
  suiforgeVersion: string;
  network: Network;
  pin: EvidencePin;
  /** Reproducible config snapshot (normalized JSON; null = none). */
  config: unknown;
  seeds: EvidenceSeeds;
  engine: EvidenceEngineIdentity;
  /** Provenance journal entries, in execution order. */
  journal: unknown[];
  /** Taint log entries, in execution order. */
  taint: unknown[];
  /** Stamp + reasons, as graded. Recomputed at verify, never trusted. */
  stamp: Stamp;
  provenance: EvidenceProvenance;
  transactions: EvidenceTransaction[];
  tests: unknown[];
  /** Exact rerun command, or null. */
  command: string | null;
}

export interface EvidenceIntegrity {
  algorithm: 'sha256';
  version: 1;
  /** Cumulative hash-chain link per journal entry, in order. */
  journalChain: string[];
  taintChain: string[];
  /** Final link (genesis when the log is empty). */
  journalHead: string;
  taintHead: string;
  journalCount: number;
  taintCount: number;
  /** Merkle root over journal entry hashes (genesis-bound when empty). */
  journalMerkleRoot: string;
  /** sha256 over the canonical manifest + chain heads + counts. */
  manifestDigest: string;
}

export interface EvidenceBundle {
  format: typeof EVIDENCE_BUNDLE_FORMAT;
  version: typeof EVIDENCE_BUNDLE_VERSION;
  /** Content address: `sha256:<manifestDigest>`. Pin this out-of-band. */
  bundleId: string;
  manifest: EvidenceManifest;
  integrity: EvidenceIntegrity;
  /** Absent = unsigned (integrity-only; see verify options). */
  signature?: EvidenceSignature;
}

// ---------------------------------------------------------------------------
// Integrity computation (hash-chain + Merkle root + manifest digest)
// ---------------------------------------------------------------------------

function chainFor(
  label: 'journal' | 'taint',
  entries: readonly unknown[],
  genesisSeed: string,
): { chain: string[]; head: string } {
  let prev = sha256Hex(
    `${INTEGRITY_DOMAIN}:${label}:genesis\0${genesisSeed}`,
  );
  const chain: string[] = [];
  entries.forEach((entry, i) => {
    prev = sha256Hex(
      `${INTEGRITY_DOMAIN}:${label}:entry\0${prev}\0${i}\0` +
        canonicalEvidenceJson(entry),
    );
    chain.push(prev);
  });
  return { chain, head: prev };
}

function merkleRoot(entries: readonly unknown[], genesisSeed: string): string {
  if (entries.length === 0) {
    return sha256Hex(`${INTEGRITY_DOMAIN}:merkle:empty\0${genesisSeed}`);
  }
  let level = entries.map((entry, i) =>
    sha256Hex(
      `${INTEGRITY_DOMAIN}:merkle:leaf\0${i}\0` +
        canonicalEvidenceJson(entry),
    ),
  );
  while (level.length > 1) {
    const next: string[] = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i] as string;
      // Odd node promoted unchanged (never duplicated): duplicating
      // the last leaf would let a truncated log share a root prefix.
      const right = level[i + 1];
      next.push(
        right === undefined
          ? left
          : sha256Hex(`${INTEGRITY_DOMAIN}:merkle:node\0${left}\0${right}`),
      );
    }
    level = next;
  }
  return level[0] as string;
}

/**
 * Compute the integrity block for a manifest. Pure and deterministic:
 * the same manifest as JSON always yields the same block, before or
 * after a file round-trip. The genesis seed binds both chains and
 * the Merkle root to this run's identity + pin, so a chain lifted
 * from another bundle (or another pin) does not verify here.
 */
export function computeEvidenceIntegrity(
  manifest: EvidenceManifest,
): EvidenceIntegrity {
  const genesisSeed = canonicalEvidenceJson({
    runId: manifest.runId,
    createdAt: manifest.createdAt,
    network: manifest.network,
    checkpoint: manifest.pin?.checkpoint ?? null,
  });
  const journal = Array.isArray(manifest.journal) ? manifest.journal : [];
  const taint = Array.isArray(manifest.taint) ? manifest.taint : [];
  const j = chainFor('journal', journal, genesisSeed);
  const t = chainFor('taint', taint, genesisSeed);
  const root = merkleRoot(journal, genesisSeed);
  const manifestDigest = sha256Hex(
    `${INTEGRITY_DOMAIN}:manifest\0` +
      canonicalEvidenceJson({
        manifest,
        journalHead: j.head,
        taintHead: t.head,
        journalMerkleRoot: root,
        journalCount: journal.length,
        taintCount: taint.length,
      }),
  );
  return {
    algorithm: 'sha256',
    version: 1,
    journalChain: j.chain,
    taintChain: t.chain,
    journalHead: j.head,
    taintHead: t.head,
    journalCount: journal.length,
    taintCount: taint.length,
    journalMerkleRoot: root,
    manifestDigest,
  };
}

// ---------------------------------------------------------------------------
// Stamp derivation (shared by builder + verifier so they cannot disagree)
// ---------------------------------------------------------------------------

/**
 * Recompute the stamp from the manifest's own journal/taint/pin/
 * network/engine/seeds — the exact inputs a verifier has offline.
 * Pin age is judged at runStartedAt (falling back to createdAt) so
 * regeneration is deterministic; unknown pin time fails closed to
 * YELLOW via stampOptionsForPin. Labels alone never make GREEN:
 * computeStamp requires a journalled phase transition (SFR-02).
 */
export function deriveEvidenceStamp(manifest: EvidenceManifest): Stamp {
  const judgedAtRaw = manifest.runStartedAt ?? manifest.createdAt;
  const judgedAtMs = Date.parse(judgedAtRaw);
  const pinOpts = stampOptionsForPin(
    manifest.pin.pinTimestampMs,
    Number.isNaN(judgedAtMs) ? 0 : judgedAtMs,
  );
  // Unknown provenance caps below GREEN (G3): an evidence bundle
  // must record attached/customClientUsed as exactly false to be
  // GREEN-eligible. Legacy record callers treat null as "not
  // recorded, no downgrade"; a sealed bundle may not — unknown is
  // passed as a malformed sentinel so the stamp engine caps YELLOW
  // with its standard cannot-verify reason (per-test stamps too).
  const knownFalseOrTrue = (v: boolean | null): boolean =>
    v === false || v === true
      ? v
      : ('unknown-in-evidence-bundle' as unknown as boolean);
  // A 'pinned' label binds the version string to the pin tag (G2):
  // a fake suiForkVersion over the pinned digest grades as
  // untrusted-by-pin, never GREEN.
  const pinTag = pinnedEngineTagFor(
    manifest.engine.binarySha256,
    manifest.engine.arch,
    manifest.engine.platform,
  );
  return computeStamp(
    manifest.taint as Parameters<typeof computeStamp>[0],
    {
      ...pinOpts,
      journal: manifest.journal as Parameters<
        typeof computeStamp
      >[1] extends { journal?: infer J }
        ? J
        : never,
      network: manifest.network,
      forkedAtCheckpoint: manifest.pin.forkedAtCheckpoint,
      pinnedCheckpoint: manifest.pin.checkpoint,
      requestedCheckpoint: manifest.pin.requestedCheckpoint,
      seedManifestVerified: manifest.seeds.manifestVerified,
      engineBinaryPinned:
        manifest.engine.pinTrust === 'pinned' &&
        pinTag !== null &&
        manifest.engine.suiForkVersion === pinTag,
      attached: knownFalseOrTrue(manifest.provenance.attached),
      customClientUsed: knownFalseOrTrue(
        manifest.provenance.customClientUsed,
      ),
      ...(manifest.provenance.testProvenance !== null
        ? { provenance: manifest.provenance.testProvenance }
        : {}),
    },
  );
}

// ---------------------------------------------------------------------------
// Bundle creation
// ---------------------------------------------------------------------------

export interface CreateEvidenceBundleInput {
  runId: string;
  createdAt?: string | Date;
  runStartedAt?: string | Date | null;
  suiforgeVersion: string;
  network: Network;
  pin: {
    checkpoint: number;
    forkedAtCheckpoint?: number | null;
    requestedCheckpoint?: number | null;
    pinTimestampMs?: number | null;
  };
  config?: unknown;
  seeds?: {
    addresses?: string[] | null;
    objects?: string[] | null;
    manifestVerified?: boolean | null;
  };
  engine: {
    suiForkVersion: string;
    binarySha256: string;
    arch: string;
    platform?: string | null;
    /** Derived from the pin table when omitted. */
    pinTrust?: EngineBinaryTrust;
    binarySource?: string | null;
  };
  journal: unknown[];
  taint?: unknown[];
  /**
   * Stamp to embed. When omitted it is derived from the journal.
   * When supplied its colour must match the derived stamp or
   * creation is refused; the supplied stamp is then embedded
   * verbatim, but verification recomputes the FULL stamp (colour,
   * reasons, summary, network, counts, …) and rejects any field
   * that differs — a same-colour stamp with a lying summary,
   * emptied reasons or wrong network never verifies (G1). Omit
   * `stamp` to embed the derived stamp, which always verifies.
   */
  stamp?: Stamp;
  provenance?: Partial<EvidenceProvenance>;
  /**
   * Transactions with optional raw tx bytes. When omitted, derived
   * from journal digests (txBytesHash from a journal entry's
   * `txBytesHash` field when present, else null). When supplied,
   * the digest multiset must equal the journal's digest multiset.
   */
  transactions?: {
    digest: string;
    txBytes?: Uint8Array | string;
    /** 'base64' (default for string) | 'hex'. */
    txBytesEncoding?: 'base64' | 'hex';
    txBytesHash?: string | null;
  }[];
  tests?: unknown[];
  command?: string | null;
}

function isoOrThrow(value: string | Date, what: string): string {
  const d = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(d.getTime())) {
    throw new TypeError(`${what} is not a valid timestamp`);
  }
  return d.toISOString();
}

function checkpointOrThrow(value: unknown, what: string): number {
  if (
    typeof value !== 'number' ||
    !Number.isSafeInteger(value) ||
    value <= 0
  ) {
    throw new TypeError(`${what} must be a positive integer checkpoint`);
  }
  return value;
}

function nullableCheckpoint(
  value: number | null | undefined,
  what: string,
): number | null {
  return value === undefined || value === null
    ? null
    : checkpointOrThrow(value, what);
}

/**
 * The pin tag `binarySha256` is pinned under for this platform/arch,
 * or null when the digest is not the compile-time pin for them.
 * A 'pinned' claim binds BOTH the digest and suiForkVersion: the
 * recorded version must equal this tag, or the version string is an
 * unbound label riding on a pinned digest (G2).
 */
export function pinnedEngineTagFor(
  binarySha256: string,
  arch: string,
  platform: string | null,
): string | null {
  if (!isPinnedEngineSha256(binarySha256)) return null;
  const sha = normalizeSha256(binarySha256, 'binarySha256');
  if (platform !== null) {
    const pin = (
      ENGINE_PINS as Record<
        string,
        { binarySha256: string; tag: string } | undefined
      >
    )[`${platform}-${arch}`];
    return pin !== undefined && pin.binarySha256 === sha ? pin.tag : null;
  }
  // Platform unrecorded: the arch must still match the pin's arch —
  // an arm64 binary digest claimed on x64 is not pin evidence.
  for (const [key, pin] of Object.entries(ENGINE_PINS)) {
    if (key.endsWith(`-${arch}`) && pin.binarySha256 === sha) return pin.tag;
  }
  return null;
}

/** True when `sha256` is the compile-time pin for this platform/arch. */
export function isPinnedForArch(
  binarySha256: string,
  arch: string,
  platform: string | null,
): boolean {
  return pinnedEngineTagFor(binarySha256, arch, platform) !== null;
}

function deriveTransactions(
  journal: unknown[],
  supplied: CreateEvidenceBundleInput['transactions'],
): EvidenceTransaction[] {
  const fromJournal: { digest: string; journalIndex: number; txBytesHash: string | null }[] = [];
  journal.forEach((entry, i) => {
    if (entry === null || typeof entry !== 'object') return;
    const e = entry as Record<string, unknown>;
    if (typeof e.digest !== 'string' || e.digest === '') return;
    fromJournal.push({
      digest: e.digest,
      journalIndex: i,
      txBytesHash:
        typeof e.txBytesHash === 'string'
          ? normalizeSha256(e.txBytesHash, `journal[${i}].txBytesHash`)
          : null,
    });
  });
  if (supplied === undefined) return fromJournal;
  const suppliedDigests = supplied.map((t) => t.digest).sort();
  const journalDigests = fromJournal.map((t) => t.digest).sort();
  if (
    suppliedDigests.length !== journalDigests.length ||
    suppliedDigests.some((d, i) => d !== journalDigests[i])
  ) {
    throw new TypeError(
      'createEvidenceBundle: transactions digest set does not match ' +
        'the journal digests — refusing to bundle inconsistent tx evidence',
    );
  }
  const byDigest = new Map<string, EvidenceTransaction[]>();
  for (const t of fromJournal) {
    const list = byDigest.get(t.digest) ?? [];
    list.push(t);
    byDigest.set(t.digest, list);
  }
  return supplied.map((t) => {
    const slot = (byDigest.get(t.digest) as EvidenceTransaction[]).shift() as EvidenceTransaction;
    let txBytesHash: string | null = slot.txBytesHash;
    if (t.txBytes !== undefined) {
      const bytes =
        typeof t.txBytes === 'string'
          ? Buffer.from(t.txBytes, t.txBytesEncoding ?? 'base64')
          : t.txBytes;
      txBytesHash = `sha256:${sha256BytesHex(bytes)}`;
    } else if (t.txBytesHash !== undefined && t.txBytesHash !== null) {
      txBytesHash = normalizeSha256(t.txBytesHash, 'txBytesHash');
    }
    if (
      slot.txBytesHash !== null &&
      txBytesHash !== null &&
      slot.txBytesHash !== txBytesHash
    ) {
      throw new TypeError(
        `createEvidenceBundle: txBytesHash for digest ${t.digest} ` +
          'contradicts the journal entry',
      );
    }
    return { digest: t.digest, txBytesHash, journalIndex: slot.journalIndex };
  });
}

function deepFreeze<T>(value: T): T {
  if (value !== null && typeof value === 'object') {
    for (const v of Object.values(value as Record<string, unknown>)) {
      deepFreeze(v);
    }
    Object.freeze(value);
  }
  return value;
}

/**
 * Build an immutable evidence bundle. With signing options carrying
 * a key, the bundle is Ed25519-signed; without, it is unsigned
 * (integrity-only — verification then requires an explicit
 * allow-unsigned policy and a trusted bundleId). Input is deep-copied
 * through normalization; the returned bundle is deep-frozen.
 */
export function createEvidenceBundle(
  input: CreateEvidenceBundleInput,
  signing: EvidenceSigningOptions = {},
): EvidenceBundle {
  if (!input || typeof input !== 'object') {
    throw new TypeError('createEvidenceBundle: input object required');
  }
  if (typeof input.runId !== 'string' || input.runId === '') {
    throw new TypeError('createEvidenceBundle: runId must be a non-empty string');
  }
  if (
    typeof input.suiforgeVersion !== 'string' ||
    input.suiforgeVersion === ''
  ) {
    throw new TypeError(
      'createEvidenceBundle: suiforgeVersion must be a non-empty string',
    );
  }
  if (!isNetwork(input.network)) {
    throw new TypeError(
      `createEvidenceBundle: network must be mainnet | testnet | devnet, ` +
        `got ${JSON.stringify(input.network)}`,
    );
  }
  if (!Array.isArray(input.journal)) {
    throw new TypeError('createEvidenceBundle: journal must be an array');
  }
  // Provenance/seed flags must be boolean-or-null at mint time:
  // a string 'false' attached flag previously minted a bundle its
  // own verifier rejects (self-invalid evidence, Wave 11C).
  for (const field of ['attached', 'isolationEnabled', 'customClientUsed'] as const) {
    const v = input.provenance?.[field];
    if (v !== undefined && v !== null && typeof v !== 'boolean') {
      throw new TypeError(
        `createEvidenceBundle: provenance.${field} must be boolean or null, got ${JSON.stringify(v)}`,
      );
    }
  }
  if (
    input.provenance?.testProvenance !== undefined
    && input.provenance.testProvenance !== null
    && !Array.isArray(input.provenance.testProvenance)
  ) {
    throw new TypeError('createEvidenceBundle: provenance.testProvenance must be an array or null');
  }
  const seedVerified = input.seeds?.manifestVerified;
  if (seedVerified !== undefined && seedVerified !== null && typeof seedVerified !== 'boolean') {
    throw new TypeError(
      `createEvidenceBundle: seeds.manifestVerified must be boolean or null, got ${JSON.stringify(seedVerified)}`,
    );
  }
  for (const field of ['addresses', 'objects'] as const) {
    const v = input.seeds?.[field];
    if (v !== undefined && v !== null
      && (!Array.isArray(v) || v.some((x) => typeof x !== 'string'))) {
      throw new TypeError(`createEvidenceBundle: seeds.${field} must be an array of strings or null`);
    }
  }
  if (seedVerified === true
    && (input.seeds?.addresses == null || input.seeds?.objects == null)) {
    throw new TypeError(
      'createEvidenceBundle: seeds.manifestVerified claims verified but addresses/objects are unknown (null) — inconsistent seed evidence',
    );
  }
  if (input.engine?.platform !== undefined && input.engine.platform !== null
    && typeof input.engine.platform !== 'string') {
    throw new TypeError('createEvidenceBundle: engine.platform must be a string or null');
  }
  if (input.engine?.binarySource !== undefined && input.engine.binarySource !== null
    && typeof input.engine.binarySource !== 'string') {
    throw new TypeError('createEvidenceBundle: engine.binarySource must be a string or null');
  }
  if (input.command !== undefined && input.command !== null && typeof input.command !== 'string') {
    throw new TypeError('createEvidenceBundle: command must be a string or null');
  }
  if (input.taint !== undefined && !Array.isArray(input.taint)) {
    throw new TypeError('createEvidenceBundle: taint must be an array');
  }
  if (input.tests !== undefined && !Array.isArray(input.tests)) {
    throw new TypeError('createEvidenceBundle: tests must be an array');
  }
  const binarySha256 = normalizeSha256(
    input.engine?.binarySha256,
    'engine.binarySha256',
  );
  const arch = input.engine?.arch;
  if (typeof arch !== 'string' || arch === '') {
    throw new TypeError('createEvidenceBundle: engine.arch is required');
  }
  if (
    typeof input.engine?.suiForkVersion !== 'string' ||
    input.engine.suiForkVersion === ''
  ) {
    throw new TypeError(
      'createEvidenceBundle: engine.suiForkVersion is required',
    );
  }
  const platform = input.engine.platform ?? null;
  const pinTag = pinnedEngineTagFor(binarySha256, arch, platform);
  // 'pinned' binds digest AND version (G2): a version string that
  // is not the pin tag is an unbound label, so the derived trust
  // is untrusted-by-pin (YELLOW cap) even over the pinned digest.
  const pinned =
    pinTag !== null && input.engine.suiForkVersion === pinTag;
  const pinTrust = input.engine.pinTrust ?? engineBinaryTrust(pinned);
  if (pinTrust !== 'pinned' && pinTrust !== 'untrusted-by-pin') {
    throw new TypeError(
      `createEvidenceBundle: engine.pinTrust must be 'pinned' | ` +
        `'untrusted-by-pin'`,
    );
  }
  if (pinTrust === 'pinned' && !pinned) {
    throw new TypeError(
      'createEvidenceBundle: engine.pinTrust claims "pinned" but ' +
        (pinTag === null
          ? 'binarySha256 is not the compile-time pin for this arch/platform '
          : `suiForkVersion ${JSON.stringify(input.engine.suiForkVersion)} ` +
            `is not the pin tag ${JSON.stringify(pinTag)} for this ` +
            'arch/platform ') +
        '— refusing to mint pin evidence the pin table does not support',
    );
  }

  const journal = normalizeEvidenceValue(input.journal) as unknown[];
  const manifest: EvidenceManifest = {
    runId: input.runId,
    createdAt: isoOrThrow(input.createdAt ?? new Date(), 'createdAt'),
    runStartedAt:
      input.runStartedAt === undefined || input.runStartedAt === null
        ? null
        : isoOrThrow(input.runStartedAt, 'runStartedAt'),
    suiforgeVersion: input.suiforgeVersion,
    network: input.network,
    pin: {
      checkpoint: checkpointOrThrow(input.pin?.checkpoint, 'pin.checkpoint'),
      forkedAtCheckpoint: nullableCheckpoint(
        input.pin.forkedAtCheckpoint,
        'pin.forkedAtCheckpoint',
      ),
      requestedCheckpoint: nullableCheckpoint(
        input.pin.requestedCheckpoint,
        'pin.requestedCheckpoint',
      ),
      pinTimestampMs:
        input.pin.pinTimestampMs === undefined ||
        input.pin.pinTimestampMs === null
          ? null
          : (() => {
              const v = input.pin.pinTimestampMs as number;
              if (typeof v !== 'number' || !Number.isFinite(v) || v <= 0) {
                throw new TypeError(
                  'pin.pinTimestampMs must be a positive epoch-ms number or null',
                );
              }
              return v;
            })(),
    },
    config: normalizeEvidenceValue(input.config ?? null),
    seeds: {
      addresses:
        input.seeds?.addresses === undefined
          ? null
          : (normalizeEvidenceValue(input.seeds.addresses) as string[] | null),
      objects:
        input.seeds?.objects === undefined
          ? null
          : (normalizeEvidenceValue(input.seeds.objects) as string[] | null),
      manifestVerified: input.seeds?.manifestVerified ?? null,
    },
    engine: {
      suiForkVersion: input.engine.suiForkVersion,
      binarySha256,
      arch,
      platform,
      pinTrust,
      binarySource: input.engine.binarySource ?? null,
    },
    journal,
    taint: normalizeEvidenceValue(input.taint ?? []) as unknown[],
    // Placeholder, replaced below once the rest of the manifest
    // exists for derivation; never observable outside this function.
    stamp: undefined as unknown as Stamp,
    provenance: {
      attached: input.provenance?.attached ?? null,
      isolationEnabled: input.provenance?.isolationEnabled ?? null,
      customClientUsed: input.provenance?.customClientUsed ?? null,
      testProvenance:
        input.provenance?.testProvenance === undefined ||
        input.provenance.testProvenance === null
          ? null
          : (normalizeEvidenceValue(
              input.provenance.testProvenance,
            ) as TestProvenance[]),
    },
    transactions: deriveTransactions(journal, input.transactions),
    tests: normalizeEvidenceValue(input.tests ?? []) as unknown[],
    command: input.command ?? null,
  };

  const derived = deriveEvidenceStamp(manifest);
  if (input.stamp !== undefined) {
    if (input.stamp.color !== derived.color) {
      throw new TypeError(
        `createEvidenceBundle: supplied stamp is ${input.stamp.color} but ` +
          `the journal grades ${derived.color} ` +
          `(${derived.reasons.join('; ') || 'no downgrade reasons'}) — ` +
          'refusing to bundle a stamp its own journal does not support; ' +
          'omit `stamp` to embed the derived stamp',
      );
    }
    manifest.stamp = normalizeEvidenceValue(input.stamp) as Stamp;
  } else {
    manifest.stamp = normalizeEvidenceValue(derived) as Stamp;
  }

  const integrity = computeEvidenceIntegrity(manifest);
  const bundle: EvidenceBundle = {
    format: EVIDENCE_BUNDLE_FORMAT,
    version: EVIDENCE_BUNDLE_VERSION,
    bundleId: `sha256:${integrity.manifestDigest}`,
    manifest,
    integrity,
  };
  const key = resolveRecordSigningKey(signing);
  const signed =
    key === null ? bundle : signBundleWithKey(bundle, key, signing.signedAt);
  return deepFreeze(signed);
}

function signaturePayload(bundle: EvidenceBundle, meta: Omit<EvidenceSignature, 'signature'>): Buffer {
  const { signature: _ignored, ...covered } = bundle;
  return Buffer.from(
    canonicalEvidenceJson({
      domain: SIGNATURE_DOMAIN,
      bundle: covered,
      signer: meta,
    }),
    'utf8',
  );
}

function signBundleWithKey(
  bundle: EvidenceBundle,
  key: KeyObject,
  signedAt: string | Date | undefined,
): EvidenceBundle {
  const signedAtIso = isoOrThrow(signedAt ?? new Date(), 'signedAt');
  const der = createPublicKey(key).export({
    format: 'der',
    type: 'spki',
  }) as Buffer;
  const meta: Omit<EvidenceSignature, 'signature'> = {
    algorithm: 'ed25519',
    version: 1,
    publicKey: der.toString('base64'),
    publicKeyEncoding: 'spki-der-base64',
    fingerprint: signerFingerprint(key),
    signedAt: signedAtIso,
  };
  const signature = cryptoSign(
    null,
    signaturePayload(bundle, meta),
    key,
  ).toString('base64');
  const { signature: _old, ...unsigned } = bundle;
  return { ...unsigned, signature: { ...meta, signature } };
}

/**
 * Sign an existing bundle, returning a NEW frozen bundle (input not
 * mutated). Refuses to sign a bundle whose integrity block does not
 * recompute — signing tampered evidence is never a fallback. Throws
 * when no key source is configured. Key material is resolved exactly
 * as Wave 10 record signing (signingKey / signingKeyPath /
 * signingKeyEnv) and is never stored in or logged with the bundle.
 */
export function signEvidenceBundle(
  bundle: EvidenceBundle,
  signing: EvidenceSigningOptions,
): EvidenceBundle {
  const key = resolveRecordSigningKey(signing);
  if (key === null) {
    throw new Error(
      'signEvidenceBundle: no signing key configured (signingKey, ' +
        'signingKeyPath, or signingKeyEnv)',
    );
  }
  const expected = computeEvidenceIntegrity(bundle.manifest);
  if (
    canonicalEvidenceJson(expected) !==
      canonicalEvidenceJson(bundle.integrity) ||
    bundle.bundleId !== `sha256:${expected.manifestDigest}`
  ) {
    throw new Error(
      'signEvidenceBundle: refusing to sign a bundle whose integrity ' +
        'block does not recompute (tampered or malformed)',
    );
  }
  // Integrity alone is not enough: an attacker who recomputes the
  // digest over a stamp-lying manifest must not get the real key's
  // signature on it (signing-oracle, Wave 11C adversarial). The
  // embedded stamp must equal the stamp re-derived from the
  // bundle's own journal, and a 'pinned' engine label must be
  // backed by the pin table + tag, exactly as verify checks.
  if (bundle.format !== EVIDENCE_BUNDLE_FORMAT
    || bundle.version !== EVIDENCE_BUNDLE_VERSION) {
    throw new Error('signEvidenceBundle: refusing to sign an unknown bundle format/version');
  }
  const isCanonicalIso = (v: unknown): boolean =>
    typeof v === 'string'
    && !Number.isNaN(Date.parse(v))
    && new Date(Date.parse(v)).toISOString() === v;
  if (!isCanonicalIso(bundle.manifest.createdAt)
    || (bundle.manifest.runStartedAt !== null
      && !isCanonicalIso(bundle.manifest.runStartedAt))
    || !isNetwork(bundle.manifest.network)) {
    throw new Error(
      'signEvidenceBundle: refusing to sign a bundle with non-canonical timestamps or an unknown network',
    );
  }
  let derived: Stamp;
  try {
    derived = deriveEvidenceStamp(bundle.manifest);
  } catch (err) {
    throw new Error(
      `signEvidenceBundle: refusing to sign a bundle whose stamp cannot be re-derived (${(err as Error).message})`,
    );
  }
  if (canonicalEvidenceJson(bundle.manifest.stamp) !== canonicalEvidenceJson(derived)) {
    throw new Error(
      `signEvidenceBundle: refusing to sign a bundle whose embedded stamp (${bundle.manifest.stamp?.color}) ` +
        `does not match the stamp re-derived from its own journal (${derived.color}) — ` +
        'signing stamp-lying evidence is never a fallback',
    );
  }
  if (bundle.manifest.engine.pinTrust === 'pinned') {
    const pinTag = pinnedEngineTagFor(
      bundle.manifest.engine.binarySha256,
      bundle.manifest.engine.arch,
      bundle.manifest.engine.platform,
    );
    if (pinTag === null || bundle.manifest.engine.suiForkVersion !== pinTag) {
      throw new Error(
        'signEvidenceBundle: refusing to sign a bundle whose "pinned" engine label is not backed by the pin table/tag for its arch/platform',
      );
    }
  }
  return deepFreeze(signBundleWithKey(bundle, key, signing.signedAt));
}

/** Canonical bytes of a bundle (sorted keys, trailing newline). */
export function serializeEvidenceBundle(bundle: EvidenceBundle): string {
  return `${canonicalEvidenceJson(bundle)}\n`;
}

/**
 * Parse bundle JSON text. Throws on malformed JSON / non-object,
 * and on duplicate keys or unsafe number literals (strict gate —
 * see assertStrictJsonText); use verifyEvidenceBundleText for a
 * never-throwing structured result. Parsing alone proves
 * nothing — always verify.
 */
export function parseEvidenceBundle(text: string): EvidenceBundle {
  assertStrictJsonText(text, 'evidence bundle text');
  const parsed: unknown = JSON.parse(text);
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new TypeError('parseEvidenceBundle: not a bundle object');
  }
  return parsed as EvidenceBundle;
}

/**
 * Build a bundle from a Wave 9/10 run record. The stamp is
 * RE-DERIVED from the journal (stored stamps are never trusted,
 * exactly as generateReport does) unless `useStoredStamp` is set,
 * in which case a colour mismatch still refuses creation.
 * Run records do not carry arch/platform or tx bytes (audit:
 * partial) — pass `arch`/`platform` for the machine that ran, and
 * `transactions` with txBytes when available; defaults are this
 * process's arch/platform, which the caller must not let silently
 * misdescribe a run from another machine.
 */
export function bundleFromRunRecord(
  rec: RunRecord,
  opts: {
    arch?: string;
    platform?: string | null;
    createdAt?: string | Date;
    config?: unknown;
    transactions?: CreateEvidenceBundleInput['transactions'];
    useStoredStamp?: boolean;
  } & EvidenceSigningOptions = {},
): EvidenceBundle {
  const {
    arch,
    platform,
    createdAt,
    config,
    transactions,
    useStoredStamp,
    ...signing
  } = opts;
  return createEvidenceBundle(
    {
      runId: rec.id,
      ...(createdAt !== undefined ? { createdAt } : {}),
      runStartedAt: rec.startedAt,
      suiforgeVersion: rec.suiforgeVersion ?? 'unknown',
      network: rec.network as Network,
      pin: {
        checkpoint: rec.checkpoint,
        forkedAtCheckpoint: rec.forkedAtCheckpoint ?? null,
        requestedCheckpoint: rec.requestedCheckpoint ?? null,
        pinTimestampMs: rec.pinTimestampMs ?? null,
      },
      config: config ?? rec.configSnapshot ?? null,
      seeds: {
        addresses: rec.seedAddresses,
        objects: rec.seedObjects,
        manifestVerified: rec.seedManifestVerified ?? null,
      },
      engine: {
        suiForkVersion: rec.engineVersion ?? 'unknown',
        binarySha256: rec.engineBinarySha256 ?? '',
        arch: arch ?? process.arch,
        platform: platform === undefined ? process.platform : platform,
        // Re-derive trust from the digest + version, never the
        // claimed label: a record claiming 'pinned' over a non-pin
        // digest, or with a version that is not the pin tag (incl.
        // unrecorded), bundles as untrusted-by-pin (YELLOW), never
        // GREEN — and never throws for a merely-unrecorded version.
        pinTrust:
          rec.engineBinaryPinned === true &&
          rec.engineBinarySha256 !== undefined &&
          rec.engineVersion !== undefined &&
          pinnedEngineTagFor(
            rec.engineBinarySha256,
            arch ?? process.arch,
            platform === undefined ? process.platform : platform,
          ) === rec.engineVersion
            ? 'pinned'
            : 'untrusted-by-pin',
        binarySource: rec.engineBinarySource ?? null,
      },
      journal: rec.journal as unknown[],
      taint: rec.taint as unknown[],
      ...(useStoredStamp && rec.stamp !== undefined
        ? { stamp: rec.stamp }
        : {}),
      provenance: {
        attached: rec.attached ?? null,
        isolationEnabled: rec.isolationEnabled ?? null,
        customClientUsed: rec.customClientUsed ?? null,
        testProvenance: rec.testProvenance ?? null,
      },
      ...(transactions !== undefined ? { transactions } : {}),
      tests: rec.tests as unknown[],
      command: rec.command ?? null,
    },
    signing,
  );
}
