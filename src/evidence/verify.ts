// SuiForge evidence bundle verification (Wave 11, Track E). By SuiZero.
//
// OFFLINE verification: pure function of the bundle bytes. No
// network, no filesystem, no engine, no clock (signedAt/createdAt
// are checked for parseability, never trusted as time). Never
// throws — every defect is a structured failure with a stable code
// and JSON path, so a CLI can print them and exit non-zero.
//
// What a pass means, exactly:
//  - integrity: journal/taint hash-chains, Merkle root, manifest
//    digest and bundleId all recompute — nothing in the manifest
//    (journal entry, stamp, engine identity, pin, config, seeds,
//    tx list, …) was edited, reordered, inserted, deleted or
//    truncated after the digest was computed.
//  - stamp: the embedded stamp equals, field for field (colour,
//    reasons, summary, network, counts, …), the stamp re-derived
//    from the bundle's own journal/taint/pin/network/engine/seeds/
//    provenance. A same-colour stamp with a lying summary, emptied
//    reasons or wrong network fails. Labels alone never make
//    GREEN, only mainnet can be GREEN, and unknown provenance
//    (attached / custom-client not exactly false) caps below GREEN.
//  - engine: a 'pinned' trust label is backed by the compile-time
//    pin table for the claimed arch/platform AND suiForkVersion
//    equals that pin's tag — the version string is bound, not a
//    free label riding on a pinned digest.
//  - text (verifyEvidenceBundleText): duplicate JSON keys and
//    number literals beyond the safe-integer range are rejected
//    before parsing, so no reader sees a different bundle.
//  - signature (when present / required): the holder of the private
//    key for `fingerprint` signed this exact bundle. Compare the
//    fingerprint (and/or bundleId) against a value pinned
//    out-of-band — verification against the embedded key alone only
//    proves signer self-consistency. Unsigned bundles FAIL by
//    default (signature stripping is a downgrade); pass
//    `requireSigned: false` to accept integrity-only evidence, and
//    then pin `expectedBundleId` out-of-band or the digest proves
//    nothing against a wholly forged bundle.
//
// A pass does NOT prove the run happened as recorded, that the
// signing key was uncompromised, or anything about mainnet
// execution: the evidence is about a locally forked state at the pin.

import {
  createHash,
  createPublicKey,
  verify as cryptoVerify,
  type KeyObject,
} from 'node:crypto';
import { isNetwork } from '../network.js';
import { signerFingerprint } from '../report/index.js';
import {
  assertStrictJsonText,
  canonicalEvidenceJson,
  computeEvidenceIntegrity,
  deriveEvidenceStamp,
  EVIDENCE_BUNDLE_FORMAT,
  EVIDENCE_BUNDLE_VERSION,
  EVIDENCE_SIGNATURE_DOMAIN,
  isPinnedForArch,
  pinnedEngineTagFor,
  type EvidenceBundle,
  type EvidenceManifest,
  type StampColor,
} from './bundle.js';

export interface EvidenceFailure {
  /** Stable machine-readable code (see docs/wave11-evidence.md). */
  code: string;
  /** JSON path of the offending field, e.g. `manifest.pin.checkpoint`. */
  path: string;
  message: string;
}

export interface VerifyEvidenceBundleOptions {
  /**
   * Require an Ed25519 signature. Default TRUE (fail-closed:
   * stripping a signature must not downgrade a bundle to a pass).
   * Set false only for integrity-only evidence, ideally with
   * `expectedBundleId` pinned out-of-band.
   */
  requireSigned?: boolean;
  /** Pinned signer fingerprint (sha256 SPKI hex, optional sha256:). */
  expectedFingerprint?: string;
  /** Pinned signer public key (SPKI DER base64 or PEM). */
  expectedPublicKey?: string;
  /** Pinned content address (`sha256:<hex>` or bare hex). */
  expectedBundleId?: string;
}

export interface EvidenceVerification {
  /** True only when every check passed under the caller's policy. */
  ok: boolean;
  status: 'verified' | 'unsigned' | 'failed';
  signed: boolean;
  /** True only when a signature verified cryptographically. */
  signatureVerified: boolean;
  failures: EvidenceFailure[];
  /** Non-fatal honesty notes (e.g. signer not pinned). */
  warnings: string[];
  checks: {
    shape: boolean;
    integrity: boolean;
    transactions: boolean;
    enginePin: boolean;
    stamp: boolean;
    signature: boolean;
  };
  bundleId?: string;
  fingerprint?: string;
  stampColor?: StampColor;
  network?: string;
  checkpoint?: number;
}

const HEX64 = /^[0-9a-f]{64}$/;
const TOP_KEYS = new Set([
  'format', 'version', 'bundleId', 'manifest', 'integrity', 'signature',
]);
const MANIFEST_KEYS = new Set([
  'runId', 'createdAt', 'runStartedAt', 'suiforgeVersion', 'network',
  'pin', 'config', 'seeds', 'engine', 'journal', 'taint', 'stamp',
  'provenance', 'transactions', 'tests', 'command',
]);
const INTEGRITY_KEYS = new Set([
  'algorithm', 'version', 'journalChain', 'taintChain', 'journalHead',
  'taintHead', 'journalCount', 'taintCount', 'journalMerkleRoot',
  'manifestDigest',
]);
const SIGNATURE_KEYS = new Set([
  'algorithm', 'version', 'publicKey', 'publicKeyEncoding',
  'fingerprint', 'signedAt', 'signature',
]);
const PIN_KEYS = new Set([
  'checkpoint', 'forkedAtCheckpoint', 'requestedCheckpoint',
  'pinTimestampMs',
]);
const ENGINE_KEYS = new Set([
  'suiForkVersion', 'binarySha256', 'arch', 'platform', 'pinTrust',
  'binarySource',
]);
const SEEDS_KEYS = new Set(['addresses', 'objects', 'manifestVerified']);
const PROVENANCE_KEYS = new Set([
  'attached', 'isolationEnabled', 'customClientUsed', 'testProvenance',
]);
const TX_KEYS = new Set(['digest', 'txBytesHash', 'journalIndex']);

const isObj = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === 'object' && !Array.isArray(v);
const isCanonicalBase64 = (v: unknown, bytes: number): v is string =>
  typeof v === 'string' &&
  Buffer.from(v, 'base64').length === bytes &&
  Buffer.from(v, 'base64').toString('base64') === v;
const isCheckpoint = (v: unknown): v is number =>
  typeof v === 'number' && Number.isSafeInteger(v) && v > 0;
const isNullableCheckpoint = (v: unknown): boolean =>
  v === null || isCheckpoint(v);
const isNullableBool = (v: unknown): boolean =>
  v === null || typeof v === 'boolean';
const isStringArrayOrNull = (v: unknown): boolean =>
  v === null ||
  (Array.isArray(v) && v.every((x) => typeof x === 'string'));

/**
 * Verify an evidence bundle offline. Never throws. `bundle` is the
 * parsed JSON value (or a bundle object from createEvidenceBundle).
 */
export function verifyEvidenceBundle(
  bundle: unknown,
  opts: VerifyEvidenceBundleOptions = {},
): EvidenceVerification {
  const failures: EvidenceFailure[] = [];
  const warnings: string[] = [];
  const fail = (code: string, path: string, message: string): void => {
    failures.push({ code, path, message });
  };
  const result = (
    extra: Partial<EvidenceVerification> = {},
  ): EvidenceVerification => {
    const byPrefix = (prefixes: string[]): boolean =>
      !failures.some((f) => prefixes.some((p) => f.code.startsWith(p)));
    return {
      ok: failures.length === 0,
      status:
        failures.length > 0
          ? 'failed'
          : extra.signed
            ? 'verified'
            : 'unsigned',
      signed: false,
      signatureVerified: false,
      failures,
      warnings,
      checks: {
        shape: byPrefix(['shape.', 'format.']),
        integrity: byPrefix(['integrity.', 'bundle-id.']),
        transactions: byPrefix(['transactions.']),
        enginePin: byPrefix(['engine.']),
        stamp: byPrefix(['stamp.']),
        signature: byPrefix(['signature.']),
      },
      ...extra,
    };
  };

  try {
    if (!isObj(bundle)) {
      fail('shape.not-object', '$', 'bundle is not a JSON object');
      return result();
    }
    for (const k of Object.keys(bundle)) {
      if (!TOP_KEYS.has(k)) {
        fail(
          'shape.unknown-field',
          k,
          `unknown top-level field "${k}" — bundles are exact-shape; ` +
            'an added field is tampering or a format this verifier ' +
            'does not understand',
        );
      }
    }
    if (bundle.format !== EVIDENCE_BUNDLE_FORMAT) {
      fail(
        'format.mismatch',
        'format',
        `format ${JSON.stringify(bundle.format)} is not ` +
          `"${EVIDENCE_BUNDLE_FORMAT}"`,
      );
    }
    if (bundle.version !== EVIDENCE_BUNDLE_VERSION) {
      fail(
        'format.version',
        'version',
        `bundle version ${JSON.stringify(bundle.version)} is not ` +
          `supported (${EVIDENCE_BUNDLE_VERSION})`,
      );
    }
    const manifest = bundle.manifest;
    const integrity = bundle.integrity;
    if (!isObj(manifest)) {
      fail('shape.manifest', 'manifest', 'manifest is not an object');
      return result({ signed: bundle.signature !== undefined });
    }
    if (!isObj(integrity)) {
      fail('shape.integrity', 'integrity', 'integrity block is not an object');
      return result({ signed: bundle.signature !== undefined });
    }
    for (const k of Object.keys(manifest)) {
      if (!MANIFEST_KEYS.has(k)) {
        fail('shape.unknown-field', `manifest.${k}`, `unknown manifest field "${k}"`);
      }
    }
    for (const k of MANIFEST_KEYS) {
      if (!Object.hasOwn(manifest, k)) {
        fail('shape.missing-field', `manifest.${k}`, `manifest field "${k}" is missing — deleted fields fail closed`);
      }
    }
    for (const k of Object.keys(integrity)) {
      if (!INTEGRITY_KEYS.has(k)) {
        fail('shape.unknown-field', `integrity.${k}`, `unknown integrity field "${k}"`);
      }
    }

    // --- Manifest field shapes -------------------------------------------
    const m = manifest as unknown as EvidenceManifest;
    if (typeof manifest.runId !== 'string' || manifest.runId === '') {
      fail('shape.run-id', 'manifest.runId', 'runId must be a non-empty string');
    }
    // Canonical ISO (toISOString form) only: creation canonicalizes,
    // so a non-canonical spelling ('2026-12-12') in a resealed
    // bundle is a hand-edited manifest, not a created one.
    const isCanonicalIso = (v: unknown): boolean =>
      typeof v === 'string'
      && !Number.isNaN(Date.parse(v))
      && new Date(Date.parse(v)).toISOString() === v;
    if (!isCanonicalIso(manifest.createdAt)) {
      fail('shape.created-at', 'manifest.createdAt', 'createdAt is not a canonical ISO timestamp');
    }
    if (manifest.runStartedAt !== null && !isCanonicalIso(manifest.runStartedAt)) {
      fail('shape.run-started-at', 'manifest.runStartedAt', 'runStartedAt must be null or a canonical ISO timestamp');
    }
    if (
      typeof manifest.suiforgeVersion !== 'string' ||
      manifest.suiforgeVersion === ''
    ) {
      fail('shape.suiforge-version', 'manifest.suiforgeVersion', 'suiforgeVersion must be a non-empty string');
    }
    if (!isNetwork(manifest.network)) {
      fail(
        'shape.network',
        'manifest.network',
        `network ${JSON.stringify(manifest.network)} is not mainnet | testnet | devnet`,
      );
    }
    const pin = manifest.pin;
    if (!isObj(pin)) {
      fail('shape.pin', 'manifest.pin', 'pin is not an object');
    } else {
      for (const k of Object.keys(pin)) {
        if (!PIN_KEYS.has(k)) {
          fail('shape.unknown-field', `manifest.pin.${k}`, `unknown pin field "${k}"`);
        }
      }
      if (!isCheckpoint(pin.checkpoint)) {
        fail('shape.pin-checkpoint', 'manifest.pin.checkpoint', 'pin.checkpoint must be a positive integer');
      }
      if (!isNullableCheckpoint(pin.forkedAtCheckpoint)) {
        fail('shape.pin-forked-at', 'manifest.pin.forkedAtCheckpoint', 'forkedAtCheckpoint must be null or a positive integer');
      }
      if (!isNullableCheckpoint(pin.requestedCheckpoint)) {
        fail('shape.pin-requested', 'manifest.pin.requestedCheckpoint', 'requestedCheckpoint must be null or a positive integer');
      }
      if (
        pin.pinTimestampMs !== null &&
        (typeof pin.pinTimestampMs !== 'number' ||
          !Number.isFinite(pin.pinTimestampMs) ||
          pin.pinTimestampMs <= 0)
      ) {
        fail('shape.pin-timestamp', 'manifest.pin.pinTimestampMs', 'pinTimestampMs must be null or a positive epoch-ms number');
      }
    }
    const seeds = manifest.seeds;
    if (!isObj(seeds)) {
      fail('shape.seeds', 'manifest.seeds', 'seeds is not an object');
    } else {
      for (const k of Object.keys(seeds)) {
        if (!SEEDS_KEYS.has(k)) {
          fail('shape.unknown-field', `manifest.seeds.${k}`, `unknown seeds field "${k}"`);
        }
      }
      if (!isStringArrayOrNull(seeds.addresses)) {
        fail('shape.seeds-addresses', 'manifest.seeds.addresses', 'seed addresses must be null or an array of strings');
      }
      if (!isStringArrayOrNull(seeds.objects)) {
        fail('shape.seeds-objects', 'manifest.seeds.objects', 'seed objects must be null or an array of strings');
      }
      if (!isNullableBool(seeds.manifestVerified)) {
        fail('shape.seeds-verified', 'manifest.seeds.manifestVerified', 'manifestVerified must be null or boolean');
      }
      if (
        seeds.manifestVerified === true &&
        (seeds.addresses === null || seeds.objects === null)
      ) {
        fail(
          'shape.seeds-inconsistent',
          'manifest.seeds',
          'seed manifest claims verified but addresses/objects are ' +
            'unknown (null) — inconsistent seed evidence',
        );
      }
    }
    const engine = manifest.engine;
    if (!isObj(engine)) {
      fail('shape.engine', 'manifest.engine', 'engine identity is not an object');
    } else {
      for (const k of Object.keys(engine)) {
        if (!ENGINE_KEYS.has(k)) {
          fail('shape.unknown-field', `manifest.engine.${k}`, `unknown engine field "${k}"`);
        }
      }
      if (typeof engine.suiForkVersion !== 'string' || engine.suiForkVersion === '') {
        fail('shape.engine-version', 'manifest.engine.suiForkVersion', 'suiForkVersion must be a non-empty string');
      }
      if (
        typeof engine.binarySha256 !== 'string' ||
        !/^sha256:[0-9a-f]{64}$/.test(engine.binarySha256)
      ) {
        fail('shape.engine-sha256', 'manifest.engine.binarySha256', 'binarySha256 must be sha256:<64 lowercase hex>');
      }
      if (typeof engine.arch !== 'string' || engine.arch === '') {
        fail('shape.engine-arch', 'manifest.engine.arch', 'arch must be a non-empty string');
      }
      if (engine.platform !== null && typeof engine.platform !== 'string') {
        fail('shape.engine-platform', 'manifest.engine.platform', 'platform must be null or a string');
      }
      if (engine.pinTrust !== 'pinned' && engine.pinTrust !== 'untrusted-by-pin') {
        fail('shape.engine-pin-trust', 'manifest.engine.pinTrust', "pinTrust must be 'pinned' | 'untrusted-by-pin'");
      }
      if (engine.binarySource !== null && typeof engine.binarySource !== 'string') {
        fail('shape.engine-source', 'manifest.engine.binarySource', 'binarySource must be null or a string');
      }
      // Pin-trust semantics: the label must be backed by the pin table.
      if (
        engine.pinTrust === 'pinned' &&
        typeof engine.binarySha256 === 'string' &&
        typeof engine.arch === 'string' &&
        !isPinnedForArch(
          engine.binarySha256,
          engine.arch,
          typeof engine.platform === 'string' ? engine.platform : null,
        )
      ) {
        fail(
          'engine.pin-unbacked',
          'manifest.engine.pinTrust',
          'pinTrust claims "pinned" but binarySha256 is not the ' +
            'compile-time pin for the claimed arch/platform — the pin ' +
            'does not vouch for this binary',
        );
      }
      // The version string is bound to the pin tag (G2): a fake
      // suiForkVersion over the pinned digest is a lying engine
      // identity, whatever colour the stamp carries.
      if (
        engine.pinTrust === 'pinned' &&
        typeof engine.binarySha256 === 'string' &&
        typeof engine.arch === 'string'
      ) {
        const pinTag = pinnedEngineTagFor(
          engine.binarySha256,
          engine.arch,
          typeof engine.platform === 'string' ? engine.platform : null,
        );
        if (pinTag !== null && engine.suiForkVersion !== pinTag) {
          fail(
            'engine.version-unbound',
            'manifest.engine.suiForkVersion',
            `pinTrust claims "pinned" but suiForkVersion ` +
              `${JSON.stringify(engine.suiForkVersion)} is not the pin ` +
              `tag ${JSON.stringify(pinTag)} for the claimed ` +
              'arch/platform — the version label is not bound by the pin',
          );
        }
      }
    }
    for (const field of ['journal', 'taint', 'tests'] as const) {
      if (!Array.isArray(manifest[field])) {
        fail('shape.not-array', `manifest.${field}`, `${field} must be an array`);
      }
    }
    const provenance = manifest.provenance;
    if (!isObj(provenance)) {
      fail('shape.provenance', 'manifest.provenance', 'provenance is not an object');
    } else {
      for (const k of Object.keys(provenance)) {
        if (!PROVENANCE_KEYS.has(k)) {
          fail('shape.unknown-field', `manifest.provenance.${k}`, `unknown provenance field "${k}"`);
        }
      }
      for (const k of ['attached', 'isolationEnabled', 'customClientUsed'] as const) {
        if (!isNullableBool(provenance[k])) {
          fail('shape.provenance-flag', `manifest.provenance.${k}`, `${k} must be null or boolean`);
        }
      }
      if (
        provenance.testProvenance !== null &&
        !Array.isArray(provenance.testProvenance)
      ) {
        fail('shape.provenance-tests', 'manifest.provenance.testProvenance', 'testProvenance must be null or an array');
      }
    }
    if (manifest.command !== null && typeof manifest.command !== 'string') {
      fail('shape.command', 'manifest.command', 'command must be null or a string');
    }

    // --- Transactions vs journal -----------------------------------------
    const journal = Array.isArray(manifest.journal) ? manifest.journal : [];
    const journalDigests: { digest: string; index: number }[] = [];
    journal.forEach((entry, i) => {
      if (isObj(entry) && typeof entry.digest === 'string' && entry.digest !== '') {
        journalDigests.push({ digest: entry.digest, index: i });
      }
    });
    if (!Array.isArray(manifest.transactions)) {
      fail('transactions.not-array', 'manifest.transactions', 'transactions must be an array');
    } else {
      const txs = manifest.transactions as unknown[];
      txs.forEach((tx, i) => {
        const path = `manifest.transactions[${i}]`;
        if (!isObj(tx)) {
          fail('transactions.malformed', path, 'transaction entry is not an object');
          return;
        }
        for (const k of Object.keys(tx)) {
          if (!TX_KEYS.has(k)) {
            fail('shape.unknown-field', `${path}.${k}`, `unknown transaction field "${k}"`);
          }
        }
        if (typeof tx.digest !== 'string' || tx.digest === '') {
          fail('transactions.digest', `${path}.digest`, 'digest must be a non-empty string');
        }
        if (
          tx.txBytesHash !== null &&
          (typeof tx.txBytesHash !== 'string' ||
            !/^sha256:[0-9a-f]{64}$/.test(tx.txBytesHash))
        ) {
          fail('transactions.tx-bytes-hash', `${path}.txBytesHash`, 'txBytesHash must be null or sha256:<64 lowercase hex>');
        }
        const idx = tx.journalIndex;
        if (
          typeof idx !== 'number' ||
          !Number.isSafeInteger(idx) ||
          idx < 0 ||
          idx >= journal.length
        ) {
          fail('transactions.journal-index', `${path}.journalIndex`, 'journalIndex does not point into the journal');
        } else {
          const entry = journal[idx];
          if (!isObj(entry) || entry.digest !== tx.digest) {
            fail(
              'transactions.journal-mismatch',
              path,
              'transaction digest does not match the journal entry at ' +
                'journalIndex — tx evidence and journal disagree',
            );
          } else if (
            typeof entry.txBytesHash === 'string' &&
            entry.txBytesHash !== tx.txBytesHash
          ) {
            fail(
              'transactions.tx-bytes-mismatch',
              `${path}.txBytesHash`,
              'txBytesHash contradicts the journal entry',
            );
          }
        }
      });
      const txDigests = txs
        .map((t) => (isObj(t) && typeof t.digest === 'string' ? t.digest : ''))
        .sort();
      const jDigests = journalDigests.map((t) => t.digest).sort();
      if (
        txDigests.length !== jDigests.length ||
        txDigests.some((d, i) => d !== jDigests[i])
      ) {
        fail(
          'transactions.set-mismatch',
          'manifest.transactions',
          'transaction digest set does not equal the journal digest ' +
            'set — a transaction was added, removed, or edited',
        );
      }
    }

    // --- Stamp semantics + recomputation ----------------------------------
    const stamp = manifest.stamp;
    let stampColor: StampColor | undefined;
    if (!isObj(stamp)) {
      fail('stamp.malformed', 'manifest.stamp', 'stamp is not an object');
    } else {
      if (
        stamp.color !== 'GREEN' &&
        stamp.color !== 'YELLOW' &&
        stamp.color !== 'RED'
      ) {
        fail('stamp.color', 'manifest.stamp.color', `stamp colour ${JSON.stringify(stamp.color)} is not GREEN | YELLOW | RED`);
      } else {
        stampColor = stamp.color as StampColor;
      }
      if (
        !Array.isArray(stamp.reasons) ||
        stamp.reasons.some((r) => typeof r !== 'string')
      ) {
        fail('stamp.reasons', 'manifest.stamp.reasons', 'stamp reasons must be an array of strings');
      }
      if (typeof stamp.summary !== 'string' || stamp.summary === '') {
        fail('stamp.summary', 'manifest.stamp.summary', 'stamp summary must be a non-empty string');
      }
      if (stampColor === 'GREEN') {
        if (manifest.network !== 'mainnet') {
          fail(
            'stamp.green-off-mainnet',
            'manifest.stamp.color',
            `GREEN is a mainnet-equivalence claim but the network is ` +
              `${JSON.stringify(manifest.network)} — only mainnet can be GREEN`,
          );
        }
        if (Array.isArray(stamp.reasons) && stamp.reasons.length > 0) {
          fail(
            'stamp.green-with-reasons',
            'manifest.stamp.reasons',
            'GREEN stamp carries downgrade reasons — incoherent stamp',
          );
        }
        if (isObj(engine) && engine.pinTrust !== 'pinned') {
          fail(
            'stamp.green-unpinned-engine',
            'manifest.stamp.color',
            'GREEN over an untrusted-by-pin engine binary — the stamp ' +
              'caps at YELLOW for user-named binaries',
          );
        }
      }
      // Recompute from the bundle's own evidence. Only when the
      // inputs are shaped well enough for derivation to be meaningful;
      // shape failures above already fail the bundle.
      if (
        stampColor !== undefined &&
        Array.isArray(manifest.journal) &&
        Array.isArray(manifest.taint) &&
        isNetwork(manifest.network) &&
        isObj(pin) &&
        isCheckpoint(pin.checkpoint) &&
        isObj(engine) &&
        isObj(seeds) &&
        isObj(provenance)
      ) {
        try {
          const derived = deriveEvidenceStamp(m);
          if (derived.color !== stampColor) {
            fail(
              'stamp.recompute-mismatch',
              'manifest.stamp.color',
              `embedded stamp is ${stampColor} but the bundle's own ` +
                `journal grades ${derived.color} ` +
                `(${derived.reasons.join('; ') || 'no downgrade reasons'}) ` +
                '— labels alone never make GREEN; the stamp must be ' +
                'supported by the provenance journal',
            );
          } else if (
            canonicalEvidenceJson(stamp) !== canonicalEvidenceJson(derived)
          ) {
            // Same colour, lying fields (G1): summary, reasons,
            // network, disclosures, counts, … are recomputed and
            // bound field-for-field, not trusted from the bundle.
            const derivedObj = derived as unknown as Record<string, unknown>;
            const fields = [
              ...new Set([
                ...Object.keys(stamp),
                ...Object.keys(derivedObj),
              ]),
            ].sort();
            const differing = fields.filter(
              (f) =>
                Object.hasOwn(stamp, f) !== Object.hasOwn(derivedObj, f) ||
                canonicalEvidenceJson(stamp[f]) !==
                  canonicalEvidenceJson(derivedObj[f]),
            );
            fail(
              'stamp.recompute-mismatch',
              `manifest.stamp.${differing[0] ?? ''}`,
              `embedded stamp is ${stampColor} like the re-derived ` +
                `stamp, but its ${differing.join(', ')} ` +
                `${differing.length === 1 ? 'does' : 'do'} not match ` +
                'the stamp re-derived from the bundle\'s own journal — ' +
                'summary/reasons/network/counts are recomputed and ' +
                'bound, never trusted from the bundle',
            );
          }
        } catch (err) {
          fail(
            'stamp.recompute-failed',
            'manifest.stamp',
            `stamp could not be re-derived (${(err as Error).message})`,
          );
        }
      }
    }

    // --- Integrity recomputation ------------------------------------------
    if (integrity.algorithm !== 'sha256') {
      fail('integrity.algorithm', 'integrity.algorithm', 'integrity algorithm is not "sha256"');
    }
    if (integrity.version !== 1) {
      fail('integrity.version', 'integrity.version', 'integrity version is not supported (1)');
    }
    let expectedDigest: string | undefined;
    try {
      const expected = computeEvidenceIntegrity(m);
      expectedDigest = expected.manifestDigest;
      const checkChain = (
        label: 'journal' | 'taint',
        stored: unknown,
        want: string[],
        storedHead: unknown,
        wantHead: string,
        storedCount: unknown,
        wantCount: number,
      ): void => {
        if (
          !Array.isArray(stored) ||
          stored.some((x) => typeof x !== 'string' || !HEX64.test(x))
        ) {
          fail(
            `integrity.${label}-chain-malformed`,
            `integrity.${label}Chain`,
            `${label}Chain must be an array of sha256 hex links`,
          );
          return;
        }
        if (stored.length !== want.length || storedCount !== wantCount) {
          fail(
            `integrity.${label}-truncated`,
            `integrity.${label}Chain`,
            `${label} chain/count (${stored.length}/${String(storedCount)}) ` +
              `does not match the ${wantCount} ${label} entr` +
              `${wantCount === 1 ? 'y' : 'ies'} present — entries were ` +
              'truncated, deleted, or inserted',
          );
        }
        const n = Math.min(stored.length, want.length);
        for (let i = 0; i < n; i++) {
          if (stored[i] !== want[i]) {
            fail(
              `integrity.${label}-chain-mismatch`,
              `manifest.${label}[${i}]`,
              `${label} hash-chain mismatch at entry ${i} — that entry ` +
                '(or an earlier one) was edited or reordered',
            );
            break;
          }
        }
        if (storedHead !== wantHead) {
          fail(
            `integrity.${label}-head-mismatch`,
            `integrity.${label}Head`,
            `${label} chain head does not recompute`,
          );
        }
      };
      checkChain(
        'journal', integrity.journalChain, expected.journalChain,
        integrity.journalHead, expected.journalHead,
        integrity.journalCount, expected.journalCount,
      );
      checkChain(
        'taint', integrity.taintChain, expected.taintChain,
        integrity.taintHead, expected.taintHead,
        integrity.taintCount, expected.taintCount,
      );
      if (integrity.journalMerkleRoot !== expected.journalMerkleRoot) {
        fail(
          'integrity.merkle-mismatch',
          'integrity.journalMerkleRoot',
          'journal Merkle root does not recompute — journal entries ' +
            'were edited, reordered, inserted, or truncated',
        );
      }
      if (integrity.manifestDigest !== expected.manifestDigest) {
        fail(
          'integrity.manifest-digest-mismatch',
          'integrity.manifestDigest',
          'manifest digest does not recompute — a covered field ' +
            '(journal, taint, stamp, engine identity, pin, config, ' +
            'seeds, transactions, tests, command, …) was edited',
        );
      }
    } catch (err) {
      fail(
        'integrity.recompute-failed',
        'integrity',
        `integrity could not be recomputed (${(err as Error).message})`,
      );
    }
    const bundleId =
      typeof bundle.bundleId === 'string' ? bundle.bundleId : undefined;
    if (
      bundleId === undefined ||
      !/^sha256:[0-9a-f]{64}$/.test(bundleId)
    ) {
      fail('bundle-id.malformed', 'bundleId', 'bundleId must be sha256:<64 lowercase hex>');
    } else if (
      expectedDigest !== undefined &&
      bundleId !== `sha256:${expectedDigest}`
    ) {
      fail(
        'bundle-id.mismatch',
        'bundleId',
        'bundleId is not the content address of this manifest',
      );
    }
    if (opts.expectedBundleId !== undefined) {
      const want = opts.expectedBundleId.trim().toLowerCase();
      const wantId = want.startsWith('sha256:') ? want : `sha256:${want}`;
      if (!/^sha256:[0-9a-f]{64}$/.test(wantId)) {
        fail('bundle-id.expected-malformed', 'expectedBundleId', 'expectedBundleId is not a sha256 content address');
      } else if (bundleId !== wantId) {
        fail(
          'bundle-id.not-pinned',
          'bundleId',
          `bundleId ${bundleId ?? '(missing)'} does not match the ` +
            `pinned ${wantId} — this is not the bundle that was pinned`,
        );
      }
    }

    // --- Signature ---------------------------------------------------------
    const requireSigned =
      opts.requireSigned !== false ||
      opts.expectedFingerprint !== undefined ||
      opts.expectedPublicKey !== undefined;
    const rawSig = bundle.signature;
    const signed = rawSig !== undefined;
    let signatureVerified = false;
    let fingerprint: string | undefined;
    const expectedFp = opts.expectedFingerprint
      ?.trim()
      .toLowerCase()
      .replace(/^sha256:/, '');
    if (expectedFp !== undefined && !HEX64.test(expectedFp)) {
      fail('signature.expected-fingerprint-malformed', 'expectedFingerprint', 'expectedFingerprint is not sha256 hex');
    }
    let expectedKeyFp: string | undefined;
    if (opts.expectedPublicKey !== undefined) {
      try {
        expectedKeyFp = signerFingerprint(opts.expectedPublicKey);
      } catch {
        fail('signature.expected-key-malformed', 'expectedPublicKey', 'expectedPublicKey is not a parseable Ed25519 public key');
      }
    }
    if (!signed) {
      if (requireSigned) {
        fail(
          'signature.missing',
          'signature',
          'bundle is unsigned but a signed bundle is required — the ' +
            'signature was stripped or never written (pass ' +
            'requireSigned: false only for integrity-only evidence ' +
            'with a pinned bundleId)',
        );
      } else {
        warnings.push(
          'unsigned bundle: integrity-only evidence; pin bundleId ' +
            'out-of-band or a wholly forged bundle is indistinguishable',
        );
      }
    } else if (!isObj(rawSig)) {
      fail('signature.malformed', 'signature', 'signature block is not an object');
    } else {
      for (const k of Object.keys(rawSig)) {
        if (!SIGNATURE_KEYS.has(k)) {
          fail('shape.unknown-field', `signature.${k}`, `unknown signature field "${k}"`);
        }
      }
      if (rawSig.algorithm !== 'ed25519') {
        fail('signature.algorithm', 'signature.algorithm', 'signature algorithm is not "ed25519"');
      }
      if (rawSig.version !== 1) {
        fail('signature.version', 'signature.version', 'signature version is not supported (1)');
      }
      if (rawSig.publicKeyEncoding !== 'spki-der-base64') {
        fail('signature.public-key-encoding', 'signature.publicKeyEncoding', 'publicKeyEncoding is not "spki-der-base64"');
      }
      if (!isCanonicalBase64(rawSig.publicKey, 44)) {
        fail('signature.public-key-malformed', 'signature.publicKey', 'publicKey is not base64 SPKI DER (44 bytes)');
      }
      if (!isCanonicalBase64(rawSig.signature, 64)) {
        fail('signature.value-malformed', 'signature.signature', 'signature value is not base64 Ed25519 (64 bytes)');
      }
      if (typeof rawSig.fingerprint !== 'string' || !HEX64.test(rawSig.fingerprint)) {
        fail('signature.fingerprint-malformed', 'signature.fingerprint', 'fingerprint is not sha256 hex');
      } else {
        fingerprint = rawSig.fingerprint;
      }
      if (
        typeof rawSig.signedAt !== 'string' ||
        Number.isNaN(Date.parse(rawSig.signedAt)) ||
        new Date(Date.parse(rawSig.signedAt)).toISOString() !== rawSig.signedAt
      ) {
        fail('signature.signed-at-malformed', 'signature.signedAt', 'signedAt is not a canonical ISO timestamp (signer-asserted, not trusted time)');
      }
      if (
        isCanonicalBase64(rawSig.publicKey, 44) &&
        isCanonicalBase64(rawSig.signature, 64) &&
        fingerprint !== undefined
      ) {
        let pub: KeyObject | undefined;
        try {
          pub = createPublicKey({
            key: Buffer.from(rawSig.publicKey, 'base64'),
            format: 'der',
            type: 'spki',
          });
        } catch {
          fail('signature.public-key-unparseable', 'signature.publicKey', 'publicKey does not parse as SPKI');
        }
        if (pub !== undefined) {
          if (pub.asymmetricKeyType !== 'ed25519') {
            fail('signature.public-key-not-ed25519', 'signature.publicKey', 'publicKey is not an Ed25519 key');
          } else {
            const actualFp = createHash('sha256')
              .update(Buffer.from(rawSig.publicKey, 'base64'))
              .digest('hex');
            if (actualFp !== fingerprint) {
              fail(
                'signature.fingerprint-mismatch',
                'signature.fingerprint',
                'fingerprint does not match the embedded public key',
              );
            }
            if (expectedFp !== undefined && HEX64.test(expectedFp) && expectedFp !== fingerprint) {
              fail(
                'signature.wrong-key',
                'signature.fingerprint',
                `signer fingerprint ${fingerprint} does not match the ` +
                  `pinned ${expectedFp} — signed by the wrong key`,
              );
            }
            if (expectedKeyFp !== undefined && expectedKeyFp !== fingerprint) {
              fail(
                'signature.wrong-key',
                'signature.fingerprint',
                'signer does not match the pinned public key — signed ' +
                  'by the wrong key',
              );
            }
            if (expectedFp === undefined && expectedKeyFp === undefined) {
              warnings.push(
                'signer fingerprint not pinned: signature proves ' +
                  'self-consistency of the embedded key only — pin ' +
                  'expectedFingerprint out-of-band to authenticate ' +
                  'the signer',
              );
            }
            const { signature: _value, ...meta } = rawSig;
            const { signature: _block, ...covered } = bundle;
            let valid = false;
            try {
              valid = cryptoVerify(
                null,
                Buffer.from(
                  canonicalEvidenceJson({
                    domain: EVIDENCE_SIGNATURE_DOMAIN,
                    bundle: covered,
                    signer: meta,
                  }),
                  'utf8',
                ),
                pub,
                Buffer.from(rawSig.signature, 'base64'),
              );
            } catch {
              valid = false;
            }
            if (!valid) {
              fail(
                'signature.invalid',
                'signature.signature',
                'Ed25519 signature does not verify — the bundle (or ' +
                  'signer metadata) was edited after signing',
              );
            } else {
              signatureVerified = true;
            }
          }
        }
      }
    }

    return result({
      signed,
      signatureVerified,
      ...(bundleId !== undefined ? { bundleId } : {}),
      ...(fingerprint !== undefined ? { fingerprint } : {}),
      ...(stampColor !== undefined ? { stampColor } : {}),
      ...(typeof manifest.network === 'string'
        ? { network: manifest.network }
        : {}),
      ...(isObj(pin) && isCheckpoint(pin.checkpoint)
        ? { checkpoint: pin.checkpoint }
        : {}),
    });
  } catch (err) {
    // Never throw: an unexpected verifier error is a failed bundle.
    fail(
      'shape.verifier-error',
      '$',
      `verification could not be completed (${(err as Error).message})`,
    );
    return result({ signed: isObj(bundle) && bundle.signature !== undefined });
  }
}

/**
 * Verify bundle JSON text offline. Truncated / malformed JSON is a
 * structured failure (`shape.parse`), never a throw — this is the
 * entry point a `suiforge verify <bundle>` CLI should call. The
 * strict text gate runs first: duplicate keys and unsafe number
 * literals fail as `shape.parse` with the reason named, so a
 * parser-differential bundle never reaches the verifier proper.
 */
export function verifyEvidenceBundleText(
  text: string,
  opts: VerifyEvidenceBundleOptions = {},
): EvidenceVerification {
  let parsed: unknown;
  try {
    assertStrictJsonText(text, 'evidence bundle text');
    parsed = JSON.parse(text);
  } catch (err) {
    return {
      ok: false,
      status: 'failed',
      signed: false,
      signatureVerified: false,
      failures: [
        {
          code: 'shape.parse',
          path: '$',
          message:
            `bundle is not valid JSON (${(err as Error).message}) — ` +
            'truncated or corrupted file',
        },
      ],
      warnings: [],
      checks: {
        shape: false,
        integrity: false,
        transactions: false,
        enginePin: false,
        stamp: false,
        signature: false,
      },
    };
  }
  return verifyEvidenceBundle(parsed, opts);
}

/** Re-export for CLI wiring convenience. */
export type { EvidenceBundle };
