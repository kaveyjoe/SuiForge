# Evidence bundles (Wave 11, Track E)

By SuiZero. Product: SuiForge.

A SuiForge **evidence bundle** is a single JSON document that packages one
fork run's evidence so a reviewer can verify it **offline** — no network, no
engine, no SuiForge install beyond a verifier:

- the provenance journal and taint log, in execution order;
- the stamp and its reasons;
- engine identity: sui-fork version, binary SHA-256, arch/platform, and the
  pin-trust label (`pinned` / `untrusted-by-pin`);
- the reproducible inputs: checkpoint pin (claimed / forked-at / requested /
  pin timestamp), network, config snapshot, seed manifest, transaction
  digests and tx-bytes hashes, test results, rerun command, and the
  SuiForge version.

The bundle is **content-addressed** (`bundleId` is the SHA-256 of its
canonical manifest), **immutable** (the builder deep-freezes it and copies
all input), and optionally **Ed25519-signed**.

Claim discipline is unchanged: a bundle proves things about execution
against a **locally forked state** at the pinned checkpoint, never mainnet
execution. Only a mainnet fork can carry GREEN, and phase labels alone
never make GREEN — the verifier re-derives the stamp from the bundle's own
journal instead of trusting the embedded stamp.

## Audit: what existed before Wave 11

| Surface | State | Where |
|---|---|---|
| Stamp + phase provenance + execution tiers | **exists** | `src/stamp/index.ts` (`computeStamp`, `PhaseProvenance`, `classifyExecutionTier`); journal/taint with shared `seq` in `src/sdk/index.ts` |
| Canonical serialization | **partial** | `canonicalRecordJson` in `src/report/index.ts` — sorted keys, JSON-round-trip stable, but **throws on BigInt** and has no bytes/Date encoding |
| Hash-chain tamper-evidence | **exists** (run records) | `computeRecordIntegrity` / `verifyRecordIntegrity` in `src/report/index.ts` (Wave 9, schema v2): journal/taint chains + whole-record digest |
| Ed25519 sign/verify | **exists** (run records) | `signRunRecord` / `verifyRecordSignature` / `resolveRecordSigningKey` / `signerFingerprint` in `src/report/index.ts` (Wave 10, SFR-03) |
| Report export | **exists** | `generateReport`, `writeRunRecord` / `readRunRecord` in `src/report/index.ts` — Markdown + run-record JSON; **no standalone evidence bundle, no offline bundle verifier** |
| Engine identity / pin | **partial** | `src/engine/pins.ts` (`ENGINE_PINS`, `isPinnedEngineSha256`, `engineBinaryTrust`), `resolveBinary` in `src/engine/index.ts`; run records carry version/sha/source/pinned/trust (wired in `src/cli/main.ts`) but **not arch/platform**, and sui-fork version only as the pin-tag string |
| Reproducible inputs in records | **partial** | pin fields + seed manifest exist; `configSnapshot` is only `{whale, port, network}`; journal records tx **digests only — no tx-bytes hashes** |
| Content address / Merkle root / bundle format / `verify` CLI | **missing** | added by this track (CLI wiring is the coordinator's) |

This track reuses the existing signing-key resolution and fingerprint
(`src/report/index.ts`), the pin table (`src/engine/pins.ts`), and stamp
derivation (`src/stamp/index.ts`) rather than reimplementing them.

## Format

```jsonc
{
  "format": "suiforge-evidence-bundle",
  "version": 1,
  "bundleId": "sha256:<manifestDigest>",   // content address
  "manifest": {
    "runId": "...", "createdAt": "<ISO>", "runStartedAt": "<ISO|null>",
    "suiforgeVersion": "0.1.5",
    "network": "mainnet" | "testnet" | "devnet",
    "pin": { "checkpoint": 0, "forkedAtCheckpoint": 0,
             "requestedCheckpoint": 0, "pinTimestampMs": 0 },
    "config": { /* normalized JSON, bigint as {"$bigint":"…"} */ },
    "seeds": { "addresses": [], "objects": [], "manifestVerified": true },
    "engine": { "suiForkVersion": "mainnet-v1.85.3",
                "binarySha256": "sha256:<hex>", "arch": "x64",
                "platform": "linux", "pinTrust": "pinned",
                "binarySource": "project" },
    "journal": [ /* provenance entries, in order */ ],
    "taint":   [ /* taint entries, in order */ ],
    "stamp":   { "color": "GREEN", "reasons": [], "summary": "…" },
    "provenance": { "attached": false, "isolationEnabled": true,
                    "customClientUsed": false, "testProvenance": null },
    "transactions": [ { "digest": "…", "txBytesHash": "sha256:<hex>",
                        "journalIndex": 1 } ],
    "tests": [], "command": "suiforge test …"
  },
  "integrity": {
    "algorithm": "sha256", "version": 1,
    "journalChain": ["<hex>", …], "taintChain": ["<hex>", …],
    "journalHead": "<hex>", "taintHead": "<hex>",
    "journalCount": 0, "taintCount": 0,
    "journalMerkleRoot": "<hex>",
    "manifestDigest": "<hex>"
  },
  "signature": { /* optional Ed25519 block, Wave 10 shape */ }
}
```

Unknown or missing fields at any level fail verification: bundles are
exact-shape, so an added field is tampering or a format the verifier does
not understand.

### Canonical serialization

`canonicalEvidenceJson` normalizes, then emits JSON with object keys sorted
at every depth and no whitespace. Normalization is JSON-round-trip stable:

- `bigint` → `{"$bigint":"<decimal>"}`
- `Uint8Array`/`Buffer` → `{"$bytes":"<base64>"}`
- `Date` → `{"$date":"<ISO>"}`
- `-0` → `0`; `undefined` object properties dropped, array elements nulled
  (exactly like JSON).

Cycles, functions, symbols, non-finite numbers, invalid Dates, and
non-plain objects (Map/Set/class instances) **throw** at bundle creation —
evidence that cannot be serialized deterministically is not bundled
silently lossy. `$bigint` / `$bytes` / `$date` are reserved encodings
inside a bundle: a config object that literally is `{"$bigint":"1"}` is
indistinguishable from the bigint `1n` once bundled.

### Integrity: hash-chain + Merkle root + manifest digest

- Each journal/taint entry extends a SHA-256 hash-chain
  (`link[i] = H(domain, label, link[i-1], i, canonical(entry))`), with a
  genesis link bound to run id + creation time + network + checkpoint, so
  a chain lifted from another bundle or pin does not verify.
- A Merkle root over journal entry hashes (odd node promoted, never
  duplicated) binds the journal set and order independently of the chain.
- `manifestDigest` hashes the canonical manifest plus both chain heads,
  the Merkle root, and entry counts — every manifest field is covered:
  journal, taint, stamp, engine identity, pin, config, seeds,
  transactions, tests, command, versions.
- `bundleId = "sha256:" + manifestDigest` is the content address to pin
  out-of-band (submission, commit, release notes).

### Signature

Ed25519 via `node:crypto`, domain-separated as
`suiforge:evidence-bundle-signature:v1`, over the canonical bundle minus
the signature block plus signer metadata. Key resolution is exactly Wave
10 record signing: `signingKey` / `signingKeyPath` / `signingKeyEnv`
(PKCS#8 PEM or base64 DER, or a `KeyObject`); key material is never stored
in, logged with, or derivable from the bundle. The embedded public key is
SPKI DER base64; `fingerprint` is `sha256(SPKI DER)` hex.

## API

From `src/evidence/bundle.ts`:

- `createEvidenceBundle(input, signing?)` — build (and optionally sign) a
  frozen bundle. Derives the stamp from the journal when `stamp` is
  omitted; a supplied stamp whose colour disagrees with the journal is
  **refused**. A `pinTrust: "pinned"` claim not backed by the compile-time
  pin for the claimed arch/platform is **refused**. Supplied
  `transactions` (with optional raw `txBytes`) must match the journal
  digest set exactly; otherwise transactions are derived from the journal.
- `bundleFromRunRecord(record, opts?)` — build from a Wave 9/10 run
  record. Stamp and pin-trust are **re-derived**, never trusted from the
  record. Records carry no arch/platform or tx bytes: pass `arch` /
  `platform` / `transactions` for the machine that ran (defaults are this
  process's — do not let them silently misdescribe another machine's run).
- `signEvidenceBundle(bundle, signing)` — sign an existing bundle;
  refuses if its integrity block does not recompute.
- `serializeEvidenceBundle` / `parseEvidenceBundle` — canonical bytes /
  parse (parsing alone proves nothing; always verify).
- `canonicalEvidenceJson`, `normalizeEvidenceValue`,
  `computeEvidenceIntegrity`, `deriveEvidenceStamp`, `isPinnedForArch`.

From `src/evidence/verify.ts`:

- `verifyEvidenceBundle(bundle, opts?)` — offline, never throws.
- `verifyEvidenceBundleText(text, opts?)` — same from file text;
  truncated/malformed JSON is a structured `shape.parse` failure. This is
  the entry point for `suiforge verify <bundle>`.

Options: `requireSigned` (**default true** — signature stripping must not
downgrade a bundle to a pass; set `false` only for integrity-only
evidence), `expectedFingerprint`, `expectedPublicKey`, `expectedBundleId`.

Result: `{ ok, status: "verified" | "unsigned" | "failed", signed,
signatureVerified, failures: [{code, path, message}], warnings, checks:
{shape, integrity, transactions, enginePin, stamp, signature}, bundleId,
fingerprint, stampColor, network, checkpoint }`.

Failure codes are stable and prefixed by check: `shape.*`, `format.*`,
`integrity.*` (chain/head/Merkle/digest/truncation), `bundle-id.*`,
`transactions.*`, `engine.pin-unbacked`, `stamp.*` (including
`stamp.recompute-mismatch`, `stamp.green-off-mainnet`,
`stamp.green-unpinned-engine`), `signature.*` (including
`signature.missing`, `signature.wrong-key`, `signature.invalid`).

## What verification checks

1. **Shape** — exact fields, types, network enum, checkpoint sanity, seed
   consistency, digest formats.
2. **Integrity** — both hash-chains, heads, counts, Merkle root, manifest
   digest, and `bundleId` all recompute. Any edit, reorder, insertion,
   deletion, or truncation anywhere in the manifest fails.
3. **Transactions** — digest set equals the journal's; each
   `journalIndex` points at a journal entry with that digest; tx-bytes
   hashes agree with the journal when both are present.
4. **Engine pin** — a `pinned` label must be backed by the compile-time
   pin table for the claimed arch/platform (the other arch's digest does
   not count).
5. **Stamp** — GREEN requires mainnet, empty reasons, and a pinned
   engine; and the embedded colour must equal the stamp re-derived from
   the bundle's own journal/taint/pin/network/engine/seeds (pin age judged
   at run start, unknown pin time fails closed to YELLOW). Even a bundle
   whose stamp lie is honestly re-digested and re-signed with the genuine
   key fails here.
6. **Signature** — present (unless explicitly allowed unsigned),
   well-formed, fingerprint matches the embedded key, matches the pinned
   fingerprint/key when supplied, and verifies cryptographically.

## Trust model — honest fences

- **Hashes are tamper-evidence, not authenticity.** Anyone can forge a
  wholly new bundle with a self-consistent chain and digest. Verification
  detects edits after the digest was computed only against a `bundleId`
  pinned out-of-band, or a signature by a pinned key.
- **A signature proves key possession, not truth.** It shows the holder of
  the private key for `fingerprint` signed this exact bundle. It does not
  prove the run happened as recorded, the key was uncompromised, or
  `signedAt`/`createdAt` are trusted time (signer-asserted; no timestamp
  authority or transparency log). The stamp recomputation narrows what a
  lying signer can claim (the stamp must match the journal), but a signer
  can still fabricate a self-consistent journal from scratch.
- **Pin the fingerprint.** Without `expectedFingerprint` /
  `expectedPublicKey`, a valid signature only proves self-consistency of
  the embedded key; the verifier warns about this. Publish the fingerprint
  where the bundle cannot rewrite it (repo variable, release notes,
  submission text).
- **Unsigned is a downgrade.** Stripping the signature block is detectable
  only because verification requires a signature by default. If a workflow
  accepts unsigned bundles (`requireSigned: false`), it must pin
  `expectedBundleId` out-of-band or the digest proves nothing.
- **Engine identity is recorded, not re-measured.** Offline verification
  checks the pin-trust label against the compile-time pin table; it cannot
  re-hash a binary it does not have, and `suiForkVersion`/`arch` are
  creator-asserted strings bound by digest/signature, not independently
  attested. Run records do not carry arch/platform, so
  `bundleFromRunRecord` defaults must be overridden for cross-machine runs.
- **Tx bytes are hashed, not included.** `txBytesHash` binds the exact
  bytes the creator hashed; the bundle does not carry the bytes, so a
  reviewer cannot re-execute from the bundle alone — rerun needs the PoC
  plus the reproducible inputs (pin, network, config, seeds). Legacy
  journals without tx-bytes hashes bundle as `txBytesHash: null`, which is
  disclosed, never invented.
- **Config completeness is the caller's.** The bundle binds whatever
  config snapshot it is given; the run-record snapshot is only
  `{whale, port, network}`. A bundle is only as reproducible as the config
  put into it.
- **Fork fidelity limits still apply.** A verified GREEN bundle is
  evidence at the pin on a locally forked state — consensus/ordering,
  validator set, epoch advance, randomness, economics, and the other
  non-guarantees in the fidelity footer are not proven by bundling.

## Tests

`test/wave11-evidence.test.mjs` generates a signed GREEN mainnet sample
bundle and runs the tamper matrix: mutation of journal/taint entries,
stamp colour/reasons/summary, every engine-identity field, every pin
field, network, config (including the bigint encoding), seeds, versions,
command, tests, provenance, tx digest/hash/index, signature
value/time/fingerprint/key, entry reordering (journal/taint/transactions),
truncation (journal/taint/chain/file text), insertion, field
deletion/addition, `bundleId`/digest/head/Merkle/count forgery, format and
version changes, and signature/integrity stripping — **every case must
fail**. Untampered signed bundles pass; wrong-key signatures fail against
the pinned fingerprint/key; a stamp lie re-signed with the genuine key
fails on recomputation.
