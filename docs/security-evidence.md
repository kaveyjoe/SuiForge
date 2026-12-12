# Security evidence — records, provenance, and verification

SuiForge by SuiZero. This guide explains what a SuiForge run record proves,
what it does not, and how a reviewer verifies one — for bug-bounty triagers,
auditors, and anyone asked to trust a fork PoC they did not run.

> Exact state, exact execution — not exact network, time, randomness, or economics.

Evidence in SuiForge is layered, and the layers must not be conflated:
the **stamp** grades permissionlessness, the **journal/taint** records
provenance, the **integrity chain** detects post-write edits, the optional
**signature** attests who signed the record, and the **engine pin** identifies
the binary that executed. No layer proves the others' claims.

> **Wave 11 (0.1.5):** `suiforge/evidence` ships the content-addressed,
> Ed25519-signed evidence bundle and offline `suiforge verify`
> described near the end. Tamper-evidence is relative to a pinned
> bundle id / signer fingerprint — it proves the bundle was not altered
> after sealing, not that the run happened.

## What a run record contains

Every `suiforge test` / `run` writes a schema-v2 run record
(`.suiforge/runs/run-*.json`) and a Markdown report beside it. The record
carries, among other fields:

- **Pin:** network, checkpoint, actual forked-at checkpoint, requested
  checkpoint, and the pinned checkpoint's own timestamp. Only mainnet can
  stamp GREEN; testnet/devnet cap at YELLOW and prove nothing about mainnet.
  A stale pin (older than 24h) or unknown pin age stamps YELLOW.
- **Seeds:** the actual seed manifest of the fork that ran (addresses and
  objects), the requested manifest, seed verification outcome, and a
  state-completeness indicator (seeded-enumerated vs unknown/incomplete,
  unseeded-read warnings, dynamic-field limits). An unknown manifest caps
  at YELLOW; a GREEN stamp over unseeded state is still worthless.
- **Journal:** every execution — digest, sender, phase, status, targets,
  object inputs/changes (version/digest before/after), balance changes,
  event types, checkpoint before/after, dependency provenance, and an
  execution tier (below).
- **Taint:** every cheatcode — impersonate, deal, warp, advance, snapshot,
  revert, and fidelity taint (epoch, randomness, validator-read,
  denylist-read, bridge-read, dependency-unknown) — with phase and sequence
  numbers shared with the journal, so ordering across both logs is exact.
- **Phase provenance:** transitions, exploit→setup flip-flops, setup
  executions, privileged actions. Phase labels alone never make GREEN; a
  setup-labelled cheatcode interleaved between exploit steps stamps RED,
  and unreverted cheatcode state contaminates later tests (cap YELLOW).
- **Engine identity:** engine version, binary path/source, sha256, pinned
  flag, and trust label (`pinned` vs `untrusted-by-pin`). The pinned engine
  is digest-pinned per platform in compile-time pins; a user-named binary is
  trusted because the user named it, never because the pin vouches for it,
  and caps the stamp at YELLOW. Reports re-derive the label and cross-check
  the sha256 against the pins — a record claiming `pinned` over a non-pin
  digest grades untrusted-by-pin.
- **Rerun command:** the exact command that reruns the PoC, quoted verbatim
  in the report.

## The stamp, and execution tiers

The mainnet-equivalence stamp is computed from the journal and taint,
fail-closed: what cannot be classified cannot be verified permissionless.

- 🟢 **GREEN** — mainnet, at least one exploit-phase step, every exploit
  step plain permissionless execution, no setup cheatcodes, fresh pin,
  verified seed manifest, pinned engine, no detected
  randomness/system/epoch dependence. Evidence at the pinned checkpoint —
  not a mainnet guarantee. In practice, funding the attacker with
  deal/ephemeral is a setup cheatcode, so the common pattern stamps YELLOW;
  GREEN is for exploits run from an already-funded seeded account with no
  arrangement at all.
- 🟡 **YELLOW** — real path, but starting state, amounts, or timing may
  differ: cheatcodes confined to setup, stale/unknown pin, validator or
  deny-list read inside the exploit, non-mainnet network, attached fork,
  custom RPC client, unpinned engine, unknown seed manifest, or no
  exploit-phase steps recorded (nothing proven yet).
- 🔴 **RED** — payout path only, not proven permissionless: impersonation,
  deal, warp, advance, epoch, randomness, or bridge dependence inside the
  exploit phase; phase-flip laundering; unrecognised exploit-phase kinds;
  malformed journal entries; integrity or signature failure on regeneration.

**Oracle override = manufactured state caps the stamp**, like impersonation
and deal: a manufactured price written in setup caps at YELLOW, in the
exploit phase it is RED. Only a genuinely permissionless refresh at pin-time
values can stay GREEN-eligible, and the record must show which case applied.
(Wave 11 (0.1.5) oracle manipulation records carry this by name;
today it is enforced via the impersonation taint that usually performs the
write, plus manual `logTaint` — reviewers should check the report states the
price source explicitly.)

Execution tiers grade how sender consent was established, weakest to
strongest: `asserted-sender-impersonation` (empty signatures, consent
manufactured, never GREEN-eligible), `fresh-attacker-controlled`,
`permissionless-entry` (shared/system inputs only), and `real-signed-tx`
(real Ed25519 signature over the exact tx bytes, verified before submission
— the highest evidence). Impersonation must never be read as permissionless
entry.

## Integrity: tamper-evidence

Schema-v2 records carry an `integrity` block: a sha256 hash-chain over the
journal entries and a second over the taint entries (each link hashes the
previous link, the index, and the entry's canonical serialization; genesis
bound to run id, start time, schema version), plus a `recordDigest` over the
whole record except the integrity block — pin fields, seed manifests,
tests, balances, command, stored stamp, engine provenance, everything — and
both chain heads and counts.

- `writeRunRecord` computes it; caller-supplied chains are recomputed, never
  trusted.
- `readRunRecord` verifies and refuses a tampered record outright.
- Report regeneration verifies independently, recomputes the stamp from the
  journal (stored stamps are never trusted), and forces RED with an
  integrity-failure watermark on failure.
- Editing, deleting, inserting, or reordering any covered entry or field is
  detected, including deleting the integrity block from a record claiming a
  version that always writes one.
- Pre-v2 records without a chain remain readable but are marked
  **unverified-legacy** in every report.

Honest boundary: this is tamper-**evidence**, not authenticity and not
immutability in the strong sense. Unsigned, anyone can forge a wholly new
record with a self-consistent chain and digest. Verification detects edits
made after the digest was computed only against a digest/head the reviewer
trusts out-of-band — quoted in the original report, a commit, or a
submission. It never proves the run happened.

## Signing: authenticity, with key trust stated plainly

Optional Ed25519 record signing (additive within schema v2) closes the
"who attested to this?" gap. No key configured = unsigned record, labelled
unsigned in every report and CLI summary, never silently upgraded. A
configured-but-broken key fails before the record is written — never a
silent unsigned fallback.

With a key, the record carries a `signature` block: Ed25519 over the
canonical serialization of the whole record except the signature block
(integrity chain and digest included) plus signer metadata,
domain-separated as `suiforge:run-record-signature:v1`. The record carries
the public key (SPKI DER, base64) and the signer **fingerprint** (sha256 of
the SPKI DER, hex). The private key is never stored in the record/report,
logged, or echoed in errors.

Key sources (exactly one): `SUIFORGE_SIGNING_KEY_PATH` (key file) or
`SUIFORGE_SIGNING_KEY_ENV=NAME` (env var holding the key, for CI secrets);
API equivalents in `suiforge/report` (`writeRunRecord` options,
`signRunRecord`, `verifyRecordSignature`, `signerFingerprint`,
`recordSigningOptionsFromEnv`).

Reviewer policy is what makes signing meaningful:

1. **Pin the fingerprint out-of-band** — release notes, a repo variable, the
   submission itself — through a channel the record author cannot rewrite.
   Verification against the embedded public key alone proves only that
   *some* key signed; a forged record re-signed with an attacker's key
   verifies embedded and fails only against the pinned fingerprint.
2. **Require a signature** where authenticity matters
   (`SUIFORGE_REQUIRE_SIGNED_RECORD=1` +
   `SUIFORGE_EXPECTED_SIGNER_FINGERPRINT=<pinned hex>` for
   `suiforge report`, or `readRunRecord(path, { requireSigned: true,
   expectedFingerprint })`). Requiring one is what catches signature
   stripping; without a policy, unsigned remains valid-by-design for local
   runs.
3. **Verify away from the private key**, in a separate job/step that does
   not hold it.
4. **Rotate through the same out-of-band channel.** There is no revocation
   list or transparency log; the pin is the trust root, so protect its
   update path like a release key. Treat records signed by a
   retired/compromised fingerprint as unsigned.

Signing-key trust, stated plainly: a verified signature proves the holder of
the private key corresponding to the pinned fingerprint signed this exact
record. It does not prove the run happened as recorded, the machine was
honest, the key was uncompromised, or `signedAt` is trusted time (it is
signer-asserted; there is no timestamp authority). Signing attests to the
record, not to mainnet exploitability — the stamp and fidelity footer still
govern that claim. Use a dedicated Ed25519 key per signing identity, never a
personal or chain key; store it only in the secret store; never commit it,
print it, or pass it on a command line.

## Reproducing a run

The record carries pin, seeds, engine identity, and the exact rerun command,
so a reviewer with the PoC source and config can re-pin and re-run.
Reproduction is partial today, honestly: upstream checkpoint retention is
still required (aged pins age out), the config snapshot in the record is not
the whole config, and PoC source bytes are not bound into the record digest.
Re-pin fresh, re-run, and compare stamp, digests, and exact deltas — amounts
at a later checkpoint will differ, and the report must say so.

## Wave 11 (0.1.5): evidence bundle + `suiforge verify`

Intended additions, described generically until they land:

- **Evidence bundle** — one self-describing artefact binding the run record,
  generated report, PoC source, config, and seed manifest together, so the
  reproducible inputs travel with the record instead of beside it, and the
  bundle digest covers all of them.
- **`suiforge verify`** — one reviewer command over a record or bundle:
  integrity-chain and digest verification, signature policy (require-signed
  and pinned fingerprint), stamp recomputation from journal/taint, engine
  pin cross-check, and a non-zero exit on any failure. Today the same checks
  exist at library level (`readRunRecord`, `verifyRecordIntegrity`,
  `verifyRecordSignature`) and implicitly in `suiforge report`; the command
  makes them one explicit, exit-coded gate.

Neither changes the ceilings above: an unsigned bundle remains forgeable
wholesale, and a signed bundle attests to its contents, not to mainnet
truth. "Immutable" in SuiForge means tamper-evident and optionally signed —
never "cannot be forged".

## Honest fences — what evidence does not prove

- **Not network, time, randomness, or economics.** No ordering/congestion,
  no epoch advance, frozen/predictable randomness, pin-time prices and
  liquidity. A GREEN stamp does not repeal any of these; see
  [fidelity.md](fidelity.md) non-guarantees.
- **Manufactured oracle state caps the stamp** (setup YELLOW, exploit RED);
  a payout proven only at a manufactured price is a payout-path proof.
- **The stamp judges the journal, not the chain.** It cannot see unrecorded
  privilege, unseeded reads, or stale oracles. Check state completeness,
  seed verification, and price sources alongside the colour.
- **Integrity ≠ authenticity ≠ truth.** Chain detects post-write edits
  against a trusted digest; signature attests a key holder signed; neither
  proves the run happened as recorded.
- **Engine identity is part of the claim.** `untrusted-by-pin` evidence is
  user-named-binary evidence and caps at YELLOW; never quote the pin for a
  non-pin binary.
- **Custom clients and attached forks cap at YELLOW.** Evidence through an
  injected RPC client is client-asserted, not engine-verified; pre-attach
  state is unproven.

## Reviewer checklist

1. Mainnet? Pin fresh, forked-at equals requested, pin timestamp present?
2. Seed manifest verified, state completeness clean, watched objects seeded?
3. Stamp colour and reasons — and do the reasons match the journal you can
   see? Execution tiers permissionless or signed, not impersonated, in the
   exploit phase?
4. Price sources stated: permissionless refresh at pin-time values, or
   manufactured override (capped) — and is the cap reflected in the stamp?
5. Engine `pinned` with a pin-matching sha256, or honestly
   `untrusted-by-pin`?
6. Integrity verified; digest matches a copy trusted out-of-band?
7. If signed: fingerprint pinned out-of-band, signature required by policy,
   verified away from the private key?
8. Exact deltas asserted (balances, versions/digests, events, aborts), and
   the claim worded to exactly what the exploit phase executed?

## See also

- [exploit-reproduction.md](exploit-reproduction.md) — producing the PoC
  this evidence describes.
- [security.md](security.md) — loopback rail, replay hazard, engine binary
  integrity, record integrity and signing rails in full.
- [cheatcodes.md](cheatcodes.md) — phases, taint journal, stamp rules
  exactly as computed.
- [fidelity.md](fidelity.md) — guarantees, non-guarantees, coverage matrix.
