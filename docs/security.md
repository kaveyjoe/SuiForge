# Security model — loopback, replay, keys, and consent

SuiForge lets you execute transactions as any address against a copy of
mainnet state. That power is safe only because of where it runs and what
it refuses to touch. This document states the safety rails, why each one
exists, and — just as important — what they do **not** protect against.

The one-sentence version: **the fork keeps mainnet chain identity, so
SuiForge only ever talks to a loopback endpoint, never loads a real key,
and never lets the Sui CLI publish against the fork.**

## The replay hazard (why all of this exists)

A fork is not a separate network with its own chain-id. Sui transaction
data carries no chain-id, and the fork deliberately keeps mainnet chain
identity so that real packages, objects, and linkage behave identically.
The consequence: **a transaction built for the fork is replay-shaped for
mainnet.** If fork transactions could reach a real fullnode — or if a
real key signed a fork transaction that then leaked — the same bytes
could be valid on the real network wherever the referenced object
versions still line up.

Impersonation makes this sharper, not softer. Fork execution uses empty
signatures (`signatures: []`): the fork skips signature verification for
the asserted sender. On mainnet those same bytes would fail signature
checks — but a *signed* fork transaction (e.g. built by a wallet or CLI
that believes it is talking to mainnet) is a different story. The rails
below exist so that situation cannot arise through SuiForge.

## Rail 1: loopback only, mainnet refused

- The engine only ever binds a numeric loopback address: `127.0.0.1`
  by default, or `::1` when explicitly requested. `localhost` input is
  canonicalised to `127.0.0.1` before use, so no DNS/hosts lookup ever
  decides where the fork binds or where transactions are sent. There is
  no host configuration key that can widen this; a non-loopback bind
  address is refused in the engine adapter's constructor, before
  anything is spawned.
- Every SDK/CLI entry point asserts the RPC endpoint is loopback
  **before** a client exists and before any transaction can be built or
  sent. `createFork({ rpcUrl })` in attach mode runs
  `assertLoopbackRpc` first; owned mode asserts the engine's own URL.
- The allowlist is exactly `127.0.0.1`, `localhost`, `::1` over
  http/https, and the endpoint actually used is the canonical form
  (`normalizeLoopbackRpcUrl`): numeric host, explicit port, no
  credentials/query/fragment. Exotic spellings the URL parser
  normalises to loopback (`2130706433`, `0x7f.0.0.1`, `127.1`,
  unicode/IDNA forms of `localhost`, `[0:0::1]`) therefore cannot
  reach a downstream parser in a different spelling than the one
  checked. Mainnet fullnodes, LAN addresses, `0.0.0.0`, `[::]`,
  other `127.0.0.0/8` addresses, port 0, URLs carrying credentials, a
  query or a fragment, non-http schemes, and unparseable input are
  all refused with `MainnetRefusalError`. There is no override flag.
  Redirects are never followed off the asserted endpoint
  (`redirect: 'error'` on the transport).
- This is covered by a regression test: pointing the SDK at
  `https://fullnode.mainnet.sui.io:443` must refuse and send zero
  transactions. `suiforge doctor` also checks the configured port's
  loopback binding.

What this does not do: it does not stop *other* tools on your machine
from talking to mainnet, and it does not make a fork endpoint safe to
expose. Do not port-forward, tunnel, or reverse-proxy a fork RPC to
anyone else — whoever can reach it can impersonate any address on your
fork copy. Loopback is the boundary; keep it that way.

## Rail 2: no real keys, ever

- Impersonation needs no keystore, and SuiForge never loads one. There is
  no code path that reads `~/.sui/sui_config`, a mnemonic, or a private
  key, and no signing operation: execution is empty-signature against
  the fork.
- Keep it that way in your own PoC code. Do not import a real keypair
  "just to sign one transaction properly" — on a fork there is nothing
  to sign properly, and a signed fork transaction is exactly the replay
  artifact Rail 1 exists to prevent. Ephemeral attacker addresses are
  fresh random addresses funded from a seeded whale; they have no keys
  and need none.
- If a tool asks you to connect a wallet to the fork, stop. Wallets
  hardcode networks; SuiForge makes no wallet-connectivity claim in
  this release.

## Rail 3: `Published.toml` protection

Never run `sui client publish` or `sui client upgrade` against a fork.
The Sui CLI believes the fork *is* mainnet (same chain identity) and can
overwrite your real `Published.toml` `[mainnet]` entry — corrupting your
mainnet deployment record while you think you are touching only a local
fork. It can also try to spend real gas if pointed at a real endpoint.

SuiForge's publish path is built to make this unnecessary and to catch
accidents:

- The Sui CLI is used as a **compiler only**:
  `sui move build --dump-bytecode-as-base64 --no-tree-shaking
  --build-env mainnet`. `--no-tree-shaking` matters: tree-shaking makes
  RPC calls, and a compile must not talk to an RPC endpoint.
  (`--build-env mainnet` is retried without the flag only when an older
  CLI rejects it; real compile errors surface.) Builds are **not**
  network-free in general: a `Move.toml` git dependency makes the
  compiler clone/fetch code into the Move package cache before
  compiling. SuiForge scans `Move.toml` transitively through local
  path dependencies pre-build, warns prominently on stderr and
  journals the warning, and refuses before compiling under
  `SUIFORGE_OFFLINE=1`. Treat a git dependency in a cloned PoC repo
  as code your machine will fetch and compile.
- The Publish/Upgrade PTB is built and submitted by SuiForge itself, over
  the fork's loopback gRPC endpoint, via empty-signature execution.
- Publish records go to `.suiforge/Pub.fork.toml` by default. An
  explicit `recordPath` is allowed, but it is **refused before any
  compilation or execution** if it names `Published.toml` (any case),
  resolves to it through a symlink, is a hardlink to it, or is any
  multi-linked file (another name for the same inode cannot be
  proven not to be some package's `Published.toml`) — and a
  leaf-symlink record target (including a planted
  `.suiforge/Pub.fork.toml -> ../Published.toml` in a cloned repo) is
  never followed. There is no opt-out; pass `recordPath: null` to skip
  recording.
- As a guard, `buildPackage()` hashes `<package>/Published.toml` before
  and after compilation — including when compilation itself fails —
  and **throws if compilation created or modified it**, telling you to
  restore it from version control and report the incident. This turns
  a silent corruption into a loud failure. (The hash reads the file;
  SuiForge never writes it, and deliberately does not auto-restore it:
  rewriting your file would be another write through a possible link.)
- A package published on the fork exists only on the fork. Its ID,
  versions, and digests are fork-local artifacts (fidelity N9) — do not
  commit `.suiforge/Pub.fork.toml` as a deployment record.

## Rail 4: engine binary integrity

`suiforge engine pull` downloads Mysten's `sui-fork` binary from the
digest-pinned `mysten/sui-tools` image over the Docker Hub registry API
(no Docker required) and verifies sha256 before installing: on both
linux/x64 (`mainnet-v1.85.3`) and linux/arm64 (`mainnet-v1.85.3-arm64`)
the manifest digest, the layer digest, and the extracted binary's own
sha256 are checked against compile-time pins, and a moved tag is
refused rather than installed. Pull writes a `sui-fork.json` install
record beside the binary (tag, digests, platform/arch, pull time) and
refuses non-Linux platforms outright — the upstream binary is a Linux
ELF, and installing it on macOS/Windows only to report success would
be a lie. Supply a native build via `$SUIFORGE_ENGINE` there, or run in
a Linux VM/container/CI.

Verification does not stop at install time. Engine discovery order:
explicit path, `$SUIFORGE_ENGINE`, `.suiforge/bin/sui-fork`,
`~/.suiforge/bin/sui-fork`, `sui-fork` on `PATH` — but the last three
are *ambient* locations, and an ambient binary is executed only when
its sha256 matches the compile-time pin for this platform. A planted
`.suiforge/bin/sui-fork` in a cloned repo therefore never runs: not on
`start`, and not on mere `doctor` / `engine status` / `status` probes
either. Ambient symlinks and group/other-writable binaries or bin
directories are refused, a present install record that disagrees with
the pin fails closed, and a mismatch never falls through to the next
candidate. The refusal names the two remedies: `suiforge engine pull`
to reinstall the pinned binary, or `SUIFORGE_ENGINE=/path/to/sui-fork`
to explicitly trust a file you named.

Explicit/`$SUIFORGE_ENGINE` binaries are user-named and trusted as-is
(native builds, locally built engines) — explicitly labelled
**untrusted-by-pin** (`trust: 'untrusted-by-pin'` on the resolved
binary, `engineBinaryTrust` in the run record, a warning block and
`trust=untrusted-by-pin` row in the report): trusted because you
named it, never because the pin vouches for it. An untrusted-by-pin
binary caps the stamp at YELLOW (never GREEN), as does an unknown or
malformed pin status; report regeneration re-derives the label from
source/sha256/pinned and cross-checks the sha256 against the
compile-time pins, so a record claiming `pinned` over a non-pin
digest grades untrusted-by-pin/YELLOW, and `writeRunRecord` refuses
to persist such a claim. On attach, the currently resolved binary is
claimed in the record only when a belonging `state.json` records the
same sha256 — otherwise the running engine is unknown and labelled
untrusted-by-pin. Their sha256 and source are recorded in
`state.json` and run records so a report never quotes the pin for a
non-pin binary, and `$SUIFORGE_ENGINE_SHA256` can pin one in CI. The spawned engine also receives an environment allowlist
(`PATH`, `HOME`, locale, `RUST_*`, proxy/CA vars), never your whole
shell environment.

Verification is repeated at exec time, not only at resolution: every
engine execution (start spawn, status/warp/advance, `--version`
probes in doctor/health/`engine status`, the pull probe) re-hashes
the binary from the exact file descriptor it is about to execute
(cache bypassed) and refuses if the digest no longer matches the
resolved claim. On Linux the pinned ELF is executed via
`/proc/self/fd/<fd>` (argv0 set to the real path), so renaming a
different file over the path between that hash and `execve` cannot
substitute it. The hash cache itself is keyed by the opened file's
fstat identity, so a swap during hashing cannot poison it.

Honest fences: script wrappers and non-Linux binaries cannot fd-exec
portably (a shebang interpreter re-opens the path), so they exec by
path after a synchronous identity recheck with no await before spawn;
and in-place modification of the verified inode itself remains
possible for a writer who already has write access to the binary.
The exec gate therefore refuses — for every source, explicit/env
included — a group/other-writable binary, a binary owned by neither
your uid nor root, and (exec-by-path fallback) a parent directory
another user can rename entries in (sticky-bit directories such as
`/tmp` are exempt: only the owner can rename there). Copy a
user-named binary into a directory only you can write and
`chmod go-w` it, or pull the pinned engine. The remaining writer is
the same uid (or root) — someone who could ptrace the process
anyway; POSIX ACLs and ancestors above the parent directory are not
checked, and Windows mode bits carry no such meaning. The planted-checkout, replaced-after-pull, and other-user
replacement cases are closed. `suiforge doctor` reports the binary's
source, sha256, and pin match (or the refusal); the programmatic
`checkEngineHealth` board additionally reports format/arch and
version. A named-but-broken binary (`$SUIFORGE_ENGINE` set but not
executable) is reported broken rather than silently falling through
to a different binary — running a different engine than the one you
named would invalidate the pin your report quotes.

## Rail 5: run-record integrity hash-chain

Run records (`.suiforge/runs/run-*.json`, schema v2) carry an
`integrity` block: a sha256 hash-chain over the journal entries and
a second over the taint entries (each link hashes the previous
link, the entry index, and the entry's canonical serialization;
both chains start from a genesis bound to the run id, start time,
and schema version), plus a `recordDigest` over the whole record
except the integrity block itself — journal, taint, seed manifest
(actual and requested), pin fields, tests, balances, command,
stored stamp, engine provenance, title/summary — and both chain
heads and entry counts. `writeRunRecord` computes it (any
caller-supplied chain is recomputed, never trusted);
`readRunRecord` verifies it and refuses a tampered record outright;
report regeneration verifies independently and forces the stamp RED
with an integrity-failure watermark. Editing, deleting, inserting,
or reordering a journal/taint entry — including deleting the entry
together with its chain link, or deleting the whole integrity
block from a v2 record — is detected, as is editing any other
covered field. Canonical serialization (sorted keys, JSON
normalization) makes verification stable across a JSON round-trip
and file key order/whitespace.

Pre-v2 records without a chain remain readable for backward
compatibility, graded exactly as before, but every regenerated
report marks them **unverified-legacy**: their contents cannot be
checked for post-run edits.

Honest boundary: this is tamper-**evidence**, not authenticity.
Unsigned, anyone can forge a wholly new record
with a self-consistent chain and digest, and downgrading a v2
record to a legacy-looking one (schema version edited down, chain
removed) is caught only by the unverified-legacy marking, not
prevented. Verification detects edits made after the digest was
There is no signing key, so anyone can forge a wholly new record
with a self-consistent chain and digest. Downgrading a v2 record
removed) is detected and fails closed RED while the record still
claims a suiforge version that always writes v2+chain (>= 0.1.2);
stripping that version claim too is indistinguishable from a
genuine pre-v2 record and is caught only by the unverified-legacy
marking, not prevented. Verification detects edits made after the digest was
computed only against a digest/head the reviewer trusts out-of-band
— quoted in the original report, a commit, or a submission. It
never proves the run happened. Reviewers who care should compare
the digest printed in the report against such a trusted copy.

## Rail 6: optional Ed25519 record signing (authenticity)

The hash-chain above is tamper-evidence, not authenticity: unsigned,
anyone can forge a wholly new self-consistent record (verified
against 0.1.2 — a fabricated record written with `writeRunRecord`
reads back `verified`). Signing closes that gap when a reviewer
needs to know *who* attested to a record. It is **optional and
additive within schema v2**: no key configured = unsigned record,
valid exactly as before, labelled **unsigned** in every report and
CLI summary. Unsigned is never silently upgraded, and a
configured-but-broken key fails before the run/record is written —
never a silent unsigned fallback.

With a key, `writeRunRecord` (and CLI `test`/`run`) adds a
`signature` block: Ed25519 over the canonical serialization of the
whole record except the signature block — integrity chain and
record digest included — plus signer metadata (algorithm, version,
public key, fingerprint, `signedAt`), domain-separated as
`suiforge:run-record-signature:v1`. The record carries the public
key (SPKI DER, base64), the signature (base64), and the signer
**fingerprint** (sha256 of the SPKI DER, hex). The private key is
never stored in the record/report, logged, or echoed in errors.
`readRunRecord` and report regeneration verify a present signature
and fail closed (refusal / RED + signature-failure watermark) on
any post-signing edit — including an edit whose hash-chain was
recomputed self-consistently, which is exactly the forgery the
chain alone cannot catch. Caller-supplied signature blocks are
stripped at write, never trusted.

Key sources (exactly one; unencrypted PKCS#8 PEM or base64 DER):

- CLI: `SUIFORGE_SIGNING_KEY_PATH=/path/to/key.pem` (key file), or
  `SUIFORGE_SIGNING_KEY_ENV=NAME` where `NAME` is another env var
  holding the key (CI secret; literal `\n` PEM escapes accepted).
  Both set is an error.
- API (`suiforge/report`): `writeRunRecord(dir, rec, { signingKey |
  signingKeyPath | signingKeyEnv })`, plus `signRunRecord`,
  `verifyRecordSignature`, `signerFingerprint`,
  `recordSigningOptionsFromEnv`.

### CI attestation guidance

1. Generate a dedicated Ed25519 key per signing identity (repo /
   release line), never a personal or chain key:
   `openssl genpkey -algorithm ed25519 -out suiforge-signing.key`,
   `chmod 600`. Store it only in the CI secret store; inject as a
   file (`SUIFORGE_SIGNING_KEY_PATH`) or secret env var
   (`SUIFORGE_SIGNING_KEY_ENV`). Never commit it, print it, or pass
   it on a command line.
2. **Pin the fingerprint out-of-band** — a repo variable, release
   notes, or the submission itself, obtained through a channel the
   record author cannot rewrite. Verification against the embedded
   public key alone proves only that *some* key signed; a forged
   record re-signed with an attacker's key verifies embedded and
   fails only against the pinned fingerprint.
3. Verify in a separate job/step that does **not** hold the private
   key, with policy enforced:
   `SUIFORGE_REQUIRE_SIGNED_RECORD=1
   SUIFORGE_EXPECTED_SIGNER_FINGERPRINT=<pinned hex> suiforge report`
   (or `readRunRecord(path, { requireSigned: true,
   expectedFingerprint })`). Requiring a signature is what catches
   signature stripping (downgrade to unsigned); without a policy,
   unsigned remains valid-by-design for local runs.
4. Rotate by generating a new key and updating the pinned
   fingerprint through the same out-of-band channel; treat any
   record signed by a retired/compromised fingerprint as unsigned.
   There is no revocation list or transparency log — the pin *is*
   the trust root, so protect its update path like a release key.
5. Honest boundary: a verified signature proves the key holder
   signed this exact record. It does not prove the run happened as
   recorded, the CI machine was honest, the key was uncompromised,
   or `signedAt` is trusted time (signer-asserted; no timestamp
   authority). Signing attests to the record, not to mainnet
   exploitability — the stamp and fidelity footer still govern
   that claim.

## Rail 5: seed manifest vs actual state
## Rail 6: seed manifest vs actual state

Seeds are a boot-time claim, not proof. On a fresh boot (owned
`createFork`, CLI `suiforge start`; adopted/resumed forks are exempt
because they may have consumed seeded objects since boot) SuiForge
verifies every seeded **object** against actual fork state after boot
— present, with a well-formed version/digest, and matching
`expectedSeedObjects` pin refs when supplied — and stops the engine
and throws `SeedIntegrityError` listing every problem rather than
handing out a fork with partial protocol state. Seeded addresses are
not presence-checked (an address may legitimately enumerate empty).
This proves the seeded objects landed; it cannot prove protocol
completeness (dynamic-field children, owned-object closure), because
fork enumeration is seed-bounded — seed those children explicitly.
The static seed closure (`suggestSeedClosure`) likewise fails closed:
unrecognised PTB input shapes make `ok: false` instead of silently
shrinking the suggested seed set.

## Impersonation and consent

Impersonation manufactures consent (fidelity N7). `fork.as(addr)` can act
as a multisig, a zkLogin account, a timelock, or an UpgradeCap holder,
because no signature, proof, threshold, or waiting period is checked —
only Move-level ownership/capability semantics for the asserted sender.

Rules that follow:

- **Setup vs. exploit is a claim you make.** Tag phases honestly
  (`fork.phase('setup')` / `fork.phase('exploit')`). The taint journal
  records every impersonate/deal/warp/advance and every impersonated
  execute with its phase; the stamp and the report watermark are graded
  from that journal, fail-closed. See [fidelity.md](fidelity.md).
- **List impersonated addresses in anything you file.** The report does
  this from the taint log; if the log does not name them, the report is
  incomplete.
- **Impersonating a victim to arrange a position is setup; impersonating
  them as the attack is RED.** If the exploit only works when the victim
  signs something they would never sign, you have a payout path, not a
  permissionless exploit.
- **Never impersonate on mainnet tooling.** There is no legitimate
  reason to point empty-signature execution at anything but your local
  fork — and SuiForge's loopback rail means you cannot do it through
  SuiForge anyway. Do not try to route around it.

## Trust boundary: custom RPC clients and in-process PoCs

Two boundaries decide what a SuiForge stamp/report actually proves.
Both are about *who produced the evidence*, not about the fork.

**Custom RPC client = client-asserted evidence.** The stock client is
a `SuiGrpcClient` SuiForge constructs itself on the asserted-loopback
`rpcUrl` (redirects refused). Anything else — `createFork({ client })`,
`new Fork({ client })`, or assigning `fork.client = …` mid-run,
including a `SuiGrpcClient` you built yourself — is a **custom
client**: SuiForge did not verify its endpoint or transport, and a
custom client can fabricate digests, balances and effects without
touching the fork engine at all. Custom-client use is therefore
disclosed, never silent:

- journal-logged as kind `custom-client` at injection/assignment,
  and every `execute` through it carries `customClient: true`;
- latched on `fork.customClientUsed` (restoring the stock client
  does not retro-verify earlier evidence) and written into the run
  record as `customClientUsed`;
- printed prominently in the report (banner after the stamp, an
  "RPC client" row in the pinned environment, and a
  does-not-prove bullet);
- **the stamp is capped at YELLOW** — GREEN means engine evidence at
  the pin, and client-asserted evidence is not that. YELLOW, not
  RED: RED is reserved for privileged exploit steps, and a custom
  client may be a benign wrapper (logging, retries) around the real
  loopback endpoint. This is the same unverified-provenance grading
  as an unpinned engine binary or an unknown seed manifest. Rerun
  with the stock client for a GREEN-eligible run. A journal
  `custom-client` entry caps the stamp even if a record claims
  `customClientUsed: false` — journal evidence wins over the flag.

The client itself is private (SFR-01): `fork.client` is write-only
(reading it is `undefined`), so there is no silent raw path around
`Actor.execute`. The disclosed escape hatch `fork.rawClient()`
returns the live client but is journal-logged (`raw-client`),
latched (`rawClientUsed`/`customClientUsed`), disclosed in the
report, and caps the stamp at YELLOW. Use the instrumented reads
(`fork.balance(s)`/`getObject(s)`/`ownedObjects`/`coins`/`gasCoins`/
`listDynamicFields`/`balanceProxy`) and `Actor.execute` for anything
the report should claim as GREEN.

**PoC code runs in-process, unsandboxed — the stamp is not proof
against a malicious PoC author.** The runner `import()`s fork tests
into the CLI process and hands them the live `Fork` object. That is
deliberate (PoCs build `Transaction`s, call arbitrary `fork.*`
helpers, publish packages), and it means a PoC is arbitrary Node.js
with your filesystem, network and credentials. Frozen taint/journal
views stop casual history-rewriting (`fork.taint.length = 0` throws);
they cannot stop in-process code that uses `fork.rawClient()`
(journalled/YELLOW, but still raw), calls the
public journal APIs, or simply writes its own record. There is no
worker/child-process isolation mode: a child process under the same
user would give crash isolation only — same filesystem, same network,
same credentials — while requiring an IPC proxy for the whole
Fork/Actor/Transaction surface, so it would look like a sandbox
without being one. Real isolation is an OS boundary, and it is
yours to provide:

- run untrusted PoCs in a disposable container/VM or as a separate
  unprivileged user, with no keys, tokens or cloud credentials
  reachable, and network egress denied except the loopback fork
  engine (and the engine's own upstream seed fetch);
- a reviewer must **rerun the PoC themselves** with the stock client
  in a clean environment — a submitted report/record alone never
  proves the run happened as recorded;
- review PoCs you did not write before running them, exactly as you
  would any exploit code.

## What SuiForge does not protect against

- **Your own code.** A PoC script is arbitrary Node.js running with your
  privileges, in-process and unsandboxed (see "Trust boundary" above).
  SuiForge cannot stop it from reading files, calling mainnet RPCs
  directly, or signing with a key you hand it. Review PoCs you did not
  write before running them, exactly as you would any exploit code;
  run untrusted ones in a disposable container/VM.
- **A compromised or malicious engine binary you name yourself** via
  an explicit path or `$SUIFORGE_ENGINE`. Ambient locations
  (`.suiforge/bin`, `~/.suiforge/bin`, `PATH`) are digest-checked
  against the compile-time pin before execution; a binary you
  explicitly point SuiForge at is your responsibility (its sha256 is
  recorded, and `$SUIFORGE_ENGINE_SHA256` can pin it).
- **Network exposure you create.** Tunnels, port forwards, shared CI
  runners, and `0.0.0.0` proxies in front of the fork RPC all defeat the
  loopback boundary. The fork RPC is an unauthenticated impersonation
  endpoint for whoever can reach it.
- **Fork artifacts quoted as mainnet facts.** Post-fork digests,
  versions, checkpoints, validator reads, and randomness outcomes are
  not mainnet evidence (N2/N4/N9). The report footer says so; do not
  strip it when filing.
- **Stale-pin filings.** A PoC against an old checkpoint may already be
  fixed, drained, or reconfigured on mainnet (N10). Re-pin and rerun
  before filing; the stamp downgrades stale pins to YELLOW for this
  reason.

## Checklist before filing a fork PoC

1. Stamp is GREEN, or YELLOW with every setup cheatcode explained as
   permissionlessly obtainable. RED is labelled path-only.
2. Pin is fresh (re-pinned and rerun, not just re-stamped).
3. Impersonated addresses are listed; none of them is load-bearing in
   the exploit phase unless the report says so.
4. No balance/drain claim rests on an unseeded enumeration (N8).
5. Nothing in the report quotes fork-local digests/checkpoints,
   validator data, or randomness outcomes as mainnet facts.
6. `Published.toml` in any package you published from is untouched
   (`git status` clean); fork publish records stayed in
   `.suiforge/Pub.fork.toml`.
7. The fidelity footer is intact in the filed report.
8. Record integrity is **verified** (not unverified-legacy, never
   FAILED), and the digest in the report matches the record you
   produced — ideally quoted somewhere a later editor cannot rewrite.

## See also

- [fidelity.md](fidelity.md) — guarantees, non-guarantees, stamp
  grading.
- [troubleshooting.md](troubleshooting.md) — `MainnetRefusalError`,
  `Published.toml` guard trips, port conflicts, engine arch problems.
- [troubleshooting.md](troubleshooting.md#faq) — publish, deal/minting, macOS, npm status.
