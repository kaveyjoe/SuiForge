# Changelog

All notable changes to SuiForge are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.5] - 2026-12-12

By SuiZero. Advanced exploit reproduction + security evidence,
demonstrated against locally forked Sui mainnet state at pinned
checkpoints. Exact state, exact execution — not exact network, time,
randomness, or economics. Only mainnet can stamp GREEN; labels alone
never GREEN.

### Added
- `suiforge/exploit`: liquidation boundary finder (exact
  last-safe/first-liquidatable bracket, monotonicity check, per-probe
  evidence), oracle manipulation records (price/staleness/confidence,
  before/after, taint caps), flash-loan PTB composition
  (borrow → logic → repay, repayment/fee/profit accounting),
  cross-object transition tracker, reproducible exploit scenarios,
  invariant framework, seeded PTB fuzzer with shrinking, ownership
  checks (classification, transitions, unauthorized-mutation harness,
  capability-leak scan), and shared-object contention modelling
  (interleaving explorer; sequential ordering model, not consensus).
- `suiforge/evidence` + `suiforge verify` CLI: content-addressed,
  Ed25519-signed evidence bundles (hash-chain + Merkle root, engine
  identity, reproducible inputs) with offline independent verification;
  stamp recomputed from the bundle's own journal. Tamper-evidence is
  relative to a pinned bundle id / signer fingerprint.
- Real-fork demonstrations: Navi liquidation boundary bracket
  (last-safe 2.999 / first-liquidatable 3.000 SUI vs 4 SUI collateral,
  pin 355078000), Scallop real-lender flash loan (10 SUI exact, fee
  0 MIST at pin, YELLOW), PTB fuzzing vs real Navi deposit PTB,
  invariants/cross-object/ownership/contention on real state,
  byte-identical scenario replay, evidence bundle verify/tamper.

### Fixed
- @mysten/sui 3.1.2 compatibility: core API renames
  (`listOwnedObjects({owner, include:{content}})`,
  `listDynamicFields`) with legacy-name fallback for custom clients;
  `getObject(s)` now requests content explicitly. Previously
  deal/ephemeral/coin enumeration broke at runtime on 3.x despite
  green unit tests.
- Oracle records: zero-price rendering, non-finite bps rejection,
  fake evidence digest / non-canonical spelling validation.
- Provenance-enum laundering and record-id collisions (SHA-256 ids);
  fake repayment / record tamper / mock receipt forgery pinned by tests.
- CI pack-smoke now imports and typechecks `suiforge/exploit` and
  `suiforge/evidence` from the installed tarball.

### Changed
- Dependencies reconciled with main: @mysten/sui 3.1.2,
  TypeScript ^7, @types/node ^26; homepage https://forge.suizero.xyz.
- Unknown provenance never grades GREEN (tightening).
- Node floor raised to >=22 (@mysten/sui 3.1.2 requires Node >=22);
  CI matrix is now Node 22/24.

### Fence (accepted for 0.1.5)
- Liquidation *execution* is not proven: boundary proven exact, but
  execution is unreachable honestly at current pins (Navi price
  validity 15s vs interest decay ~0.54yr to cross threshold; all
  reserves LTV below threshold; Suilend obligations scanned, none
  liquidatable). Documented, not faked.

## [0.1.4] - 2026-12-12

### Changed
- Project moved to the **suizero** GitHub organization:
  repository, bugs, and documentation links now point to
  [suizero/SuiForge](https://github.com/suizero/SuiForge)
  (old URLs redirect). Package metadata (repository, bugs,
  homepage, author) updated accordingly; attribution is
  SuiZero throughout.
- No functional or API changes in this release — version
  strings, links, and metadata only.

### Added
- Official SuiForge website under `website/` in the
  repository, for deployment at forge.suizero.xyz.

## [0.1.3] - 2026-12-12

### Fixed
- Phase provenance (SFR-02): phase transitions are journalled
  immutably with `phaseFrom`/`phaseTo` (redundant `fork.phase()` calls
  journal nothing), entries carry bound-phase `phaseSeq`, and
  `logTaint`/`logJournal` throw on phase relabels / forged
  transitions. With a journal supplied, GREEN requires a journalled
  transition to `exploit` proven before the first exploit step
  (labels alone never prove a step); a setup-labelled cheatcode
  contradicting the transition timeline without bound-phase proof
  stamps RED. Stamp `counts`/`phaseProvenance`, the run record
  (`phaseProvenance`) and the report summary disclose transition and
  flip-flop counts, setup-dependent evidence separated from exploit
  evidence, and every privileged action individually — GREEN/YELLOW
  included. Breaking: hand-built journals/records whose exploit
  steps have no journalled phase transition now stamp YELLOW
  (uncorroborated) instead of GREEN, and a setup-labelled cheatcode
  after the last exploit step with no flip back to `setup` journalled
  stamps RED instead of YELLOW.


### Added
- Optional Ed25519 run-record signing (SFR-03): `writeRunRecord`
  opts (`signingKey` / `signingKeyPath` / `signingKeyEnv`) and CLI
  `SUIFORGE_SIGNING_KEY_PATH` / `SUIFORGE_SIGNING_KEY_ENV` sign the
  whole record (integrity chain included); the record carries the
  public key, signature, and signer fingerprint (sha256 of SPKI
  DER). Unsigned records remain valid and are labelled unsigned;
  tampered signed records fail `readRunRecord`/report regeneration
  even with a recomputed hash-chain. New `suiforge/report` exports:
  `signRunRecord`, `verifyRecordSignature`, `signerFingerprint`,
  `recordSigningOptionsFromEnv`, `resolveRecordSigningKey`.
  `suiforge report` policy: `SUIFORGE_REQUIRE_SIGNED_RECORD=1` /
  `SUIFORGE_EXPECTED_SIGNER_FINGERPRINT=<hex>`. See
  docs/security.md Rail 6 (CI attestation guidance).


### Fixed — engine binary trust (Wave 10)
- User-supplied engine binaries are explicitly labelled
  **untrusted-by-pin** end to end (resolved binary, run record
  `engineBinaryTrust`, report warning + environment row) and cap
  the stamp at YELLOW. Report regeneration re-derives trust and
  cross-checks the recorded sha256 against the compile-time pins:
  a forged/absent/malformed `pinned` claim over a non-pin binary
  previously regenerated GREEN (and could print "matches
  compile-time pin"); it now grades untrusted-by-pin/YELLOW, and
  `writeRunRecord` refuses to persist the forged claim. Attach runs
  claim the resolved binary only when `state.json` records the same
  sha256.
- TOCTOU: the exec gate now refuses group/other-writable binaries
  (and, for script/non-Linux exec-by-path, writable non-sticky
  parent directories) and binaries owned by another uid for every
  source, not only ambient ones — an explicit 0777 script in a 0777
  directory previously executed, so another user could swap it
  between hash and exec. Sticky-bit directories (`/tmp`) still work.

### Breaking
- `fork.client` read access removed (SFR-01): the raw RPC client is
  private; reading `fork.client` returns `undefined`. Use the
  instrumented reads (`fork.balances/getObject/getObjects/
  ownedObjects/coins/gasCoins/balanceProxy`) or `fork.rawClient()`,
  which journals the access and caps the stamp at YELLOW.
  Assigning `fork.client = x` still installs a disclosed custom
  client (YELLOW cap).
- Hand-built journals/records with exploit steps but no journalled
  phase transition stamp YELLOW-uncorroborated, not GREEN (SFR-02).
- Legitimately hardlinked managed record/log files are refused
  (filesystem hardening).

### Added
- Execution tiers (SFR-04): asserted-sender impersonation vs
  fresh-attacker-controlled vs permissionless-entry vs
  real-signed-tx, enforced in stamp and tabled in reports;
  `fork.signedEphemeral()` / `fork.signedActor(keypair)` real
  Ed25519-signed execution path (highest evidence tier).
- `STATE_COMPLETENESS` in every record/report (SFR-05/06): seed
  manifest, seeded enumeration, unseeded-read warnings tracked
  during the run, dynamic-field limits; balance assertions on
  unseeded addresses warn, and throw in strict mode.
- Transitive Move dependency detection: post-execution
  effects/object-change/event signals and called-package linkage
  analysis; sensitive linkage (0x3/0xb) caps YELLOW, unknown
  linkage disclosed. Traceless reads remain undetectable (fenced).
- Performance: stamp interleaving and seed verification
  de-quadratized; bounded-concurrency object fetch;
  `scripts/bench-offline.mjs` + `docs/performance.md`.

### Fixed
- Cross-test contamination inheritance: un-reverted setup
  impersonation in one test can no longer launder a later test
  to GREEN (SFR-04).
- Report/stamp consistency (SFR-10): regeneration stamp equals
  CLI stamp; aggregate stamp keeps network summary; legacy
  downgrade of a >=0.1.2 record without integrity fails RED.
- Filesystem adversarial: hardlink alias/leaf-swap TOCTOU,
  BOM-hidden git dependencies, FIFO hangs, unbounded local-dep
  flood, lifecycle-lock symlink/FIFO, snapshot lock scope,
  planted symlink in dataDir.
- CI: e2e job includes wave9-network tests; timeouts,
  persist-credentials off, dependabot.

## [0.1.2] - 2026-12-12

**Huge update: multi-network support (mainnet / testnet / devnet)**
plus Wave 8 + Wave 9 adversarial hardening of SuiForge as
security-critical evidence infrastructure. Testnet fork execution is
proven live at a pinned checkpoint; devnet is implemented end-to-end
but cannot boot with pinned sui-fork 1.85.3 today (upstream protocol
146 > binary max 145 for the whole current devnet incarnation) and
fails with a named upstream-limit error — never faked. Only mainnet
can stamp GREEN; testnet/devnet cap at YELLOW with the network named.
Breaking changes are flagged inline (attach seed refusal, provenance
immutability, record schema v2 hash-chain, stricter read semantics,
custom-client YELLOW cap, attached/cross-test aggregate YELLOW caps,
loopback URL canonicalisation).


### Added
- Fidelity grading for DenyList (`0x403`) and Bridge (`0x9`):
  `Actor.execute` auto-journals `denylist-read` / `bridge-read` when
  a PTB detectably touches them (object inputs, `0x2::deny_list` /
  `0x2::coin::deny_list_*` / `0x2::coin_regulation` and bridge-package
  `0xb::*` / `0x2::bridge` targets; journal targets/object inputs and
  `denylist-read:` / `bridge-read:` detail markers grade the same).
  `denylist-read` is YELLOW in exploit like `validator-read` (real
  seeded state, updates frozen at the pin; interleaved setup-labelled
  stays YELLOW, never watermarks); `bridge-read` is RED in exploit
  like randomness/epoch (fictional bridge committee/limiter;
  interleaved setup-labelled is RED, watermarks). Both are YELLOW in
  setup and first-class kinds in the SDK, `TaintJournal`, stamp and
  report vocabularies.

### Added
- Run-record integrity hash-chain (record schema v2): `writeRunRecord`
  computes a sha256 hash-chain over the journal entries and a second
  over the taint entries (genesis bound to run id + startedAt +
  schema), plus a `recordDigest` covering the whole record — journal,
  taint, seed manifest, pin, tests, balances, command, stored stamp,
  engine provenance — and both chain heads/counts, over a canonical
  serialization stable across JSON round-trips. `readRunRecord`
  verifies and refuses a tampered record (entry edited/deleted/
  inserted/reordered, chain truncated or deleted, any covered field
  edited); report regeneration verifies independently and forces RED
  with an integrity-failure watermark, never a silent GREEN. Pre-v2
  records without a chain remain readable, stamp graded as before,
  marked **unverified-legacy** in every report. New exports from
  `suiforge/report`: `computeRecordIntegrity`,
  `verifyRecordIntegrity`, `canonicalRecordJson`. Honest boundary:
  tamper-evidence, not authenticity — no signing key, so a wholly
  forged self-consistent record still verifies; detection is against
  a digest trusted out-of-band (docs/security.md Rail 5). Older
  suiforge versions refuse schema-v2 records rather than ignoring
  their chain.

### Added — multi-network support (mainnet / testnet / devnet)

- `network = "mainnet" | "testnet" | "devnet"` end-to-end: config,
  `suiforge init --network`, `createFork({ network })`, `Engine`
  `ForkConfig` — validated against the enum everywhere (upstream
  sui-fork's custom-GraphQL-URL form is fenced out so reports can name
  the chain identity). Attach identity (seed manifest + checkpoint +
  network) was already verified by the CLI; SDK attach now journals
  the declared network.
- Network-aware stamp/report: only mainnet can stamp GREEN;
  testnet/devnet cap at YELLOW with the network named in the summary,
  report heading, GraphQL endpoint and Suiscan pinned-checkpoint link
  per network. Run records validate the network enum and
  config-snapshot agreement. `verifyObjectAtCheckpoint` queries the
  fork network's `graphql.<network>.sui.io` and refuses cross-network
  comparison (`upstreamVersion`/`upstreamDigest`; `mainnet*` kept as
  deprecated aliases). Auto-gas defaults to the network reference gas
  price (mainnet 100, testnet/devnet 1000); Move publish/upgrade build
  for the fork network by default and record it. `suiforge doctor`
  gains a `network` check.
- Caveats, measured 2026-12-12 against pinned sui-fork 1.85.3 (max
  protocol 145): mainnet (protocol 145) boots at latest; testnet
  latest (epoch 1310, protocol 146) does not, but a pin in epoch 1309
  (protocol 144) boots and executes — pin before the upgrade. Devnet's
  then-current incarnation was protocol 146 from epoch 0, so nothing
  in it booted; devnet also resets and wipes pins/seeds/whales.
  Protocol-ceiling failures now surface as a named error (network,
  both protocol versions, remedy) instead of the upstream panic.
  Testnet/devnet prove nothing about mainnet. See limitations §23.

Wave 9 cluster 11 — adversarial findings 1+2:

### Fixed
- Attached-mode isolation is never silently disabled: `suiforge test`
  passes the requested isolation through when attached to a
  `suiforge start` fork; the runner warns per test that
  snapshot/revert are unavailable on an attached fork (no owned
  engine/dataDir — SuiForge does not stop/copy a fork it did not
  boot), and the run record/report disclose `attached`,
  `isolationEnabled` (requested) and per-test isolation actually
  achieved. Only `--no-isolation` opts out, explicitly. Attached
  stamps cap at YELLOW (pre-attach state is not in the journal).
- Cross-test provenance aggregation: the runner records per-test
  provenance (testId/testName, snapshotId, journal/taint index and
  seq ranges, reverted, isolation requested/available/achieved);
  run records carry `testProvenance` plus a per-test stamp on each
  test, and reports render per-test stamps under a clearly labelled
  aggregate stamp. Exploit steps from separately-reverted tests no
  longer aggregate into one GREEN continuous sequence (aggregate
  caps at YELLOW with the reason named; per-test stamps are
  authoritative). Record schema stays v1 (additive fields); legacy
  records without provenance render labelled unknown and grade
  under the previous whole-journal rules.

Post-0.1.1 correctness fixes (external review, all verified by
reproduction before fixing):

### Added
- Move.toml git-dependency guard: `buildPackage` / `publishPackage` /
  `upgradePackage` / `suiforge publish` scan `Move.toml` pre-build
  (transitively through local path dependencies; `dependencies`,
  `dev-dependencies`, `dep-replacements`). Declared git dependencies
  warn prominently on stderr and journal on the fork — the compiler
  may fetch code from the network, so builds are not network-free —
  and `SUIFORGE_OFFLINE=1` (or `opts.offline`) refuses before
  compiling (`GitDependencyError`, CLI exit 2). Found dependencies
  are recorded on `built.gitDependencies`; `scanMoveDependencies` /
  `guardGitDependencies` / `isOfflineEnv` are exported from
  `suiforge/move`. Header/doc claims that compiler invocations never
  touch the network corrected.

### Changed (breaking, pre-1.0) — Wave 9 author-owned forgery surface
- `fork.taint` / `fork.journal` are no longer live mutable arrays.
  Storage is `#private`; each read returns a fresh **frozen snapshot
  copy** (`readonly TaintEntry[]` / `readonly JournalEntry[]`), entries
  are frozen, and nested journal provenance (`targets`, `objectInputs`,
  `objectChanges`, `balanceChanges`) is cloned and deep-frozen.
  `push`/`splice`/`delete`/index assignment on a returned view throws
  in strict mode and can never alter stamp inputs; a retained view
  does not grow — re-read `fork.taint` for the current log. Reads
  (`length`, iteration, `find`/`filter`/`map`, indexing,
  `JSON.stringify`, passing to `computeStamp`/report) are unchanged.
  History grows only via `fork.logTaint()` / `fork.logJournal()`;
  `recordStrategy(fork.taint, …)` now throws (frozen snapshot) — use
  `fork.logTaint('deal', …)` on a live fork.
- `fork.currentPhase` is getter-only (`readonly`); assigning to it
  throws in strict mode. Change phase only via `fork.phase(p)`.
  `taint`/`journal`/`currentPhase` are non-configurable own accessors:
  they cannot be replaced, deleted, or shadowed via
  `Object.defineProperty`.
- `TaintJournal` storage moved to `#private` fields (was TS-only
  `private`, reachable at runtime); its public API is unchanged.

### Fixed
- Duplicate-balance semantics unified (Wave 9): a
  `listBalances`/`getAllBalances` enumeration carries at most one entry
  per coin type (each entry is already that type's total), so a
  repeated coin type — same page or later page, short/padded/spacing
  variants, queried type or not — now throws the same
  `duplicate balance entry … refusing to double-count` error in SDK
  `fetchBalance`/`expectBalance`, runner `t.expectBalance`, and
  `BalanceProxy`. Previously the runner and proxy summed duplicates
  (double-counting a repeated page/entry) while the SDK threw.
  Summing distinct `Coin<T>` objects (proxy `getOwnedObjects`
  fallback, `selectCoinObjects` totals) is unchanged and documented
  as the distinct, legitimate aggregation.
- Concurrent cheatcode operations on one `Fork` now serialize on a
  FIFO operation lock (`execute`/`deal`/`dealCoin`/`ephemeral`/
  `warp`/`advanceCheckpoint`/`snapshot`/`revert`/`publishPackage`/
  `upgradePackage`): no interleaved coin enumeration, Clock moves
  mid-execute, or engine stop under a pending transaction, and
  journal/taint `seq` order matches submission order. Phase binds at
  submission, so a flip while an operation is queued neither
  downgrades a queued exploit operation nor upgrades a queued setup
  one (including the inner deal/execute legs of `ephemeral` and
  SUI `dealCoin`, which previously re-sampled the phase). Internal
  compositions reenter via an unforgeable SDK token; nested
  submissions from user callbacks (e.g. tx build plugins) reject
  instead of deadlocking or bypassing serialization. The lock
  releases on throw/abort/RPC error. No cancellation: queued
  operations run even if unawaited. Reads, `phase()`, `as()`, and
  `close()` remain unserialized, and the lock is per `Fork` instance
  in one process.
- Custom RPC client injection is disclosed, never silent (Wave 9):
  `createFork({ client })` (previously silently ignored),
  `new Fork({ client })` and `fork.client = …` assignment are
  journal-logged (kind `custom-client`; executes through it carry
  `customClient: true`), latched on `fork.customClientUsed`, written
  into the run record (`customClientUsed`), printed prominently in
  the report, and cap the stamp at YELLOW — evidence through a custom
  client is client-asserted, not engine-verified, and must not look
  identical to a stock-client run. Journal evidence caps the stamp
  even if a record claims `customClientUsed: false`. The in-process,
  unsandboxed PoC trust boundary (no worker/child-process isolation;
  run untrusted PoCs in a container/VM, reviewers rerun with the
  stock client) is now stated plainly in `docs/security.md` and
  `docs/limitations.md` §6/§22.
- Engine-binary TOCTOU (Wave 9 adversarial): every engine execution
  (start, status/warp/advance, doctor/health/`engine status` version
  probes, pull probe, SDK attach CLI) now re-hashes the binary from
  the exact fd it executes, cache bypassed, and refuses a swap after
  `resolveBinary`; on Linux the ELF execs via `/proc/self/fd/<fd>`
  (argv0 = real path) so a rename between hash and execve cannot
  substitute it. Hash-cache identity comes from the opened fd's
  fstat (stat-then-open cache poisoning closed; mid-hash modification
  fails closed). Residual: script/non-Linux exec-by-path window and
  in-place inode writes by a same-uid writer (see docs/security.md).
- RPC isolation: endpoints are canonicalised before use
  (`normalizeLoopbackRpcUrl`): `localhost`/exotic loopback spellings
  become numeric `127.0.0.1`/`[::1]` with an explicit port, so no DNS
  lookup or downstream parser differential decides where fork
  transactions go; `Fork.rpcUrl` and engine bind addrs are always
  numeric. Credentials, query, fragment, and port 0 in an RPC URL are
  refused; `0.0.0.0`/`[::]`/homograph hosts remain refused.
- Seed integrity: fresh-boot owned `createFork` and CLI `start` verify seeded objects against
  actual fork state after boot (presence + well-formed
  version/digest + optional `expectedSeedObjects` pin refs), stops
  the engine and throws `SeedIntegrityError` listing every problem
  on partial/wrong state; `fork.verifySeedObjects()` /
  `verifySeededObjects()` expose the check. `fetchObjects` treats
  malformed version/digest entries as missing. Seed closure no
  longer silently drops MakeMoveVec element types, object-shaped
  type arguments, or unrecognised PTB inputs (the latter now make
  `ok: false`).
- Wave 9 adversarial campaign B (cluster 14): object resolution no
  longer substitutes owned for shared/receiving/consensus — numeric
  gRPC owner kinds and snake_case shared versions parse correctly,
  contradictory owner spellings are `unknown` and refuse, preset
  cross-kind fields / non-boolean `mutable` / preset-vs-derived
  mutability mismatches refuse pre-send. Deal accounting cross-checks
  coin/cap balance fields against BCS (a `balance: 0` field can no
  longer bypass the TreasuryCap supply-overflow check; `total_supply`
  field shapes are read) and verifies recipient/source
  `balanceChanges` when present. Publish/upgrade provenance: a cap
  owned by someone else (or multiple actor-owned caps) is reported
  ambiguous instead of first-picked, positively pre-existing effects
  entries are not the package, type/cap lookups are identity-checked,
  shared-owner caps refuse preflight, NaN cap fields are unreadable.
  Snapshot/revert on a closed fork refuse instead of resurrecting the
  engine; a snapshot whose restart fails names its id. Oracle:
  opt-in epoch checking (`epoch` reading + `forkEpoch` option →
  `epoch-mismatch`) and forged/inconsistent verdicts refuse in
  summarize/plan/assert. BalanceProxy: conflicting alias fields,
  foreign-owner balance entries, contradictory object owners and
  balance-field/BCS conflicts refuse.
- Stamp phase-flip guard now consults structured journal exploit
  executions, not only taint: a setup-labelled cheatcode interleaved
  between ordinary (journal-only) researcher transactions stamps RED.
  Journal/taint entries carry a shared `seq` for exact ordering;
  impersonated executes present in both arrays count once.
- Phase is bound at submission in `Actor.execute()`, `deal()`,
  `dealCoin()`, `warp()` and `advanceCheckpoint()`: flipping phase
  while RPC work is pending can no longer downgrade an exploit-phase
  action to setup.
- Attaching to a running fork can no longer silently use/report the
  wrong seed manifest: `createFork({rpcUrl, seedAddresses/seedObjects})`
  refuses; the CLI and `publish` verify `.suiforge/state.json` against
  config and refuse a mismatch; run records carry the ACTUAL manifest
  (null = unknown, rendered unknown, never "none") plus the requested
  one; `Engine.writeState` never overwrites the recorded manifest on
  adopt/warp/advance rewrites.
- `fetchBalance()` / `selectCoinObjects()`: `hasNextPage` with a
  missing/invalid cursor throws instead of returning a partial result
  (repeated-cursor and page-limit cases covered by tests).
- `verifyObjectAtCheckpoint()` rejects a checkpoint that is not the
  fork's actual starting checkpoint (unknown pin fails closed);
  arbitrary-checkpoint comparison requires explicit
  `{ allowArbitraryCheckpoint: true }`.

### CI (Wave 9)
- The three previously-skipped real-compiler tests now run in CI.
  A new `move-compiler` job installs the pinned sui CLI 1.85.3
  (MystenLabs `mainnet-v1.85.3`, `sui-mainnet-v1.85.3-ubuntu-x86_64.tgz`,
  tarball + extracted-binary sha256 verified, only `./sui` extracted,
  cached) and runs the examples/move-counter and templates compile
  tests on every push/PR; the manual e2e job installs the same
  compiler so the Move publish + call + upgrade e2e runs instead of
  skipping. `SUIFORGE_SUI` is exported by the install step, so a
  broken/mismatched compiler fails the job rather than skipping.
  Verified locally with that exact binary (`sui 1.85.3-f396059cfb6f`):
  `test/move.test.mjs` 23/23 pass, 0 skipped, with `SUIFORGE_E2E=1`.
  A pin-drift regression test keeps the CI asset/digests aligned with
  `SUI_COMPILER_PIN`; the example compiler test now cleans up the
  `build/`/`Move.lock` it creates.

Wave 8 — 10-engineer adversarial bug hunt (see
`suiforge-wave8-report.md` in the workspace reviews). Highlights:

### Fixed (Wave 8)
- Stamp/report provenance: cross-source phase-flip laundering, journal
  graded fail-closed (privileged kinds, impersonation, targets/object
  inputs, malformed/unknown entries), getter-flip snapshotting,
  duplicate/forged `seq`, unknown seed manifest or deleted
  taint/journal can no longer stamp GREEN, RED always watermarks,
  report regeneration validates records and reproduces the CLI stamp.
- Execution: built tx BYTES are ground truth (build-plugin sender/
  gas-owner mutation and lying `getData()` taint pre-send);
  `_gasCoins` token-gated; impersonated RPC-error attempts taint;
  phase bound at submission on snapshot/revert/publish/upgrade too;
  ambiguous deal/dealCoin/warp failures taint fail-closed (no silent
  strategy fallback double-fund).
- Engine/CLI attach identity: adopt/start/warp/advance/test/run/
  publish verify seeds + checkpoint + network against the running
  fork and refuse mismatches (seed mismatch exits 4); state.json
  identity is conjunctive; invalid pid signalling, custom-named
  binary stop, lifecycle locking, binary-resolution fail-opens and
  doctor accuracy fixed.
- Reads never return partial/false-zero results: balance/coin/
  dynamic-field/object pagination, malformed pages, foreign-owned
  coins, conflicting duplicates, runner/proxy/oracle/impact helpers
  all fail loud; vacuous oracle assertions throw.
- Move publish/upgrade: exact UpgradeCap type, failed-effects and
  malformed built-package refusal, compiler flag-fallback isolation,
  publish warnings surfaced.
- Docs: SDK reference exports table includes `suiforge/report`;
  attach seed refusal, `verifyObjectAtCheckpoint` and pagination
  failure semantics documented; CI e2e job runs every gated file.

### Changed (breaking, pre-1.0)
- `Fork.rpcUrl` is canonicalised (`http://localhost:9000` reads back
  as `http://127.0.0.1:9000`); RPC URLs with credentials, a query, a
  fragment, or port 0 are refused.
- Owned `createFork` boot now fails when a seeded object is absent
  or malformed in fork state (previously booted silently partial).
- `createFork` attach mode throws on seed options (above).
- Stricter read semantics: malformed/foreign/conflicting enumeration
  data throws where it was previously skipped or zero-filled; oracle
  refresh `args` callbacks are refused; empty oracle assertions throw.

### CI / packaging (Wave 9)
- CI `pack-smoke` job now gates on `npm audit --audit-level=moderate`
  (locked tree; low/info findings still print) and on
  `npx publint@0.3.25` (pinned, CI-only — publint is not a suiforge
  dependency; bump deliberately). Publint passes clean locally
  ("All good!").
- CI also typechecks a TypeScript consumer against the installed
  tarball: every `exports` subpath's shipped `.d.ts` under NodeNext
  `strict`, including a `@ts-expect-error` proving `Phase` is a
  closed union. Uses the workspace's pinned `typescript`; no new
  dependency. `skipLibCheck: false` consumers need `@types/node`
  (declarations reference `Buffer`) and currently also hit an
  upstream `@mysten/bcs` declaration error — documented in the
  README requirements table.
- `package-lock.json` root version synced to the package version
  (was stale at 0.1.0); no dependency versions changed. All direct
  dependencies are already at their semver-wanted versions
  (`@mysten/sui` 1.45.2, `typescript` 5.9.3, `@types/node`
  20.19.43); newer majors exist and are a deliberate, separate
  upgrade, not an audit fix.

## [0.1.1] - 2026-12-11

Wave 7 — close the incompleteness (protocol fidelity + provenance),
plus the 0.1.1 finalization: stamp regrade for canonical `0x5`
arguments, silent-exit fix, limitations audit, and eight further
protocol acceptance proofs.

### Added
- Cetus CLMM protocol-fidelity proof: real USDC/SUI pool swap +
  swap-back on forked mainnet state, exact deltas, GraphQL
  object-at-checkpoint verification (`examples/cetus-swap.fork.js`,
  `docs/protocol-fidelity.md`).
- Structured execution provenance: every journal entry carries phase,
  sender, impersonated flag, targets, object inputs/changes with
  versions, balance changes, gas and checkpoint; stamp counts
  exploit-phase executions from the journal (the false "nothing is
  proven yet" over executed digests is fixed, with regression test).
- Run-record schema v1: actual forked-at checkpoint, requested pin,
  config snapshot (whale/port), SuiForge version; report provenance
  table, unique-digest counting, deterministic regeneration.
- `verifyObjectAtCheckpoint()` — fork vs GraphQL object-at-pin check.
- Deal strategy is structured (`whale-transfer` vs `treasurycap-mint`);
  stamp wording distinguishes real whale-funded transfers (consent
  manufactured) from minted supply. Deal whale-funding proven live:
  whale coin total decreases by amount + gas exactly.
- Eight protocol acceptance proofs, all PASS with exact deltas
  (`tests/acceptance/`): Navi deposit/withdraw/borrow/repay
  @354861165 (live-mainnet dry-run deposit exact match; frozen-oracle
  abort 1502 without prologue), Cetus CLMM position NFT lifecycle
  @354861484, DeepBook crossing partial fill @354860595 (taker fee
  144 quote units), Haedal stake/instant+delayed unstake @354859925
  (rate 1.085013340, claim abort 6 epoch fence), Scallop
  deposit/withdraw sSUI @354859942 (borrow abort 1025 stale oracle),
  Suilend obligation deposit/borrow/repay/withdraw oracle-clean via
  Pyth refresh @354861236, Aftermath weighted AMM swap both ways
  @354860400, Cetus aggregator current SDK route @354860000 (stale
  package abort 10, engine alive; historical silent exit-13 not
  reproduced — the earlier aggregator-crash claim is withdrawn).
- Limitations page audited to 22 sections; fidelity coverage matrix
  and protocol-fidelity page updated with the proofs above.
- Official logo (`assets/logo.png`) ships in the tarball; README hero
  uses the raw GitHub URL so it renders on npm.

### Fixed
- Taint-laundering escapes: forged non-impersonated Actor, public
  `_taintExecute:false`, sponsored gas-owner, dealCoin double-fund on
  record failure, success-then-throw untainted state changes.
  **Breaking:** `new Actor(fork, addr, false)` is now always
  impersonated; only `fork.ephemeral()` creates own-funds actors.
- Move publish/upgrade live-proven with pinned compiler; UpgradeCap
  BCS parsing, upgrade gas budget, first-run `sui move build` keypair
  creation; templates are real compilable packages.
- Silent pagination truncation in coin/balance enumeration now throws;
  explicit PTB mutability is never silently dropped; doctor warns (!)
  instead of ✓ for unpinned/non-ELF binaries.
- Unpinned runs can no longer stamp GREEN: GREEN requires a recorded,
  fresh actual pin.
- Stamp: exploit-phase `validator-read` (0x5 SuiSystemState) is now
  YELLOW, not RED — canonical permissionless protocols pass 0x5 as an
  ordinary argument (Navi withdraw_v2, Haedal stake, Suilend
  rebalance; measured benign runs stamped RED). Reason names the
  fictional validator set and re-pin + rerun; randomness/epoch in
  exploit stay RED, and a validator-only run no longer watermarks
  the report. Legacy taint-only `computeStamp(taint)` no-steps reason
  now names its blind spot (`opts.journal`) instead of claiming
  nothing was proven; journal-aware counting was already proven.
- Silent exit 0, two measured mechanisms. (1) Engine `stop()`: the
  detached child is unref'd and the stop grace timer was too, so
  awaiting stop with nothing else pending drained the event loop and
  the process exited 0 mid-stop — `suiforge test` vanishing during
  snapshot isolation, no results, no run record (reproduced with the
  real engine and a fake slow-exit engine; same drain shape as the
  historical aggregator exit-13 unsettled-await). Grace timer is now
  ref'd and cleared after the race. (2) CLI entry guard sniffed
  argv[1]'s basename, so a renamed/symlinked bin imported the
  module, ran nothing, and exited 0; `bin/suiforge` now invokes
  `runCli()` explicitly, with a keepalive so any future
  unref'd-await drain hangs loud instead of false-greening.
  Regression tested, incl. `test` with no engine reachable and an
  engine dying during start, both exiting 3 loud.

## [0.1.0] - 2026-12-11

First release. SuiForge by SuiZero — The Sui Mainnet Testing Framework.
Fork. Execute. Simulate. Verify. Wraps Mysten's `sui-fork` engine (pinned
`mysten/sui-tools:mainnet-v1.85.3`, both arches digest-pinned; SDK
`@mysten/sui 1.45.2`). Verified at release: strict `tsc` clean,
526 tests (520 pass, 6 e2e-guarded skips), 68 real-fork e2e tests at
pinned checkpoint 354795672, clean-directory `npm pack` install +
quickstart executed end to end.

### Changed
- **Renamed ForkSUI → SuiForge** — The Sui Mainnet Testing Framework
  (Fork. Execute. Simulate. Verify.). Clean break, no legacy aliases:
  package/bin `suiforge`, config `suiforge.toml`, state `.suiforge/`,
  env `SUIFORGE_*`, error codes `SUIFORGE_*`. Migration: rename your
  config file and state directory, update imports and env vars.
- Docs consolidated to one clean set (walkthrough/examples-guide
  folded into quickstart, FAQ into troubleshooting, test matrix into
  fidelity); internal process docs removed from the shipped tree;
  tarball is bin/dist/README/LICENSE/NOTICE/CHANGELOG/docs/examples/
  templates only.

### Added
- Professional README, consolidated docs set, license/notice/security/
  contributing/code-of-conduct, issue/PR templates.
- Oracle/autoseed/trace/impact/upgrade hardening with tests.
- Repository and packaging polish: `NOTICE.md` (Mysten `sui-fork` /
  Simulacrum and `@mysten/sui` Apache-2.0 attribution; SuiForge is not
  affiliated with Mysten Labs), `SECURITY.md`, `CONTRIBUTING.md`,
  `CODE_OF_CONDUCT.md` (Contributor Covenant 2.1), GitHub issue/PR
  templates, and `package.json` homepage/repository/bugs metadata.
- Gap-audit completion waves: filesystem safe-write/symlink refusal,
  engine binary provenance + digest gate (both arches pinned), config
  validation enforcement, stale-pin YELLOW at both stamp sites, Move
  compiler pin/probe/record, doctor engine-health board,
  `tx.object(id)` auto-resolution, `dealCoin()` executor,
  dynamic-field helpers, CI workflow (Node 20/22/24 + pack smoke),
  `prepare` build for git installs.
- Stamp fidelity auto-taint: `Actor.execute` journals
  randomness (0x8) / validator-read (0x5) / epoch dependence it can
  detect in the PTB, in the current phase — no silent GREEN over
  frozen randomness or fictional validator state. Transitive reads
  inside a called package remain undetectable and are fenced in the
  GREEN wording.

### Fixed
- Stamp fail-closed, loopback redirect, expectAbort false positives,
  tx-bytes sender/gas-owner taint, report stamp recomputation,
  address-seeding retention fence (explicit seedObjects in e2e).
- Acceptance scaffolds no longer fake-pass without env (throw
  SKIP); `acceptance/` is excluded from default test
  discovery. Report watermark now uses the stamp's marker set, so a
  RED stamp always watermarks. Tarball no longer ships `tests/`,
  `scripts/`, or internal audit docs.


> Exact state, exact execution — not exact network, time, randomness, or economics.

### Added

- **Engine adapter** (`suiforge/engine`) — digest-pinned engine acquisition
  (`suiforge engine pull`, extracted from the pinned `mysten/sui-tools`
  image layer over the registry API, sha256 verified, no Docker required),
  checkpoint-pinned fork start/stop/status, clock warp, and checkpoint
  advance. Loopback-only RPC guard: `MainnetRefusalError` for any
  non-loopback endpoint, covered by a permanent test. Seed-manifest
  helpers: auto-seed suggestions, seed validation/cost guard, and
  missing-seed error classification.
- **CLI** (`suiforge`) — `init`, `start`, `stop`, `status`, `warp`,
  `advance`, `test`, `run`, `publish`, `report`, `doctor`,
  `engine pull|status`; `--json` output on every command; exit codes
  `0` ok / `1` test failure / `2` usage / `3` infrastructure /
  `4` seed-or-abort; `suiforge.toml` config (network, checkpoint, port,
  seed addresses/objects, whale) with schema validation; state under
  `.suiforge/` (`data/`, `state.json`, `runs/`, `bin/`).
- **SDK** (`suiforge`) — `createFork` (attach to a running loopback fork or
  own the engine), impersonation via `fork.as(address)` (empty-signature
  execution, input/ownership/capability checks preserved),
  `fork.ephemeral()`, `fork.deal()` (whale-funded transfer, not minting),
  `fork.warp()`, `fork.advanceCheckpoint()`, `fork.snapshot()` /
  `fork.revert()` (owned-engine mode), `fork.phase('setup'|'exploit')`,
  and `expectAbort` / `expectEvent` / `expectBalance` assertions plus
  impact assertions (`expectDrain`, `expectFrozen`, `expectBricked`,
  balance-delta measurement). Every privileged operation is recorded in a
  taint journal tagged by setup vs. exploit phase.
- **Mainnet-equivalence stamp** (`suiforge/stamp`) — GREEN / YELLOW / RED
  computed from the taint journal on every `test`/`run`, stored in the run
  record and printed at the top of the report. Fail-closed: unknown
  exploit steps stamp RED.
- **Move publish-on-fork** (`suiforge/move`, `suiforge publish <dir> --as
  <seeded-addr>`) — compiler-only build (`sui move build`, never
  `sui client publish`), Publish PTB submitted by SuiForge, fork-local
  record in `.suiforge/Pub.fork.toml`, `Published.toml` hash-guarded,
  UpgradeCap handling, PTB helpers (`resolveObjectArg`, `clockArg`,
  `moveCall`). Executed end-to-end in `examples/move-counter`. Upgrade
  helpers are unit-tested; no live upgrade e2e yet, and custom upgrade
  policies are not supported.
- **Test runner** (`suiforge/test`) — discovers `*.fork.js` / `*.fork.mjs`
  modules exporting `async (fork, t) => {}` and runs them against the
  fork, with the stamp printed per run.
- **Report export** — run records under `.suiforge/runs/` and
  `suiforge report` Markdown with stamp header, pinned checkpoint, exact
  rerun command, transaction journal, setup-vs-exploit taint split,
  balance table, proves / does-not-prove section, and the mandatory
  fidelity footer. A draft for human verification before filing — not a
  submission by itself.
- **Balance proxy** (`suiforge/proxy`) — synthesized balance reads over the
  surface that works on the fork (stock `getBalance`/`getCoins` throw
  against `sui-fork`), with loud `UnseededAddressError` instead of silent
  empty results. `getCoinInfo` decimals are unknown for non-SUI coins.
- **Oracle helpers** (`suiforge/oracle`) — price-staleness checks against
  fork time, stale-oracle abort detection, refresh planning, and a
  seed-closure checklist for oracle-dependent protocols.
- **Examples** — `examples/basic.fork.js`,
  `examples/impersonate-warp.fork.js`, and `examples/move-counter/`
  (publish → create/increment → abort assertions → Clock warp → real-SUI
  vault deposit, asserted from object state).
- **Templates** — `templates/attacker-package/`,
  `templates/flash-loan/` (hot-potato receiver skeleton), and
  `templates/fake-coin/` (mintable hostile-token coin), all publishable
  onto a fork via `suiforge publish`.
- **Docs** — consolidated set under `docs/` (quickstart, CLI/SDK
  reference, configuration, cheatcodes, fidelity, security,
  architecture, troubleshooting); benchmark script
  `scripts/bench.mjs` (measured at release on the build VM: cold boot
  2.60 s, ~55 MiB RSS — measured numbers, not guarantees).

### Known gaps (honest list, see README)

- No epoch advance in the stock engine: warp moves the Clock (`0x6`) only —
  `ctx.epoch()`, validator rotation, JWKs, deny-list, reference gas price,
  and reward distribution do not move. Epoch-gated bugs (e.g. reward
  distribution, Walrus epoch) cannot be proven end-to-end today.
- Validator set is fictional on the fork (one local validator): staking
  rewards, exchange rates, and total stake are fork artifacts.
- Randomness (`0x8`) has no DKG on the fork: frozen/predictable. A fork
  "win" proves the payout path, not exploitability.
- Enumeration and balances are seed-bounded: unseeded addresses enumerate
  silently empty at the engine level, and the stock balance APIs
  (`getBalance`/`getCoins`) are broken against the fork — seed what you
  read, and use the SDK helpers / balance proxy.
- No consensus: ordering is serial and author-chosen; absence of a race
  on the fork proves nothing. SUI-denominated costs are indicative only.
- `deal` is limited to coin-object totals (address balance is
  unsplittable) and needs a seeded whale; snapshot/revert is
  stop-copy-restart, owned-engine mode only (attach mode throws).
- External systems are not forked: bridges, Walrus epoch/committee, oracle
  keepers, Seal key servers, anything off-chain.
- macOS native engine binary: the pinned upstream image is Linux (both arches digest-pinned) — on a Mac use a Linux VM/CI or `SUIFORGE_ENGINE` with a
  native build; `suiforge doctor` flags this.
- Reproducibility depends on upstream checkpoint retention; an aged pin
  may need an archive provider.
- Never use `sui client publish` against a fork — it believes the fork is
  mainnet and can overwrite your real `Published.toml` `[mainnet]` entry.
  Use `suiforge publish`. Never point real keys at a fork.

<!-- Release links added when the v0.1.0 tag/release actually exists. -->
