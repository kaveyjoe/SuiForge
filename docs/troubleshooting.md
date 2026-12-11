# Troubleshooting — measured failure modes

Every entry here is a failure that was actually observed while building
and dogfooding ForkSUI 0.1.0 (Gate 0 measurements and the product e2e),
not a hypothetical. Format: symptom → what is really happening → fix.
When in doubt, run `forksui doctor` first — it checks Node, the engine
binary (presence, format/arch, version), config, and port, and names
the broken piece instead of letting it fail downstream.

Exit codes throughout: `0` ok, `1` test failure, `2` usage,
`3` infrastructure, `4` seed/abort.

## Empty enumeration or zero balance for an address that holds funds

**Symptom.** `getOwnedObjects` returns
`{"objects":[],"cursor":null,"hasNextPage":false}` for an address that
holds many coins on mainnet. Or a balance read returns `0`. Or
`deal()` / gas selection reports "no SUI coin objects" for a rich whale.

**What is happening.** Enumeration and balance reads on the fork are
bounded by the **boot-time seed manifest** (`seed_addresses` /
`seed_objects` in `forksui.toml`, passed to the engine as
`--address` / `--object` at start). An unseeded address enumerates
**silently empty** — no error, indistinguishable from "holds nothing"
(fidelity N8). This is the single most dangerous fork behaviour: a PoC
can assert a zero balance or a complete drain that is simply a lie.

**Fix.**

- Seed everything your PoC enumerates or reads balances for, at init
  time, in `forksui.toml`. Prefer seeding **object IDs** over addresses:
  seeding a whale address can mean thousands of objects; seed the
  specific coin/pool/vault objects you need. Referencing an object by ID
  works without seeding (lazy-fetched byte-identically at the pin) —
  it is *enumeration* that is seed-bounded.
- Changing seeds against an existing `.forksui/data/` does not re-fork
  in place. Stop the fork, remove `.forksui/data/` (or use a fresh
  project directory), and start again so the new manifest takes effect.
- Use reads that fail loudly. The balance proxy (`forksui/proxy`,
  `BalanceProxy`) throws `UnseededAddressError` for any address outside
  the caller-declared seed set instead of returning a false zero; a
  zero/empty answer is only ever returned for a seeded address. Note
  the seed set is caller-declared — pass the same addresses you booted
  the fork with, and `addSeedAddress()` for fresh/ephemeral addresses
  created on the fork.
- Rule of thumb: if a read comes back empty, suspect seeding first,
  protocol second. Never report a balance or a drain based on an
  unseeded read.

## Move abort 1502 / `invalid_price` (stale oracle)

**Symptom.** A borrow/liquidation (or any price-reading call) aborts
with code `1502` / `invalid_price`, even though the same call works on
mainnet. Observed in Gate 0: a Navi borrow aborted 1502 with the asset
price ~6,137 s old against a 15 s validity window. Deposits executed;
the price-dependent leg was fenced.

**What is happening.** Oracle keepers are not forked (fidelity N11).
Prices are frozen at the pinned checkpoint and age against the fork
Clock; any validity window shorter than the pin's age (plus your warps)
is already expired. Warping makes staleness **worse**, never better.

**Fix.** In order of honesty:

1. **Re-pin fresh.** Pin a checkpoint where prices are within their
   validity window and run the price-dependent leg promptly, without
   warping first. If the whole PoC fits in the window, this keeps the
   stamp cleanest.
2. **Replicate the keeper update in setup.** If you know the keeper PTB
   shape (Pyth/Supra inputs), replay it in the setup phase at pin-time
   values, re-read prices, and assert age ≤ validity before tagging the
   exploit phase.
3. **Impersonate the feeder cap holder in setup only.** Update stale
   prices to pin-time mainnet values and record the source. This is a
   setup cheatcode: stamp YELLOW, and the report must say so.

Never fake a price, and never refresh inside the exploit phase and call
it permissionless. The oracle helper (`forksui/oracle`:
`checkStaleness`, `isStaleOracleAbort`, `planOracleRefresh`,
`ORACLE_SEED_CLOSURE_CHECKLIST`) detects staleness and plans the refresh
with its stamp impact; it does not fetch or invent prices. Seed closure
for oracle-dependent targets: live oracle package version, PriceOracle +
OracleConfig shared objects, feeder cap + holder address at the pin,
keeper PTB shape, per-asset validity window, asset-id → coin-type
mapping.

## Stock `getBalance` / `getCoins` throw against the fork

**Symptom.** `@mysten/sui` `getBalance` / `getCoins` throw client-side
against the fork — measured as
`Cannot read properties of undefined (reading 'includes')`, seeded and
unseeded alike — while other reads work.

**What is happening.** The stock balance surface is broken against
`sui-fork`; `listBalances` / `getAllBalances` work. This is an upstream
gap, not your bug, and not a seeding problem (it throws even for seeded
addresses).

**Fix.** Read balances through the surface that works:

- SDK helpers: `expectBalance(fork, addr, coinType, expected)`,
  `fork.balance(addr, coinType)`, and `selectGasCoins` (which enumerates
  coin objects and decodes balances from BCS content). These are still
  seed-bounded — see the first entry.
- Or the balance proxy (`forksui/proxy`): `BalanceProxy` synthesizes
  `getBalance` / `listBalances` / `getCoinInfo` (plus
  `getAllBalances` / `getCoins` / `getCoinMetadata` aliases) on top of
  `listBalances`, with full pagination and loud unseeded-address errors.
  It is a library wrapper you wire around your client, not a
  transparent HTTP proxy in the CLI path. Known limits: `getCoinInfo`
  metadata for non-SUI coins is synthesized (name/symbol from the struct
  name, **no fabricated decimals** — supply `opts.coinMetadata` if you
  know them; `synthesized: true` says so), and if the client exposes no
  balance method at all, the `getOwnedObjects` fallback cannot see
  SIP-58 address balances and can under-report.

## Warped past epoch end, but `ctx.epoch()` did not move

**Symptom.** `forksui warp 90000` (+25 h) succeeds, the Clock advances,
but epoch, validator set, reference gas price, and rewards are
unchanged. Staking/reward assertions do not move.

**What is happening.** This is expected behaviour, measured in Gate 0:
the stock engine has **no epoch advance** (fidelity N3). Warp moves the
Clock object (`0x6`) only. It does not rotate validators or JWKs,
activate the deny-list, change RGP, or distribute rewards — and the
validator set is fictional anyway (N2), so reward/exchange-rate reads
are fork artifacts regardless.

**Fix.** There is no flag to turn on. Restructure the PoC so the
provable leg does not need an epoch boundary (stake/unstake mechanics,
adoption, accounting aborts), and state plainly in the report that the
epoch/rewards leg is unproven on the fork. Never simulate an epoch
transition by warping and asserting as if rewards distributed. See
[faq.md](faq.md#can-i-advance-the-epoch) and
[fidelity.md](fidelity.md).

## Engine pull succeeded, but the binary will not run (macOS / wrong arch)

**Symptom.** `forksui engine pull` installs `.forksui/bin/sui-fork`,
then start fails with `exec format error` (or the binary simply is not
runnable), especially on macOS — including Apple silicon.

**What is happening.** The upstream engine is a **Linux ELF**. On amd64,
pull extracts the digest-pinned linux/x86-64 binary; on arm64 it uses
the `mainnet-v1.85.3-arm64` tag, which is still Linux (aarch64) — and
arm64 digests are not pinned yet. A Linux ELF cannot run natively on
macOS, Apple silicon included. Pull deliberately does not fail after a
verified install just because the binary is not runnable on this host;
`forksui doctor` is what flags runnability (it sniffs ELF arch vs. host
and names the mismatch).

**Fix.**

- Run ForkSUI where the engine runs: a Linux machine, Linux VM, or CI.
  The Node CLI/SDK themselves are cross-platform; the engine binary is
  the constraint. No Docker is required for the engine on Linux.
- Or supply a native `sui-fork` build for your platform and point
  ForkSUI at it: `FORKSUI_ENGINE=/path/to/sui-fork`. A named-but-broken
  path is reported broken rather than silently replaced.
- Wrong-arch on Linux (x86-64 binary on arm64 host or vice versa):
  re-pull so the matching image is used, and check `forksui doctor` /
  `forksui engine status` output before debugging anything else.

## Port already in use

**Symptom.** `forksui start` fails to bind (default port `9000`), or
`doctor` reports the port taken. Exit code `3` (infrastructure).

**What is happening.** Either a fork is already running on that port
(possibly pinned at a different checkpoint — ForkSUI refuses to silently
adopt a fork pinned elsewhere), or a non-fork process holds it.
`doctor` distinguishes the two: it probes the port and, if taken, asks
the local binary for `sui-fork status` on loopback to see whether a fork
answers.

**Fix.**

- Already your fork: `forksui status` to inspect, `forksui stop` to stop
  it (idempotent), then start again. If it is pinned at the wrong
  checkpoint, stop it first — that refusal is protecting your pin.
- Another process: change `port` in `forksui.toml` (each project
  directory has its own `.forksui/` state, so two forks side by side is
  just two ports, e.g. `9000` / `9001`), or stop the other process.
- Do not work around this by binding a non-loopback interface. There is
  no such option, by design (see [security.md](security.md)).

## `Published.toml` guard tripped, or publish refuses

**Symptom.** Publishing fails with
`REFUSING — compilation created/modified .../Published.toml`, or you
cannot find where the fork publish was recorded, or `sui` is not found.

**What is happening.** ForkSUI publishes by compiling with
`sui move build` (compiler only, `--no-tree-shaking --build-env
mainnet`), submitting its own Publish PTB over loopback, and recording
to `.forksui/Pub.fork.toml`. It hash-guards your real `Published.toml`
before/after compilation. If the guard trips, something in the build
touched your mainnet deployment record — exactly the corruption that
`sui client publish` against a fork would cause (the CLI believes the
fork is mainnet).

**Fix.**

- Restore `Published.toml` from version control (`git checkout --
  Published.toml`), verify `git status` is clean, and report the trip —
  it should never happen through ForkSUI's own path.
- Never run `sui client publish` / `sui client upgrade` against a fork
  yourself. Use `forksui publish <move-dir> --as <seeded-addr>`; fork
  records live in `.forksui/Pub.fork.toml` only.
- No `sui` CLI found: install it, put it on `PATH`, or set
  `FORKSUI_SUI=/path/to/sui`. It is needed only as a compiler, only for
  publishing. Older CLIs without `--build-env` are retried without the
  flag automatically; real compile errors are surfaced, not retried
  away.
- Publish gas: publishing is computation-heavy (measured ~1.03 SUI of
  computation at gas price 100 for the move-counter example). The
  publisher actor needs enough total SUI (coin objects + address
  balance); seed/fund it accordingly. See also the deal entry below —
  address-balance SUI cannot be split, which surprises people here.

## `invalid read_mask path: transaction.transaction` (stock SDK execute)

**Symptom.** Executing via the stock `@mysten/sui` core
`executeTransaction` against the fork fails with
`invalid read_mask path: transaction.transaction` (also observed:
`transaction.effects`), SDK 1.45.2.

**What is happening.** The stock client's default read mask asks for
paths the fork's gRPC service rejects. Measured in Gate 0: raw gRPC
execution with empty signatures and no (or a valid) read mask works;
the stock default does not.

**Fix.** Execute through ForkSUI: `actor.execute(tx)` issues the gRPC
`executeTransaction` itself with `signatures: []` and an explicit valid
read mask (`digest`, `effects`, `events`, `balance_changes`,
`checkpoint`, `timestamp`), and handles gas selection. If you must call
the service directly, pass your own `readMask` with valid paths or omit
it — do not use the stock default against the fork.

## `MainnetRefusalError`: non-loopback RPC endpoint

**Symptom.** `createFork({ rpcUrl: 'https://fullnode.mainnet.sui.io:443' })`
(or any LAN/mainnet URL) throws `MainnetRefusalError` before anything
runs.

**What is happening.** Working as designed. The fork keeps mainnet chain
identity and Sui transactions carry no chain-id, so fork transactions
sent to a real network would be replayable there. Only `127.0.0.1`,
`localhost`, and `::1` are allowed; there is no override.

**Fix.** Attach to your running fork
(`rpcUrl: 'http://127.0.0.1:9000'`), or omit `rpcUrl` and let the SDK
start and own the engine. If you genuinely need mainnet reads, do them
with a separate read-only client in your own code — never as the fork's
transaction endpoint, and never with real keys near fork tooling. See
[security.md](security.md).

## `deal()` cannot fund: whale reads rich but holds no coin objects

**Symptom.** `fork.deal(addr, amount)` / `fork.ephemeral()` fails:
source holds `X` MIST in SUI coin objects, cannot deal `Y` plus gas —
even though the whale's total balance looks plenty.

**What is happening.** `deal` is not minting. It impersonates a seeded
whale and split+transfers from its SUI **coin objects**. SUI held as
SIP-58 address balance is included in total-balance reads but cannot be
split or transferred this way. A whale can read rich and still be
unable to deal. Enumeration is also seed-bounded: an unseeded whale
enumerates empty (first entry).

**Fix.** Seed a whale holding large SUI coin objects (seed the specific
coin objects, not just the address), deal less, or pass an explicit
`{ from }` source that holds coin objects. There is no silent fake
balance fallback — by design. For arbitrary coins, see
[faq.md](faq.md#can-deal-mint-arbitrary-coins).

## Snapshot/revert throws in attach mode

**Symptom.** `fork.snapshot()` / `fork.revert(id)` throw when the SDK
attached to an already-running fork (`rpcUrl` given).

**What is happening.** Snapshot/revert is stop → copy data directory →
restart, which requires an SDK-owned engine. In attach mode the fork
belongs to `forksui start`; ForkSUI throws rather than guessing. The
test runner likewise only isolates per-test when snapshot/revert exist,
and warns loudly when isolation was requested but unavailable.

**Fix.** Use owned mode (`createFork({ checkpoint, seedAddresses, … })`
without `rpcUrl`) when you need snapshot/revert or per-test isolation.
Note snapshot copies live beside the data dir (`<dataDir>.snapshots/`),
and revert keeps the snapshot so you can revert repeatedly.

## Fork state did not change after editing `forksui.toml`

**Symptom.** You changed `checkpoint`, `network`, or the seed lists, ran
`forksui start`, and the fork still shows the old pin/seeds.

**What is happening.** `.forksui/data/` persists across stop/start —
that is what makes warm resume and multi-session PoCs work. Config
changes do not re-fork existing data in place, and starting against a
port where a fork pinned elsewhere is already running is refused.

**Fix.** `forksui stop`, remove `.forksui/data/` (keep `bin/` — no need
to re-pull the engine), then `forksui start`. Verify with
`forksui status --json` that `forkedAtCheckpoint` is the pin you
intended before trusting any result.

## Still stuck

1. `forksui doctor` — Node, engine binary/format/version, config, port.
2. `forksui status --json` — epoch, checkpoint, `forkedAtCheckpoint`.
3. `.forksui/engine.log` — engine startup failures land here; start
   errors include its tail.
4. Re-check the three silent liars, in order: seeding (empty ≠ zero),
   stale oracle (1502), epoch (warp ≠ epoch). Most "protocol bugs" on a
   fork are one of these three.
