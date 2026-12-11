# ForkSUI examples guide

A walkthrough of the shipped examples, in the order you should run them,
plus an honest account of "acceptance": what exists, what it proves, and
what is still only a guarded scaffold. Start with
[quickstart.md](quickstart.md) if you do not yet have a running fork, or
[walkthrough.md](walkthrough.md) for the full guided run with verbatim
expected output.

> **Exact state, exact execution — not exact network, time, randomness, or economics.**

Every example below is read against that line. Each section states what
the example proves, what it does not prove, and what stamp
(GREEN/YELLOW/RED — see quickstart §6) to expect. A skipped leg is not a
pass, and a blocked run is not a pass or a fail: record it as blocked,
with the fence named.

| Example | Needs seeding? | Needs `sui` CLI? | Expected stamp | Proves |
|---|---|---|---|---|
| `examples/basic.fork.js` | No | No | 🟡 YELLOW | Fork is live, pinned, loopback; local checkpoint sealing |
| `examples/impersonate-warp.fork.js` (no whale) | No | No | 🟡 YELLOW | Fork is live; impersonation leg **skipped**, not passed |
| `examples/impersonate-warp.fork.js` (whale seeded) | Yes — whale | No | 🔴 RED | Impersonation, `deal`, warp mechanics — deliberately privileged in exploit phase |
| `examples/move-counter/` | Yes — funded actor | Yes — compiler only | 🟡 YELLOW | Move publish/call/abort/Clock/real-SUI deposit on forked mainnet state |
| Acceptance (Navi L-1 / Haedal S2) | Yes — protocol objects | Depends | Target: 🟡 YELLOW | Scaffolds shipped in `tests/acceptance/`, guarded, **not yet executed** — see §5 |

Run order, from the product root (0.1.0 is not on npm yet — install
from source; on macOS the pulled engine is a Linux ELF, see the
[walkthrough prerequisites](walkthrough.md#prerequisites)):

```bash
npm install && npm run build
node bin/forksui engine pull
node bin/forksui init --checkpoint 354795672
# forksui.toml: seed the move-counter actor (§4) before starting
node bin/forksui start
node bin/forksui test examples/basic.fork.js          # smoke, no seeding needed
node bin/forksui test examples/impersonate-warp.fork.js   # skip leg without a whale
node bin/forksui test examples/move-counter           # seeded actor + sui compiler, §4
node bin/forksui report --out report.md
node bin/forksui stop
```

Test discovery is **recursive**: `node bin/forksui test examples` runs
all three examples in one go, including `move-counter` — convenient
once the actor is seeded, surprising before that. Run single files when
you want single tests. Note also that fork state persists and the
actor's coin objects are spent down by publish/test gas: re-running
`move-counter` on the same fork can fail its preflight (`found 1
coin(s), 988000 MIST` in verification) until you reset to fresh fork
data (stop, remove `.forksui/data/`, start) or switch actor.

`354795672` is the Gate 0 pin the examples were verified at. If you
re-pin, re-verify every seeded address is seeded and funded at the new
checkpoint — do not reuse the expectations below blindly.

## 1. `basic.fork.js` — the smallest useful fork test

**File:** `examples/basic.fork.js` · **Seeding:** none · **Writes:** one
local checkpoint seal, nothing else.

What it does, step by step:

1. `fork.status()` and asserts the fork is pinned
   (`forkedAtCheckpoint > 0`), the local checkpoint is at or past the
   fork point, the epoch is a real mainnet epoch (`> 0`), and the RPC
   URL is loopback-only (`127.0.0.1` / `localhost` / `::1`). That last
   assertion is the safety rail made visible: ForkSUI must never be
   talking to mainnet.
2. `fork.advanceCheckpoint()` seals a new local checkpoint, then asserts
   the checkpoint advanced while `forkedAtCheckpoint` did not move. The
   fork point is the pin; local checkpoints are fork-local artifacts,
   not mainnet facts.

**Proves:** the engine booted against checkpoint-pinned mainnet state,
status reporting is sane, and persistent local checkpoint sealing works.
This is your smoke test — if `basic` fails, do not debug your PoC;
debug the fork (`forksui doctor`, engine pull, port, pin fetchability).

**Does not prove:** anything about transactions, impersonation, Move
execution, or any protocol. It executes no Move call.

**Expected stamp: 🟡 YELLOW.** The test never leaves the default
`setup` phase, so the journal holds a setup-phase `advance` and no
exploit-phase steps. YELLOW here is correct, not a failure: nothing
permissionless was claimed. (If pin age is supplied to the stamp, the
Gate 0 pin also earns a stale-pin reason — still YELLOW.)

**Copy this pattern for:** the header of every PoC — assert the pin, the
loopback RPC, and the starting state before you touch the target, so a
reviewer can see the fork was what you claim it was.

## 2. `impersonate-warp.fork.js` — impersonation, deal, and warp

**File:** `examples/impersonate-warp.fork.js` · **Seeding:** a funded
whale for the full leg · **Env:** `FORKSUI_EXAMPLE_WHALE=0x…`

### Without a whale (the default run)

The example verifies the fork is pinned, prints that
`FORKSUI_EXAMPLE_WHALE` is not set, and returns. **That is a skip, not a
pass of the impersonation leg.** The runner will report the test as
passing — read the console output, not just the tick. Expected stamp:
🟡 YELLOW (no exploit steps recorded).

### With a whale seeded

Seed the whale *before* fork start — list it in `seed_addresses` (or
seed its coin objects via `seed_objects`) and set `whale = "0x…"` in
`forksui.toml`, restart the fork, then:

```bash
FORKSUI_EXAMPLE_WHALE=0x… node bin/forksui test examples
```

Seeding warning, again because it bites here first: enumeration and
balances are seed-bounded. An unseeded whale enumerates silently empty —
empty means "not seeded", not "holds nothing" — and `deal` will fail
with a clear error rather than inventing a balance. The whale must hold
SUI **coin objects**; SUI in address balance alone cannot be split or
used as gas.

What the full leg does:

1. **Setup phase:** `fork.ephemeral()` creates a fresh attacker address
   funded via `deal` from the whale (default ephemeral funding is
   0.01 SUI), then an explicit `fork.deal(attacker, 1 SUI, { from: whale })`.
   `deal` is not magic minting: it impersonates the seeded whale and
   transfers real fork SUI, taint-logged as `deal` in setup.
2. **Exploit phase:** `fork.as(whaleAddress)` impersonates the whale
   directly and `transferSui` moves 1 SUI to the attacker. Signature
   verification is skipped; Move input checks, ownership and capability
   semantics are not. A commented PTB skeleton shows where a real
   `tx.moveCall({ target, arguments })` against a mainnet package goes —
   fill in a real target and shared-object ID from the pinned checkpoint
   in your own PoC; the example deliberately does not invent one.
3. **Warp:** `fork.warp(3600)` advances the Clock (`0x6`) by ≥ 1 h,
   asserted from `status().timestampMs`, and asserts the epoch did
   **not** change. Warp is Clock control and only Clock control —
   validators, JWKs, deny-list, reference gas price and rewards do not
   move. A PoC that needs an epoch boundary cannot be proven by warp.
4. **Balance check:** deals 1 SUI to a second fresh ephemeral and tries
   an exact `expectBalance` assertion through the SDK helper (stock
   `getBalance`/`getCoins` are broken against the fork). Note the honest
   wrinkle in the code: ephemeral pre-funding is SDK-defined, so the
   fresh address may hold more than the dealt amount and the example
   catches the mismatch and logs a skip of the exact check instead of
   asserting a falsehood. In your own PoC, assert exact balances only
   against addresses whose starting balance you have actually measured
   on the fork — and remember every balance read is seed-bounded.

**Proves:** impersonation executes with a digest under mainnet
ownership/capability semantics given an asserted sender; `deal` moves
real fork SUI from a seeded whale; warp moves the Clock and not the
epoch; the SDK balance surface works where the stock APIs do not.

**Does not prove:** anything permissionless. The exploit phase itself
impersonates the whale, warps, and deals again — by design, to show the
taint journal and watermark doing their job.

**Expected stamp: 🔴 RED** (full leg), with reasons naming exploit-phase
`impersonate`, `warp`, and `deal`, plus setup-phase `deal`. If you copy
this example as a PoC skeleton, restructure it: impersonation/deal/warp
that merely *arrange* state belong in `setup`; the exploit phase must be
plain transactions from an account an attacker could actually control.
That restructure is exactly the difference between RED and YELLOW/GREEN.

## 3. Writing your own test from these two

The runner contract both examples use:

```js
export default async (fork, t) => {
  fork.phase('setup');
  // arrange: seed-dependent reads, deal, impersonate-to-arrange, publish
  fork.phase('exploit');
  // permissionless multi-tx sequence against real mainnet objects
  // assert with t.assert / t.assertEqual / t.expectAbort /
  // t.expectEvent / t.expectBalance / t.expectObject
};
```

- Discoverable as `*.fork.js` / `*.fork.mjs` (`.fork.ts` on Node 24,
  erasable syntax only); a named `tests` array of functions /
  `[name, fn]` / `{ name, run }` also works.
- Per-test isolation is snapshot/revert when the fork supports it
  (SDK-owned engine). Against a `forksui start` fork (attach mode) tests
  run without isolation and the result says so loudly — order your
  tests accordingly, or drive `createFork` yourself without `rpcUrl`.
- Every cheatcode lands in the taint journal with its phase. There is no
  un-logged privilege in the SDK surface; if you reach around it (raw
  client calls with manufactured state), the stamp cannot see it and
  the honesty burden is entirely yours.

## 4. `move-counter/` — Move testing on a mainnet fork

**Files:** `examples/move-counter/sources/counter.move`,
`examples/move-counter/counter.fork.js`, `Move.toml` (edition 2024, no
git framework dependency), `README.md`, `ACCEPTANCE.md`.
**Seeding:** funded actor · **Needs:** `sui` CLI as compiler only.

This is the smallest end-to-end proof that ForkSUI is a real test system
for Move against mainnet state, not a fresh localnet. The package is a
shared `Counter` with a SUI vault (`value`, `vault: Balance<SUI>`,
`deposits`, `last_timestamp_ms`), events for create/increment/deposit/
timestamp, and `EZeroAmount` (code 0) aborts on zero increment/deposit.

### Run it

```bash
# sui CLI on PATH (or FORKSUI_SUI=/path/to/sui) — compiler only,
# NEVER `sui client publish` (the CLI believes the fork is mainnet and
# can overwrite your real Published.toml [mainnet] entry)
node bin/forksui init --checkpoint 354795672
# forksui.toml: seed_addresses = ["0xc69be1643c03894535d653664282da5ef18ecce0c996c634d2cf012f0c66eb6f"]
node bin/forksui start
node bin/forksui test examples/move-counter
node bin/forksui stop
```

The default actor is the Gate 0 seeded address above; override with
`FORKSUI_ACTOR=0x…` (must be seeded at fork start and hold SUI coin
objects). `Move.lock` is checked in for reproducibility; `build/` is
generated and disposable. With edition 2024 the Sui framework (`0x1`/`0x2`)
is an implicit compiler-bundled dependency, so `sui move build` works
offline and links against mainnet framework addresses — do not add a
git framework dependency.

### Walkthrough (`counter.fork.js`)

The whole test runs in `setup` phase: the actor is impersonated, so
every step is taint-logged setup and nothing permissionless is claimed.

0. **Preflight.** `selectGasCoins` checks the actor actually holds SUI
   coin objects totalling more than the 0.001 SUI deposit. Failure here
   is a seeding/setup error with an actionable message, not a product
   failure — seed the actor and restart the fork.
1. **Publish.** `publishPackage(fork, actor, PACKAGE_DIR)` compiles with
   `sui move build --dump-bytecode-as-base64 --no-tree-shaking
   --build-env mainnet` (compiler only; `Published.toml` hash-guarded),
   then submits ForkSUI's own Publish PTB
   (`tx.publish({ modules, dependencies })` + `UpgradeCap` transfer to
   the actor, empty signatures). Asserts `packageId` and `upgradeCapId`
   look like IDs; the publish is recorded in `.forksui/Pub.fork.toml`.
   Note the import path in the example — `../../dist/move/index.js` —
   so it runs from a bare checkout; in your own project import the
   same surface from the `forksui/move` package export (likewise
   `forksui/stamp`, `forksui/proxy`, `forksui/oracle`,
   `forksui/engine`, `forksui/test`). You can also publish without a
   test file: `node bin/forksui publish examples/move-counter --as
   <seeded-addr>` prints the fork-local `packageId`/`upgradeCapId` and
   records it in `.forksui/Pub.fork.toml`.
2. **Create.** `moveCall(actor, { packageId, module: 'counter',
   function: 'create' })`; asserts the `::counter::CounterCreated`
   event, finds the created shared `Counter` object from effects, and
   decodes its BCS (UID ‖ `value` u64 ‖ vault u64 ‖ `deposits` u64 ‖
   `last_timestamp_ms` u64) to assert `value = 0`, vault empty. State is
   asserted from the object, not from return values alone. Event
   *types* are asserted (`expectEvent` substring); event payload fields
   are not decoded — do not claim payload-level verification.
3. **Increment.** `increment` (+1) and `increment_by(41)`, each
   asserting `::counter::Incremented`; object state then reads
   `value = 42`.
4. **Abort.** `increment_by(0)` must abort `EZeroAmount`, asserted with
   `expectAbort(…, 0)`; state re-read afterwards still `42` — the
   aborted transaction changed nothing.
5. **Real Clock + warp.** `record_timestamp(counter, 0x6)` reads the
   actual mainnet Clock object; `fork.warp(3600)`; record again; the
   delta from object state must be ~3600 s (asserted within
   [3,599,000, 3,605,000] ms). This proves Clock control — and only
   Clock control. Epoch, validators and rewards did not move.
6. **Real SUI deposit.** `deposit` with a coin split from the actor's
   gas coin (`tx.splitCoins(tx.gas, [1_000_000])` — real forked-mainnet
   SUI from the actor's actual mainnet coin objects) into the new
   package's vault; asserts `::counter::Deposited`, vault =
   1,000,000 MIST, `deposits = 1`, `value` still 42.
7. **Zero-deposit abort.** A zero-value coin deposit aborts
   `EZeroAmount` (code 0) via `expectAbort`.
8. Final log line: `[move-counter] OK package=… counter=… value=42
   vault=1000000 MIST clockDeltaMs=…`. Package/counter IDs and digests
   in it are fork-local artifacts.

**Proves:** compiler-only build linked against mainnet framework
addresses; Publish PTB on forked mainnet state with `Published.toml`
untouched; shared-object create/increment across transactions; Move
abort assertion with code; reading the real Clock `0x6` and warping it;
depositing real forked SUI into state belonging to a package that only
exists on the fork. That combination — new code × real state × real
coins × real Clock — is the thing a fresh localnet cannot show you.

**Does not prove:** anything permissionless (impersonated actor, warped
clock, all setup); package upgrade flow; event payload correctness;
epoch/randomness/validator behaviour; that the same package would
publish or behave identically on mainnet today (pin age, framework
revision, and state all move).

**Expected stamp: 🟡 YELLOW** — reasons in substance: setup-phase
`impersonate`, setup-phase `warp`, "no exploit-phase steps recorded"
(plus a stale-pin reason if pin age is supplied at the Gate 0
checkpoint). Never GREEN — that would falsely claim a permissionless
proof. Not RED — no cheatcode sits inside an exploit phase; RED here
means phase tagging broke, so investigate. The stamp is printed by
`forksui test`, stored in the run record (`record.stamp`), and shown
at the top of the report; quote it verbatim (recompute command in
quickstart §6).

**Acceptance:** `examples/move-counter/ACCEPTANCE.md` is the full
verification checklist — preconditions, `Published.toml` hash
before/after, build/publish/create/abort/clock/deposit checks, stamp
expectation, verbatim-evidence format, and an honest BLOCKED template.
Use it when you need to *prove the example ran*, not just run it. A
skipped real-compiler test (no `sui` CLI discoverable) is BLOCKED, not
a pass.

### From counter to attacker package

`templates/attacker-package/` is the copy-me starting point for exploit
packages (flash-loan receiver, fake-coin minter, callback wrapper): a
placeholder module you replace with real entry points, published the
same way as the counter — `forksui publish <dir> --as <seeded-addr>` or
`publishPackage` from `forksui/move`. Treat the template as a shape,
the counter as the working publish flow, and the safety warning in
both as fully current: never `sui client publish` against a fork.

## 5. Acceptance — Navi L-1 / Haedal S2 (honest status)

"Acceptance" in ForkSUI planning means dogfood PoCs from real hunts,
re-run end-to-end on the fork as the release gate — not toy examples.
Two legs were chosen:

- **Navi L-1 (Phase 1 gate):** the multi-transaction liquidation
  sequence — drain a reserve toward its cap, then show the max
  liquidation aborting `ENotEnough` because seized collateral is checked
  against pool cash that is no longer there. This is the right Phase 1
  acceptance because every leg is a Sui state transition the fork
  honestly reproduces: real lending/oracle objects at a pin, persistent
  multi-tx writes, abort assertion, balance impact.
- **Haedal S2 (split gate):** the stake/adoption leg — staking to a
  Walrus pool outside Haedal's curated set — is fork-provable on real
  objects. The **epoch/rewards leg is conditional and currently
  fenced**: the stock engine does not advance Sui epoch, the fork
  validator set is fictional, and Walrus epoch/committee is an external
  system the fork does not reproduce at all (Walrus epoch ≠ Sui epoch).
  Until epoch advance exists honestly, that leg must be reported as
  not proven — never faked with warp.

**What exists in the product tree today:** the move-counter acceptance
checklist (§4), the stamp/taint machinery to judge these runs, and the
Navi/Haedal acceptance scaffolds — `tests/acceptance/navi-l1.fork.js`
and `tests/acceptance/haedal-s2.fork.js`, each with a README carrying
its seed list, pass/fail criteria and fidelity fence. Both are
**guarded scaffolds, not executed passes**: Navi throws a SKIP unless
`FORKSUI_ACCEPTANCE=1` plus its fetch-at-pin config are supplied
(surfacing as `[FAIL]` with a SKIP detail, deliberately never a fake
pass — prior Navi evidence is an executed Move test suite on pinned
source, not real mainnet objects; on the fork, Navi deposits executed
but the borrow/liquidation leg is fenced by a stale oracle at the pin).
Haedal likewise requires `FORKSUI_E2E=1` plus actor env (prior evidence
is mainnet-state simulation; the stake leg was fork-executed in Gate 0,
the epoch/rewards leg remains unmeasured). Do not cite this guide as
evidence that either acceptance PoC passes; the evidence is a run
record + report + stamp, or it does not exist.

When you write or run an acceptance PoC, hold it to the same bar as a
bounty submission:

1. **Pin and seed manifest in the report.** Every protocol object,
   reserve, pool and coin the sequence enumerates or reads balances for
   is seeded at fork start; object-ID references lazy-fetch exactly,
   enumeration does not.
2. **Setup/exploit split with a stamp target.** Arrangement (funding,
   impersonating a victim to reach a starting position, warping to a
   TTL boundary) in `setup` ⇒ YELLOW, with the report arguing why that
   starting state is reachable on mainnet. The exploit sequence itself
   permissionless ⇒ no RED triggers. GREEN additionally needs a fresh
   pin (≤ 24 h) and no setup cheatcodes at all — expect most real
   acceptance runs to land YELLOW and say so; chasing GREEN by hiding
   setup is exactly the lie the stamp exists to prevent.
3. **Impact demonstrated, not asserted.** Before/after balances for
   attacker and victim/reserve, abort codes asserted with
   `expectAbort`, frozen/bricked state shown by a follow-up transaction
   failing — freezing counts as impact, but it still has to be shown.
4. **Angles tried, fences named.** If a leg fails from one angle
   (different entry point, caller, token, state, timing, cross-contract
   chain), that is "not yet", not "invalid" — including on the fork.
   The report's angles-tried scaffold is where this lives.
5. **Fidelity fence stated up front.** Which legs depend on epoch,
   randomness (`0x8`), validator reads, ordering/races, or external
   systems (Walrus, oracle keepers, bridges)? Those legs are payout-path
   evidence at best (RED if the dependence is inside the exploit), and
   the report must say which.

## 6. Honest gaps across the examples

- **No example is GREEN, and none should be.** `basic` and
  `move-counter` are YELLOW (setup-only), `impersonate-warp` full leg is
  RED (privileged exploit by design). If your run stamps differently,
  that is a finding about phase tagging or stamp integration — record
  it verbatim, do not quietly adjust expectations.
- **Skips look like passes in the runner summary.** `impersonate-warp`
  without a whale and the exact-balance check inside it both skip by
  logging. Read console output; a tick plus a skip message is a skip.
- **Integration surfaces have landed; upgrade has not, fully.** The
  stamp appears in CLI output, run-record JSON and the report header;
  `forksui publish` is wired; `forksui/move`, `forksui/stamp`,
  `forksui/proxy`, `forksui/oracle`, `forksui/engine` and
  `forksui/test` are package exports. Package **upgrade** helpers are
  unit-tested only, with no live fork e2e yet and no custom upgrade
  policies — treat them as experimental. Verify any surface against
  `forksui --help` and `package.json` in your build before relying on
  it.
- **Templates are shapes, not subsystems.** `templates/` packages carry
  placeholder modules to replace; publish itself is real and
  fork-verified via the counter example. The safety warnings in the
  templates remain fully current.
- **Examples pin an old checkpoint** (354795672) so seeded actors are
  known-good. That makes them reproducible and stale at the same time:
  they prove mechanics, not today's mainnet state. Your PoC should pin
  fresh and re-verify seeds there.
- **Nothing here proves epoch, randomness, validator, consensus, or
  external-system behaviour** — see quickstart §7 for the full
  non-guarantee list. An example passing is evidence about the fork
  mechanics it exercises, and nothing beyond its fence.

## See also

- [quickstart.md](quickstart.md) — zero to fork, first test, Move
  publish, report, stamp rules, troubleshooting.
- [walkthrough.md](walkthrough.md) — the full guided run with verbatim
  expected output.
- [index.md](index.md) — the full documentation map.
- `../examples/move-counter/README.md` / `ACCEPTANCE.md` — worked
  example summary and verification checklist with evidence format.
- `../README.md` — fidelity contract, seeding warning, cheatcode table,
  engine pin, known gaps.
