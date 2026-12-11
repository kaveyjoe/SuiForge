# Haedal S2 acceptance — stake leg (epoch leg fenced)

SuiForge engineer #25. Test: [`haedal-s2.fork.js`](haedal-s2.fork.js).
Source runbook: `~/workspace/suiforge/gate0/S3-S4-runbooks.md` §2 (S3),
which extracts `~/workspace/bug-bounty/haedal/findings/REPORT-S2-hawal-validator-allowlist.md`.
All object/pool IDs below are copied character-for-character from that
runbook. Census values are **2026-12-04** (Walrus epoch 45, Sui epoch
1331) and will have moved — re-read/re-verify at the pinned checkpoint;
a changed census value is a re-pin, not a kill.

**Status: scaffold, NOT EXECUTED.** This file and the test were written
without booting a fork or sending any transaction. Prior Haedal evidence
is mainnet-state *simulation* (2026-12-04), which is not a fork: no
state mutated, no multi-tx sequence. The claim upgrades to
"fork-proven" only after a run below executes on a checkpoint-pinned
sui-fork and the verdict template is filled with the pin, engine digest,
seed manifest, impersonated addresses, and cheatcodes by phase.

## What it proves / does not prove

Proves (on pass): a permissionless WAL stake through Haedal to a Walrus
pool in **neither** `active_validators` **nor** `validators` succeeds,
the pool is adopted into Haedal Staking state, haWAL is minted at the
pooled rate, adoption persists across later transactions — for a
non-committee pool, a committee-member control, and a 100%-commission
pool — plus (window permitting) single-PTB stake→instant-unstake exit
returning ~whole principal. That is the S2 missing-allowlist claim on
real mainnet state with persistent writes, which simulation cannot show.

Does **not** prove: anything about Walrus epoch advance, rewards
booking, or yield dilution amounts. See §Epoch fence. Also does not
decode `validators` N→N+1: the fork client returns object BCS only and
SuiForge has no Haedal Staking schema, so adoption is evidenced by
**byte-scan** (pool ID bytes absent from Staking BCS pre-stake, present
after; `validators`/`active_validators` are inline `vector<ID>`,
PoolInfos are dynamic-field Table entries and not inline). Verdicts
must say "byte-scan", not "decoded".

## Epoch fence — NOT EXECUTED (warp ≠ epoch)

The epoch/rewards leg is deliberately **not executed** by this test:

- `fork.warp()` moves the Clock (`0x6`) only. Sui epoch, validators,
  and reward distribution do not move (DECISION N2/N3). Labelling a
  warp an "epoch advance" is faking it.
- The Walrus epoch/committee is external system state; Walrus epoch
  transition is driven by storage-node votes/certificates that do not
  exist on the fork (N11). Impersonating one committee member is
  legitimate setup; forging a certificate or editing `StakingInner`
  fields is faking.
- Stock sui-fork does not expose an honest epoch-advance surface
  (Simulacrum `advance_epoch` not exposed in the pinned build, per
  Gate 0 discussion 01–03); even if Sui epoch advanced, its validator
  set is fictional and rewards booked from it are not mainnet-faithful.
- Therefore `robot::update_validator_rewards_v2` is **not called**,
  hoh.zone-vs-control reward deltas are **UNMEASURED** (not zero), and
  the dilution half of S2 remains simulation-argued until an honest
  epoch mechanism exists. Per the DECISION split gate: stake/adoption
  is the Phase-1 gate; if Walrus epoch can't advance honestly, say so
  in launch material — never fake it.
- K1 note: "epoch leg cleanly fenced and reported as unprovable" is an
  *honest* Gate 0 outcome. K1's Haedal half triggers only if the leg
  is *dishonest* (only achievable by faking) **and** Navi needs >3
  manual seeds. Record which reading the evidence supports.

Future epoch attempt, if pursued, follows runbook §2.4 in order
(baseline → warp-only probe → engine surface check → Walrus-native
transition discovery from normalized modules of
`0xa9ac4281c72b0ed3277c08e821ab77eccea7b187f2b402ffa3b33f548d4bbf1e`
→ rewards pass as impersonated robot from ACL) with verbatim output at
every step, including failures. It is a separate test, not an edit
that quietly adds warp here.

## Seeds (fork manifest, object IDs not addresses)

Seed these in `suiforge.toml` `seed_objects` before `suiforge start`.
Changing seeds requires a fresh data dir (seed manifest is part of
the pin).

| Object | ID |
|---|---|
| haWAL package (latest, v6) | `0xd59779c4cbc3dc0bd53ce0a518116903623a6f2f30ee25bdfb5693691c82235d` |
| haWAL package (original, type-defining) | `0x8b4d553839b219c3fd47608a0cc3d5fcc572cb25d41b7df3833208586a8d2470` |
| Haedal haWAL Staking (shared) | `0x9e5f6537be1a5b658ec7eed23160df0b28c799563f6c41e9becc9ad633cb592b` |
| haWAL ACL (shared; epoch leg only) | `0x1ebcea35c059ce064deb7e511ded8027bca94b11782334d7f31d67f8a41e53a0` |
| Walrus Staking (shared) | `0x10b9d30c28448939ce6c4d6c6e0ffce4a7f8a4ada8248bdad09ef8b70e4a3904` |
| Walrus System (shared) | `0x2134d52768ea07e8c43570ef975eb3e4c27a39fa6396bef985b5abc58d03ddd2` |
| Walrus staking package v4 | `0xa9ac4281c72b0ed3277c08e821ab77eccea7b187f2b402ffa3b33f548d4bbf1e` |
| Clock | `0x6` |
| SUI system state | `0x5` |
| WAL coin for holder/actor | **fetch at pin** — ≥400 WAL for default 100×4 stakes (runbook recommends ≥500 WAL headroom); type `0x356a26eb9e012a68958082340d4c4116e7f55615cf27affcff209cf0ae544f59::wal::WAL`; seed the coin object ID, record whale/deal strategy in taint journal. Stale 2026-12-04 simulation sender/coins must not be reused |
| Gas SUI coin(s) for holder/actor | **fetch at pin** — same route; holder needs SUI *coin objects* (address-balance SUI cannot be split/dealt) |

Target pools (pure `ID` arguments, not seeded objects; re-verify each
at pin: Active, commission, not yet adopted — the test's pre-state
byte-scan fails loudly if already adopted):

| Target | ID | Role |
|---|---|---|
| pinata-bot | `0x52e16768c9c122c9658e1fa46a17e1dd2b87d2cc66aec8890b4f3a3fc1f6c5ae` | Primary non-committee |
| rawcloud | `0xa01f8a8cac91211bfe58bdd8f1d0ae319566ea875c60445365e933d1c4e74392` | Backup non-committee (env override) |
| BlockPI | `0x3618bd515c0e269d124ae585198f61151d62dba153648d0497b5fec0d8ddcaea` | Committee control |
| hoh.zone | `0xefebc18e4d76c027603b0bc9f4c3625c4c4a5bd0d7d5229ca9c5eecead7ce8fb` | 100% commission at census |
| control pool | `0x555f07999a9b95af4750c530e2a77c4733055975438ce627857ee75134320b3c` | Rewards control, epoch leg only |

Dynamic-field closure risk (the real seed risk): target pools are
entries in the Walrus pools ObjectTable under StakingInner; Haedal
PoolInfos are in the Staking `pools` Table. If lazy fetch does not
resolve dynamic fields of seeded shared objects, missing-object IDs
(StakingInner, Walrus pools table, per-pool dynamic fields, Haedal
`pools` table) are **not on disk** — fetch at pin via dynamic-field
listing on the seeded parents, add to manifest, and **count each as a
manual seed discovery** (runbook §3.4 method) in the verdict.

Also missing on disk, fetch at pin, never invent: robot address(es)
inside ACL `0x1ebcea35…` (epoch leg only); haWAL coin type string (test
identifies the mint from balanceChanges instead of guessing);
current census (validators/active set/committee/commission/rate/
`next_committee`); Walrus epoch-transition entrypoint names.

## Rerun

Safety rail: fork RPC must be loopback. Never point execution at a
mainnet RPC. (The old `s2-adopt.ts` defaults `SUI_FORK_RPC` to mainnet
for dev-inspect — this test does not use it; SuiForge refuses
non-loopback RPC, and the test asserts loopback from `fork.status()`.)

```bash
cd ~/workspace/suiforge/product
npm install
npm run build
node bin/suiforge engine pull

# Pin a checkpoint and declare seeds (object IDs from the table above,
# plus your fetched WAL + gas coin IDs). Fresh data dir per seed set.
node bin/suiforge init --checkpoint <PINNED_CHECKPOINT>
# edit suiforge.toml: seed_objects = [ ... ], whale = "<holder>" (optional)
node bin/suiforge start
node bin/suiforge status --json   # record forkedAtCheckpoint + epoch

# Preferred mode (stamp expectation YELLOW): holder impersonated in
# setup only, stakes run from a fresh address.
SUIFORGE_E2E=1 \
SUIFORGE_HAEDAL_WAL_HOLDER=0x<seeded holder of WAL + SUI coins> \
SUIFORGE_HAEDAL_WAL_COIN_ID=0x<Coin<WAL> object, >=400 WAL> \
  node bin/suiforge run tests/acceptance/haedal-s2.fork.js

node bin/suiforge report --out haedal-s2-report.md
node bin/suiforge stop
```

Fallback mode (stamp expectation RED, record why): replace
`SUIFORGE_HAEDAL_WAL_HOLDER` with `SUIFORGE_HAEDAL_ACTOR=0x<seeded actor>`
to stake directly as that impersonated address.

Optional overrides: `SUIFORGE_HAEDAL_TARGET_POOL`,
`SUIFORGE_HAEDAL_COMMITTEE_POOL`, `SUIFORGE_HAEDAL_COMMISSION_POOL`
(re-verified pools at pin), `SUIFORGE_HAEDAL_STAKE_WAL` (whole WAL per
stake, default 100), `SUIFORGE_HAEDAL_GAS_SUI_MIST` (default 1 SUI).

Guard behaviour: without `SUIFORGE_E2E=1` the test logs `NOT EXECUTED`
and returns — a green runner line then means skipped, not proven.
With `SUIFORGE_E2E=1` and missing actor env it **fails** rather than
skipping. Do not run it via `suiforge test tests/acceptance` alongside
other acceptance tests on a shared fork unless isolation is on: the
stamp is computed over this test's taint delta, but adopted-pool state
leaks across tests (pre-state scan will then fail — correctly).

Expected step outcomes (re-base numbers at pin; simulation baselines
in parentheses): step 1 mint ≈ `floor(100 WAL / rate_at_pin)` (sim:
99.671446914 haWAL at rate 1.0032963 — do not assert census number);
steps 2–3 same shape; persistence re-read shows all three pools;
step 4 net ≈ −0.02% fee (sim: 99.98 WAL back) **iff**
`next_committee == null` window holds — abort 9 = `WINDOW-CLOSED`,
record `next_committee` state, not an S2 kill. Any abort *inside*
Walrus `stake_with_pool` on step 1 contradicts the bytecode trace:
record abort code + module verbatim; that is a finding about S2, not
SuiForge. Missing-object errors are SuiForge seeding data: fix seed,
count it, rerun.

## Stamp expectation

- Fresh-actor mode: **YELLOW** — impersonation/deal confined to setup,
  exploit phase permissionless from a fresh address. Real path;
  starting balances manufactured, so amounts/timing may differ from
  mainnet. The test asserts YELLOW; GREEN would mean setup funding
  escaped the taint journal (a stamp lie), RED means a cheatcode
  leaked into exploit (e.g. adding warp/advanceCheckpoint mid-sequence).
- Direct-actor mode: **RED** — impersonated sender inside exploit;
  payout/adoption path only, not proven permissionless. Asserted.
- Epoch leg contributes no stamp colour because it is not executed;
  if a future epoch attempt uses warp/epoch cheatcodes in exploit, it
  is RED by construction and must be reported as such.

## Verdict template (fill verbatim, attach to Gate 0 record)

```
S3 Haedal verdict — checkpoint <pin>, engine <digest>, date <…>
Seed manifest: <object IDs incl. fetched WAL/gas coins + strategy>
Actor mode: fresh-actor (holder <addr> impersonated in setup only) /
            direct-actor (<addr>, reason fresh mode not used: <…>)
Pre-state: targets absent from Staking BCS (byte-scan) Y/N;
           census at pin: validators/active/rate/next_committee <…>
Stake/adoption leg: PASS / FAIL — <fork tx digests step1/2/3,
  minted haWAL vs rate_at_pin, byte-scan adoption Y/N per pool,
  persistence re-read Y/N, Staking version before/after>
Single-PTB exit: PASS (net WAL delta <…>) /
                 WINDOW-CLOSED (abort 9, next_committee=<…>) /
                 FAIL <abort code + module verbatim>
Sui epoch advance: NOT EXECUTED by this test
  (warp-only probe, if separately run: epoch unchanged / moved <proof>)
Walrus epoch advance: NOT EXECUTED / FENCED at <exact abort/fence> /
                      ADVANCED via <mechanism, impersonated callers>
Rewards booking: UNMEASURED (epoch never advanced) /
                 MEASURED: hoh.zone Δ=<…>, control Δ=<…>
Faking check: no object-field edits / no mocked rewards / warp not
  labelled epoch advance: CONFIRMED / VIOLATED <how>
Epoch leg honest? YES (advanced honestly, or cleanly fenced and
  reported unprovable) / NO (only achievable by faking)
Stamp: YELLOW / RED (expected for mode) — reasons <verbatim>
Manual seed discoveries in S3: <n> (list IDs + error + method)
Angles tried / fences: <every angle, fence on each — single-angle
  failure is "not yet", not "invalid">
```

## Gaps in this scaffold (known, recorded)

1. **Not executed.** No fork boot, no tx. PTB shapes follow runbook
   §2.3 / `s2-adopt.ts` corrections (4-arg `interface::request_stake`;
   core-function chaining for step 4), but `tx.object(id)` shared-ref
   resolution, balanceChanges/event return shapes, and fresh-address
   enumeration are unproven against the pinned engine build. First run
   may surface shape errors — record verbatim, fix scaffold, rerun;
   do not weaken asserts to make it green.
2. **No BCS decode** of Haedal Staking (validators count, PoolInfo
   `total_staked`, rate): byte-scan + balanceChanges only. A schema/
   JSON read surface in the SDK would upgrade this to N→N+1 evidence.
3. **haWAL coin type not on disk**: mint identified as positive
   non-WAL/non-SUI balance change; fetch the type at pin and pin it
   in the verdict.
4. **Step 5 gas-slope** (adopt K pools at 1 WAL) omitted: optional in
   runbook, not a Gate 0 gate.
5. **Rewards pass / robot impersonation** omitted by design (epoch
   fence above); ACL seeded only so a future epoch test need not
   re-pin for it.
