# Navi L-1 acceptance — `navi-l1.fork.js`

ForkSUI Gate 0 **S4** acceptance scaffold. Source of truth:
`~/workspace/forksui/gate0/S3-S4-runbooks.md` §3 (Navi leg, seed list §3.1,
entry-surface trap §3.2, PTB sequence §3.3, seed tally §3.4, pass/fail §3.5)
and `~/workspace/forksui/product/CONTRACTS.md` (§B SDK, §D runner, §H stamp).

**Status: scaffold, not yet run.** Prior Navi L-1 evidence is an executed
Move test suite on pinned source (supply 10,000 ETH, cash 1,700 ETH, victim
5,000 ETH, HF 0.625, max call needs 1,837.5 ETH → abort 2; partial drains
cash to 125; supplier withdraw 500 aborts 1506, withdraw 100 succeeds) —
real code, **not** real mainnet objects, not fork-proven. This test is the
fork form. Nothing here was executed against a fork or mainnet.

## What a pass proves (and does not)

Pass = on a checkpoint-pinned fork, with the seed manifest + taint split in
the run record:

1. Drainer borrows the collateral reserve up to its borrow cap (pool cash
   drained to `C_after_drain`).
2. Maximum liquidation **aborts code 2** (`ENotEnough`, `sui::balance::split`
   via `pool::withdraw_balance` ← `base_liquidation_call`), asserted with
   `t.expectAbort(..., 2)` — decoded code, not just "failed".
3. Size sweep (default 75% / 50% / 25% of max) finds a succeeding partial
   liquidation. This is the **control**: the victim is liquidatable and the
   path works; only the size fences. No partial success ⇒ test fails as
   inconclusive, never passes on the abort alone.
4. Max liquidation aborts code 2 **again** after the partial drain
   (collateral cash never replenishes; victim still stranded).
5. Supplier withdraw above the remaining bound **aborts 1506**
   (`insufficient_balance`, `validation::validate_withdraw`); withdraw below
   the bound succeeds (bank-run control). Both halves required.
6. Stamp is **YELLOW**: funding/feeder/warp cheatcodes in setup only,
   liquidation + withdraw legs permissionless from ephemeral actors.
   GREEN (setup taint lost) or RED (privileged exploit step) both fail.

It does **not** prove mainnet amounts/timing today (setup positions are
manufactured), epoch/rewards behaviour, or that L-1 is unfixed at any later
checkpoint. Exact state, exact execution — not exact network/time/economics.

Guard: without `FORKSUI_ACCEPTANCE=1` the test throws `SKIP …`. The runner
has no skip status (a plain return renders `[PASS]`), so a skip surfaces as
`[FAIL]` with a SKIP detail — deliberately never a fake pass. Missing
fetch-at-pin config likewise throws `SETUP-BLOCKED …` listing every missing
env var.

## Seed list (runbook §3.1)

Initial manifest — named on disk, seed before first boot (`seed_objects` in
`forksui.toml`; also exported as `SEED_MANIFEST` in the test):

| # | Object | ID |
|---|---|---|
| 1 | lending_core pinned v26 published-at (call target is live v27, see fetch list) | `0x512f28261c1a293f49416d8885b8d5d32bde6dd68a99a0be36fe42b248e6833a` |
| 2 | lending_core original-id (type-defining) | `0xd899cf7d2b5db716bd2cf55599fb0d5ee38a3061e7b6bb6eebf73fa5bc4c81ca` |
| 3 | Main-market Storage (shared, market 0) | `0xbb4e2f4b6205c2e2a2db47aeb4f830796ec7c005f88537ee775986639bc442fe` |
| 4 | oracle pinned v5 published-at (live v6, see fetch list) | `0x4837ae94425107554c8847721cf9954c1ad8e10520433b9e37dc11c507148bea` |
| 5 | PriceOracle (shared) | `0x1568865ed9a0b5ec414220e8f79b3d04c77acc82358f6e5ae4635687392ffbef` |
| 6 | OracleConfig (shared; record if ever touched) | `0x1afe1cb83634f581606cc73c4487ddd8cc39a944b951283af23f7d69d5589478` |
| 7 | Incentive v3, market 0 (shared) | `0x62982dad27fb10bb314b3384d5de8d2ac2d72ab2dbeae5d801dbdb9efa816c80` |
| 11 | Clock | `0x6` |
| 12 | SUI system state (v2 entries only; seed anyway) | `0x5` |

Pre-declared fetch-at-pin (runbook §3.1 #8–#10, #13, #14 + live packages) —
fetch **before first boot** by the stated method; that does not count as a
manual discovery, but record the count/minutes separately (tally below):

- `NAVI_LENDING_PACKAGE` — full live lending_core **v27** package ID
  (on disk only truncated `0x81c40844…c18f` / `0xb3e30ea2…bc0089`; resolve
  via Storage/Incentive object types or package lineage). L-1 survives v27
  (`base_liquidation_call` untouched), but v27 added pause (liquidation =
  op 5) / rate-limit / restricted-user gates that can fence setup.
- `NAVI_ORACLE_PACKAGE` — full live oracle **v6** package ID (truncated
  `0xaadae801…739b5` on disk).
- `NAVI_INCENTIVE_V2` — IncentiveV2 object ID, by type query. Required arg
  on every `incentive_v3::entry_*` call though pinned code never uses it.
- `NAVI_COLLATERAL_POOL`, `NAVI_DEBT_POOL` — Pool object IDs by type
  `Pool<CoinType>` + market-binding check (`verify_market_storage_pool`
  aborts on a wrong-market pool; that abort is a discovery cost).
- `NAVI_COLLATERAL_TYPE`, `NAVI_DEBT_TYPE` — full coin type strings from
  ReserveData at pin. Primary collateral asset 10 USDC (on-disk prefix
  `dba34672e30cb065b1f93e3ab55318768fd6fef66c15942c9f7cb846` is truncated);
  backup asset 34 USDSUI. Avoid SUI (asset 0) as collateral; SUI fine as debt.
  Re-apply `ltv > 0 AND liq_ratio > 0` at pin — census is 2026-12-04, stale.
- Actor coins `NAVI_{S1,V,B,L}_COIN_ID` + `NAVI_{S1,V,B,L}_COIN_OWNER` —
  one whole coin object per actor (S1/V collateral type, B/L debt type),
  largest-coin-of-type from a seeded holder; seed coin IDs in `seed_objects`
  and owners + whale in `seed_addresses`. Setup impersonates each owner and
  transfers the coin to the ephemeral actor.
- Feeder route only: `NAVI_FEEDER_CAP_ID`, `NAVI_FEEDER_HOLDER`,
  `NAVI_FEEDER_PRICE` (raw u64; verify price scale + `oracle::update_token_price`
  signature against live v6 normalized modules — harness form is
  `update_token_price(&feeder, clock, &mut price_oracle, asset, price)`).

Dynamic-field closure risk: Storage `reserves`/`user_info` (1,000,117
user_info entries at census — never seed by enumeration), Incentive v3
pools/rules. Seed the parent objects and let lazy fetch resolve touched
entries; if it does not, each family seeded by hand counts in the tally.

## Sizing (from live reads at pin, never census)

Read ReserveData (supply `S`, borrow, cash `C`, ltv, liq_ratio, bonus, cap,
indexes), actual Pool cash, oracle prices/staleness at the pinned checkpoint.
Then set amounts (smallest units) so:

- `NAVI_B_BORROW_DRAIN_AMOUNT` borrows collateral up to `cap × S`
  (respecting drainer LTV vs its debt-asset deposit) → cash `C_after_drain`.
- Victim collateral `V_c` (`NAVI_V_DEPOSIT_AMOUNT`) satisfies
  `0.35 × (1 + bonus) × V_c > C_after_drain` with ≥20% margin
  (USDC census bonus 0.08 ⇒ max payout ≈ 0.378 × V_c).
- `NAVI_V_BORROW_AMOUNT` puts victim HF ≈ 1.1–1.2 pre-drop; feeder price
  drop (or warp) takes HF to ≈ 0.6–0.8.
- `NAVI_MAX_LIQUIDATE_AMOUNT` triggers the maximum 35% seize;
  liquidator coin covers max + the succeeding sweep partial (aborted
  attempts don't spend it). Borrow amounts need headroom for the pinned
  borrow-fee handling (`amount + fee` borrowed, fee deposited).
- `NAVI_WITHDRAW_FROZEN_AMOUNT` > remaining cash-equivalent bound after the
  partial drain; `NAVI_WITHDRAW_CONTROL_AMOUNT` < bound. Test enforces
  frozen > control; the bound itself must come from your live reads.

If `V_c` is infeasible with available coins, switch collateral reserve
(USDSUI) or record infeasibility with numbers. Never shrink below the abort
condition and call a success an abort reproduction. Max liquidation
*succeeding* at correct sizing = contradiction (sizing error or L-1 fixed
live): recheck math once independently, then report verbatim.

Entry-surface trap: `lending::deposit/withdraw/borrow/liquidation_call` are
abort-0 stubs. The test calls `incentive_v3::entry_deposit / entry_borrow /
entry_withdraw / entry_liquidation` in pinned-source argument order
(`NAVI_ENTRY_MODULE` overrides the module). **Verify at pin** against live
v27 normalized modules, including return handling: the scaffold assumes
borrow/withdraw/liquidation return a `Coin<...>` transferred to the actor
and deposit returns nothing. A mismatch fails loudly — record the fence,
fix the one thing, count any seed discovery it caused.

## Exact rerun

From `~/workspace/forksui/product` (Mac/CI with engine; loopback fork only —
never point `--execute`-style flows at a mainnet RPC):

```bash
npm install
npm run build
node bin/forksui engine pull

# 1. Pin + seed. Edit forksui.toml after init: seed_objects = initial
#    manifest above + every fetched ID (incentiveV2, pools, actor coins,
#    feeder cap); seed_addresses = [whale, coin owners, feeder holder];
#    whale = "<seeded funded address>" (ephemeral/deal source).
node bin/forksui init --checkpoint <PINNED_CHECKPOINT>

# 2. Fetch-at-pin + sizing (above), then export config:
export NAVI_PIN_CHECKPOINT=<PINNED_CHECKPOINT>
export NAVI_LENDING_PACKAGE=0x…        # live v27, full ID
export NAVI_ORACLE_PACKAGE=0x…         # live v6, full ID
export NAVI_INCENTIVE_V2=0x…
export NAVI_COLLATERAL_POOL=0x…
export NAVI_DEBT_POOL=0x…
export NAVI_COLLATERAL_TYPE='0x…::usdc::USDC'   # full type from ReserveData
export NAVI_DEBT_TYPE='0x2::sui::SUI'
export NAVI_COLLATERAL_ASSET=10 NAVI_DEBT_ASSET=0
export NAVI_S1_COIN_ID=0x… NAVI_S1_COIN_OWNER=0x…
export NAVI_V_COIN_ID=0x…  NAVI_V_COIN_OWNER=0x…
export NAVI_B_COIN_ID=0x…  NAVI_B_COIN_OWNER=0x…
export NAVI_L_COIN_ID=0x…  NAVI_L_COIN_OWNER=0x…
export NAVI_S1_DEPOSIT_AMOUNT=… NAVI_V_DEPOSIT_AMOUNT=…
export NAVI_V_BORROW_AMOUNT=…   NAVI_B_DEPOSIT_AMOUNT=…
export NAVI_B_BORROW_DRAIN_AMOUNT=…
export NAVI_MAX_LIQUIDATE_AMOUNT=…
export NAVI_WITHDRAW_FROZEN_AMOUNT=… NAVI_WITHDRAW_CONTROL_AMOUNT=…
export NAVI_UNDERWATER=feeder          # feeder | warp | none
export NAVI_FEEDER_CAP_ID=0x… NAVI_FEEDER_HOLDER=0x… NAVI_FEEDER_PRICE=…
# warp instead: NAVI_UNDERWATER=warp NAVI_WARP_SECONDS=…
# optional: NAVI_SWEEP_PERCENTS=75,50,25 NAVI_ACTOR_GAS_MIST=100000000
# optional overrides: NAVI_STORAGE NAVI_PRICE_ORACLE NAVI_INCENTIVE_V3
#                     NAVI_ENTRY_MODULE NAVI_FEEDER_ASSET

# 3. Start fork, run acceptance, report, stop.
node bin/forksui start
node bin/forksui status --json
FORKSUI_ACCEPTANCE=1 node bin/forksui run tests/acceptance/navi-l1.fork.js
node bin/forksui report --out navi-l1-report.md
node bin/forksui stop
```

Persistence leg (runbook §3.3.10): restart/repin from the same checkpoint +
same seed manifest and rerun; assert same abort codes and cash deltas,
record rerun time. A single green run without the tally + rerun is not the
S4 verdict.

Without the env guard the same command prints the SKIP detail and exits as a
failure — that is the honest-skip behaviour, not a broken test.

## Seed tally method (K1 evidence — apply literally, runbook §3.4)

One **manual seed discovery** = one distinct object ID a human had to find
and add to the seed manifest **after the first boot attempt**, because the
fork could not resolve it from the initial manifest (missing-object error,
empty enumeration, type/binding mismatch requiring a different object, or a
PTB arg the runbook could not name in advance).

- Each distinct ID counts once, however many retries it caused.
- Initial-manifest IDs (§3.1 #1–#7, #11, #12) are not discoveries — unless
  the named ID is wrong/stale at pin and a human finds its replacement (1).
- Pre-declared fetch-at-pin items (live packages, IncentiveV2, pools, actor
  coins, feeder cap, full coin types) fetched **before** first boot by the
  stated method do not count; discovering mid-run that another unnamed
  object is needed does. Record the pre-declared fetch count + minutes
  separately — hiding it inside "0 discoveries" would be dishonest.
- Dynamic-field children (Storage reserve/user entries, Incentive
  pools/rules, Pool fields) count per table/object **family** seeded
  explicitly, not per entry — unless entries had to be seeded one-by-one,
  then count entries and flag the blow-up.
- Actor coins via whale/deal/largest-coin count 0 if the declared strategy
  worked; 1 per coin type where a human hunted a specific holder/object
  beyond "largest coin of type X".

```text
S4 seed tally — checkpoint <pin>, engine <digest>
Initial manifest IDs: <list>
Pre-declared fetch-at-pin (not counted): <list + method + minutes>
Manual discoveries (counted):
  1. <ID> — needed because <error verbatim> — found by <method> — <minutes>
  2. …
Total manual discoveries: <n>   K1 Navi half (>3): YES / NO
Boot attempts before first successful PTB: <n>; wall-clock to first PTB: <…>
```

Verdict (runbook §3.5): **S4 PASS** = abort-2 legs + partial control +
withdraw 1506/control + **manual discoveries ≤ 3**. **>3 = K1 Navi half**
regardless of abort reproduction (K1 itself needs the Haedal half too).
Setup-blocked (named fence after multi-angle attempts: both reserves, both
underwater routes) is neither pass nor K1 on its own; seed count still
judged, leg re-attempted once before Gate 0 closes.

## Known gaps in this scaffold

- **Not run.** No fork boot, no PTB executed. Entry argument order, return
  handling, and feeder signature/price scale are pinned-source/harness
  forms flagged VERIFY-at-pin above.
- **No reserve/pool-cash/HF reader in the SDK**: sizing, `C_after_drain`
  assertion, and HF<1 confirmation are operator steps from live reads at
  pin; the on-fork control is the succeeding sweep partial. A
  `logic::is_health` simulate/dev-inspect helper would close this.
- **No skip status in the runner**: SKIP/SETUP-BLOCKED throw and render as
  `[FAIL]` with that detail (honest, but noisy in CI summaries).
- Stamp import is `../../dist/stamp/index.js` (no `./stamp` package export
  in CONTRACTS §E); requires `npm run build` before the acceptance run.
- Sweep granularity is percent-of-max only; the true largest succeeding
  call between the last abort and first success is not bisected.
