# SuiForge Wave 11 liquidation boundary + execution fence — acceptance proof

By SuiZero. Locally forked Sui mainnet state. Exact state/execution —
not network/time/randomness/economics. Only mainnet GREEN; manufactured
setup (deal/warp) caps the stamp at YELLOW (warp mid-exploit: RED).

## Verdict: FENCE — actual liquidation execution NOT proven

No liquidation executed in any attempted path. This is a precise fence
for the founder acceptance decision, not a faked success. What DID
close: the Wave 11B USDC-oracle-seeding fence — cross-asset position
creation now works end to end with both-feed refresh.

Final consolidated run: pin **355072900**, epoch 1339,
2026-12-12T07:42:41.255Z (`run-liquidation.mjs`,
`run-liquidation-output.txt`, `results.json`). Evidence run pin
**355073700** (below). Earlier probes at pins 355050000 / 355065000 /
355071900 / 355072400 (`probe{,2,3,4,5,6,7}-output.txt`).
Pin aging: archive seeding silently empties ~60 min after the pin
(measured: pin 355050000 worked ~07:10 UTC, empty by ~07:20 UTC).
Reruns need a fresh pin, run immediately.

## Run

```sh
cd tests/acceptance/wave11-liquidation-boundary
# Requires suiforge >=0.1.5 installed (npm install -D suiforge) and SUIFORGE_ENGINE pointing at the pinned sui-fork binary.
PIN=<fresh-checkpoint> DATA_DIR=.data-<fresh> PORT=19247 node run-liquidation.mjs
# evidence bundle (set checkpoint in evidence-run/suiforge.toml fresh first):
cd evidence-run && SUIFORGE_ENGINE=/path/to/sui-fork \
  npx suiforge start && npx suiforge test tests \
  && npx suiforge stop
cd .. && node seal-bundle.mjs
npx suiforge verify evidence-bundle.json          # exit 0
npx suiforge verify evidence-bundle.tampered.json # exit 1
```

## Proven (exact, final run pin 355072900)

- Liquidator Cetus swap 5 SUI → **2,923,419 USDC units**
  (digest ucgnAmy9VsBxGV8XxkgDQWJ8gS7MqMbaEjRmAVaVHz2, gas 2,411,250).
- User deposit 10 SUI (7WyYdfZ8nP7Naw3finQGLKbZ5i6Jwk5q8HH9LJF3ipwi,
  delta −10,011,395,760 MIST).
- Borrow USDC vs 10 SUI collateral with SUI+USDC feed refresh in the
  PTB prologue: 4,400,000 aborts **1600** `logic::execute_borrow`;
  **4,350,000 SUCCESS** (99ZW75XU5MwCkT8xkfhxsc6YCNwgCvTv4iBJVrZYqsA3,
  delta +4,350,000, PriceUpdated×2/BorrowEvent/BorrowFeeDeposited).
  At pin 355050000 the bracket was max 4,366,875 OK / 4,367,500 abort.
- eMode-0 position: swap 10 SUI → **9,339,671,212 CERT units**;
  `enter_emode(0)` SUCCESS; deposit all CERT; borrow
  **8,125,513,954 MIST SUI** (87% of CERT units, above normal CERT
  LT 80% value ratio, below eMode LT 93%) SUCCESS
  (8h2zvgMWUx7DLrLCKhZBxXj2WTmH1CMbGQEUQi7zhV6i).

## Fence — every path attempted, abort codes, root cause

1. **Same-asset SUI/SUI** (11B): PTB invalid, same mutable Pool twice.
   Privileged `liquidation_same_asset_v2` needs OwnerCap — not used.
2. **Cross-asset healthy liquidation** repay 1,000,000 USDC seize SUI:
   abort **1606** `logic::execute_liquidate` instr 60 at warp 0/10/30s
   (also 100k/500k/1.5M amounts, pin 355050000). Position at max LTV
   75% vs threshold 80% is healthy by construction (HF 1.0667).
3. **Warp + interest accrual**: warp 60s and 86,400s (and 30–730 days
   in probe 1) abort **1502** `calculator::calculate_value`
   invalid_price. Root cause: Navi price validity is
   `clock − price.timestamp ≤ update_interval` (15,000 ms on-chain);
   refresh only re-stamps while the Pyth source is within
   `max_timestamp_diff` 60,000 ms of the fork clock. Warp moves the
   clock but the seeded Pyth objects stay at pin time, so validity
   dies between 30s and 60s of warp. Interest needs ~0.54 yr
   (SUI coll 1.44% supply vs USDC debt 13.51% borrow, 75%→80% ratio).
   Timescale mismatch is ~5 orders of magnitude. No pair fixes it:
   all 35 reserves have LTV < threshold (min gap 0.75/0.78).
4. **eMode exit**: in-eMode liquidation aborts **1606** (LT 93%);
   `exit_emode` with the position above normal LT 80% aborts
   **3001** `logic::exit_emode`. Protocol correctly blocks the
   manufactured unhealthy state.
5. **Oracle manipulation**: refreshing the SUI feed with the USDC
   Pyth object (and vice versa / both swapped) aborts **6007**
   `oracle_pro::get_price_from_adaptor_v3`. Pair-id validation holds.
6. **Real mainnet positions** (seeded state, refresh prologue):
   - 0xb1ee130f… (liquidated on mainnet 05:19/05:41 UTC, NAVX/AUSD):
     repay AUSD 100k/473,597/1M seize NAVX → **1502**. NS (asset13)
     Pyth object not updated on mainnet since ~05:40 UTC; health
     calc spans all collateral assets, one stale price blocks all.
   - 0x67f9081b… (CERT/NAVX coll, SUI debt): repay 10M/100M/400M
     MIST seize CERT → **1606** healthy at pin.
   - 0x716bd0ad… (5 coll / 4 debt assets): repay USDC 1M/2.5M seize
     NAVX/CERT/SUI → **1502** (BUCK/HASUI prices stale at pin).
   - 0xb9b41791… (CERT coll, SUI debt): repay 100M/900M MIST → **1606**.
   - 0x6c1dd028… (CERT/NAVX coll, USDC debt): repay 500k → **1606**.
   - ~200 LiquidationEvents / 115 users scanned; latest mainnet
     liquidation 06:03 UTC. Bots keep positions healthy; the
     remainder after a bot liquidation is healthy at any pin we can
     still seed (archive window ~60 min < bot interval).
7. **Suilend**: 4,000 of 150,643 MAIN_POOL obligations scanned, max
   weighted/unhealthy ratio **0.9736** — none liquidatable.
   Manufactured Suilend/Scallop positions hit the same
   warp-vs-price-validity wall (Scallop borrow aborts 1025 stale
   xOracle in the acceptance proof; Suilend staleness bound 60s).

## Stamp

- Final consolidated run: **RED** — warp was applied mid-exploit
  (setup-labelled phase flip cannot launder it); deal + validator-read
  (0x5) reasons also recorded in `results.json`.
- Evidence run (no warp): **YELLOW**, 1 passed.
  Run record run-20261212T074729-pzvr, pin 355073700: swap 5 SUI →
  2,923,273 USDC; deposit 10 SUI −10,011,395,760; borrow 4,200,000
  USDC exact; liquidation abort 1606 asserted.
  Bundle `sha256:0b02679b604f2fc22ba9d3c17b1a87a3f72e6acc1a93eac1cb4abdd454b64ef8`,
  signer fingerprint cafc8668…b3a2, Ed25519-signed.
  `suiforge verify` exit **0**; stamp-flipped copy exit **1**
  (5 named failures). Transcript: `verify-transcript.txt`.

## Founder acceptance options

1. **Accept the fence** for 0.1.5: liquidation entrypoint, args,
   healthy-abort (1606/1601), cross-asset creation, and every
   manufactured/real path are proven; execution itself is blocked by
   protocol-correct health/oracle checks, not by SuiForge.
2. **Product feature**: oracle price seeding/override cheatcode
   (manufactured price, honestly taint-capped RED/YELLOW) would make
   liquidation execution reachable on demand. Other tracks own the
   oracle module; not done here.
3. **Event-capture rerun**: watch for the next mainnet liquidation,
   pin the checkpoint immediately before it, seed that user, and
   execute the liquidation on fork within the ~60 min archive window.
4. **Historical archive**: a deeper archive endpoint would allow
   pinning just before a known past liquidation (e.g. 05:41 UTC
   0xb1ee130f…).

IDs/signatures: `graphql-verification.txt` (GraphQL, never guessed).
Fork digests are fork-local artifacts, not mainnet identifiers.
