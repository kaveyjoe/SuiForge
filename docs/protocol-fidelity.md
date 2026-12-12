# Protocol-level fidelity — real protocol proofs

SuiForge executes transactions against a **locally forked Sui mainnet
state**. This page records the protocol-level evidence for that claim:
real transactions against real deployed protocol objects, not
framework objects only. Benign own-funds runs; acceptance folders
under `tests/acceptance/` carry the PoC, config, and full output.

## The proof (Wave 7, 2026-12-11)

- **Pool:** Cetus CLMM USDC/SUI
  `0x51e883ba7c0b566a26cbc8a94cd33eb0abd418a77cc1e60ad22fd9b1f29cd2ab`
  (tick_spacing 10, fee_rate 500 = 0.05%), discovered via the Cetus
  stats API and verified on-chain via Sui GraphQL (type, shared owner,
  version/digest at the pin).
- **Package:** Cetus CLMM v16
  `0x276cc3060ce52f746c711627dcc72fb859d75f0f31f6a0ed4cfe0ff32c7fdacd`
  (types originate at `0x1eabed72…`; calling the original package fails
  Cetus's package-version check against GlobalConfig `package_version`
  16 — resolve the latest package version, e.g. via GraphQL
  `packageVersionsAfter`).
- **Config / partner:** GlobalConfig `0xdaa46292…`, Partner
  `0x639b5e43…` ("aggregator-default"), seeded as shared objects.
- **Pin:** mainnet checkpoint 354855174, epoch 1338.
- **Independent state verification:** pool version/digest and Clock
  `0x6` version/digest on the fork matched GraphQL
  `object(atCheckpoint: 354855174)` exactly before any transaction.
- **Swap 1 (exploit phase):** `pool::flash_swap` + `repay_flash_swap`,
  1 SUI → **0.576783 USDC**
  (digest `AFfDEa59t1qwTLN5n3edVQRZdbczKkVA92gguYZJdNh5`).
  Reference: pool sqrt-price implied **0.577072 USDC/SUI**; executed
  within 0.05% (0.05% pool fee + price impact). Pool deltas exact:
  coin_a −576,783, coin_b +1,000,000,000, sqrt price moved, pool
  version +1.
- **Swap 2 (second tx, modified pool):** 0.288391 USDC → SUI
  (digest `9PLA3PWQNMssmLPpoqVB9DbYsv9nbxbkdVX9nPi8465U`); pool
  coin_a +288,391, version +1 again — multi-transaction persistence at
  protocol level.
- **Stamp:** 🟡 YELLOW (setup deal only), 2 exploit-phase executions
  counted with digests.

Reproduce: `examples/cetus-swap.fork.js` (seed whale + pool/config/
partner/Clock in `suiforge.toml`), or the gated e2e
`test/wave7-cetus.test.mjs`
(`SUIFORGE_E2E=1 SUIFORGE_ENGINE=/path/to/sui-fork node --test test/wave7-cetus.test.mjs`).

## What this proves / does not prove

Proves: deployed protocol Move code executes against byte-identical
pool/config state at a pinned checkpoint, with exact balance and
pool-state deltas, across multiple transactions, with cheatcodes
confined to setup and stamped as such.

Does not prove: mainnet ordering/congestion or shared-object contention
(N1), amounts at any later checkpoint, or that a strategy profitable
on the fork is profitable on mainnet.

## Acceptance proofs (2026-12-11, all PASS)

| Protocol | Pin | Proven exactly | Fence |
|---|---|---|---|
| Navi (`navi`, `navi-withdraw`) | 354854233 / 354861165 | deposit ×2; deposit/withdraw/borrow/repay; live-mainnet dry-run deposit exact match (balanceChange, gas, events) | abort 1502 frozen oracle without mainnet oracle prologue; liquidation unproven |
| Cetus CLMM LP (`cetus-lp`) | 354861484 | position NFT open/add/remove/collect/close lifecycle, 1-unit-per-leg rounding | fee/reward accrual over time unproven |
| DeepBook fill (`deepbook-fill`) | 354860595 | crossing partial fill (half of 2 SUI ask), taker fee 144 quote units | market/swap, DEEP fees, self-match unproven |
| Haedal (`haedal`) | 354859925 | stake, instant + delayed unstake, rate 1 haSUI = 1.085013340 SUI | claim abort 6 epoch fence; ticket redemption/rewards unproven |
| Scallop (`scallop`) | 354859942 | deposit/withdraw sSUI roundtrip (1 MIST rounding) | borrow abort 1025 stale xOracle; borrow success unproven |
| Suilend (`suilend`) | 354861236 | obligation deposit/borrow 1 USDC/repay/withdraw, oracle-clean via permissionless Pyth refresh | liquidation/interest accrual unproven |
| Aftermath (`aftermath`) | 354860400 | 20/80 weighted AMM swap both ways, fee split exact | LP/multi-asset/stable pools unproven |
| Cetus aggregator (`aggregator`) | 354860000 | current SDK partner route ×2 exact | stale package abort 10, engine alive; historical silent exit-13 not reproduced; multi-hop unproven |

Stamp note: Navi/Haedal/Suilend canonical paths pass `0x5`
SuiSystemState permissionlessly. Those runs stamped RED under the
pre-0.1.1 rule (verbatim in their READMEs); 0.1.1 grades
exploit-phase `validator-read` YELLOW with the fictional-validator
caveat, so the same benign sequences now stamp YELLOW (setup deal +
0x5 read), never GREEN.

## Coverage matrix (Wave 10 audit)

Three evidence tiers — do not conflate them. **Acceptance** =
live-fork execution against real deployed objects at a pin
(`tests/acceptance/`, opt-in, excluded from default discovery).
**Example** = runnable fork script (`examples/`), same live tier
when run, not a recorded proof. **Offline mock** =
`test/wave10-protocol-mocks.test.mjs`: synthetic protocol-shaped
data through PTB provenance extraction, fidelity detection, stamp
grading, report rendering, and assertion helpers. Mock coverage
proves SuiForge handles the *shape*; it is not protocol evidence.

| Behaviour | Acceptance (live) | Example | Offline mock | Gap |
|---|---|---|---|---|
| Status / advance / pin | — | `basic.fork.js` | — | — |
| Impersonate / deal / warp | setup legs of proofs | `impersonate-warp.fork.js` | stamp sweep (Wave 10) | — |
| Move publish + call vs Clock | — | `move-counter/` | — | upgrade-on-fork live proof is gated e2e, not acceptance |
| CLMM swap (flash + repay) | Cetus (Wave 7 proof above) | `cetus-swap.fork.js` | aggregator hop targets | tick-crossing at size unproven |
| CLMM LP lifecycle | `cetus-lp` open/add/remove/collect/close | — | position NFT create/mutate/delete, fee-collect event/balances | fee/reward accrual over time unproven |
| Aggregator route | `aggregator` single SDK partner route ×2 | — | multi-hop PTB targets, slippage-abort step counting | multi-hop/multi-DEX live route unproven |
| Orderbook place/cancel | DeepBook (see fidelity.md) | — | place/cancel targets, balance-manager input | — |
| Orderbook fill | `deepbook-fill` crossing partial fill | — | partial-fill balance changes, `OrderFilled`, self-match abort shape | market/swap, DEEP fees, self-match live unproven |
| Lending deposit/withdraw/borrow/repay | `navi`, `navi-withdraw`, `scallop` (deposit/withdraw), `suilend` obligation | — | validator-read YELLOW grading, stale-oracle abort shape | liquidation live unproven (Navi/Suilend); Scallop borrow success unproven |
| LST stake/unstake | `haedal` stake, instant + delayed unstake | — | 0x5 stake YELLOW, epoch-fence RED | ticket redemption/rewards unproven (epoch fence) |
| Weighted AMM swap | `aftermath` 20/80 both ways | — | — | LP/multi-asset/stable pools unproven |
| Regulated coin / DenyList | — | — | 0x403 grading YELLOW | live regulated-coin path unproven |
| Bridge-dependent path | — | — | 0x9 grading RED (stamp tests) | by design: fork bridge committee is fictional (N11) |

Report/stamp provenance consistency across these shapes (CLI stamp
vs regenerated stamp, fabrication attempts) is covered by
`test/wave10-provenance-consistency.test.mjs` (SFR-10).
