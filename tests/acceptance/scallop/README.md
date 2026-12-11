# SuiForge vs real Scallop — proof (benign SUI deposit/withdraw + borrow probe)

Pin: checkpoint 354859942, epoch 1338, 2026-12-11T17:33:30.257Z
(GraphQL mainnet latest at discovery; fork status matched exactly).
Run against the LOCAL tree (`suiforge: file:../reviews/ForkSUI`,
engine mainnet-v1.85.3 sha256 f80b43e8…bf7a3f). Fresh project:
`~/workspace/suiforge-proof-scallop/` (port 19165).

## IDs — sourced, never guessed

Official SDK `@scallop-io/sui-scallop-sdk@6.0.1` (npm; repo
github.com/scallop-io/sui-scallop-sdk), addressId
`695fcdc084f790c04eb068dc` → `GET https://sui.apis.scallop.io/addresses/<id>`:

- protocol package (latest, v20): `0x560a9732944dbed51a46036558e452431c25392765e7e3da02506bc6a226c825`
  (types originate at original `0xefe8b36d5b2e43728cc323298626b83177803521d195cfb11e15b910e892fddf`)
- Market (Shared, `0xefe8…::market::Market`): `0xa757975255146dc9686aa823b7838b507f315d704f428cbadad2f4ea061939d9`
- Version (Shared, `0xefe8…::version::Version`): `0x07871c4b3c847a0f674510d4978d5cf6f960452795e8ff6f189fd2088a3f6ac7`
- scoin package (v1): `0x80ca577876dec91ae6d22090e56c39bc60dce9086ab0729930c6900bc4162b4c`
- sSUI treasury (Shared, `SCoinTreasury<SCALLOP_SUI, SUI>`): `0x5c1678c8261ac9eec024d4d630006a9f55c80dc0b1aa38a003fcb1d425818c6b`
- sSUI type: `0xaafc4f740de0dd0dde642a31148fb94517087052f19afb0f7bed1dc41a50c77b::scallop_sui::SCALLOP_SUI`
- xOracle (Shared): `0x93d5bf0936b71eb27255941e532fac33b5a5c7759e377b4923af0a1359ad494f`
- CoinDecimalsRegistry (Shared): `0x200abe9bf19751cc566ae35aa58e2b7e4ff688fc1130f8d8909ea09bc137d668`

Object types/owners verified on-chain via Sui GraphQL mainnet.
Move-call shapes from SDK `src/txBuilders/core/moveCalls.ts` +
`sCoin/moveCalls.ts` + `core/quick.ts` (supplyQuick = mint +
mint_s_coin; withdrawQuick = burn_s_coin + redeem). Whale
`0x3da9008b…0494`, 39.840753344 SUI at check (GraphQL).

Unlike Navi's pool-per-asset + incentive entry, Scallop is a single
shared `Market` + `Version` gate; deposit returns a MarketCoin that
the sCoin converter wraps 1:1 into the transferable sSUI receipt.

## Result: PASS (deposit/withdraw), borrow probe aborted exactly as documented

Stamp (truthful quote): "🟡 YELLOW — real path, but setup
cheatcodes/stale pin — amounts/timing may differ; re-pin + rerun"
(setup-phase deal ×2: ephemeral 0.01 SUI + deal 3 SUI, real whale
transfer, consent manufactured; exploit phase clean, 0 taint).

Setup: user funded exactly 3,010,000,000 MIST.

1. **Deposit 1 SUI** — digest `DBCPD6sCVey2WdkxtvFxb4QnCFEP57hPhCo6Uj61179A`,
   `mint::mint<SUI>(version, market, coin, clock)` →
   `s_coin_converter::mint_s_coin<SCALLOP_SUI, SUI>(treasury, marketCoin)`.
   Event `0xefe8…::mint::MintEvent`. Exact deltas: SUI
   −1,001,601,813 MIST (1 SUI + 1,601,813 gas), sSUI **+896,985,030**
   (exchange rate ≈1.1149 SUI/sSUI at pin). Balances after:
   SUI 2,008,398,187, sSUI 896,985,030 — both asserted exact.
2. **Withdraw all sSUI** — digest `C68nC92W7rfcQxneeci6LTdPFup6fPvdMwndqUVDgJnG`,
   `burn_s_coin` → `redeem::redeem<SUI>(version, market, marketCoin, clock)`.
   Event `0xefe8…::redeem::RedeemEvent`. Exact deltas: sSUI
   −896,985,030 (balance → 0), SUI +1,000,322,279 MIST net
   (redeemed principal 999,999,999 = 1 SUI − 1 MIST rounding;
   net gas −322,280 after storage rebate). Balances after:
   SUI 3,008,720,466, sSUI 0 — asserted exact.
3. **Borrow probe (oracle dependence)** — single PTB: open_obligation
   + deposit_collateral 0.5 SUI + borrow 0.1 USDC + return_obligation.
   **Aborted**: digest `C1yZ8qfc2FueG1G95gdJ8aCHbFTUmuYCLNBHKvPxNBTT`,
   abort code **1025** in `price::get_price` (command 3 = borrow),
   gas 116,536 MIST. Whole PTB rolled back (no collateral left).
   Final SUI 3,008,603,930.

## Oracle dependence

Mint/redeem take only `(version, market, coin, clock)` — no oracle
argument in the SDK call shape — and executed cleanly on the fork.
Borrow additionally takes `(coinDecimalsRegistry, xOracle)` and
evaluates prices via `price::get_price`; xOracle state is frozen at
the pin, so by execution time the price is stale and borrow aborts
1025 (consistent with `docs/limitations.md` §11). No oracle refresh
was attempted (keeper/Pyth payload path unproven). Deposit/withdraw
therefore proven; borrow/health-factor/liquidation/interest-accrual
under warp NOT proven.

Not proven: borrow success, liquidation, flash loans, spool staking,
USDC/other markets, amounts at any later checkpoint. Fork digests
are fork-local artifacts, not mainnet identifiers.

Full output: `proof-output.txt`; PoC: `scallop-deposit.fork.js`;
config: `suiforge.toml`. Run record:
`~/workspace/suiforge-proof-scallop/.suiforge/runs/run-20261211T173718-nb0o.md`
