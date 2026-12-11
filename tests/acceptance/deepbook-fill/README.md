# SuiForge vs real DeepBook — fill/matching proof (benign)

Pin: checkpoint 354860595, epoch 1338, 2026-12-11T17:36:06.863Z
(GraphQL mainnet; fork status matched exactly: checkpoint, epoch,
timestampMs 1797010566863). Real DeepBook V3 SUI/USDC pool
`0xe05dafb5133bcffb8d59f4e12465dc0e9faeaa05e3e342a08fe135800e3e4407`,
package v9 `0xbca0cefe720330e7bb4f2283438b68de6a0e656688db4ac90d61e71fe6151fe8`
(origin `0x2c8d603b…4809`), verified on-chain via GraphQL (pool type,
shared owner, package version 9) and DeepBook indexer
(min_size 1 SUI, lot_size 0.1 SUI, tick_size 100; book at pin:
best bid 0.57687 / best ask 0.57730). Event struct layouts
cross-checked against mainnet GraphQL event JSON, then BCS-decoded
from fork events in the PoC.

Result: PASS, YELLOW stamp (setup deal taint ×3, all whale-transfer;
exploit phase clean). Stamp verbatim:

> 🟡 YELLOW — real path, but setup cheatcodes/stale pin — amounts/timing may differ; re-pin + rerun
>   - setup-phase deal — setup deal was a real whale-funded transfer (funds real, sender consent manufactured by impersonation) — amounts may differ from what an attacker can obtain (deal 5000000000 MIST 0xcde6dbe01902be1f200ff03dbbd149e586847be8cee15235f82750d9b06c0e04 -> 0x88639be9da93587c6c954b18...) (×3)

Executed on fork (two fresh actors, two distinct BalanceManagers):
maker deposits 3 SUI, rests ask 2 SUI @ 0.5771 (inside pinned spread,
OrderPlaced, no fill on placement); taker deposits 2 USDC, bids
1 SUI @ 0.5771 crossing the maker ask — exactly one OrderFilled
(maker/taker BMs are ours, price 577100, base 1_000_000_000,
quote 577100, taker_is_bid=true) plus OrderFullyFilled for the taker.
Maker remainder canceled: OrderCanceled base_asset_quantity_canceled
1_000_000_000 — partial fill (half of the 2 SUI ask) proven.

Exact BM balances via withdraw_all + wallet deltas (SUI net-gas
corrected): maker SUI 2_000_000_000, USDC 577100; taker
SUI 1_000_000_000, USDC 1_422_756 (= 2_000_000 − 577100 − 144).

DEEP fees: neither BM held DEEP; both orders pay_with_deep=false.
maker_fee=0, taker_fee=144, both *_fee_is_deep=false — taker fee
charged in quote token (144 ≈ 2.5 bps of 577100, floored), deducted
from taker BM USDC. pay_with_deep=true / DEEP-denominated fees not
proven. Self-matching: option 0 (allowed) set on both orders but not
triggered — maker/taker are distinct BalanceManagers with distinct
owners; self-match prevention behaviour not proven. Market/swap
orders and fork return values also not proven here.

Digests (final clean run): maker BM DhUmubYEwuPKZdnVsoAQiC7eauxzxNR4QpoYkMazsqxN,
taker BM 2Zc2uRbnr6cwGSvj6Vb1BZwHsrzevJnh72nNydG7XC9b,
maker ask FSqfrUPRMRzgZfrPHMSaxwEEpXiBKB1uwCvx9PryctfY,
taker bid/fill 413gc9svYF4j3uDpuHY7U2igBab1v1Cyayfi4gsjVyuZ,
maker cancel 58oWZM5uJrUobtf98oKFwTUPen1qdQVm8eJ7gCqZgYuW.
Full output: proof-output.txt. Run: start fork with this folder's
suiforge.toml seeds, then
`npx suiforge test tests/acceptance/deepbook-fill/deepbook-fill.fork.js`.
Note: price 0.5771 is inside the spread only at this pin; re-pinning
requires re-deriving an inside-spread price from the book at the new pin.
