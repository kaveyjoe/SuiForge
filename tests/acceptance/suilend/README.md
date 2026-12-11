# SuiForge vs real Suilend — obligation proof (PASS)

Status: **PASS (benign), executed 2026-12-11 ~17:38 UTC** against a locally
forked Sui mainnet state. Full deposit → borrow → repay → withdraw/redeem
cycle on the real Suilend MAIN_POOL, oracle-clean after a permissionless
Pyth price refresh. Two earlier runs at pins 354860800 / 354861011 reached
the same flow (first stopped on scaffold plumbing after borrow); the
canonical run below is pin **354861236** (2026-12-11T17:38:38.597Z, epoch
1338), exit 0. Raw output: `proof-output.txt`. Nothing committed/pushed.

Run: `suiforge` dep wired to the local tree (`file:../reviews/ForkSUI`,
symlink in `~/workspace/suiforge-proof-cdp/node_modules`), `@mysten/sui`
pinned 1.45.2 to match the fork (the `@suilend/sdk` peer wants ≥2.22.1;
installed with `--legacy-peer-deps`, SDK itself unused by the proof).
`SUIFORGE_ENGINE=<sui-fork> PORT=19179 PIN=354861236 PIN_TS=2026-12-11T17:38:38.597Z node suilend-proof.mjs`
(Port 19171 in the original scaffold was held by another fork; proof now
takes `PORT` env, default 19179. Re-pin fresh before re-running so the
Pyth PriceInfo publish time is within the 60 s staleness bound of the pin
Clock — the fork Clock freezes at pin time, so boot duration doesn't age it.)

## IDs (sourced, never guessed; verified 2026-12-11)
- LendingMarket `0x84030d26d85eaa7035084a057f2f11f701b7e2e4eda87551becbc7c97505ece1`,
  type `0xf95b06141ed4a174f239417323bde3f209b972f5930d8521ea38a52aff3a6ddf::lending_market::LendingMarket<…::suilend::MAIN_POOL>`
  (SDK constant, read on-chain; market version 8, 46 reserves).
- Latest package `0xcb4f73954ee5b1429af01cd19e4175e3a93c4df3a663a65d79912b92599eb729`
  (SDK `publishedAt`; UpgradeCap on-chain confirms, version 26). All calls
  target this package's `lending_market` module.
- Reserve 0 = SUI (open LTV 70%), reserve 7 = USDC
  `0xdba34672e30cb065b1f93e3ab55318768fd6fef66c15942c9f7cb846e2f900e7::usdc::USDC`
  (open LTV 77%). Stored reserve prices were ~9–10 min stale at discovery
  vs the 60 s bound, hence the refresh step.
- Pyth PriceInfoObjects: SUI `0x89b2add829cb6fcd017153fff428bc9faec4d06d643ecfc435af5b55a9e987f0`,
  USDC `0x6ddfc6f9921e55998cbc2e68f78eba897981d79ac17f66c5277bc38954a2a3f8`
  (feed ids from reserve `price_identifier`, resolved via
  `@pythnetwork/pyth-sui-js`, read on-chain; publish timestamps fresh,
  seconds old, at pin time).
- Whale `0xc69be1643c03894535d653664282da5ef18ecce0c996c634d2cf012f0c66eb6f`
  (109.91 SUI total at run time, re-verified via GraphQL).

## Exact results (canonical run, pin 354861236)
User (ephemeral) `0xf9dd5fdc4a50264a9f11e6d213c69239b66b42359228d23b61452653eeafdf8c`.

| Step | Digest | Exact delta / result |
|---|---|---|
| setup deal 8 SUI (whale-transfer) | `HcowuwVoQXSV8AvpaFjfGvQxpHiban5VgzWSy7fpaZwe` | user +8,000,000,000 MIST |
| refresh both reserve prices (exploit) | `E4t41ymF8XAKvHYRkA6rPZDuWFbmnLNy4BCkLoHXEPfp` | success, no events, gas 361,986 |
| create_obligation | `FGBVozNwEu6476kEx3LKgXfmfEJdTAsGLi7pikrEUpDo` | cap `0x79a14e61541cd80ebe2b3869fcd8c68cf8a464577d1cc23ec7d08a67b2a4c0cf`, obligation `0x389ed3d6e37aa626ab0fbac6197315973940300285e6df6bf997c3fc81022599`, gas 9,362,246 |
| deposit 5 SUI (mint cTokens + deposit + rebalance_staker) | `9S3Lv6MrXAtgZGLBGq7UmC4x6yvxFy1Vh1F3N9RBoL8s` | SUI delta −5,002,976,277 (= 5 SUI + 2,976,277 gas); Mint/Deposit/ObligationData + liquid-staking Mint/StakingRequest events |
| borrow 1 USDC (borrow_request + fulfill) | `5spCid5NpkkSUAAchaQFJPkgXK5QsaJU4N3gWAZPS1Zu` | USDC +1,000,000 exactly (balance 1,000,000), SUI gas −4,423,412; BorrowEvent |
| repay (whole coin, leftover returns) | `4jMKiXv4b7wJYxA45ygi3Uo8zrb8fc3yq9gpJwTg38i6` | USDC balance after = 0 exactly; RepayEvent; net gas −1,054,793 (storage rebate) |
| withdraw cTokens (U64_MAX) + redeem (unstake + fulfill) | `5h1rjkGqifx4DLmcTXNfX6EcL8DEY2ZCo6XUpLQRccgB` | SUI delta +4,999,743,950 (redeemed 4,999,999,999 = 5 SUI − 1 MIST cToken rounding, − 256,049 gas); Withdraw/Redeem/UnstakingRequest events |
| final balances | — | SUI 7,983,674,822 MIST, USDC 0 (net −16,325,178 vs the 8 SUI dealt = exploit gas + 1 MIST rounding) |

Borrow was oracle-clean: no abort. The refresh step is what makes this
work — stored reserve prices are stale at any pin, the seeded Pyth
PriceInfoObjects are fresh at pin time, and
`refresh_reserve_price_pro_compatible` is permissionless keeper work.

## Stamp (verbatim)
```
🔴 RED — payout path only — privileged exploit steps, not proven permissionless
  - exploit-phase validator-read — validator state was read inside the exploit — the fork validator set is fictional (DECISION §3 N2) (validator-read: execute touches input object 0x5 (SuiSystemState)) (×2)
  - setup-phase deal — setup deal was a real whale-funded transfer (funds real, sender consent manufactured by impersonation) — amounts may differ from what an attacker can obtain (deal 8000000000 MIST 0xc69be1643c03894535d653664282da5ef18ecce0c996c634d2cf012f0c66eb6f -> 0xf9dd5fdc4a50264a9f11e6d2...)
```
Counts: setupCheatcodes 1, exploitSteps 8, exploitDigests = the 6 digests
above. The RED is entirely the two `validator-read` taints: Suilend's
canonical SUI path passes `0x5` (SuiSystemState) to `rebalance_staker`
(deposit) and `unstake_sui_from_staker` (withdraw) — real protocol
behaviour, permissionless on mainnet, but the stamp correctly flags that
fork validator state is fictional. The deal is a real whale transfer
(consent manufactured). Everything else — refresh, obligation, deposit,
borrow, repay, withdraw — executed permissionlessly as the ephemeral user
(`impersonated=false` on all 6 exploit executes in the journal).

## Not proven / limits
- No liquidation, no interest accrual over time (Clock frozen at pin;
  repay was same-timestamp, so no borrow interest was charged), no
  multi-reserve or eMode behaviour.
- Event contents are BCS bytes in this client; event types + balance
  changes + digests are exact, field-level event payloads not decoded.
- Obligation/cap IDs are fork-local creations, not mainnet objects.

> **0.1.1 regrade note:** the verbatim stamp above is the pre-0.1.1
> rule. Exploit-phase `validator-read` (0x5) now stamps YELLOW, not
> RED — canonical protocols pass SuiSystemState permissionlessly;
> fictional validator set may skew rates/rewards/amounts. The same
> benign sequence now stamps YELLOW, never GREEN.
