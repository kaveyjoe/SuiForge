# SuiForge Wave 11 flash loan (Scallop) — acceptance proof

By SuiZero. Product: SuiForge.

Real-lender flash loan executed against **locally forked Sui mainnet
state** at pinned checkpoint **355050000** (epoch 1339,
2026-12-12T06:11:20.677Z, GraphQL-verified). Exact state, exact
execution — not exact network, time, randomness, or economics.
Only mainnet can stamp GREEN; manufactured setup caps the stamp
(**YELLOW** here). Labels alone never GREEN. Fork digests are
fork-local artifacts, not mainnet identifiers.

## Lender verification (never guessed)

`verify-scallop.mjs` → `graphql-verification.txt` (Sui mainnet
GraphQL, 2026-12-12): protocol package
`0x560a9732944dbed51a46036558e452431c25392765e7e3da02506bc6a226c825`
(v21; types originate at `0xefe8b36d…`), all PUBLIC:

- `flash_loan::borrow_flash_loan<T>(&Version, &mut Market, u64) -> (Coin<T>, reserve::FlashLoan<T>)` — hot-potato receipt
- `flash_loan::repay_flash_loan<T>(&Version, &mut Market, Coin<T>, reserve::FlashLoan<T>) -> ()`
- `reserve::flash_loan_fee<T>(&FlashLoan<T>) -> u64` — fee read in-PTB
- `reserve::flash_loan_loan_amount<T>(&FlashLoan<T>) -> u64`
- `mint::mint<T>(&Version, &mut Market, Coin<T>, &Clock) -> Coin<MarketCoin<T>>`
- `redeem::redeem<T>(&Version, &mut Market, Coin<MarketCoin<T>>, &Clock) -> Coin<T>`

Version (Shared) `0x07871c4b…f6ac7`, Market (Shared)
`0xa7579752…39d9`, whale `0x3da9008b…0494` (39.840753344 SUI at
verification).

## Run

```sh
node verify-scallop.mjs | tee graphql-verification.txt
node run-demo.mjs | tee run-demo-output.txt   # writes results.json
cd evidence-run
SUIFORGE_ENGINE=/path/to/sui-fork npx suiforge start
SUIFORGE_ENGINE=/path/to/sui-fork npx suiforge test
npx suiforge stop
cd .. && node seal-bundle.mjs
npx suiforge verify evidence-bundle.json
npx suiforge verify evidence-bundle.tampered.json  # must fail
```

Set `SUIFORGE_ENGINE` to the pinned sui-fork binary. Requires suiforge >=0.1.5 installed.

## Results (exact, MIST; `results.json`, `run-demo-output.txt` EXIT=0)

Setup (manufactured, caps YELLOW): fresh ephemeral funded
5,010,000,000 (0.01 SUI ephemeral + 5 SUI whale deal, consent
manufactured).

1. **Fee probe** — borrow exactly 10,000,000,000 (10 SUI), split the
   exact fee from gas by the `reserve::flash_loan_fee` getter result
   in-PTB, merge, repay whole coin. Digest
   `7ji1myrmt8cKv9dPpXpeuzuDzqrwN5sh81fswsTXKLhC`, balance delta
   −116,536 = gas 116,536 ⇒ **exact fee = 0 MIST** at the pin for
   SUI. Events: BorrowFlashLoanV2Event, RepayFlashLoanV2Event.
   (Fee is sourced from the receipt getter + measured delta, never
   invented; a zero fee is Scallop's current SUI terms at the pin,
   not a SuiForge assumption — the PTB splits by the getter result,
   so any nonzero fee would be topped up exactly the same way.)
2. **Main loan** — borrow 10 SUI; read fee + loan amount from the
   receipt getters in-PTB; **use** a 4 SUI tranche through Scallop
   `mint -> MarketCoin -> redeem`; top up exact fee (getter) +
   1,000,000 buffer; split merged funds by `[loan_amount, fee]`
   getter results and merge into an exact repay coin; repay;
   leftover returns to borrower. Digest
   `2fnxcyyWGED3Z22p4QMSQ3ksQsWpbPmQYpGz5gK5psNS` (14 PTB commands).
   - repay due = repaid actual = **10,000,000,000** (exact, overpaid 0)
   - mint/redeem rounding = **1**, proceeds = 9,999,999,999
   - topUp = 1,000,000, profit kept = 999,999, **net profit = −1**
     (proceeds − principal − fee; topUp is returned capital)
   - balance 5,010,000,000 → 5,007,938,221, delta −2,061,779
     = net −1 − gas 2,061,778 (identity asserted exact)
   - record `flash-loan:49d9ee57`, stamp cap **YELLOW**
     (setup-deal funding), `applyFlashLoanRecord` logs nothing in
     exploit: cap enforced by prior-phase setup `deal` taint
     (Wave 11C phase-taint correction — re-logging would relabel a
     setup cheatcode as a privileged exploit step, RED).
3. **Under-repayment probe** — borrow 10 SUI, skim 1 MIST, repay
   9,999,999,999: **aborts 1283** in `reserve::repay_flash_loan`
   (command 3), whole PTB rolls back, balance delta −116,536 =
   gas only, skim never lands. Classified `under-repayment`,
   shortfall exactly 1. (Principal-only repay succeeds because the
   fee is 0 — verified in an earlier run — so the probe skims 1.)

**Stamp: YELLOW** (`computeStamp` over fork taint+journal;
setup-phase deal ×2, seed-check, pin freshness not supplied).
Taint: `deal`/`deal`/`snapshot` in setup, `revert` in exploit.
Journal: 3 exploit executes (fee probe, main, aborted probe),
1 phase transition, 0 flip-flops. Stamp respects the flash-loan
YELLOW cap (asserted).

## Evidence bundle

`evidence-run/` repeats fee probe + main loan under `suiforge test`
(1 passed, stamp YELLOW, run record
`run-20261212T070009-0yqt`), sealed signed into
`evidence-bundle.json` (bundle
`sha256:1bd0c5e361d94dfd613de0975a63e2e27a28a414c6a24545b168bccdf039e5ed`).
Offline `suiforge verify` transcript (`verify-transcript.txt`):
genuine bundle **exit 0**; stamp-flipped tampered bundle **exit 1**
(5 failures: green-with-reasons, recompute-mismatch,
manifest-digest, bundle-id, signature); wrong pinned bundle id
**exit 1**.

## Not proven

Profitable exploit sequence (net here is −1 MIST by construction:
no-exploit baseline), nonzero-fee lender terms, other assets,
amounts/liquidity/fee at any later checkpoint, live-mainnet
execution. This proves PTB composition, hot-potato receipt
handling, exact fee read in-PTB, exact repay enforcement, and
accounting against real Scallop state at the pin.
