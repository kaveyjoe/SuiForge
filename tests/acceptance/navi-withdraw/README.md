# SuiForge vs real Navi — proof (benign deposit → withdraw + borrow probe)

Benign only: own ephemeral account, own funds, no exploits/drains.
Local SuiForge tree (`suiforge: file:../reviews/ForkSUI`, symlinked;
Wave 7 stamp fixes), **not** npm 0.1.0. Engine: pinned sui-fork
mainnet-v1.85.3 via `SUIFORGE_ENGINE` (binary from the prior Navi proof
project; `suiforge engine pull` equivalent).

## Pin & IDs (discovered, never guessed)

- Pin: checkpoint **354861165**, epoch 1338, 2026-12-11T17:38:20.878Z
  (Sui GraphQL mainnet; fork status matched exactly).
- Lending package `0xb3e30ea20b048e468ec403bce5ae63769d7b3b3ff81dbed8e4a813167bbc0089`
  (Navi open-api `GET /api/package`; SUI pool/reserve from `GET /api/navi/pools`, id 0).
- Oracle package/config/providers/feed from `@naviprotocol/lending`
  `getConfig({market:'main'})`; every object type re-verified on-chain via
  GraphQL (Storage, Pool<SUI>, PriceOracle, Incentive v2/v3, ReserveData DF,
  OracleConfig, Supra OracleHolder, Pyth Pro PriceInfoObject, Switchboard
  Aggregator, Price DF name=0, PriceFeed DF name=SUI feed).
- `entry_withdraw_v2` / `entry_borrow_v2` signatures verified via GraphQL
  package function parameters (SUI asset 0 requires v2 + `&mut SuiSystemState` 0x5).
- Whale `0x3da9008becbe94a0e1e2971066bbb112c056ae0d48024a6be1f93340d68c0494`,
  39.840753344 SUI at check.
- Object fidelity at pin: `verifyObjectAtCheckpoint` **matches=true** for
  storage, pool, oracle (fork version/digest == GraphQL atCheckpoint).
  `fetchObjects(pool)` returned Map(1) — the prior empty-map read limit is gone.

## Result: PASS (1 passed, 0 failed)

Setup: ephemeral + deal 5 SUI from whale → funded **5,010,000,000 MIST**.
Exploit phase (benign steps; 5 executions journaled):

| Step | Digest | balanceChange (MIST) | Implied gas+fees | Events |
|---|---|---:|---:|---|
| deposit 2.0 SUI | `7mVudq5qzDzg9KVLPKFqff5nyFHdLapw2tNpMqx5WFNB` | −2,011,395,760 | 11,395,760 | PoolDeposit, StateUpdated, DepositEvent |
| withdraw_v2 0.5 SUI | `FHomPfSPKtu5hJw6bMMXuR9JdtWacmGHXmJL24FQVWY3` | +498,868,642 | 1,131,358 | PriceUpdated, StateUpdated, PoolWithdraw, WithdrawEvent |
| borrow_v2 0.1 SUI probe | `2wKPVAiucAS41WBkC9uqtufNoePqfxrN69wfFfRMYrUx` | +97,020,089 | 2,979,911 (gas+borrow fee) | PriceUpdated, StateUpdated, PoolWithdraw, BorrowEvent |
| repay 0.1 SUI | `F7AHRKtLHG3RLgLYWfnwhFjTddye7tkE72D7b55SXeQn` | −101,122,150 | 1,122,150 | PriceUpdated, PoolDeposit, StateUpdated, RepayEvent, PoolWithdraw |
| withdraw_v2 1.4 SUI | `8ehWKKTAAjawetRFGCWA1Vvex631NondzZHBihWXyMDP` | +1,398,868,305 | 1,131,695 | PriceUpdated, StateUpdated, PoolWithdraw, WithdrawEvent |

Final balance **4,892,239,126 MIST**, exact:
5,010,000,000 funded − 100,000,000 still supplied (2.0 − 0.5 − 1.4;
borrow/repay principal nets to 0) − 17,760,874 total gas+fees.
Every step's balance-read delta equalled its balanceChanges sum (asserted).

Withdraw/borrow/repay PTBs carry the real mainnet oracle prologue
(`oracle_pro::update_single_price_v3` for the SUI feed) before the lending
call. Without it, withdraw aborts **1502 `invalid_price`** in
`calculator::calculate_value` — price validity window is
`PriceOracle.update_interval` = 15,000 ms and the stored price was minutes
old (observed first at pin 354859978, run-20261211T173542-0gmc, digest
`8FK25L1QnkrxnWm8eeBpV5mososuoaq3FFxeGjR9oorE`). That is frozen-oracle
evidence, and the prologue is how mainnet PTBs actually withdraw.

## Live mainnet dry-run comparison (deposit)

gRPC `simulateTransaction` of the same 2.0 SUI `entry_deposit` from the
whale against live mainnet at ~checkpoint 354861657 (pin had not aged out;
simulation is current-state, not at-pin): success, balanceChange
**−2,011,395,760 MIST**, net gas **11,395,760 MIST**
(182,000 + 656,754,000 − 645,540,240), same 3 events.
**Exact match with the fork deposit on all three.** See proof-output.txt
tail and `navi-deposit-dryrun.mjs`.

## Stamp (verbatim)

```
🔴 RED — payout path only — privileged exploit steps, not proven permissionless
  - exploit-phase validator-read — validator state was read inside the exploit — the fork validator set is fictional (DECISION §3 N2) (validator-read: execute touches input object 0x5 (SuiSystemState)) (×3)
  - setup-phase deal — setup deal was a real whale-funded transfer (funds real, sender consent manufactured by impersonation) — amounts may differ from what an attacker can obtain (deal 10000000 MIST 0x3da9008becbe94a0e1e2971066bbb112c056ae0d48024a6be1f93340d68c0494 -> 0xb2c0f73a9edfb23b064b2cfd08...) (×2)
```

Stamp checks: ephemeral/exploit steps **counted** (report summary:
"5 exploit-phase execution(s)"); **no** false "no exploit-phase steps";
deal wording is real whale-funded transfer, consent manufactured — correct.
**Blocker/flag:** RED is a stamp-classification artifact here — `0x5`
SuiSystemState is a *required* argument of Navi's permissionless
`entry_withdraw_v2`/`entry_borrow_v2`, yet any exploit-phase touch of 0x5
is tainted `validator-read` (×3). A benign, fully permissionless Navi
withdraw cannot stamp YELLOW/GREEN under the current rule.

## Operational notes / blockers

- `suiforge test` with no fork running exited 0 silently after the banner
  (twice, ~6 s; engine child died during start, no error). Workaround:
  `suiforge start` first, then `suiforge test tests` attaches (isolation
  off in attached mode). Worth a 0.1.1 look.
- Re-running against an existing `.suiforge/data` seed manifest refuses
  (by design); move it aside between pins.
- Not proven: full-supply withdraw to zero, non-SUI assets, liquidation,
  health-factor boundary, oracle deviation/regulation paths.

Full output: `proof-output.txt`; run report:
`.suiforge/runs/run-20261211T173836-1v10.md` (project dir).
Reproduce: `npm install` (local file: dep), set `SUIFORGE_ENGINE` or
`suiforge engine pull`, `suiforge start && suiforge test tests`
(pin retention permitting).

> **0.1.1 regrade note:** the verbatim stamp above is the pre-0.1.1
> rule. Exploit-phase `validator-read` (0x5) now stamps YELLOW, not
> RED — canonical protocols pass SuiSystemState permissionlessly;
> fictional validator set may skew rates/rewards/amounts. The same
> benign sequence now stamps YELLOW, never GREEN.
