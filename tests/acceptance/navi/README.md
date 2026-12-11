# SuiForge vs real Navi — proof (benign deposit)

Pin: checkpoint 354854233, epoch 1338, 2026-12-11T17:10:45.370Z
(GraphQL mainnet; fork status matched exactly).
Package (Navi open-api config): 0xb3e30ea20b048e468ec403bce5ae63769d7b3b3ff81dbed8e4a813167bbc0089
Storage/pool/oracle/incentives seeded; SUI pool type verified on-chain
(0xd899cf7d…::pool::Pool<SUI>). Whale: active mainnet sender found via
GraphQL, 39.84 SUI balance at check.

Result: PASS, YELLOW stamp (setup deal taint; exploit phase clean).
Two real Navi deposits in exploit phase:
- 1.0 SUI digest 6E2JeZ3n2CFfg8PrYJnbkKGRmMJMfTyaimK64rZE21xF, PoolDeposit event, balanceChange -1,011,395,760 MIST (deposit+gas)
- 0.5 SUI digest GDWy8sRFeiP2wxQBgdKD2pwfftrmqCjJTaCGFQ7L2rD, PoolDeposit event, balanceChange -500,205,233 MIST
Final user balance 1,498,399,007 = 3.01 SUI funded − 1.5 deposited − 0.011600993 gas. Exact.

Not proven: borrow/withdraw (oracle freshness on fork), pool field reads
via fetchObjects returned empty objects map (read-path limit noted),
stamp wording says "no exploit-phase steps" despite journaled exploit
executes (known wording gap).
Full output: proof-output.txt; report: .suiforge/runs/run-20261211T171344-k6dh.md
