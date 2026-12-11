# SuiForge vs real DeepBook — proof (benign)

Pin: checkpoint 354854979, epoch 1338, 2026-12-11T17:13:40.847Z
(GraphQL mainnet; fork status matched exactly). Real DeepBook V3
SUI/USDC pool, package/pool IDs verified on-chain via GraphQL;
pool params cross-checked via DeepBook indexer (tick 100, lot 0.1 SUI).

Result: PASS, YELLOW stamp (setup deal taint; exploit phase clean).
Executed on fork: pool view calls (trade params, vault balances,
mid/best bid/best ask), BalanceManager create + 2 SUI deposit + share,
ask limit order 1 SUI @ 1.15 USDC (OrderPlaced event), cancel
(OrderCanceled event), withdraw 2 SUI exact recovery. Multi-tx
persistence proven.

Not proven: fork return values (indexer cross-check only), order
fill/matching, swap/market order, DEEP fees, bid side.
Stamp wording gap noted: "no exploit-phase steps" despite journaled
exploit executes.
Full output: proof-output.txt. Run: `npx suiforge test tests/acceptance/deepbook/deepbook.fork.js`
with this folder's suiforge.toml seeds and a running fork.
