# flash-loan template

Flash-loan receiver skeleton for fork PoCs: `sources/receiver.move`
provides an attacker-owned `Receiver` object (owner-checked, with
borrowed/repaid/profit counters as on-fork evidence) and a `handle`
entry point to adapt to your target lender. The counters matter: assert
them from the test so the report shows the loan actually flowed through
your package, not just that a PTB succeeded.

> Exact state, exact execution — not exact network, time, randomness, or economics.

## Publish onto the fork

```sh
# fork running, publisher address seeded at fork start
suiforge publish templates/flash-loan --as <seeded-addr>
```

Or publish from a fork test with `publishPackage` (`suiforge/move`), as in
`examples/move-counter/counter.fork.js`, so the publish is taint-logged.
Build is compiler-only (`sui move build`; `sui` CLI on PATH or
`SUIFORGE_SUI=/path/to/sui`); the record lands in `.suiforge/Pub.fork.toml`.

Compile-check without publishing (compiler only): `sui move build --path templates/flash-loan` / `sui move test --path templates/flash-loan`.

**Never run `sui client publish` / `sui client upgrade` against a fork** —
the Sui CLI believes the fork is mainnet and can overwrite your real
`Published.toml` `[mainnet]` entry. Never point real keys at a fork;
the publisher is impersonated, no keystore is loaded.

## Adapting to a lender

Move has no dynamic dispatch, so there is no universal callback interface
a lender calls into. One of these shapes will apply:

1. **Hot-potato receipt (most common).** The PTB composes everything:
   `lender::borrow(...) -> (Coin<T>, Receipt)` (Receipt has no abilities),
   then `receiver::handle(state, coin, top_up, fee) -> Coin<T>`, then
   `lender::repay(..., receipt, repay_coin)` — same PTB, or it does not
   execute. Adapt `handle`'s signature to the coin type and fee shape.
2. **Target-specific callback.** The lender demands an exact function
   name/signature, a witness type, or a callback struct. Rename/reshape
   `handle` to match, and keep the owner check and counters.
3. **No callback (borrow + repay in one PTB, logic inline).** You may not
   need this package at all — drive it from the SDK with
   `Transaction.moveCall` and keep the receiver only for bookkeeping.

Add a `Move.toml` dependency only for the target protocol package you
adapt to, pinned to its mainnet package ID. Edition 2024 needs no git
framework dependency; builds work offline. Seed the lender's pool/reserve
objects and every address you enumerate at fork start — unseeded reads
are silently empty, and a stale oracle at the pin can fence the borrow
leg entirely (see `suiforge/oracle` helpers; if the leg is fenced, the
report must say so, not route around it silently).

## Stamp guidance

- Publish + `create` the `Receiver` in the **setup** phase; the
  borrow/handle/repay PTB is the **exploit**. Funding the top-up via
  `deal`/minting in setup stamps 🟡 YELLOW; doing it inside the exploit
  stamps 🔴 RED.
- A flash loan is permissionless by design, so a clean GREEN is
  achievable: own funded account, no impersonation of privileged holders,
  no warp/randomness dependence inside the exploit. If repayment only
  works because of fork artifacts (fictional validator economics, frozen
  randomness, warped Clock), that is RED/YELLOW territory — name it.
- Assert profit from balances and the `Receiver` counters
  (`total_borrowed` / `total_repaid` / `total_profit_kept`), and check
  the lender's post-state. Package/object IDs and digests are fork-local
  artifacts. See the root README's non-guarantees before filing.
