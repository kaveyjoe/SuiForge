# fake-coin template

A mintable fake coin for hostile-token fork tests: `sources/fake_coin.move`
creates a brand-new coin type (`FAKE`, 9 decimals) at publish time and
gives the `TreasuryCap` to the publisher, who can then mint arbitrary
amounts to any recipient via `mint`. Use it to test how a protocol handles
a token it did not expect — worthless collateral, fake LP/receipt tokens,
decimal/price confusion, donation and share-inflation shapes — against
forked mainnet state at a pinned checkpoint.

> Exact state, exact execution — not exact network, time, randomness, or economics.

## Publish onto the fork

```sh
# fork running, publisher address seeded at fork start
suiforge publish templates/fake-coin --as <seeded-addr>
```

Or publish from a fork test with `publishPackage` (`suiforge/move`), as in
`examples/move-counter/counter.fork.js`, so the publish is taint-logged.
Build is compiler-only (`sui move build`; `sui` CLI on PATH or
`SUIFORGE_SUI=/path/to/sui`); the record lands in `.suiforge/Pub.fork.toml`.

Compile-check without publishing (compiler only): `sui move build --path templates/fake-coin` / `sui move test --path templates/fake-coin`.

**Never run `sui client publish` / `sui client upgrade` against a fork** —
the Sui CLI believes the fork is mainnet and can overwrite your real
`Published.toml` `[mainnet]` entry. Never point real keys at a fork;
the publisher is impersonated, no keystore is loaded.

## Use

1. Publish in the **setup** phase; note the package ID and the
   `TreasuryCap` object ID from the publish effects (both fork-local).
2. `mint(cap, amount, recipient)` to fund your attacker (setup), then
   switch to `fork.phase('exploit')` for the protocol interaction.
3. Assert impact from balances/object state, and seed every address or
   object you enumerate — unseeded reads are silently empty.

To adapt: rename the package/module and the coin symbol/decimals in
`Move.toml` and `sources/fake_coin.move` (e.g. mimic a target token's
decimals to probe decimal-handling bugs). Edition 2024 needs no git
framework dependency; builds work offline.

## Stamp and fidelity

- Minting/dealing in **setup** stamps 🟡 YELLOW; minting inside the
  **exploit** phase stamps 🔴 RED — a real attacker cannot mint a
  protocol's real token, so a PoC that needs mid-exploit minting proves
  the payout path only. If the finding is "protocol accepts *any* coin
  type here", the mint belongs in setup and the exploit must be
  permissionless from there.
- A fake coin proves type/acceptance handling, not market value: there
  is no liquidity, price, or oracle for `FAKE` unless the protocol
  itself misprices it — that mispricing, if any, is the finding, and it
  must be shown from fork state, not asserted.
- Package ID, cap ID, versions, and digests are fork-local artifacts.
  See the root README's non-guarantees before filing.
