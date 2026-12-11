# Limitations

SuiForge executes transactions against a **locally forked Sui mainnet
state**: real objects at a pinned checkpoint, real Move execution,
persistent local writes. It is not mainnet, and it is not a network
fork.

> **Exact state, exact execution — not exact network, time,
> randomness, or economics.**

This page is the honest list. Every limit below is a property of the
fork model or the upstream `sui-fork` engine, stated so a proof of
concept never claims more than it proves. The
[mainnet-equivalence stamp](fidelity.md) exists to enforce this line:
dependence SuiForge can detect is journaled and stamped
GREEN / YELLOW / RED, and the report footer repeats what the run does
not prove.

## Summary

| # | Limit | What it means for your PoC |
|---|---|---|
| 1 | No consensus, no races | Ordering is yours; contention is unproven |
| 2 | Fictional validator set | Committee-dependent behavior is a fork artifact |
| 3 | No epoch advance | Epoch-gated bugs cannot be proven end-to-end |
| 4 | Randomness has no DKG | Payout path proven, live exploitability not |
| 5 | Impersonation manufactures consent | Signature checks are bypassed and journaled |
| 6 | Seeding bounds enumeration and balances | Unseeded reads can look silently empty |
| 7 | Dynamic-field enumeration is local-writes-only | By-name reads work; complete listing does not |
| 8 | `deal` is a transfer, not a mint | Funding needs a seeded whale or verified cap |
| 9 | Oracles and off-chain systems are not forked | Stale-price aborts on frozen pins are expected |
| 10 | Pulled engine is Linux-only | macOS needs a VM/CI or a native build |
| 11 | Economic fidelity is indicative | Gas, digests, and checkpoint numbers are local |
| 12 | Snapshot and upgrade limits | Stop-copy-restart; custom upgrade policies unproven |

## 1. No consensus, no races

There is no consensus on the fork. Transaction ordering is serial and
chosen by the test author. "No race on the fork" proves nothing about
mainnet contention, congestion, ordering games, or MEV. If a bug needs
two transactions to land in a specific order against live competition,
the fork can show the state transition — it cannot show that you win
the race on mainnet.

## 2. Validator set is fictional

The fork runs one local validator. The validator set, staking rewards,
exchange rates, and total stake are fork artifacts. Reads of
`SuiSystemState` (`0x5`) and validator/staking calls are detected and
taint-journaled (`validator-read`), but detection is not fidelity:
anything that depends on the real committee is unproven.

## 3. No epoch advance

`warp` moves the Clock object (`0x6`) only. It does not advance the
epoch. `ctx.epoch()`, validator rotation, JWKs, deny-list state,
reference gas price, and reward distribution do not move with it.

Epoch-gated bugs — reward distribution, epoch-boundary state changes,
Walrus epoch behavior — cannot be proven end-to-end on the fork today.
Detected epoch dependence is taint-journaled; transitive epoch reads
inside a called package may not be detectable from the PTB alone, and
the stamp wording says so.

## 4. Randomness (`0x8`) has no DKG

The Random object exists, but there is no distributed key generation
behind it. Randomness on the fork is frozen and predictable. A "win"
against fork randomness proves the payout path executes — it does not
prove exploitability under live randomness. Detected Random use is
taint-journaled (`randomness`); in the exploit phase it stamps RED.

## 5. Impersonation manufactures consent

`fork.as(address)` executes with an empty signature. Multisig,
zkLogin, sponsored-transaction, and timelock signature checks are
bypassed by design — that is what makes mainnet-state testing
possible — and every impersonated execution is journaled. Impersonation
in the exploit phase stamps RED; in setup it stamps YELLOW and the
report requires you to explain how the setup state is obtainable
permissionlessly. A fork result that silently depends on someone
else's consent proves nothing until that explanation exists.

## 6. Seeding bounds enumeration and balances

The fork serves the state you seed (plus lazy fetch where the engine
supports it). Two failure modes follow:

- **Unseeded addresses enumerate silently empty.** At the engine level
  an unseeded address looks like it holds nothing. Prefer
  `seed_objects` over `seed_addresses`, seed what you read, and treat
  an empty enumeration as "not seeded" until proven otherwise.
- **Stock balance APIs do not work against the fork.**
  `getBalance` / `getCoins` throw or mislead; use the SDK helpers and
  the balance proxy (`suiforge/proxy`), which fail loudly with
  `UnseededAddressError` instead of returning silent empties.

Read-path limits are real even when execution works: a pool object can
execute deposits correctly while a field-level read of the same ID
returns an empty objects map. Execution success and read completeness
are separate claims; the acceptance proofs under `tests/acceptance/`
record both.

## 7. Dynamic fields

- **Read by name works** and is the mainnet path: given a parent and a
  field name, the exact value BCS is returned.
- **Enumeration is local-writes-only.** Listing dynamic fields returns
  fields written on the fork; fields that existed only on mainnet
  enumerate empty, even when the parent and children were seeded. This
  was measured, not assumed (see [fidelity](fidelity.md)).

Do not build a proof on "these are all the fields" unless the fields
were written locally or each one was resolved by name.

## 8. `deal` is a transfer, not magic mint

`fork.deal()` and `fork.dealCoin()` fund an address by transferring
real coin objects from a seeded whale. The funds are real fork state;
the consent is manufactured, and the journal says so. Consequences:

- A seeded whale with sufficient coin-object balance is required
  (or a verified `TreasuryCap` for the mint fallback in `dealCoin`).
- Address balance cannot be split arbitrarily; funding is bounded by
  coin-object totals.
- Setup-phase funding stamps YELLOW. It is never GREEN, and the
  report wording must not call the balances "manufactured" — the
  transfer is real, the permission is not.

## 9. Oracles and off-chain systems are not forked

Price keepers, bridges, Walrus committees, Seal key servers, and every
other off-chain actor stay outside the fork. On a frozen pin, oracle
prices go stale against validity windows, and stale-oracle aborts
(for example `invalid_price`) are expected behavior, not a fork bug.

The oracle helpers (`suiforge/oracle`) detect staleness and plan a
refresh in the setup phase, stamp-aware. They do not invent prices,
and a refreshed price is setup state that must be explained like any
other setup.

## 10. Platform

The pulled engine binary is a Linux ELF (x86-64 and arm64, both
digest-pinned and sha256-verified before execution). On macOS, run
the fork in a Linux VM or CI, or supply a native `sui-fork` build via
`SUIFORGE_ENGINE`. `suiforge doctor` flags platform and digest
problems before you waste a run. Windows behavior is not verified.

Move publish/upgrade additionally needs a `sui` CLI as a compiler
only — never `sui client publish` against a fork, which believes the
fork is mainnet and can overwrite your real `Published.toml`.

## 11. External and economic fidelity

Post-fork transaction digests and local checkpoint numbers are fork
artifacts; they do not exist on mainnet. SUI-denominated gas costs are
indicative, not a mainnet quote. Reproducibility depends on upstream
checkpoint retention: an aged pin may need an archive provider, and a
stale pin (> 24 h) stamps YELLOW at both the CLI and report sites.

## 12. Snapshot and upgrade limits

Snapshot/revert is stop-copy-restart and works in SDK-owned-engine
mode only; attach mode throws. Upgrade-on-fork helpers are
unit-tested, with no live upgrade end-to-end proof yet, and custom
upgrade policies are not supported.

## What this means for a submission

A strong SuiForge report states the pin, the seeds, the setup taint,
and the stamp — then claims exactly what the exploit phase executed
against that state. If your result depends on consensus ordering, the
real committee, epoch movement, live randomness, someone else's
signature, unseeded enumeration, complete dynamic-field listing, or an
off-chain actor, the fork has not proven that part. Say so in the
report; triagers trust the PoC that names its own limits.

See also: [fidelity](fidelity.md) for the coverage matrix and stamp
rules, [security](security.md) for safety rails, and
[troubleshooting](troubleshooting.md) for the failure modes these
limits produce in practice.
