/// Placeholder attacker module for SuiForge PoCs.
///
/// Replace this with the real exploit entry points for your target:
/// flash-loan receiver, fake-coin minter, callback wrapper, etc.
/// The package is meant to interact cross-transaction with real mainnet
/// protocol objects on the fork — exact state, exact execution — not exact network, time, randomness, or economics.
///
/// Publish on a fork only, via `suiforge publish` or publishPackage()
/// (suiforge/move) — publish-on-fork is a first-class, supported SuiForge
/// flow in 0.1.0 (see examples/move-counter). Do NOT use
/// `sui client publish` / `sui client upgrade` against a fork; the fork
/// keeps mainnet chain identity, so the Sui CLI thinks the fork IS
/// mainnet and can overwrite your real Published.toml [mainnet] entry.
/// Fork publishes are recorded in .suiforge/Pub.fork.toml only.
module attacker::attacker;

/// Placeholder entry point so the package shape is concrete.
/// Delete it when you write the real exploit.
public entry fun placeholder(_ctx: &mut TxContext) {
    // Intentionally empty.
}
