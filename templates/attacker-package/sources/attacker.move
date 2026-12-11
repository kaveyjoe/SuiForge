/// Placeholder attacker module for ForkSUI PoCs.
///
/// Replace this with the real exploit entry points for your target:
/// flash-loan receiver, fake-coin minter, callback wrapper, etc.
/// The package is meant to interact cross-transaction with real mainnet
/// protocol objects on the fork — exact state, exact execution — not exact network, time, randomness, or economics.
///
/// 0.1.0 note: publishing this package to a fork is not yet a first-class
/// ForkSUI subsystem. Do NOT use `sui client publish` against a fork;
/// the Sui CLI thinks the fork is mainnet and can overwrite your real
/// Published.toml [mainnet] entry.
module attacker::attacker;

/// Placeholder entry point so the package shape is concrete.
/// Delete it when you write the real exploit.
public entry fun placeholder(_ctx: &mut TxContext) {
    // Intentionally empty.
}
