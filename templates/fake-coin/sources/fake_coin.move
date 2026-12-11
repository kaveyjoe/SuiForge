/// Fake-coin template: a mintable test coin for fork PoCs (Move 2024).
/// Publish ONLY on a SuiForge fork (suiforge publish / publishPackage),
/// never `sui client publish` — the CLI believes the fork is mainnet and
/// can overwrite your real Published.toml [mainnet] entry.
module fake_coin::fake_coin;

use sui::coin::{Self, TreasuryCap};

public struct FAKE_COIN has drop {}

fun init(witness: FAKE_COIN, ctx: &mut TxContext) {
    let (cap, metadata) = coin::create_currency(
        witness,
        9,
        b"FAKE",
        b"Fake Coin",
        b"SuiForge test coin",
        option::none(),
        ctx,
    );
    transfer::public_freeze_object(metadata);
    transfer::public_transfer(cap, ctx.sender());
}

/// Mint `amount` FAKE to `recipient`. Only the TreasuryCap holder (the
/// publisher, unless transferred) can call this.
public fun mint(
    cap: &mut TreasuryCap<FAKE_COIN>,
    amount: u64,
    recipient: address,
    ctx: &mut TxContext,
) {
    coin::mint_and_transfer(cap, amount, recipient, ctx);
}

public fun total_supply(cap: &TreasuryCap<FAKE_COIN>): u64 {
    coin::total_supply(cap)
}

// === Tests (compiler only: `sui move test`; nothing here is published) ===

#[test]
fun mint_increases_supply() {
    let mut ctx = tx_context::dummy();
    let mut cap = coin::create_treasury_cap_for_testing<FAKE_COIN>(&mut ctx);
    assert!(total_supply(&cap) == 0);
    let coin = coin::mint(&mut cap, 1_000, &mut ctx);
    assert!(coin::value(&coin) == 1_000);
    assert!(total_supply(&cap) == 1_000);
    coin::burn_for_testing(coin);
    transfer::public_transfer(cap, ctx.sender());
}
