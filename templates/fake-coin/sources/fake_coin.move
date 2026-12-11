// Fake-coin template: a mintable test coin for fork PoCs.
// Publish ONLY on a SuiForge fork (suiforge publish), never sui client publish.
module fake_coin::fake_coin {
    use sui::coin::{Self, TreasuryCap};
    public struct FAKE_COIN has drop {}
    fun init(witness: FAKE_COIN, ctx: &mut TxContext) {
        let (cap, metadata) = coin::create_currency(witness, 9, b"FAKE", b"Fake Coin", b"SuiForge test coin", option::none(), ctx);
        transfer::public_freeze_object(metadata);
        transfer::public_transfer(cap, ctx.sender());
    }
    public entry fun mint(cap: &mut TreasuryCap<FAKE_COIN>, amount: u64, recipient: address, ctx: &mut TxContext) {
        coin::mint_and_transfer(cap, amount, recipient, ctx);
    }
}
