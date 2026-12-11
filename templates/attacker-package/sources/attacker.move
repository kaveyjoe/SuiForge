/// Attacker package template for SuiForge PoCs — a real, compilable shape,
/// not a placeholder. It gives you the three pieces almost every fork PoC
/// needs, target-agnostic (Move has no dynamic dispatch, so the target
/// call itself is composed in the PTB or added here with the target as a
/// Move.toml dependency pinned to its mainnet package ID):
///
///   1. `AttackerState` — owner-checked bookkeeping + a SUI vault, so the
///      test can assert impact from object state, not "call didn't abort".
///   2. `skim<T>` — generic coin pass-through: take a coin out of a
///      protocol call in the same PTB, keep a cut, return the rest for
///      the protocol's repay/deposit leg.
///   3. `record_call` — evidence counter/event for multi-tx sequences.
///
/// Publish on a fork only, via `suiforge publish` or publishPackage()
/// (suiforge/move). Do NOT use `sui client publish` / `sui client
/// upgrade` against a fork; the fork keeps mainnet chain identity, so
/// the Sui CLI thinks the fork IS mainnet and can overwrite your real
/// Published.toml [mainnet] entry. Fork publishes are recorded in
/// .suiforge/Pub.fork.toml only. Exact state, exact execution — not
/// exact network, time, randomness, or economics.
module attacker::attacker;

use sui::balance::{Self, Balance};
use sui::coin::{Self, Coin};
use sui::event;
use sui::sui::SUI;

const ENotOwner: u64 = 0;
const EInsufficientVault: u64 = 1;
const EKeepTooMuch: u64 = 2;

/// Attacker-owned state. Create in the setup phase; assert the counters
/// and vault from the test as on-fork evidence.
public struct AttackerState has key {
    id: UID,
    owner: address,
    calls: u64,
    total_seen: u128,
    total_kept: u128,
    vault: Balance<SUI>,
}

public struct CallRecorded has copy, drop {
    owner: address,
    amount: u64,
    calls: u64,
}

public struct Skimmed has copy, drop {
    owner: address,
    seen: u64,
    kept: u64,
}

/// Create state owned by the sender (setup phase).
public fun create(ctx: &mut TxContext) {
    transfer::transfer(
        AttackerState {
            id: object::new(ctx),
            owner: ctx.sender(),
            calls: 0,
            total_seen: 0,
            total_kept: 0,
            vault: balance::zero(),
        },
        ctx.sender(),
    );
}

fun assert_owner(state: &AttackerState, ctx: &TxContext) {
    assert!(ctx.sender() == state.owner, ENotOwner);
}

/// Record one protocol interaction of `amount` (evidence counter).
/// Call it in the same PTB as the target call it evidences.
public fun record_call(state: &mut AttackerState, amount: u64, ctx: &TxContext) {
    assert_owner(state, ctx);
    state.calls = state.calls + 1;
    state.total_seen = state.total_seen + (amount as u128);
    event::emit(CallRecorded { owner: state.owner, amount, calls: state.calls });
}

/// Generic pass-through: keep `keep` units of `coin` for the owner,
/// return the remainder so the PTB can hand it to the next protocol leg
/// (repay, re-deposit, …) in the same transaction. Aborts if `keep`
/// exceeds the coin value — a shortfall must abort, not be papered over.
public fun skim<T>(
    state: &mut AttackerState,
    coin: Coin<T>,
    keep: u64,
    ctx: &mut TxContext,
): Coin<T> {
    assert_owner(state, ctx);
    let seen = coin::value(&coin);
    assert!(keep <= seen, EKeepTooMuch);
    let mut coin = coin;
    if (keep > 0) {
        let cut = coin::split(&mut coin, keep, ctx);
        transfer::public_transfer(cut, state.owner);
    };
    state.calls = state.calls + 1;
    state.total_seen = state.total_seen + (seen as u128);
    state.total_kept = state.total_kept + (keep as u128);
    event::emit(Skimmed { owner: state.owner, seen, kept: keep });
    coin
}

/// Park SUI proceeds in the state vault (assert `vault_balance` after).
public fun deposit_sui(state: &mut AttackerState, coin: Coin<SUI>, ctx: &TxContext) {
    assert_owner(state, ctx);
    balance::join(&mut state.vault, coin::into_balance(coin));
}

/// Withdraw SUI from the vault to the owner.
public fun withdraw_sui(
    state: &mut AttackerState,
    amount: u64,
    ctx: &mut TxContext,
): Coin<SUI> {
    assert_owner(state, ctx);
    assert!(balance::value(&state.vault) >= amount, EInsufficientVault);
    coin::from_balance(balance::split(&mut state.vault, amount), ctx)
}

public fun owner(state: &AttackerState): address { state.owner }
public fun calls(state: &AttackerState): u64 { state.calls }
public fun total_seen(state: &AttackerState): u128 { state.total_seen }
public fun total_kept(state: &AttackerState): u128 { state.total_kept }
public fun vault_balance(state: &AttackerState): u64 { balance::value(&state.vault) }

// === Tests (compiler only: `sui move test`; nothing here is published) ===

#[test]
fun skim_keeps_cut_and_returns_rest() {
    let mut ctx = tx_context::dummy();
    let mut state = AttackerState {
        id: object::new(&mut ctx),
        owner: ctx.sender(),
        calls: 0,
        total_seen: 0,
        total_kept: 0,
        vault: balance::zero(),
    };
    let coin = coin::mint_for_testing<SUI>(100, &mut ctx);
    let rest = skim(&mut state, coin, 30, &mut ctx);
    assert!(coin::value(&rest) == 70);
    assert!(state.calls == 1 && state.total_seen == 100 && state.total_kept == 30);
    coin::burn_for_testing(rest);
    let AttackerState { id, vault, .. } = state;
    balance::destroy_zero(vault);
    id.delete();
}

#[test, expected_failure(abort_code = EKeepTooMuch)]
fun skim_aborts_when_keep_exceeds_coin() {
    let mut ctx = tx_context::dummy();
    let mut state = AttackerState {
        id: object::new(&mut ctx),
        owner: ctx.sender(),
        calls: 0,
        total_seen: 0,
        total_kept: 0,
        vault: balance::zero(),
    };
    let coin = coin::mint_for_testing<SUI>(10, &mut ctx);
    let rest = skim(&mut state, coin, 11, &mut ctx);
    coin::burn_for_testing(rest);
    let AttackerState { id, vault, .. } = state;
    balance::destroy_zero(vault);
    id.delete();
}
