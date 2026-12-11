/// SuiForge worked example: a shared Counter with a SUI vault.
///
/// Deliberately exercises the three things a mainnet-fork Move test must
/// prove beyond a fresh localnet:
///   1. publish of a brand-new package onto forked mainnet state,
///   2. reading the real mainnet Clock object (0x6) — warp moves it,
///   3. depositing a real forked SUI coin (split from the impersonated
///      actor's actual mainnet coin objects) into new-package state.
/// See counter.fork.js in this directory for the fork test.
module counter::counter;

use sui::balance::{Self, Balance};
use sui::clock::{Self, Clock};
use sui::coin::{Self, Coin};
use sui::event;
use sui::sui::SUI;

/// increment_by / deposit called with a zero amount.
const EZeroAmount: u64 = 0;
/// Vault balance did not grow by exactly the deposited amount.
const EVaultMismatch: u64 = 1;

public struct Counter has key {
    id: UID,
    value: u64,
    vault: Balance<SUI>,
    deposits: u64,
    last_timestamp_ms: u64,
}

public struct CounterCreated has copy, drop {
    id: ID,
    creator: address,
}

public struct Incremented has copy, drop {
    id: ID,
    value: u64,
    by: u64,
}

public struct Deposited has copy, drop {
    id: ID,
    amount: u64,
    vault_balance: u64,
}

public struct TimestampRecorded has copy, drop {
    id: ID,
    timestamp_ms: u64,
}

/// Create and share a fresh Counter (value 0, empty vault).
public fun create(ctx: &mut TxContext) {
    let counter = Counter {
        id: object::new(ctx),
        value: 0,
        vault: balance::zero(),
        deposits: 0,
        last_timestamp_ms: 0,
    };
    event::emit(CounterCreated {
        id: object::id(&counter),
        creator: ctx.sender(),
    });
    transfer::share_object(counter);
}

/// Increment by 1.
public fun increment(counter: &mut Counter) {
    increment_by(counter, 1);
}

/// Increment by `amount`. Aborts EZeroAmount (0) on amount == 0 — the
/// fork test asserts this abort with expectAbort.
public fun increment_by(counter: &mut Counter, amount: u64) {
    assert!(amount > 0, EZeroAmount);
    counter.value = counter.value + amount;
    event::emit(Incremented {
        id: object::id(counter),
        value: counter.value,
        by: amount,
    });
}

/// Record the current timestamp from the real mainnet Clock (0x6).
/// On the fork, warp() advances this clock and nothing else (epoch,
/// validators and rewards do not move), so a timestamp delta after warp
/// proves Clock control — and only Clock control.
public fun record_timestamp(counter: &mut Counter, clock: &Clock) {
    let timestamp_ms = clock::timestamp_ms(clock);
    counter.last_timestamp_ms = timestamp_ms;
    event::emit(TimestampRecorded {
        id: object::id(counter),
        timestamp_ms,
    });
}

/// Deposit a SUI coin into the counter's vault. In the fork test this
/// coin is split from the impersonated actor's real mainnet SUI coin
/// objects, so the vault ends up holding forked-mainnet funds inside a
/// package that only exists on the fork. Aborts EZeroAmount on a
/// zero-value coin; asserts the vault grew by exactly the coin value.
public fun deposit(counter: &mut Counter, coin: Coin<SUI>) {
    let amount = coin::value(&coin);
    assert!(amount > 0, EZeroAmount);
    let before = balance::value(&counter.vault);
    balance::join(&mut counter.vault, coin::into_balance(coin));
    let after = balance::value(&counter.vault);
    assert!(after == before + amount, EVaultMismatch);
    counter.deposits = counter.deposits + 1;
    event::emit(Deposited {
        id: object::id(counter),
        amount,
        vault_balance: after,
    });
}

public fun value(counter: &Counter): u64 {
    counter.value
}

public fun vault_balance(counter: &Counter): u64 {
    balance::value(&counter.vault)
}

public fun deposits(counter: &Counter): u64 {
    counter.deposits
}

public fun last_timestamp_ms(counter: &Counter): u64 {
    counter.last_timestamp_ms
}
