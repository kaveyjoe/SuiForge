/// SuiForge attacker template: flash-loan receiver skeleton.
///
/// The default shape is the hot-potato pattern used by most Sui lenders:
///
///   PTB:  lender::borrow(...) -> (Coin<T>, Receipt)   // Receipt: no abilities
///         receiver::handle(state, coin, top_up, fee) -> Coin<T>  (repay coin)
///         lender::repay(..., receipt, repay_coin)     // must happen, same PTB
///
/// Move has no dynamic dispatch, so there is no universal "callback
/// interface" a lender calls into: either the PTB above composes borrow /
/// handle / repay, or the lender demands a target-specific signature
/// (witness type, callback struct, exact function name). Adapt `handle`
/// to your lender — see README.md "Adapting to a lender" for the shapes.
///
/// Exact state, exact execution — not exact network, time, randomness, or
/// economics. Publish on a fork only, via SuiForge publishPackage();
/// never `sui client publish` (it believes the fork is mainnet and can
/// overwrite your real Published.toml [mainnet] entry).
module flash_loan::receiver;

use sui::coin::{Self, Coin};
use sui::event;

#[test_only]
use sui::sui::SUI;

/// handle() called by an address other than the Receiver's owner.
const ENotOwner: u64 = 0;
/// Borrowed + top-up (+ exploit proceeds) cannot cover principal + fee.
const EInsufficientRepay: u64 = 1;
/// principal + fee overflows u64.
const EOverflow: u64 = 2;

/// Attacker-owned bookkeeping object. Create it in setup, pass it to
/// every handle() call; the counters are your on-fork evidence that the
/// loan actually flowed through this package (assert them from the test).
public struct Receiver has key {
    id: UID,
    owner: address,
    loans_seen: u64,
    total_borrowed: u128,
    total_repaid: u128,
    total_profit_kept: u128,
}

public struct LoanHandled has copy, drop {
    owner: address,
    borrowed: u64,
    fee_due: u64,
    repaid: u64,
    profit_kept: u64,
}

/// Create a Receiver owned by the sender. Run this in the setup phase:
/// publishing + creating state is setup, the borrow/handle/repay PTB is
/// the exploit (see README.md stamp guidance).
public fun create(ctx: &mut TxContext) {
    transfer::transfer(
        Receiver {
            id: object::new(ctx),
            owner: ctx.sender(),
            loans_seen: 0,
            total_borrowed: 0,
            total_repaid: 0,
            total_profit_kept: 0,
        },
        ctx.sender(),
    );
}

/// Exact repay amount for a loan: principal + fee, overflow-checked.
/// Some lenders quote a total repay amount instead of a fee — then pass
/// `fee_due = total_repay - principal` (compute it off-chain from the
/// lender's own quote at the pinned checkpoint, and say so in the report;
/// a fee you invent proves nothing about the lender's terms).
public fun repay_amount(principal: u64, fee_due: u64): u64 {
    assert!(principal <= std::u64::max_value!() - fee_due, EOverflow);
    principal + fee_due
}

/// Handle one flash loan and return the exact repay coin for the PTB to
/// hand back to the lender (with its hot-potato receipt, if any).
///
/// - `borrowed`: the coin straight out of the lender's borrow call.
/// - `top_up`: attacker funds merged in to cover the fee (and any
///   shortfall). Pass a zero coin if the exploit itself covers the fee.
///   Where top_up came from decides your stamp: dealt/impersonated funds
///   in the exploit phase are RED; a setup-funded fee buffer is YELLOW.
/// - `fee_due`: fee on top of principal, per the lender's terms.
///
/// Anything left after splitting the repay coin is profit and is sent to
/// the owner in the same call, so the returned coin is exactly the repay
/// amount and the lender cannot be over/underpaid by accident. If the
/// merged funds cannot cover principal + fee this aborts
/// EInsufficientRepay — the whole PTB (loan included) reverts, which is
/// also what mainnet would do; do not "fix" a shortfall with deal().
public fun handle<T>(
    state: &mut Receiver,
    borrowed: Coin<T>,
    top_up: Coin<T>,
    fee_due: u64,
    ctx: &mut TxContext,
): Coin<T> {
    // tx sender is the attacker even when a lender module is the direct
    // caller, so this check does not break callback-style lenders. It
    // stops a third party from routing loans (and profit) through your
    // Receiver. If your lender genuinely requires a different sender,
    // remove it deliberately and note why in the report.
    assert!(ctx.sender() == state.owner, ENotOwner);

    let borrowed_amount = coin::value(&borrowed);
    let repay = repay_amount(borrowed_amount, fee_due);

    let mut funds = borrowed;

    // ================================================================
    // TODO(exploit): use `funds` against the target here, in this call,
    // while you hold the borrowed capital. Split off what the exploit
    // needs, call the target protocol, and merge every proceed back
    // into `funds` before the repay split below:
    //
    //   let stake = coin::split(&mut funds, amount, ctx);
    //   let proceeds = target::vulnerable_call(..., stake, ...);
    //   coin::join(&mut funds, proceeds);
    //
    // That needs the target package as a [dependencies] entry in
    // Move.toml, pinned to its mainnet package ID. Alternatively keep
    // this module target-agnostic and compose the exploit calls in the
    // PTB between borrow and handle — but then handle() only sees the
    // post-exploit coin, so pass the original principal in explicitly
    // instead of trusting coin::value(&borrowed).
    // ================================================================

    coin::join(&mut funds, top_up);
    assert!(coin::value(&funds) >= repay, EInsufficientRepay);

    let repay_coin = coin::split(&mut funds, repay, ctx);
    let profit_kept = coin::value(&funds);
    if (profit_kept > 0) {
        transfer::public_transfer(funds, state.owner);
    } else {
        coin::destroy_zero(funds);
    };

    state.loans_seen = state.loans_seen + 1;
    state.total_borrowed = state.total_borrowed + (borrowed_amount as u128);
    state.total_repaid = state.total_repaid + (repay as u128);
    state.total_profit_kept = state.total_profit_kept + (profit_kept as u128);
    event::emit(LoanHandled {
        owner: state.owner,
        borrowed: borrowed_amount,
        fee_due,
        repaid: repay,
        profit_kept,
    });

    repay_coin
}

public fun owner(state: &Receiver): address {
    state.owner
}

public fun loans_seen(state: &Receiver): u64 {
    state.loans_seen
}

public fun total_borrowed(state: &Receiver): u128 {
    state.total_borrowed
}

public fun total_repaid(state: &Receiver): u128 {
    state.total_repaid
}

public fun total_profit_kept(state: &Receiver): u128 {
    state.total_profit_kept
}

// === Tests (compiler only: `sui move test`; nothing here is published) ===

#[test]
fun handle_repays_principal_plus_fee_and_keeps_profit() {
    let mut ctx = tx_context::dummy();
    let mut state = Receiver {
        id: object::new(&mut ctx),
        owner: ctx.sender(),
        loans_seen: 0,
        total_borrowed: 0,
        total_repaid: 0,
        total_profit_kept: 0,
    };
    // Borrow 100, top up 10, fee 5 -> repay exactly 105, keep 5 profit.
    let borrowed = coin::mint_for_testing<SUI>(100, &mut ctx);
    let top_up = coin::mint_for_testing<SUI>(10, &mut ctx);
    let repay_coin = handle(&mut state, borrowed, top_up, 5, &mut ctx);
    assert!(coin::value(&repay_coin) == 105);
    assert!(state.loans_seen == 1);
    assert!(state.total_borrowed == 100);
    assert!(state.total_repaid == 105);
    assert!(state.total_profit_kept == 5);
    coin::burn_for_testing(repay_coin);
    let Receiver { id, .. } = state;
    id.delete();
}

#[test, expected_failure(abort_code = EInsufficientRepay)]
fun handle_aborts_when_fee_not_covered() {
    let mut ctx = tx_context::dummy();
    let mut state = Receiver {
        id: object::new(&mut ctx),
        owner: ctx.sender(),
        loans_seen: 0,
        total_borrowed: 0,
        total_repaid: 0,
        total_profit_kept: 0,
    };
    // Borrow 100, no top-up, fee 5 -> 100 < 105, must abort (and on a
    // fork the whole PTB, loan included, reverts with it).
    let borrowed = coin::mint_for_testing<SUI>(100, &mut ctx);
    let top_up = coin::mint_for_testing<SUI>(0, &mut ctx);
    let repay_coin = handle(&mut state, borrowed, top_up, 5, &mut ctx);
    coin::burn_for_testing(repay_coin);
    let Receiver { id, .. } = state;
    id.delete();
}
