// What a block may take from a transaction that ran ahead of it. Each test changes one thing
// between the two.

use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::time::Duration;

use evm::{Address, Block, Brake, Changes, Evm, Fork, Guesses, Meter, State, Transaction};
use u256::U256;

const SENDER: Address = [1; 20];
/// Has a nonce, 100 of ether, code, and 5 in slot 1.
const CONTRACT: Address = [2; 20];
/// Has 7 of ether and nothing else.
const PLAIN: Address = [3; 20];
/// Has nothing but a nonce.
const USED: Address = [4; 20];
const NOBODY: Address = [5; 20];

fn number(value: u64) -> U256 {
    U256::from_u64(value)
}

fn start() -> State {
    let mut state = State::new();
    state.set_nonce(&SENDER, 1);
    state.set_balance(&SENDER, number(1000));
    state.set_nonce(&CONTRACT, 1);
    state.set_balance(&CONTRACT, number(100));
    state.set_code(&CONTRACT, vec![0]);
    state.set_slot(&CONTRACT, number(1), number(5));
    state.set_balance(&PLAIN, number(7));
    state.set_nonce(&USED, 1);
    state.finish_transaction(Fork::Osaka);
    state.commit().unwrap();
    state
}

/// Whether the block takes what `work` does ahead, after it has itself done `change`. If so,
/// both together have to be the same as if they had run one after the other.
fn takes(change: impl Fn(&mut State), work: impl Fn(&mut State)) -> bool {
    let mut state = start();
    let mut own = state.share().unwrap();
    own.start_ahead(&SENDER, 1, None);
    work(&mut own);
    own.finish_transaction(Fork::Osaka);
    let left = own.end_ahead().unwrap();
    change(&mut state);
    state.finish_transaction(Fork::Osaka);
    if !state.could_take(&left) {
        return false;
    }
    state.take_left(left);
    let mut expected = start();
    change(&mut expected);
    expected.finish_transaction(Fork::Osaka);
    work(&mut expected);
    expected.finish_transaction(Fork::Osaka);
    assert_eq!(state.commit().unwrap(), expected.commit().unwrap());
    true
}

#[test]
fn code() {
    let look = |state: &mut State| {
        state.code_of(&CONTRACT);
    };
    assert!(takes(|_| {}, look));
    assert!(takes(|state| state.set_nonce(&CONTRACT, 2), look));
    assert!(!takes(|state| state.set_code(&CONTRACT, vec![1]), look));
}

#[test]
fn slots() {
    let look = |state: &mut State| {
        state.slot(&CONTRACT, &number(1));
    };
    let set = |key: u64, value: u64| {
        move |state: &mut State| state.set_slot(&CONTRACT, number(key), number(value))
    };
    assert!(takes(set(2, 6), look));
    assert!(takes(set(2, 6), set(1, 6)));
    assert!(!takes(set(1, 6), look));
    assert!(!takes(|state| state.clear_storage(&CONTRACT), look));
}

#[test]
fn storage_that_goes() {
    let mut own = start().share().unwrap();
    own.start_ahead(&SENDER, 1, None);
    own.clear_storage(&CONTRACT);
    own.finish_transaction(Fork::Osaka);
    assert!(own.end_ahead().is_none());
}

#[test]
fn places_for_new_contracts() {
    let look = |state: &mut State| {
        state.is_free(Fork::Osaka, &PLAIN);
    };
    assert!(takes(|state| state.add_balance(&PLAIN, &number(1)), look));
    let fill = |state: &mut State| state.set_slot(&PLAIN, number(1), number(1));
    assert!(!takes(fill, look));
}

#[test]
fn nonces() {
    let look = |state: &mut State| {
        state.nonce(&CONTRACT);
    };
    let next = |state: &mut State| state.set_nonce(&CONTRACT, 2);
    assert!(!takes(next, look));
    assert!(!takes(|state| state.set_nonce(&CONTRACT, 5), next));
    // Whether an account is empty can depend on it.
    let look = |state: &mut State| {
        state.is_alive(&USED);
    };
    assert!(takes(|state| state.set_nonce(&USED, 2), look));
    let mut state = start();
    let mut own = state.share().unwrap();
    own.start_ahead(&SENDER, 1, None);
    look(&mut own);
    let left = own.end_ahead().unwrap();
    state.set_nonce(&USED, 0);
    assert!(!state.could_take(&left));
}

#[test]
fn later_transactions_of_a_sender() {
    let mut state = start();
    let mut own = state.share().unwrap();
    own.start_ahead(&SENDER, 3, None);
    assert_eq!(own.nonce(&SENDER), 3);
    own.set_nonce(&SENDER, 4);
    own.finish_transaction(Fork::Osaka);
    let left = own.end_ahead().unwrap();
    assert!(!state.could_take(&left));
    state.set_nonce(&SENDER, 2);
    assert!(!state.could_take(&left));
    state.set_nonce(&SENDER, 3);
    assert!(state.could_take(&left));
    state.finish_transaction(Fork::Osaka);
    state.take_left(left);
    assert_eq!(state.nonce(&SENDER), 4);
}

#[test]
fn balances() {
    let has = |balance: u64| move |state: &mut State| state.set_balance(&CONTRACT, number(balance));
    let pay = |state: &mut State| {
        assert!(state.transfer(&CONTRACT, &NOBODY, &number(60)));
    };
    assert!(takes(has(500), pay));
    // Just enough, and not.
    assert!(takes(has(60), pay));
    assert!(!takes(has(59), pay));
    let there_and_back = |state: &mut State| {
        assert!(state.transfer(&CONTRACT, &SENDER, &number(60)));
        assert!(state.transfer(&SENDER, &CONTRACT, &number(60)));
        assert!(state.transfer(&CONTRACT, &SENDER, &number(10)));
    };
    assert!(takes(has(60), there_and_back));
    assert!(!takes(has(59), there_and_back));
    let look = |state: &mut State| {
        state.balance(&CONTRACT);
    };
    assert!(!takes(has(101), look));
    assert!(takes(has(100), look));
    let fail = |state: &mut State| {
        assert!(!state.transfer(&CONTRACT, &SENDER, &number(101)));
    };
    assert!(!takes(has(101), fail));
    let add = |state: &mut State| state.add_balance(&CONTRACT, &number(5));
    assert!(takes(has(0), add));
}

/// The sender only gets what it needs from an earlier transaction.
#[test]
fn a_sender_that_gets_its_funds_first() {
    let send = |state: &mut State, sender: &Address, nonce: u64| {
        assert!(state.can_pay(sender, &number(100)));
        state.pay(sender, &number(90));
        state.set_nonce(sender, nonce + 1);
        assert!(state.transfer(sender, &CONTRACT, &number(10)));
        state.add_balance(sender, &number(30));
        state.finish_transaction(Fork::Osaka);
    };
    // Somebody new, and somebody with 7 of ether.
    for (sender, has) in [(NOBODY, 0), (PLAIN, 7)] {
        for nonce in [0, 2] {
            for (gets, is_enough) in [
                (0, false),
                (99 - has, false),
                (100 - has, true),
                (500, true),
            ] {
                let mut state = start();
                let mut own = state.share().unwrap();
                own.start_ahead(&sender, nonce, None);
                own.fund(&sender, nonce, &number(100));
                send(&mut own, &sender, nonce);
                let left = own.end_ahead().unwrap();
                // Nobody has given it anything.
                assert!(!state.could_take(&left));
                let give = |state: &mut State| {
                    state.add_balance(&sender, &number(gets));
                    state.set_nonce(&sender, nonce);
                    state.finish_transaction(Fork::Osaka);
                };
                give(&mut state);
                assert_eq!(state.could_take(&left), is_enough, "{has} {nonce} {gets}");
                if is_enough {
                    state.take_left(left);
                    let mut expected = start();
                    give(&mut expected);
                    send(&mut expected, &sender, nonce);
                    assert_eq!(state.commit().unwrap(), expected.commit().unwrap());
                }
            }
        }
    }
    // Whoever has enough keeps what it has, and nobody who looks at the rest can use it.
    let mut state = start();
    let mut own = state.share().unwrap();
    own.start_ahead(&SENDER, 1, None);
    own.fund(&SENDER, 1, &number(1000));
    assert_eq!(own.balance(&SENDER), number(1000));
    own.start_ahead(&PLAIN, 0, None);
    own.fund(&PLAIN, 0, &number(100));
    assert_eq!(own.balance(&PLAIN), number(100));
    own.finish_transaction(Fork::Osaka);
    let left = own.end_ahead().unwrap();
    state.add_balance(&PLAIN, &number(94));
    state.finish_transaction(Fork::Osaka);
    assert!(!state.could_take(&left));
}

#[test]
fn accounts_that_go() {
    let add = |state: &mut State| state.add_balance(&PLAIN, &number(1));
    let pay_all = |state: &mut State| {
        assert!(state.transfer(&PLAIN, &SENDER, &number(7)));
    };
    assert!(takes(|_| {}, pay_all));
    assert!(!takes(add, pay_all));
    assert!(!takes(pay_all, add));
    assert!(!takes(
        |state| state.set_balance(&NOBODY, number(1)),
        |state| {
            state.exists(&NOBODY);
        }
    ));
}

/// What others may leave counts only if the block has just that.
#[test]
fn guesses() {
    let guesses = Arc::new(Guesses::new());
    let mut state = start();
    let mut own = state.share().unwrap();
    let mut run = |index: usize, slot: u64, value: Option<u64>| {
        own.start_ahead(&SENDER, 1, Some((Arc::clone(&guesses), index)));
        let found = own.slot(&CONTRACT, &number(slot));
        if let Some(value) = value {
            own.set_slot(&CONTRACT, number(slot), number(value));
        }
        own.finish_transaction(Fork::Osaka);
        (found, own.end_ahead().unwrap())
    };
    // What a thread knows that asks for all changes each time.
    let is_old = |left: &mut evm::Left| {
        let mut known = Changes::default();
        guesses.show_changes(&mut known);
        left.has_become_old(&known)
    };
    let (_, first) = run(1, 1, Some(9));
    let (found, mut second) = run(2, 1, None);
    assert_eq!(found, number(5));
    assert!(!is_old(&mut second));
    first.show(None);
    // A thread that hasn't asked since doesn't know it.
    assert!(!second.has_become_old(&Changes::default()));
    // It stays old until the others leave again what it has found.
    assert!(is_old(&mut second));
    assert!(is_old(&mut second));
    let (_, same) = run(1, 1, Some(5));
    same.show(Some(&first));
    assert!(!is_old(&mut second));
    first.show(Some(&same));
    assert!(is_old(&mut second));
    let (found, mut second) = run(2, 1, None);
    assert_eq!(found, number(9));
    assert!(!is_old(&mut second));
    // This one comes before.
    assert_eq!(run(0, 1, None).0, number(5));

    assert!(!state.could_take(&second));
    state.nonce(&CONTRACT);
    assert!(!state.could_take(&second));
    state.set_slot(&CONTRACT, number(1), number(8));
    assert!(!state.could_take(&second));
    // The first one runs again in the block, and leaves something else than it did.
    state.notes_writes = true;
    state.finish_transaction(Fork::Osaka);
    assert!(state.correct(Some(&first), &guesses, 1));
    assert!(is_old(&mut second));
    let (found, second) = run(2, 1, None);
    assert_eq!(found, number(8));
    assert!(state.could_take(&second));
    // The next one has never run ahead.
    state.set_slot(&CONTRACT, number(2), number(7));
    state.finish_transaction(Fork::Osaka);
    assert!(state.correct(None, &guesses, 2));
    assert_eq!(run(3, 2, None).0, number(7));
    assert_eq!(run(3, 1, None).0, number(8));
}

/// A run ends as soon as others have changed something that it has read, and otherwise goes on.
#[test]
fn a_run_that_is_out_of_date_ends() {
    // Reads slot 1, and then counts down from 100,000.
    let code = [
        0x60, 1, 0x54, 0x50, 0x62, 0x01, 0x86, 0xa0, 0x5b, 0x60, 1, 0x90, 0x03, 0x80, 0x60, 8,
        0x57, 0x00,
    ];
    let mut state = start();
    state.set_code(&CONTRACT, code.to_vec());
    state.finish_transaction(Fork::Osaka);
    state.commit().unwrap();
    let block = Block {
        chain_id: 1,
        number: 1,
        timestamp: 1,
        coinbase: NOBODY,
        gas_limit: 30_000_000,
        base_fee: number(0),
        prev_randao: [0; 32],
        blob_base_fee: number(0),
        slot_number: 0,
        hashes: Vec::new(),
        has_all_hashes: false,
    };
    let transaction = Transaction {
        origin: SENDER,
        gas_price: number(0),
        blob_hashes: Vec::new(),
    };
    // What an earlier transaction leaves in slot 1 first, if anything, and then which one
    // changes which slot to what, and whether the run comes to its end.
    for (first, (by, slot, value), ends) in [
        (Some(8), (1, 1, 8), true),
        (Some(8), (1, 1, 9), false),
        // Then the earlier one leaves nothing any more, since 5 was there before.
        (Some(8), (1, 1, 5), false),
        (None, (1, 1, 9), false),
        (None, (1, 2, 9), true),
        (None, (4, 1, 9), true),
    ] {
        let guesses = Arc::new(Guesses::new());
        let write = |state: &mut State, by: usize, slot: u64, value: u64| {
            let mut other = state.share().unwrap();
            other.start_ahead(&PLAIN, 0, Some((Arc::clone(&guesses), by)));
            other.set_slot(&CONTRACT, number(slot), number(value));
            other.finish_transaction(Fork::Osaka);
            other.end_ahead().unwrap()
        };
        let old = first.map(|value| write(&mut state, 1, 1, value));
        if let Some(old) = &old {
            old.show(None);
        }
        let mut own = state.share().unwrap();
        own.start_ahead(&SENDER, 1, Some((Arc::clone(&guesses), 3)));
        let found = own.slot(&CONTRACT, &number(1));
        assert_eq!(found, number(first.unwrap_or(5)));
        write(&mut state, by, slot, value).show(old.as_ref());
        let brake = Brake::ahead(
            Arc::new(AtomicUsize::new(0)),
            Duration::from_secs(60),
            false,
        );
        own.brake = Some(Box::new(brake.ending_when_old()));
        let outcome = Evm {
            state: &mut own,
            block: &block,
            transaction: &transaction,
            fork: Fork::Osaka,
            frames: None,
        }
        .call(
            SENDER,
            CONTRACT,
            number(0),
            Vec::new(),
            Meter::new(10_000_000, 0),
            false,
        );
        assert_eq!(outcome.is_ok_and(|outcome| outcome.success), ends);
        own.finish_transaction(Fork::Osaka);
        assert_eq!(own.brake.as_ref().unwrap().was_old, !ends);
        assert_eq!(own.end_ahead().is_some(), ends);
    }
}

/// The code of an account, as a state finds it.
fn code_in(state: &mut State, address: &Address) -> Vec<u8> {
    let place = state.code_of(address);
    state.code(place).bytes.clone()
}

#[test]
fn others_see_all_code() {
    let mut state = start();
    let mut first = state.share().unwrap();
    assert_eq!(code_in(&mut first, &CONTRACT), [0]);
    assert_eq!(code_in(&mut first, &PLAIN), []);

    // Code that comes later doesn't get to those that are there already.
    state.set_code(&USED, vec![1, 2]);
    state.finish_transaction(Fork::Osaka);
    let root = state.commit().unwrap();
    let mut second = state.share().unwrap();
    assert_eq!(code_in(&mut second, &CONTRACT), [0]);
    assert_eq!(code_in(&mut second, &USED), [1, 2]);
    assert_eq!(code_in(&mut first, &USED), []);

    // The state forgets this code, and something else takes its place.
    state.set_code(&PLAIN, vec![3]);
    state.finish_transaction(Fork::Osaka);
    state.go_to(root);
    let place = state.hold_code(vec![4]);
    let mut third = state.share().unwrap();
    assert_eq!(code_in(&mut third, &USED), [1, 2]);
    assert_eq!(code_in(&mut third, &PLAIN), []);
    state.drop_code(place);
}

/// A transaction finds what an earlier one may leave in a slot of a contract that isn't there
/// before the block. If that one then does something else in the block, there is no contract, and
/// a new one at the same address begins with nothing in its slots.
#[test]
fn guesses_about_accounts_that_nobody_makes() {
    let guesses = Arc::new(Guesses::new());
    let mut state = start();
    let mut own = state.share().unwrap();
    let mut create = |index: usize| {
        own.start_ahead(&SENDER, 1, Some((Arc::clone(&guesses), index)));
        assert!(own.is_free(Fork::Osaka, &NOBODY));
        own.mark_created(&NOBODY);
        own.set_nonce(&NOBODY, 1);
        let found = own.slot(&NOBODY, &number(1));
        own.set_slot(&NOBODY, number(1), found.wrapping_add(&number(7)));
        own.finish_transaction(Fork::Osaka);
        own.end_ahead().unwrap()
    };
    create(1).show(None);
    let second = create(2);
    // In the block, the first one only looks at the account.
    assert!(!state.is_alive(&NOBODY));
    state.finish_transaction(Fork::Osaka);
    if state.could_take(&second) {
        state.take_left(second);
        assert_eq!(state.slot(&NOBODY, &number(1)), number(7));
    }
}
