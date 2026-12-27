// A call borrows its caller's memory. The caller has to get it back however the call ends.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use evm::{Address, Block, Brake, Evm, Fork, Meter, State, Transaction};
use u256::U256;

const CALLER: u8 = 0xa1;
/// Returns what it gets.
const ECHO: u8 = 0xa2;
/// Writes to its own memory and fails.
const BROKEN: u8 = 0xa3;
/// Sends what it gets to `ECHO`, from another place in its memory, and returns the answer.
const PASSES_ON: u8 = 0xa4;
/// Has no code.
const NOBODY: u8 = 0xa5;
/// Delegates to the identity precompile.
const DELEGATOR: u8 = 0xa6;

const CALL: u8 = 0xf1;
const CALLCODE: u8 = 0xf2;
const DELEGATECALL: u8 = 0xf4;
const CREATE: u8 = 0xf0;
const STATICCALL: u8 = 0xfa;

fn address(last: u8) -> Address {
    let mut out = [0; 20];
    out[19] = last;
    out
}

/// Sends 40 bytes from place 60 to somebody, and takes 33 bytes to place 200.
fn call(op: u8, to: u8) -> Vec<u8> {
    let mut code = vec![0x60, 33, 0x60, 200, 0x60, 40, 0x60, 60];
    if op == CALL || op == CALLCODE {
        code.extend([0x60, 0]);
    }
    code.extend([0x60, to, 0x61, 0xff, 0xff, op, 0x50]);
    code
}

/// Fills the first 256 bytes of memory, does something, and returns all of them.
fn run(middle: &[u8]) -> Vec<u8> {
    let mut code = Vec::new();
    for place in 0..8u8 {
        code.push(0x7f);
        for i in 0..32 {
            code.push(place * 32 + i);
        }
        code.extend([0x60, place * 32, 0x52]);
    }
    code.extend(middle);
    code.extend([0x61, 1, 0, 0x60, 0, 0xf3]);

    let mut state = State::new();
    state.set_code(&address(CALLER), code);
    let mut delegation = vec![0xef, 0x01, 0x00];
    delegation.extend(address(4));
    state.set_code(&address(DELEGATOR), delegation);
    state.set_code(&address(4), vec![0xfe]);
    let echo = vec![0x36, 0x5f, 0x5f, 0x37, 0x36, 0x5f, 0xf3];
    state.set_code(&address(ECHO), echo);
    state.set_code(&address(BROKEN), vec![0x60, 0xff, 0x5f, 0x52, 0xfe]);
    let mut code = vec![0x36, 0x5f, 0x60, 7, 0x37];
    code.extend([
        0x5f, 0x5f, 0x36, 0x60, 7, 0x60, ECHO, 0x5a, STATICCALL, 0x50,
    ]);
    code.extend([0x3d, 0x5f, 0x5f, 0x3e, 0x3d, 0x5f, 0xf3]);
    state.set_code(&address(PASSES_ON), code);

    let block = Block {
        chain_id: 1,
        number: 1,
        timestamp: 1,
        coinbase: [0; 20],
        gas_limit: 30_000_000,
        base_fee: u256::ZERO,
        prev_randao: [0; 32],
        blob_base_fee: u256::ZERO,
        slot_number: 0,
        hashes: Vec::new(),
        has_all_hashes: false,
    };
    let transaction = Transaction {
        origin: address(1),
        gas_price: u256::ZERO,
        blob_hashes: Vec::new(),
    };
    let mut evm = Evm {
        state: &mut state,
        block: &block,
        transaction: &transaction,
        fork: Fork::Osaka,
        frames: None,
    };
    let gas = Meter::new(1_000_000, 0);
    let (from, to) = (address(1), address(CALLER));
    let outcome = evm.call(from, to, U256::from_u64(0), Vec::new(), gas, false);
    let outcome = outcome.ok().unwrap();
    assert!(outcome.success);
    outcome.output
}

/// EIP-7702 treats a delegated precompile as empty, even with code in the state.
#[test]
fn delegation_to_identity_returns_nothing() {
    for op in [CALL, CALLCODE, DELEGATECALL, STATICCALL] {
        let mut code = call(op, DELEGATOR);
        code.pop(); // Keep the success flag.
        code.extend([0x5f, 0x53, 0x3d, 0x60, 1, 0x53]);
        let output = run(&code);
        assert_eq!(&output[..2], &[1, 0]);
        assert_eq!(output[200], 200);
    }
}

#[test]
fn gives_the_memory_back() {
    let before: Vec<u8> = (0..=255).collect();
    let mut after = before.clone();
    after[200..233].copy_from_slice(&before[60..93]);

    for op in [CALL, CALLCODE, DELEGATECALL, STATICCALL] {
        for to in [ECHO, PASSES_ON] {
            assert_eq!(run(&call(op, to)), after);
        }
        // 4 is a precompiled contract that returns what it gets, and 9 one that refuses this.
        assert_eq!(run(&call(op, 4)), after);
        for to in [9, BROKEN, NOBODY] {
            assert_eq!(run(&call(op, to)), before);
        }
    }
    let mut several = call(CALL, BROKEN);
    several.extend(call(DELEGATECALL, PASSES_ON));
    several.extend(call(STATICCALL, NOBODY));
    assert_eq!(run(&several), after);
    // A new contract gets its code, and no memory.
    for size in [0, 5, 200] {
        assert_eq!(run(&[0x60, size, 0x5f, 0x5f, CREATE, 0x50]), before);
    }
}

/// A transaction that runs ahead of its block ends with it, also between jumps.
#[test]
fn ends_what_runs_ahead() {
    let is_over = Arc::new(AtomicUsize::new(0));
    let (who, one) = (address(CALLER), U256::from_u64(1));
    let mut state = State::new();
    state.set_nonce(&who, 1);
    for key in 1..4 {
        state.set_slot(&who, U256::from_u64(key), one);
    }
    state.commit().unwrap();
    let most = Duration::from_secs(60);
    let brake = Brake::ahead(Arc::clone(&is_over), most, false);
    state.brake = Some(Box::new(brake));

    assert_eq!(state.slot(&who, &one), one);
    let runs = |state: &mut State| state.brake.as_mut().unwrap().is_on();
    assert!(!runs(&mut state));
    // The slowest precompiled contract gets little gas, however much the block has.
    assert!(state.brake.as_ref().unwrap().room() < 1_000_000);

    is_over.store(1, Ordering::Relaxed);
    assert!(runs(&mut state));
    // What is in memory stays, and nothing else gets read.
    assert_eq!(state.slot(&who, &one), one);
    assert_eq!(state.slot(&who, &U256::from_u64(2)), u256::ZERO);
    state.brake = None;
    assert_eq!(state.slot(&who, &U256::from_u64(3)), one);
}
