//! Calls of contracts that check proofs without the gas for it. What ran ahead may leave such
//! checks to other threads, but then nobody may make them, and least of all the block itself.

use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::time::{Duration, Instant};

use evm::{Address, Block, Brake, Evm, Fork, Known, Meter, State, Transaction};
use u256::U256;

fn call(state: &mut State, to: Address, gas: u64) -> String {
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
        has_all_hashes: true,
    };
    let transaction = Transaction {
        origin: [1; 20],
        gas_price: U256::from_u64(7),
        blob_hashes: Vec::new(),
    };
    let mut evm = Evm {
        state,
        block: &block,
        transaction: &transaction,
        fork: Fork::Osaka,
        frames: None,
    };
    let meter = Meter::new(gas, 1_000_000);
    match evm.call([1; 20], to, u256::ZERO, Vec::new(), meter, false) {
        Ok(o) => format!("{} {:?} {:?}", o.success, o.gas, o.output),
        Err(_) => "no call".to_string(),
    }
}

fn bytes(text: &str) -> Vec<u8> {
    let digit = |at: usize| u8::from_str_radix(&text[at..at + 2], 16).unwrap();
    (0..text.len() / 2).map(|i| digit(2 * i)).collect()
}

/// Calls `contract` `times` times with `pairs` pairs of points, each time others, and with this
/// much gas. The sum of points at 6 makes a new first point each time.
fn code(times: u16, pairs: usize, contract: u8, gas: u16) -> Vec<u8> {
    let one = "0000000000000000000000000000000000000000000000000000000000000001";
    let two = "0000000000000000000000000000000000000000000000000000000000000002";
    let other = "198e9393920d483a7260bfb731fb5d25f1aa493335a9e71297e485b7aef312c2\
        1800deef121f1e76426a00665e5c4479674322d4f75edadd46debd5cd992f6ed\
        090689d0585ff075ec9e99ad690c3395bc4b313370b38ef355acdadcd122975b\
        12c85ea5db8c6deb4aab71808dcb408fe3d1e7690c43d37b4ce6cc0166fa7daa";
    let mut data = bytes(&format!("{one}{two}{one}{two}"));
    for _ in 0..pairs {
        data.extend(bytes(&format!("{one}{two}{other}")));
    }
    let word = |value: usize| [0x61, (value >> 8) as u8, value as u8];
    let size = 192 * pairs;
    let mut code = Vec::new();
    code.extend(word(data.len()));
    let place = code.len();
    code.extend(word(0));
    code.extend([0x5f, 0x39]);
    code.extend(word(times as usize));
    let start = code.len() as u8;
    code.push(0x5b);
    code.extend([
        0x60, 0x40, 0x5f, 0x60, 0x80, 0x5f, 0x60, 6, 0x5a, 0xfa, 0x50,
    ]);
    code.extend([0x60, 0x40, 0x5f, 0x60, 0x80, 0x5e]);
    code.extend([0x5f, 0x5f]);
    code.extend(word(size));
    code.extend([0x60, 0x80, 0x60, contract]);
    code.extend(word(gas as usize));
    code.extend([
        0xfa, 0x50, 0x60, 1, 0x90, 0x03, 0x80, 0x60, start, 0x57, 0x00,
    ]);
    let end = code.len();
    code[place..place + 3].copy_from_slice(&word(end));
    code.extend(data);
    code
}

fn measure(name: &str, code: Vec<u8>, gas: u64, checkers: usize) -> (f64, f64) {
    let mut state = State::new();
    state.set_code(&[0xc0; 20], code);
    state.finish_transaction(Fork::Osaka);
    state.commit().unwrap();
    let mut alone = state.share().unwrap();
    let now = Instant::now();
    let expected = call(&mut alone, [0xc0; 20], gas);
    let without = now.elapsed().as_secs_f64();
    let known = Arc::new(Known::new());
    let (mut ahead, mut first, mut last) = (0.0, 0.0, 0.0);
    std::thread::scope(|scope| {
        for _ in 0..checkers {
            scope.spawn(|| known.work());
        }
        // It runs ahead.
        let mut own = state.share().unwrap();
        own.known = Some(Arc::clone(&known));
        let over = Arc::new(AtomicUsize::new(0));
        own.brake = Some(Box::new(Brake::ahead(over, Duration::from_secs(60), true)));
        let now = Instant::now();
        assert_eq!(call(&mut own, [0xc0; 20], gas), expected);
        ahead = now.elapsed().as_secs_f64();
        // The block doesn't take that, and runs it again.
        let mut own = state.share().unwrap();
        own.known = Some(Arc::clone(&known));
        let now = Instant::now();
        assert_eq!(call(&mut own, [0xc0; 20], gas), expected);
        first = now.elapsed().as_secs_f64();
        let now = Instant::now();
        known.end();
        last = now.elapsed().as_secs_f64();
    });
    println!(
        "{name}, {checkers} threads that check: without {without:.3} s, ahead {ahead:.3} s, \
         in the block {first:.3} s, end {last:.3} s; {expected}"
    );
    (without, first)
}

#[test]
fn nobody_waits_for_a_proof_that_is_not_paid_for() {
    for checkers in [0, 4] {
        for (pairs, gas) in [(1, 0), (85, 0), (85, 40_000)] {
            let (without, first) = measure(
                &format!("{pairs} pairs"),
                code(1000, pairs, 8, gas),
                1_000_000,
                checkers,
            );
            assert!(first < 20.0 * without + 0.2, "{first} against {without}");
        }
    }
}
