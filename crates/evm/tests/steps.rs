// Code that runs often gets a faster form. It has to give the same as the interpreter does
// byte by byte, whatever the code is and wherever its gas ends.

use evm::{Address, Block, Evm, Fork, Meter, State, Transaction};
use u256::U256;

fn address(last: u8) -> Address {
    let mut out = [0; 20];
    out[19] = last;
    out
}

/// What a call of the code gives: whether it has worked, what is left of the gas, what it
/// returns, and what it has written to its storage.
fn run(code: &[u8], gas: u64, hot_after: u64, fork: Fork) -> String {
    let mut state = State::new();
    state.hot_after = hot_after;
    state.set_code(&address(0xc0), code.to_vec());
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
        gas_price: U256::from_u64(7),
        blob_hashes: Vec::new(),
    };
    let mut evm = Evm {
        state: &mut state,
        block: &block,
        transaction: &transaction,
        fork,
        frames: None,
    };
    let meter = Meter::new(gas, 1_000_000);
    let input = vec![1, 2, 3, 4, 5];
    let outcome = evm.call(
        address(1),
        address(0xc0),
        U256::from_u64(0),
        input,
        meter,
        false,
    );
    let slots: Vec<U256> = (0..4)
        .map(|key| state.slot(&address(0xc0), &U256::from_u64(key)))
        .collect();
    match outcome {
        Ok(outcome) => format!(
            "{} {} {:?} {:?} {:?}",
            outcome.success, outcome.halted, outcome.gas, outcome.output, slots
        ),
        Err(_) => "no call".to_string(),
    }
}

struct Random(u64);

impl Random {
    fn next(&mut self, below: u64) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (self.0 >> 33) % below
    }
}

/// Instructions that the faster form has, with how many values each takes and gives.
const PLAIN: [(u8, u8, u8); 34] = [
    (0x01, 2, 1),
    (0x03, 2, 1),
    (0x10, 2, 1),
    (0x11, 2, 1),
    (0x12, 2, 1),
    (0x13, 2, 1),
    (0x14, 2, 1),
    (0x15, 1, 1),
    (0x16, 2, 1),
    (0x17, 2, 1),
    (0x18, 2, 1),
    (0x19, 1, 1),
    (0x1a, 2, 1),
    (0x1b, 2, 1),
    (0x1c, 2, 1),
    (0x1d, 2, 1),
    (0x30, 0, 1),
    (0x32, 0, 1),
    (0x33, 0, 1),
    (0x34, 0, 1),
    (0x36, 0, 1),
    (0x38, 0, 1),
    (0x3a, 0, 1),
    (0x3d, 0, 1),
    (0x50, 1, 0),
    (0x58, 0, 1),
    (0x59, 0, 1),
    (0x5a, 0, 1),
    (0x5f, 0, 1),
    (0x80, 1, 2),
    (0x82, 3, 4),
    (0x8f, 16, 17),
    (0x90, 2, 2),
    (0x93, 5, 5),
];

/// Others, which the interpreter runs byte by byte: MUL, EXP, CLZ, CALLDATALOAD, MLOAD,
/// MSTORE, SLOAD, SSTORE, KECCAK256 and one that there isn't.
const OTHER: [(u8, u8, u8); 10] = [
    (0x02, 2, 1),
    (0x0a, 2, 1),
    (0x1e, 1, 1),
    (0x35, 1, 1),
    (0x51, 1, 1),
    (0x52, 2, 0),
    (0x54, 1, 1),
    (0x55, 2, 0),
    (0x20, 2, 1),
    (0x21, 0, 0),
];

/// Some parts that each start with a JUMPDEST and mostly end with a jump to another.
fn program(random: &mut Random) -> Vec<u8> {
    let parts = 1 + random.next(7) as usize;
    let mut code = Vec::new();
    // Where the places of destinations belong, and which part each is.
    let mut holes = Vec::new();
    let mut starts = Vec::new();
    for _ in 0..random.next(6) {
        code.extend([0x60, random.next(256) as u8]);
    }
    for _ in 0..parts {
        starts.push(code.len());
        if random.next(12) > 0 {
            code.push(0x5b);
        }
        let mut height = random.next(4) as u8;
        for _ in 0..random.next(12) {
            let kind = random.next(20);
            if kind < 5 {
                // A PUSH of some size, now and then with less code than it wants behind it.
                let size = match random.next(4) {
                    0 => 1,
                    1 => 2,
                    2 => 1 + random.next(32),
                    _ => 32,
                } as u8;
                code.push(0x5f + size);
                for _ in 0..size {
                    let byte = if random.next(3) == 0 {
                        random.next(256)
                    } else {
                        0
                    };
                    code.push(byte as u8);
                }
                if random.next(3) == 0 {
                    // Small numbers, so that shifts and BYTE get some that matter.
                    let last = code.len() - 1;
                    code[last] = random.next(40) as u8;
                }
                height += 1;
                continue;
            }
            let (op, takes, gives) = if kind < 18 {
                PLAIN[random.next(PLAIN.len() as u64) as usize]
            } else {
                OTHER[random.next(OTHER.len() as u64) as usize]
            };
            // Mostly what the stack is high enough for.
            if takes > height && random.next(10) > 0 {
                code.push(0x5f);
                height += 1;
                continue;
            }
            code.push(op);
            height = height.saturating_sub(takes) + gives.saturating_sub(takes.min(gives));
            if gives > takes {
                height = height.max(gives);
            }
        }
        let to = random.next(parts as u64) as usize;
        match random.next(12) {
            // PUSH and JUMP
            0 | 1 => {
                code.push(0x61);
                holes.push((code.len(), to));
                code.extend([0, 0, 0x56]);
            }
            // While there is some gas: GAS, PUSH, LT, PUSH and JUMPI
            2..=4 => {
                code.extend([0x5a, 0x61]);
                code.extend(((random.next(3000)) as u16).to_be_bytes());
                code.extend([0x10, 0x61]);
                holes.push((code.len(), to));
                code.extend([0, 0, 0x57]);
            }
            // PUSH and JUMPI with what the stack has
            5 => {
                code.push(0x61);
                holes.push((code.len(), to));
                code.extend([0, 0, 0x57]);
            }
            // A destination that is the sum of two numbers
            6 => {
                code.push(0x61);
                holes.push((code.len(), to));
                code.extend([0, 0, 0x5f, 0x01, 0x56]);
            }
            7 => {
                code.extend([0x5a, 0x61]);
                holes.push((code.len(), to));
                code.extend([0, 0, 0x5f, 0x17, 0x57]);
            }
            // To where no JUMPDEST is, or with what the stack has
            8 => {
                if random.next(2) == 0 {
                    code.extend([0x60, random.next(64) as u8]);
                }
                code.push(0x56 + random.next(2) as u8);
            }
            // The top of the stack: to the storage, or returned
            9 => code.extend([0x60, random.next(4) as u8, 0x55]),
            10 => code.extend([
                0x5f,
                0x52,
                0x60,
                0x20,
                0x5f,
                0xf3 + 10 * random.next(2) as u8,
            ]),
            _ => {}
        }
    }
    for (hole, to) in holes {
        // Now and then one off, where there is mostly no JUMPDEST.
        let place = starts[to] as u16 + (random.next(16) == 0) as u16;
        code[hole..hole + 2].copy_from_slice(&place.to_be_bytes());
    }
    code
}

#[test]
fn gives_the_same_as_byte_by_byte() {
    let mut random = Random(2026);
    let mut hot = 0;
    for round in 0..6000 {
        let code = program(&mut random);
        let fork = if round % 2 == 0 {
            Fork::Osaka
        } else {
            Fork::Amsterdam
        };
        for _ in 0..3 {
            let gas = match random.next(3) {
                0 => random.next(400),
                1 => random.next(5_000),
                _ => random.next(120_000),
            };
            let slow = run(&code, gas, u64::MAX, fork);
            let fast = run(&code, gas, 0, fork);
            assert_eq!(slow, fast, "code {code:02x?} with {gas} gas");
            let usual = run(&code, gas, 2, fork);
            assert_eq!(slow, usual, "code {code:02x?} with {gas} gas, hot later");
            if slow.starts_with("true") {
                hot += 1;
            }
        }
    }
    // Enough of them have ended well, and not just failed at once.
    assert!(hot > 2000, "{hot}");
}

/// A value that instructions treat in ways of their own: small, a power of two, one less, near
/// the largest, or anything.
fn special(random: &mut Random) -> Vec<u8> {
    let mut word = [0u8; 32];
    let bit = random.next(256) as usize;
    match random.next(7) {
        0 | 1 => word[31] = random.next(70) as u8,
        2 => word[31 - bit / 8] = 1 << (bit % 8),
        3 => {
            word[32 - bit / 8..].fill(0xff);
            word[31 - bit / 8] = (1 << (bit % 8)) - 1;
        }
        4 => {
            word.fill(0xff);
            word[31] = random.next(256) as u8;
        }
        5 => {
            word[30] = random.next(8) as u8;
            word[31] = random.next(256) as u8;
        }
        _ => {
            for byte in &mut word {
                *byte = random.next(256) as u8;
            }
        }
    }
    let start = word.iter().position(|byte| *byte != 0).unwrap_or(31);
    let mut code = vec![0x5f + (32 - start) as u8];
    code.extend(&word[start..]);
    code
}

/// Long code without many jumps, that moves the stack a lot and calculates with what it
/// finds there, so that values end up far from where they started.
fn shuffle(random: &mut Random) -> Vec<u8> {
    const TWO: [u8; 21] = [
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x0a, 0x0b, 0x10, 0x11, 0x12, 0x13, 0x14, 0x16,
        0x17, 0x18, 0x1a, 0x1b, 0x1c, 0x1d,
    ];
    let mut code = Vec::new();
    let mut height = 0;
    // Now and then a stack that is nearly full.
    let base = if random.next(8) == 0 {
        850 + random.next(180)
    } else {
        20
    };
    while height < base {
        code.push(if height % 7 == 0 {
            0x5a
        } else {
            0x5f + (height % 5 == 0) as u8
        });
        if height % 7 != 0 && height % 5 == 0 {
            code.push(height as u8);
        }
        height += 1;
    }
    let size = 50 + random.next(700) as usize;
    let end = code.len() + size;
    while code.len() < end {
        let kind = random.next(100);
        let (bytes, takes, gives): (Vec<u8>, u64, u64) = match kind {
            0..=14 => (special(random), 0, 1),
            15..=34 => {
                let from = random.next(16);
                (vec![0x80 + from as u8], from + 1, from + 2)
            }
            35..=54 => {
                let from = random.next(16);
                (vec![0x90 + from as u8], from + 2, from + 2)
            }
            55..=60 => (vec![0x50], 1, 0),
            61..=80 => (vec![TWO[random.next(TWO.len() as u64) as usize]], 2, 1),
            81 | 82 => (vec![0x08 + random.next(2) as u8], 3, 1),
            83 | 84 => (vec![if random.next(2) == 0 { 0x15 } else { 0x19 }], 1, 1),
            85 => (vec![0x5a + random.next(2) as u8], 0, 1),
            86 => (vec![0x5b], 0, 0),
            // Memory and the input, at places near and sometimes far.
            87..=89 => (vec![0x61, 0, random.next(256) as u8, 0x51], 0, 1),
            90..=92 => (vec![0x61, 0, random.next(256) as u8, 0x52], 1, 0),
            93 => (vec![0x61, random.next(4) as u8, 7, 0x53], 1, 0),
            94 => (vec![0x60, random.next(9) as u8, 0x35], 0, 1),
            95 => (vec![0x60, random.next(99) as u8, 0x60, 32, 0x20], 0, 1),
            96 => (vec![0x60, random.next(3) as u8, 0x54], 0, 1),
            97 => (vec![0x60, random.next(3) as u8, 0x5c], 0, 1),
            98 => (
                vec![[0x51, 0x35, 0x59, 0x1e][random.next(4) as usize]],
                1,
                1,
            ),
            // A JUMPI over one instruction, with a condition from the stack.
            _ => {
                let to = code.len() + 5;
                let turns = random.next(3) as usize;
                let mut bytes = vec![0x15; turns];
                let to = to + turns;
                bytes.extend([0x61, (to >> 8) as u8, to as u8, 0x57, 0x19, 0x5b]);
                (bytes, 2, 1)
            }
        };
        if takes > height || height + 2 > 1024 && gives > takes && random.next(20) > 0 {
            code.push(0x50);
            height = height.saturating_sub(1);
            continue;
        }
        code.extend(bytes);
        height = height + gives - takes;
    }
    // Everything that is left matters for what this returns.
    for _ in 0..height.saturating_sub(1).min(60) {
        code.extend([0x18, 0x60, 3, 0x02]);
    }
    code.extend([0x5f, 0x52, 0x60, 0x20, 0x5f, 0xf3]);
    code
}

#[test]
fn gives_the_same_however_the_stack_moves() {
    let mut random = Random(827);
    let mut good = 0;
    for round in 0..6000 {
        let code = shuffle(&mut random);
        let fork = if round % 2 == 0 {
            Fork::Osaka
        } else {
            Fork::Amsterdam
        };
        for gas in [random.next(9_000), 40_000 + random.next(40_000), 9_000_000] {
            let slow = run(&code, gas, u64::MAX, fork);
            for hot_after in [0, 1] {
                let fast = run(&code, gas, hot_after, fork);
                assert_eq!(slow, fast, "code {code:02x?} with {gas} gas");
            }
            if slow.starts_with("true") {
                good += 1;
            }
        }
    }
    assert!(good > 3000, "{good}");
}

/// A few values that trade places again and again, with a part that ends each time.
#[test]
fn puts_values_back_in_any_order() {
    let mut random = Random(99);
    for _ in 0..20_000 {
        let count = 2 + random.next(8);
        let mut code = Vec::new();
        for value in 0..count {
            // Half of them are zero, for the JUMPI below.
            code.extend([0x60, 0x11 * (value as u8 + 1) * (value % 2) as u8]);
        }
        for _ in 0..1 + random.next(4) {
            code.push(0x5b);
            // More values than places in between, and then again as many.
            let mut height = count;
            for _ in 0..random.next(40) {
                match random.next(5) {
                    0 | 1 if height < 20 => {
                        code.push(0x80 + random.next(height.min(16)) as u8);
                        height += 1;
                    }
                    2 if height > count => {
                        code.push(0x50);
                        height -= 1;
                    }
                    3 if height > 2 => {
                        code.push(0x01);
                        height -= 1;
                    }
                    _ if height > 1 => {
                        code.push(0x90 + random.next((height - 1).min(16)) as u8);
                    }
                    _ => {}
                }
            }
            while height > count {
                code.push(0x50);
                height -= 1;
            }
            while height < count {
                code.push(0x80);
                height += 1;
            }
            // Maybe a JUMPI over a NOT, that asks for one of the values that move.
            if random.next(3) > 0 {
                code.push(0x80 + random.next(count) as u8);
                let to = code.len() + 5;
                code.extend([0x61, (to >> 8) as u8, to as u8, 0x57, 0x19]);
            }
        }
        code.push(0x5b);
        for _ in 1..count {
            code.extend([0x61, 0x01, 0x01, 0x02, 0x01]);
        }
        code.extend([0x5f, 0x52, 0x60, 0x20, 0x5f, 0xf3]);
        let slow = run(&code, 1_000_000, u64::MAX, Fork::Osaka);
        assert!(slow.starts_with("true"));
        assert_eq!(slow, run(&code, 1_000_000, 0, Fork::Osaka), "{code:02x?}");
    }
}

/// The loop that fills the blocks of Hoodi: it counts until the gas is nearly gone.
#[test]
fn counts_like_byte_by_byte() {
    let code = [
        0x5f, 0x5a, 0x5f, 0x60, 0x0e, 0x56, 0x5b, 0x5f, 0x52, 0x60, 0x20, 0x5f, 0xa1, 0x00, 0x5b,
        0x61, 0x27, 0x10, 0x5a, 0x10, 0x60, 0x06, 0x57, 0x60, 0x01, 0x01, 0x61, 0x13, 0x37, 0x50,
        0x60, 0x0e, 0x56,
    ];
    for gas in [
        0, 5, 20, 43, 44, 100, 9_000, 10_050, 10_051, 30_000, 1_000_003,
    ] {
        let slow = run(&code, gas, u64::MAX, Fork::Amsterdam);
        assert_eq!(slow, run(&code, gas, 0, Fork::Amsterdam), "{gas}");
        assert_eq!(slow, run(&code, gas, 32, Fork::Amsterdam), "{gas}");
    }
}

#[test]
fn fails_where_byte_by_byte_does() {
    // A loop that makes the stack higher until it is full, and one that empties it.
    let fills = [0x5b, 0x5f, 0x5f, 0x60, 0x00, 0x56];
    let empties = [0x5f, 0x5f, 0x5f, 0x5b, 0x50, 0x60, 0x03, 0x56];
    // One that is full just when it stops: 1,023 values and one more in between.
    let nearly = [
        0x5b, 0x5f, 0x5a, 0x61, 0x01, 0x00, 0x10, 0x60, 0x0d, 0x57, 0x60, 0x00, 0x56, 0x5b, 0x5f,
        0x5f, 0x01, 0x00,
    ];
    for code in [&fills[..], &empties[..], &nearly[..]] {
        for gas in [10_000, 6_151, 6_152, 6_153, 20_000, 100_000] {
            let slow = run(code, gas, u64::MAX, Fork::Osaka);
            assert_eq!(slow, run(code, gas, 0, Fork::Osaka), "{code:02x?} {gas}");
        }
    }
}
