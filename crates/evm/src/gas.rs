// What things cost.

pub const BASE: u64 = 2;
pub const VERY_LOW: u64 = 3;
pub const LOW: u64 = 5;
pub const MID: u64 = 8;
pub const HIGH: u64 = 10;
pub const JUMPDEST: u64 = 1;
pub const EXP_BYTE: u64 = 50;
pub const KECCAK: u64 = 30;
pub const KECCAK_WORD: u64 = 6;
pub const COPY_WORD: u64 = 3;
pub const BLOCK_HASH: u64 = 20;
pub const LOG: u64 = 375;
pub const LOG_TOPIC: u64 = 375;
pub const LOG_BYTE: u64 = 8;

pub const WARM_ACCESS: u64 = 100;
pub const COLD_ACCOUNT: u64 = 2600;
pub const COLD_SLOT: u64 = 2100;
pub const SLOT_SET: u64 = 20000;
/// A change to a slot that isn't zero, without its cold access.
pub const SLOT_RESET: u64 = 5000 - COLD_SLOT;
pub const SLOT_CLEAR_REFUND: i64 = 4800;

pub const CREATE: u64 = 32000;
pub const CODE_BYTE: u64 = 200;
pub const INIT_CODE_WORD: u64 = 2;
pub const CALL_VALUE: u64 = 9000;
pub const CALL_STIPEND: u64 = 2300;
pub const NEW_ACCOUNT: u64 = 25000;
pub const SELF_DESTRUCT: u64 = 5000;

/// The number of 32-byte words that hold `size` bytes.
pub fn words(size: u64) -> u64 {
    size / 32 + (size % 32 != 0) as u64
}

/// The total cost of a memory of `words` words, which can be at most 2^32.
pub fn memory(words: u64) -> u64 {
    3 * words + words * words / 512
}

pub fn init_code_cost(size: usize) -> u64 {
    INIT_CODE_WORD * words(size as u64)
}
