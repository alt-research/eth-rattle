// What things cost, and the gas to pay for it.

use crate::{Fork, Halt};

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

/// The cost of the first access to an account.
pub fn cold_account(fork: Fork) -> u64 {
    if fork >= Fork::Amsterdam {
        COLD_ACCOUNT_SINCE_AMSTERDAM
    } else {
        COLD_ACCOUNT
    }
}

// Since Amsterdam. What adds to the state has a price of its own for each byte,
// by EIP-8037, which is in the `NEW_` constants.
pub const COLD_ACCOUNT_SINCE_AMSTERDAM: u64 = 3000;
pub const ACCOUNT_WRITE: u64 = 9000;
pub const CALL_VALUE_SINCE_AMSTERDAM: u64 = ACCOUNT_WRITE + CALL_STIPEND;
pub const CREATE_ACCESS: u64 = 12000;
pub const SLOT_WRITE: u64 = 10000;
pub const SLOT_CLEAR_REFUND_SINCE_AMSTERDAM: i64 = 11616;

pub const STATE_BYTE: u64 = 1530;
pub const NEW_ACCOUNT_STATE: u64 = 120 * STATE_BYTE;
pub const NEW_SLOT_STATE: u64 = 64 * STATE_BYTE;
pub const NEW_DELEGATION_STATE: u64 = 23 * STATE_BYTE;

/// The gas of a call.
///
/// Since Amsterdam there are two kinds. What adds to the state is paid from a
/// reservoir, and from the rest of the gas once that is empty.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Meter {
    pub left: u64,
    /// Gas that only pays for what adds to the state.
    pub reservoir: u64,
    /// What the reservoir goes back to if the call fails.
    start: u64,
    /// How much of `left` has paid for what adds to the state.
    pub spilled: u64,
}

impl Meter {
    pub fn new(left: u64, reservoir: u64) -> Meter {
        Meter {
            left,
            reservoir,
            start: reservoir,
            spilled: 0,
        }
    }

    pub fn charge(&mut self, amount: u64) -> Result<(), Halt> {
        if self.left < amount {
            return Err(Halt);
        }
        self.left -= amount;
        Ok(())
    }

    /// Pays for what adds to the state.
    pub fn charge_state(&mut self, amount: u64) -> Result<(), Halt> {
        if self.reservoir >= amount {
            self.reservoir -= amount;
            return Ok(());
        }
        let rest = amount - self.reservoir;
        self.charge(rest)?;
        self.reservoir = 0;
        self.spilled += rest;
        Ok(())
    }

    /// Gives back what was paid for something that isn't in the state after
    /// all.
    pub fn refund_state(&mut self, amount: u64) {
        self.reservoir += amount;
        self.repay(amount);
    }

    /// Moves at most `most` from the reservoir back to where it was taken from.
    fn repay(&mut self, most: u64) {
        let mut amount = most;
        if self.reservoir < amount {
            amount = self.reservoir;
        }
        if self.spilled < amount {
            amount = self.spilled;
        }
        self.reservoir -= amount;
        self.spilled -= amount;
        self.left += amount;
    }

    /// Takes back what a call from here has left.
    pub fn absorb(&mut self, child: &Meter, success: bool) {
        self.left += child.left;
        self.reservoir += child.reservoir;
        self.spilled += child.spilled;
        if success {
            self.repay(u64::MAX);
        }
    }

    /// Makes what was paid so far for the state final, so that a failure later
    /// on doesn't give it back. Returns how much of it came out of `left`.
    pub fn commit(&mut self) -> u64 {
        let spilled = self.spilled;
        self.spilled = 0;
        self.start = self.reservoir;
        spilled
    }

    /// What a call that failed gives back, where a revert keeps what is left.
    pub fn after_failure(&self, is_revert: bool) -> Meter {
        Meter::new(
            if is_revert {
                self.left + self.spilled
            } else {
                0
            },
            self.start,
        )
    }
}
