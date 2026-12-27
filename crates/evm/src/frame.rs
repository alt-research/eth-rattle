// One call in progress: its stack, its memory and its gas.

use std::ops::{Deref, DerefMut};

use u256::U256;

use crate::gas::Meter;
use crate::state::Snapshot;
use crate::{Address, Halt, gas};

pub const STACK_LIMIT: usize = 1024;

/// A frame's stack. It has all of its room from the start, and later frames use it again.
#[derive(Clone, Debug)]
pub struct Stack {
    /// What is above `size` is of no meaning.
    pub(crate) values: Box<[U256; STACK_LIMIT]>,
    pub(crate) size: usize,
}

impl Stack {
    pub fn new() -> Stack {
        Stack {
            values: Box::new([u256::ZERO; STACK_LIMIT]),
            size: 0,
        }
    }

    /// There has to be room, as there is below `STACK_LIMIT`.
    pub fn push(&mut self, value: U256) {
        self.values[self.size] = value;
        self.size += 1;
    }

    pub fn pop(&mut self) -> Option<U256> {
        if self.size == 0 {
            return None;
        }
        self.size -= 1;
        Some(self.values[self.size])
    }

    pub fn truncate(&mut self, size: usize) {
        self.size = self.size.min(size);
    }
}

impl Deref for Stack {
    type Target = [U256];

    fn deref(&self) -> &[U256] {
        &self.values[..self.size]
    }
}

impl DerefMut for Stack {
    fn deref_mut(&mut self) -> &mut [U256] {
        &mut self.values[..self.size]
    }
}

/// Memory past this size would cost more gas than any block has, and any
/// smaller size leaves room in 64 bits for its cost.
const MEMORY_LIMIT: u64 = 1 << 35;

/// How many branches a scout can go back to.
const MOST_WAYS: usize = 16;

/// What to do with a call's result.
#[derive(Clone, Copy, Debug)]
pub enum Purpose {
    /// Copy at most `size` bytes of it to `offset`.
    Call {
        offset: usize,
        size: usize,
        /// Whether the caller has paid for a new account, which there won't be
        /// if the call fails.
        adds_account: bool,
    },
    /// Make it the code of the new contract.
    Create { adds_account: bool },
}

/// What a call gets. A call from a contract borrows the caller's whole memory until it
/// ends, since nobody has paid for a copy.
#[derive(Debug, Default)]
pub struct Input {
    pub memory: Vec<u8>,
    pub region: Region,
}

impl Input {
    pub fn new(bytes: Vec<u8>) -> Input {
        let size = bytes.len();
        Input {
            memory: bytes,
            region: Region { start: 0, size },
        }
    }

    pub fn bytes(&self) -> &[u8] {
        &self.memory[self.region.start..self.region.start + self.region.size]
    }
}

#[derive(Debug)]
pub struct Frame {
    /// The place of the code that runs.
    pub code: usize,
    /// Where the next instruction is.
    pub pc: usize,
    pub gas: Meter,
    /// What it couldn't pay for, if that has ended it.
    pub unpaid: u64,
    pub stack: Stack,
    pub memory: Vec<u8>,
    pub input: Input,
    /// What the last call from here returned.
    pub returned: Vec<u8>,
    /// Whose storage and balance this is about.
    pub address: Address,
    pub caller: Address,
    pub value: U256,
    pub is_static: bool,
    pub purpose: Purpose,
    /// What to go back to if this fails.
    pub snapshot: Snapshot,
    /// The ways that the last branches of a scout haven't taken: where each begins, and how large
    /// the stack is there.
    pub other_ways: Vec<(usize, usize)>,
}

/// A range of memory that has been paid for.
#[derive(Clone, Copy, Debug, Default)]
pub struct Region {
    pub start: usize,
    pub size: usize,
}

impl Frame {
    /// Notes where the way begins that a branch hasn't taken.
    pub(crate) fn note_other_way(&mut self, at: usize) {
        if self.other_ways.len() >= MOST_WAYS {
            self.other_ways.remove(0);
        }
        self.other_ways.push((at, self.stack.len()));
    }

    /// Goes back to the last branch, for the other way, if there is one. The stack below it is
    /// mostly as it was, since code that is about to fail only puts a message together.
    pub(crate) fn turn_back(&mut self) -> bool {
        let Some((at, size)) = self.other_ways.pop() else {
            return false;
        };
        self.pc = at;
        self.stack.size = size;
        self.unpaid = 0;
        true
    }

    pub fn charge(&mut self, amount: u64) -> Result<(), Halt> {
        let result = self.gas.charge(amount);
        if result.is_err() {
            self.unpaid = amount;
        }
        result
    }

    pub fn pop(&mut self) -> Result<U256, Halt> {
        self.stack.pop().ok_or(Halt)
    }

    pub fn push(&mut self, value: U256) -> Result<(), Halt> {
        if self.stack.len() >= STACK_LIMIT {
            return Err(Halt);
        }
        self.stack.push(value);
        Ok(())
    }

    /// Pays for the part of memory up to the end of a range, without adding
    /// it yet. A range of no bytes may start anywhere.
    fn reserve(&mut self, offset: &U256, size: &U256, paid: u64) -> Result<(Region, u64), Halt> {
        if size.is_zero() {
            return Ok((Region { start: 0, size: 0 }, paid));
        }
        let offset = offset.saturating_u64();
        let size = size.saturating_u64();
        if offset > MEMORY_LIMIT || size > MEMORY_LIMIT {
            return Err(Halt);
        }
        let words = gas::words(offset + size);
        if words > paid {
            self.charge(gas::memory(words) - gas::memory(paid))?;
        }
        let region = Region {
            start: offset as usize,
            size: size as usize,
        };
        Ok((region, if words > paid { words } else { paid }))
    }

    fn memory_words(&self) -> u64 {
        self.memory.len() as u64 / 32
    }

    fn grow(&mut self, words: u64) {
        let size = words as usize * 32;
        if size > self.memory.len() {
            self.memory.resize(size, 0);
        }
    }

    /// Pays for a range of memory, after `cost` for the instruction itself,
    /// and adds it.
    pub fn region(&mut self, offset: &U256, size: &U256, cost: u64) -> Result<Region, Halt> {
        self.charge(cost)?;
        let (region, words) = self.reserve(offset, size, self.memory_words())?;
        self.grow(words);
        Ok(region)
    }

    /// Pays for two ranges, and adds them.
    pub fn two_regions(
        &mut self,
        first: (&U256, &U256),
        second: (&U256, &U256),
    ) -> Result<(Region, Region), Halt> {
        let (a, words) = self.reserve(first.0, first.1, self.memory_words())?;
        let (b, words) = self.reserve(second.0, second.1, words)?;
        self.grow(words);
        Ok((a, b))
    }

    pub fn read(&self, region: Region) -> &[u8] {
        &self.memory[region.start..region.start + region.size]
    }

    /// Fills a range of memory from `source` at `offset`, with zeros past its
    /// end.
    pub fn copy_in(&mut self, region: Region, source: &[u8], offset: &U256) {
        copy_padded(&mut self.memory, region, source, offset);
    }
}

pub fn copy_padded(memory: &mut [u8], region: Region, source: &[u8], offset: &U256) {
    let from = offset.saturating_u64();
    let mut count = 0;
    if from < source.len() as u64 {
        let from = from as usize;
        count = source.len() - from;
        if count > region.size {
            count = region.size;
        }
        memory[region.start..region.start + count].copy_from_slice(&source[from..from + count]);
    }
    memory[region.start + count..region.start + region.size].fill(0);
}

/// The cost for each word of a copy. The size has to fit, or else the memory
/// couldn't be paid for either.
pub fn cost_of_words(size: &U256, each: u64) -> Result<u64, Halt> {
    match size.to_u64() {
        Some(size) if size <= MEMORY_LIMIT => Ok(each * gas::words(size)),
        _ => Err(Halt),
    }
}
