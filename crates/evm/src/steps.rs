// Loops of the most common instructions, in a form that runs faster.
//
// The interpreter looks at one byte of code after another, and asks before each
// instruction whether there is the gas and the stack for it. Code that has jumped often
// is worth more work. So it is cut into parts that run from a JUMPDEST, or from behind a
// JUMPI, to the next jump. For each part, this adds up what its instructions cost and how
// far the stack moves, so that one check at its start is enough. A PUSH and the
// instruction after it become one step where that is common.
//
// Only instructions that change nothing but the stack are here. At any other, and
// whenever the check of a part fails, the interpreter goes on byte by byte from that
// place. So what fails does so there, in the same way as without this.

use u256::U256;

use crate::calls::Evm;
use crate::frame::{Frame, STACK_LIMIT};
use crate::gas;
use crate::interpreter::{Action, shift_amount};

/// No step.
const NOWHERE: u32 = u32::MAX;

/// One instruction, or a PUSH with the one after it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Step {
    /// Goes on byte by byte at this place.
    Exit(u32),
    /// A JUMPDEST, with the part that starts there.
    Enter(u32),
    /// A value that the code gives, by its place among the words.
    Push(u32),
    Pop,
    /// DUP1 to DUP16, by how far from the top the value is.
    Dup(u32),
    /// SWAP1 to SWAP16.
    Swap(u32),
    IsZero,
    Not,
    Add,
    Sub,
    Less,
    Greater,
    Equal,
    And,
    /// Another instruction that takes two values, by its byte.
    Two(u32),
    /// PUSH and then ADD, and so on.
    AddWord(u32),
    SubWord(u32),
    LessWord(u32),
    GreaterWord(u32),
    EqualWord(u32),
    AndWord(u32),
    /// PUSH and then another instruction that takes two values.
    TwoWord(u32, u32),
    /// GAS, with what the rest of its part costs.
    Gas(u32),
    MemorySize,
    /// What the frame or the transaction knows, by the instruction's byte.
    Known(u32),
    /// JUMP, with the place after it.
    Jump(u32),
    /// JUMPI, with the part after it.
    JumpIf(u32),
    /// PUSH and then JUMP: the step to go to, and the place after the JUMP.
    JumpTo(u32, u32),
    /// PUSH and then JUMPI: the step to go to, and the part after the JUMPI.
    JumpIfTo(u32, u32),
}

/// Instructions that run one after another, without a jump to them or from them.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Part {
    /// Where it starts in the code.
    place: u32,
    /// What all of its instructions cost.
    gas: u32,
    /// How many values the stack must have before it.
    need: u32,
    /// By how many values the stack is higher at most while it runs.
    grow: u32,
}

/// Some code in the form that runs faster.
#[derive(Clone, Debug, Default)]
pub struct Fast {
    steps: Vec<Step>,
    parts: Vec<Part>,
    words: Vec<U256>,
    /// For each byte of the code, the step of the JUMPDEST there.
    entries: Vec<u32>,
}

/// Whether this is an instruction that takes two values and is here.
fn takes_two(op: u8) -> bool {
    op == 0x01 || op == 0x03 || (op >= 0x10 && op <= 0x1d && op != 0x15 && op != 0x19)
}

/// What such an instruction gives, where `a` is the top of the stack.
fn two(op: u32, a: &U256, b: &U256) -> U256 {
    match op {
        0x01 => a.wrapping_add(b),
        0x03 => a.wrapping_sub(b),
        0x10 => U256::from_bool(*a < *b),
        0x11 => U256::from_bool(*a > *b),
        0x12 => U256::from_bool(a.signed_less(b)),
        0x13 => U256::from_bool(b.signed_less(a)),
        0x14 => U256::from_bool(*a == *b),
        0x16 => a.and(b),
        0x17 => a.or(b),
        0x18 => a.xor(b),
        0x1a => b.byte(a),
        0x1b => b.shl(shift_amount(a)),
        0x1c => b.shr(shift_amount(a)),
        _ => b.sar(shift_amount(a)),
    }
}

/// Makes the steps of some code.
struct Builder<'a> {
    code: &'a [u8],
    fast: Fast,
    /// Whether a part is open. Behind a jump or an instruction that isn't here, nothing
    /// runs in this form before the next JUMPDEST.
    is_open: bool,
    part: usize,
    gas: u64,
    /// The stack now, lowest and highest, counted from the start of the part.
    height: i64,
    low: i64,
    high: i64,
    /// The steps of GAS in this part, with what the part costs up to each.
    gases: Vec<(usize, u64)>,
    /// The steps that still have a place in the code where the step to go to belongs.
    jumps: Vec<usize>,
}

impl<'a> Builder<'a> {
    fn open(&mut self, place: usize) {
        self.part = self.fast.parts.len();
        self.fast.parts.push(Part {
            place: place as u32,
            gas: 0,
            need: 0,
            grow: 0,
        });
        self.is_open = true;
        self.gas = 0;
        self.height = 0;
        self.low = 0;
        self.high = 0;
    }

    fn close(&mut self) {
        let part = &mut self.fast.parts[self.part];
        part.gas = self.gas as u32;
        part.need = (-self.low) as u32;
        part.grow = self.high as u32;
        for (step, so_far) in self.gases.drain(..) {
            self.fast.steps[step] = Step::Gas((self.gas - so_far) as u32);
        }
        self.is_open = false;
    }

    /// An instruction that needs so many values, and leaves so many more or fewer.
    fn moves(&mut self, needs: i64, change: i64, cost: u64) {
        self.low = self.low.min(self.height - needs);
        self.height += change;
        self.high = self.high.max(self.height);
        self.gas += cost;
    }

    fn step(&mut self, step: Step) {
        self.fast.steps.push(step);
    }

    fn word(&mut self, value: U256) -> u32 {
        self.fast.words.push(value);
        self.fast.words.len() as u32 - 1
    }

    /// The valid destination that a value is, if it is one.
    fn destination(&self, value: &U256) -> Option<u32> {
        match value.to_u64() {
            Some(to)
                if to < self.code.len() as u64 && self.fast.entries[to as usize] != NOWHERE =>
            {
                Some(to as u32)
            }
            _ => None,
        }
    }

    fn build(mut self) -> Fast {
        let code = self.code;
        // First where each JUMPDEST is, since a jump may go ahead. What a PUSH gives is
        // no instruction.
        let mut place = 0;
        while place < code.len() {
            let op = code[place];
            if op == 0x5b {
                self.fast.entries[place] = 0;
            }
            place += if op >= 0x60 && op <= 0x7f {
                op as usize - 0x5e
            } else {
                1
            };
        }
        place = 0;
        while place < code.len() {
            let op = code[place];
            let pushed = if op >= 0x60 && op <= 0x7f {
                op as usize - 0x5f
            } else {
                0
            };
            let next = place + 1 + pushed;
            if op == 0x5b {
                if self.is_open {
                    self.close();
                }
                self.open(place);
                self.fast.entries[place] = self.fast.steps.len() as u32;
                self.step(Step::Enter(self.part as u32));
                self.moves(0, 0, gas::JUMPDEST);
                place = next;
                continue;
            }
            if !self.is_open {
                place = next;
                continue;
            }
            match op {
                // PUSH0 to PUSH32, PC and CODESIZE give a value that the code has.
                0x5f | 0x60..=0x7f | 0x58 | 0x38 => {
                    let (value, cost) = if op == 0x58 {
                        (U256::from_u64(place as u64), gas::BASE)
                    } else if op == 0x38 {
                        (U256::from_u64(code.len() as u64), gas::BASE)
                    } else if op == 0x5f {
                        (u256::ZERO, gas::BASE)
                    } else if next <= code.len() {
                        (U256::from_be_slice(&code[place + 1..next]), gas::VERY_LOW)
                    } else {
                        // The code may end early, as if zeros followed it.
                        let missing = next - code.len();
                        let value = U256::from_be_slice(&code[place + 1..]).shl(8 * missing);
                        (value, gas::VERY_LOW)
                    };
                    self.moves(0, 1, cost);
                    let after = if next < code.len() { code[next] } else { 0x00 };
                    let to = self.destination(&value);
                    if after == 0x56 && to.is_some() {
                        self.moves(1, -1, gas::MID);
                        self.jumps.push(self.fast.steps.len());
                        self.step(Step::JumpTo(to.unwrap_or(0), next as u32 + 1));
                        self.close();
                        place = next + 1;
                    } else if after == 0x57 && to.is_some() {
                        self.moves(2, -2, gas::HIGH);
                        self.close();
                        let step = self.fast.steps.len();
                        self.jumps.push(step);
                        self.open(next + 1);
                        self.step(Step::JumpIfTo(to.unwrap_or(0), self.part as u32));
                        place = next + 1;
                    } else if after == 0x50 {
                        // A value that is dropped at once only costs gas.
                        self.moves(1, -1, gas::BASE);
                        place = next + 1;
                    } else if takes_two(after) {
                        self.moves(2, -1, gas::VERY_LOW);
                        let word = self.word(value);
                        self.step(match after {
                            0x01 => Step::AddWord(word),
                            0x03 => Step::SubWord(word),
                            0x10 => Step::LessWord(word),
                            0x11 => Step::GreaterWord(word),
                            0x14 => Step::EqualWord(word),
                            0x16 => Step::AndWord(word),
                            _ => Step::TwoWord(word, after as u32),
                        });
                        place = next + 1;
                    } else {
                        let word = self.word(value);
                        self.step(Step::Push(word));
                        place = next;
                    }
                    continue;
                }
                0x50 => {
                    self.moves(1, -1, gas::BASE);
                    self.step(Step::Pop);
                }
                0x80..=0x8f => {
                    let from_top = op as i64 - 0x7f;
                    self.moves(from_top, 1, gas::VERY_LOW);
                    self.step(Step::Dup(from_top as u32));
                }
                0x90..=0x9f => {
                    let from_top = op as i64 - 0x8f;
                    self.moves(from_top + 1, 0, gas::VERY_LOW);
                    self.step(Step::Swap(from_top as u32));
                }
                0x15 | 0x19 => {
                    self.moves(1, 0, gas::VERY_LOW);
                    self.step(if op == 0x15 { Step::IsZero } else { Step::Not });
                }
                0x5a => {
                    self.moves(0, 1, gas::BASE);
                    self.gases.push((self.fast.steps.len(), self.gas));
                    self.step(Step::Gas(0));
                }
                0x59 => {
                    self.moves(0, 1, gas::BASE);
                    self.step(Step::MemorySize);
                }
                0x30 | 0x32 | 0x33 | 0x34 | 0x36 | 0x3a | 0x3d => {
                    self.moves(0, 1, gas::BASE);
                    self.step(Step::Known(op as u32));
                }
                0x56 => {
                    self.moves(1, -1, gas::MID);
                    self.step(Step::Jump(next as u32));
                    self.close();
                }
                0x57 => {
                    self.moves(2, -2, gas::HIGH);
                    self.close();
                    self.open(next);
                    self.step(Step::JumpIf(self.part as u32));
                }
                _ if takes_two(op) => {
                    self.moves(2, -1, gas::VERY_LOW);
                    self.step(match op {
                        0x01 => Step::Add,
                        0x03 => Step::Sub,
                        0x10 => Step::Less,
                        0x11 => Step::Greater,
                        0x14 => Step::Equal,
                        0x16 => Step::And,
                        _ => Step::Two(op as u32),
                    });
                }
                _ => {
                    self.step(Step::Exit(place as u32));
                    self.close();
                }
            }
            place = next;
        }
        if self.is_open {
            // The end of the code, which the interpreter knows how to take.
            self.step(Step::Exit(place as u32));
            self.close();
        }
        for step in self.jumps.drain(..) {
            self.fast.steps[step] = match self.fast.steps[step] {
                Step::JumpTo(to, after) => Step::JumpTo(self.fast.entries[to as usize], after),
                Step::JumpIfTo(to, part) => Step::JumpIfTo(self.fast.entries[to as usize], part),
                other => other,
            };
        }
        self.fast
    }
}

impl Fast {
    pub(crate) fn new(code: &[u8]) -> Fast {
        let builder = Builder {
            code,
            fast: Fast {
                steps: Vec::new(),
                parts: Vec::new(),
                words: Vec::new(),
                entries: vec![NOWHERE; code.len()],
            },
            is_open: false,
            part: 0,
            gas: 0,
            height: 0,
            low: 0,
            high: 0,
            gases: Vec::new(),
            jumps: Vec::new(),
        };
        builder.build()
    }

    /// About how many bytes of memory it takes.
    pub(crate) fn size(&self) -> usize {
        std::mem::size_of::<Step>() * self.steps.len()
            + std::mem::size_of::<Part>() * self.parts.len()
            + std::mem::size_of::<U256>() * self.words.len()
            + std::mem::size_of::<u32>() * self.entries.len()
    }

    /// The step of the JUMPDEST at a place, if there is one.
    pub(crate) fn entry(&self, place: u64) -> Option<usize> {
        if place >= self.entries.len() as u64 {
            return None;
        }
        let step = self.entries[place as usize];
        if step == NOWHERE {
            None
        } else {
            Some(step as usize)
        }
    }
}

impl<'a> Evm<'a> {
    /// Runs steps from a JUMPDEST on. Gives nothing where the interpreter has to go on
    /// byte by byte from the frame's place, and otherwise what ends the frame.
    pub(crate) fn run_steps(
        &mut self,
        frame: &mut Frame,
        fast: &Fast,
        start: usize,
    ) -> Option<Action> {
        let steps = &fast.steps[..];
        let parts = &fast.parts[..];
        let words = &fast.words[..];
        let mut at = start;
        let mut left = frame.gas.left;
        loop {
            let step = steps[at];
            at += 1;
            let stack = &mut frame.stack;
            let size = stack.len();
            match step {
                Step::Enter(part) => {
                    let part = parts[part as usize];
                    let is_enough = left >= part.gas as u64
                        && size >= part.need as usize
                        && size + part.grow as usize <= STACK_LIMIT;
                    if !is_enough {
                        frame.pc = part.place as usize;
                        frame.gas.left = left;
                        return None;
                    }
                    left -= part.gas as u64;
                }
                Step::Push(word) => stack.push(words[word as usize]),
                Step::Pop => stack.truncate(size - 1),
                Step::Dup(from_top) => {
                    let value = stack[size - from_top as usize];
                    stack.push(value);
                }
                Step::Swap(from_top) => stack.swap(size - 1, size - 1 - from_top as usize),
                Step::IsZero => stack[size - 1] = U256::from_bool(stack[size - 1].is_zero()),
                Step::Not => stack[size - 1] = stack[size - 1].not(),
                Step::Add => {
                    let a = stack[size - 1];
                    stack.truncate(size - 1);
                    stack[size - 2] = a.wrapping_add(&stack[size - 2]);
                }
                Step::Sub => {
                    let a = stack[size - 1];
                    stack.truncate(size - 1);
                    stack[size - 2] = a.wrapping_sub(&stack[size - 2]);
                }
                Step::Less => {
                    let a = stack[size - 1];
                    stack.truncate(size - 1);
                    stack[size - 2] = U256::from_bool(a < stack[size - 2]);
                }
                Step::Greater => {
                    let a = stack[size - 1];
                    stack.truncate(size - 1);
                    stack[size - 2] = U256::from_bool(a > stack[size - 2]);
                }
                Step::Equal => {
                    let a = stack[size - 1];
                    stack.truncate(size - 1);
                    stack[size - 2] = U256::from_bool(a == stack[size - 2]);
                }
                Step::And => {
                    let a = stack[size - 1];
                    stack.truncate(size - 1);
                    stack[size - 2] = a.and(&stack[size - 2]);
                }
                Step::Two(op) => {
                    let a = stack[size - 1];
                    stack.truncate(size - 1);
                    stack[size - 2] = two(op, &a, &stack[size - 2]);
                }
                Step::AddWord(word) => {
                    stack[size - 1] = words[word as usize].wrapping_add(&stack[size - 1]);
                }
                Step::SubWord(word) => {
                    stack[size - 1] = words[word as usize].wrapping_sub(&stack[size - 1]);
                }
                Step::LessWord(word) => {
                    stack[size - 1] = U256::from_bool(words[word as usize] < stack[size - 1]);
                }
                Step::GreaterWord(word) => {
                    stack[size - 1] = U256::from_bool(words[word as usize] > stack[size - 1]);
                }
                Step::EqualWord(word) => {
                    stack[size - 1] = U256::from_bool(words[word as usize] == stack[size - 1]);
                }
                Step::AndWord(word) => {
                    stack[size - 1] = words[word as usize].and(&stack[size - 1]);
                }
                Step::TwoWord(word, op) => {
                    stack[size - 1] = two(op, &words[word as usize], &stack[size - 1]);
                }
                Step::Gas(after) => stack.push(U256::from_u64(left + after as u64)),
                Step::MemorySize => stack.push(U256::from_u64(frame.memory.len() as u64)),
                Step::Known(op) => {
                    let value = match op {
                        0x30 => U256::from_be_slice(&frame.address),
                        0x32 => U256::from_be_slice(&self.transaction.origin),
                        0x33 => U256::from_be_slice(&frame.caller),
                        0x34 => frame.value,
                        0x36 => U256::from_u64(frame.input.region.size as u64),
                        0x3a => self.transaction.gas_price,
                        _ => U256::from_u64(frame.returned.len() as u64),
                    };
                    stack.push(value);
                }
                Step::Jump(after) => {
                    let to = stack[size - 1];
                    stack.truncate(size - 1);
                    let entry = match to.to_u64() {
                        Some(to) if !self.must_stop() => fast.entry(to),
                        _ => None,
                    };
                    match entry {
                        Some(entry) => at = entry,
                        None => {
                            frame.pc = after as usize;
                            frame.gas.left = left;
                            return Some(Action::Halt);
                        }
                    }
                }
                Step::JumpIf(part) => {
                    let to = stack[size - 1];
                    let is_taken = !stack[size - 2].is_zero();
                    stack.truncate(size - 2);
                    let part = parts[part as usize];
                    if is_taken {
                        let entry = match to.to_u64() {
                            Some(to) if !self.must_stop() => fast.entry(to),
                            _ => None,
                        };
                        match entry {
                            Some(entry) => at = entry,
                            None => {
                                frame.pc = part.place as usize;
                                frame.gas.left = left;
                                return Some(Action::Halt);
                            }
                        }
                    } else {
                        let size = size - 2;
                        let is_enough = left >= part.gas as u64
                            && size >= part.need as usize
                            && size + part.grow as usize <= STACK_LIMIT;
                        if !is_enough {
                            frame.pc = part.place as usize;
                            frame.gas.left = left;
                            return None;
                        }
                        left -= part.gas as u64;
                    }
                }
                Step::JumpTo(to, after) => {
                    if self.must_stop() {
                        frame.pc = after as usize;
                        frame.gas.left = left;
                        return Some(Action::Halt);
                    }
                    at = to as usize;
                }
                Step::JumpIfTo(to, part) => {
                    let is_taken = !stack[size - 1].is_zero();
                    stack.truncate(size - 1);
                    let part = parts[part as usize];
                    if is_taken {
                        if self.must_stop() {
                            frame.pc = part.place as usize;
                            frame.gas.left = left;
                            return Some(Action::Halt);
                        }
                        at = to as usize;
                    } else {
                        let size = size - 1;
                        let is_enough = left >= part.gas as u64
                            && size >= part.need as usize
                            && size + part.grow as usize <= STACK_LIMIT;
                        if !is_enough {
                            frame.pc = part.place as usize;
                            frame.gas.left = left;
                            return None;
                        }
                        left -= part.gas as u64;
                    }
                }
                Step::Exit(place) => {
                    frame.pc = place as usize;
                    frame.gas.left = left;
                    return None;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jumps::destinations;

    fn made(code: &[u8]) -> Fast {
        let fast = Fast::new(code);
        // A jump may go to the same places as in the interpreter.
        let bits = destinations(code);
        for at in 0..code.len() + 2 {
            let is_destination = at < code.len() && (bits[at / 64] >> (at % 64)) & 1 == 1;
            assert_eq!(fast.entry(at as u64).is_some(), is_destination);
        }
        fast
    }

    #[test]
    fn knows_the_destinations_of_any_code() {
        let mut seed = 7u64;
        for size in 0..300 {
            let mut code = Vec::new();
            for _ in 0..size {
                seed = seed
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                // Many of them a JUMPDEST or a PUSH.
                code.push(match (seed >> 33) % 4 {
                    0 => 0x5b,
                    1 => 0x60 + ((seed >> 40) % 32) as u8,
                    _ => (seed >> 40) as u8,
                });
            }
            made(&code);
        }
    }

    /// The loop that fills the blocks of Hoodi.
    #[test]
    fn joins_what_belongs_together() {
        let code = [
            0x5f, 0x5a, 0x5f, 0x60, 0x0e, 0x56, 0x5b, 0x5f, 0x52, 0x60, 0x20, 0x5f, 0xa1, 0x00,
            0x5b, 0x61, 0x27, 0x10, 0x5a, 0x10, 0x60, 0x06, 0x57, 0x60, 0x01, 0x01, 0x61, 0x13,
            0x37, 0x50, 0x60, 0x0e, 0x56,
        ];
        let fast = made(&code);
        // The code before the first JUMPDEST runs byte by byte.
        let end = fast.entry(6).unwrap();
        let start = fast.entry(14).unwrap();
        assert_eq!(fast.entry(7), None);
        assert_eq!(fast.entry(33), None);
        assert_eq!(
            fast.steps[end..start],
            [Step::Enter(0), Step::Push(0), Step::Exit(8)]
        );
        assert_eq!(
            fast.steps[start..],
            [
                Step::Enter(1),
                Step::Push(1),
                Step::Gas(16),
                Step::Less,
                Step::JumpIfTo(end as u32, 2),
                Step::AddWord(2),
                Step::JumpTo(start as u32, 33),
            ]
        );
        let part = |place, gas, need, grow| Part {
            place,
            gas,
            need,
            grow,
        };
        assert_eq!(
            fast.parts,
            [part(6, 3, 0, 1), part(14, 22, 0, 2), part(23, 22, 1, 1)]
        );
    }

    #[test]
    fn leaves_out_what_no_jump_reaches() {
        // JUMPDEST, STOP, then instructions that nothing runs, and a JUMPDEST inside a PUSH.
        let code = [0x5b, 0x00, 0x01, 0x61, 0x5b, 0x5b, 0x5b, 0x60];
        let fast = made(&code);
        assert_eq!(fast.entry(4), None);
        assert_eq!(fast.entry(5), None);
        // The last PUSH has no byte, so it gives zero, and the code ends behind it.
        assert_eq!(
            fast.steps,
            [
                Step::Enter(0),
                Step::Exit(1),
                Step::Enter(1),
                Step::Push(0),
                Step::Exit(9)
            ]
        );
        assert_eq!(fast.words, [u256::ZERO]);
    }

    #[test]
    fn counts_the_stack_of_each_part() {
        // JUMPDEST DUP3 SWAP5 POP POP POP PUSH1 PUSH1 PUSH1 ADD: needs 5, and is 1 higher
        // in between, 2 lower and then as high as at first.
        let code = [
            0x5b, 0x82, 0x94, 0x50, 0x50, 0x50, 0x60, 1, 0x60, 2, 0x60, 3, 0x01,
        ];
        let fast = made(&code);
        assert_eq!(fast.parts[0].need, 5);
        assert_eq!(fast.parts[0].grow, 1);
        assert_eq!(fast.parts[0].gas, 1 + 3 + 3 + 2 + 2 + 2 + 3 + 3 + 3 + 3);
        // A jump to a place that is no JUMPDEST stays a PUSH and a JUMP.
        let code = [0x5b, 0x60, 1, 0x56, 0x5b, 0x60, 9, 0x60, 2, 0x57];
        let fast = made(&code);
        assert_eq!(
            fast.steps[..3],
            [Step::Enter(0), Step::Push(0), Step::Jump(4)]
        );
        assert_eq!(
            fast.steps[3..7],
            [
                Step::Enter(1),
                Step::Push(1),
                Step::Push(2),
                Step::JumpIf(2)
            ]
        );
    }
}
