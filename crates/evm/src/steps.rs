// Code in a form that runs faster.
//
// The interpreter looks at one byte of code after another, asks before each instruction
// whether there is the gas and the stack for it, and moves the stack up and down. Code that
// runs often is worth more work. It is cut into parts that run from a JUMPDEST, or from
// behind a JUMPI or an instruction that isn't in any part, to the next of these. For each
// part, this adds up what its instructions cost and how far down the stack they reach, so
// that one check at its start is enough.
//
// Inside a part, the stack doesn't move at all. Which value is where is known when the part
// is made, so each step names the places it reads and writes, counted from the top of the
// stack at the start of the part. PUSH, DUP, SWAP and POP mostly need no step then: they
// only change what the later ones name. At the end of the part, each value goes where it
// belongs, unless it is there already.
//
// A part has only instructions that change nothing but the stack and the memory. Some of
// them also cost what their values say, such as for more memory. A frame that can't pay
// that would have failed in this part anyway, since the rest of it has a price too, and a
// frame that fails keeps nothing. Any other instruction is a step of its own between two
// parts. So it sees the right gas, and nothing reads the state that couldn't pay for it.
//
// Only windows of the code that runs often come to are made. In all others, and whenever
// the check of a part fails, the interpreter goes on byte by byte. So what fails there does
// so in the same way as without this.

use std::sync::OnceLock;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

use hashes::keccak256;
use u256::U256;

use crate::Halt;
use crate::calls::Evm;
use crate::frame::{Frame, Region, STACK_LIMIT, copy_padded, cost_of_words};
use crate::gas;
use crate::interpreter::{Action, Flow, shift_amount};
use crate::state::Code;

/// How many bytes of code are made at once.
pub(crate) const WINDOW: usize = 256;

/// As how many runs through a window byte by byte making one counts, and each of its steps. The
/// shortest run, from one JUMPDEST to the next, costs 12 gas. Making a window takes up to 2
/// microseconds, and 45 nanoseconds for each step.
const PRICE: i64 = 64;
const PRICE_OF_STEP: i64 = 2;

/// How many such runs count at most for what is made later.
pub(crate) const MOST_CREDIT: i64 = 1024 * PRICE;

/// No step.
const NOWHERE: u16 = u16::MAX;

/// The places of a part go this far up and down from where the stack ends at its start.
const REACH: i32 = 100;

/// Above these, there are places for values that can't be where they belong yet.
const FIRST_SPARE: i32 = REACH + 1;
const LAST_SPARE: i32 = i8::MAX as i32;

/// What a part may need above the stack.
const ROOM: usize = i8::MAX as usize + 1;

/// Code past this size has places that don't fit beside an instruction's byte. There is no
/// such code on any network.
pub(crate) const MOST_CODE: usize = 1 << 24;

/// What a step does. `to`, `a` and `b` are places on the stack, and a word is a value that
/// the code gives, by its place among the window's words in `more`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Act {
    /// The start of a part, which costs `more` and needs `to` values. Its place in the
    /// window is in `a` and `b`.
    Enter,
    /// A word, or a small number.
    SetWord,
    SetSmall,
    Copy,
    Swap,
    IsZero,
    Not,
    Add,
    Sub,
    Mul,
    Less,
    Greater,
    Equal,
    And,
    Or,
    /// Another instruction that takes two values, by its byte in `more`.
    Two,
    /// The same with a word as the first value.
    AddWord,
    SubWord,
    MulWord,
    LessWord,
    GreaterWord,
    EqualWord,
    AndWord,
    OrWord,
    /// Another, by its byte in `a`.
    TwoWord,
    /// Another with a word as the second value, by its byte in `b`.
    TwoByWord,
    /// SHL and SHR by `more` bits.
    Left,
    Right,
    /// ADDMOD and MULMOD, with the place of the modulus in `more`.
    AddMod,
    MulMod,
    Power,
    /// KECCAK256 of the memory at `a` with the size `b`, or with both in `more`.
    Digest,
    DigestAt,
    /// CALLDATALOAD, MLOAD and MSTORE at `a`, or at `more`.
    Data,
    DataAt,
    Load,
    LoadAt,
    Store,
    StoreAt,
    StoreByte,
    /// GAS, with what the rest of its part costs.
    Gas,
    MemorySize,
    /// What the frame or the transaction knows, by the instruction's byte.
    Known,
    // All others end a part, and `to` is by how much the stack is higher then.
    /// On to the next part.
    Next,
    /// JUMP to what the place `a` says.
    Jump,
    /// JUMP to a step, or to a place in another window.
    JumpTo,
    JumpFar,
    /// JUMPI to what `a` says, if `b` isn't zero.
    JumpIf,
    /// The same to a step or to a place in another window, and both if `b` is zero.
    JumpIfTo,
    JumpIfFar,
    JumpUnlessTo,
    JumpUnlessFar,
    /// On in the next window, at the place `more`.
    GoOn,
    /// An instruction that isn't in any part, by its place and its byte.
    Other,
    /// The end of the code.
    Exit,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Step {
    act: Act,
    to: i8,
    a: i8,
    b: i8,
    more: u32,
}

/// The steps of one window.
#[derive(Debug, Default)]
pub(crate) struct Chunk {
    steps: Vec<Step>,
    words: Vec<U256>,
    /// For each byte of the window, the step that runs go on at there.
    entries: Vec<u16>,
}

impl Chunk {
    /// About how many bytes of memory it takes.
    fn size(&self) -> usize {
        std::mem::size_of::<Step>() * self.steps.len()
            + std::mem::size_of::<U256>() * self.words.len()
            + std::mem::size_of::<u16>() * self.entries.len()
    }
}

/// The windows of some code that have been made. All threads share them.
#[derive(Debug, Default)]
pub(crate) struct Fast {
    chunks: Vec<OnceLock<Chunk>>,
    /// How often runs have come to a window that isn't made.
    heats: Vec<AtomicU32>,
    size: AtomicUsize,
}

impl Fast {
    pub(crate) fn new(code_size: usize) -> Fast {
        let count = code_size.div_ceil(WINDOW);
        let mut fast = Fast {
            chunks: Vec::with_capacity(count),
            heats: Vec::with_capacity(count),
            size: AtomicUsize::new(0),
        };
        for _ in 0..count {
            fast.chunks.push(OnceLock::new());
            fast.heats.push(AtomicU32::new(0));
        }
        fast
    }

    /// About how many bytes of memory it takes.
    pub(crate) fn size(&self) -> usize {
        let each = std::mem::size_of::<OnceLock<Chunk>>() + std::mem::size_of::<AtomicU32>();
        self.size.load(Ordering::Relaxed) + each * self.chunks.len()
    }

    /// The step that a run goes on at from a place, if its window is made or now worth it.
    pub(crate) fn step_at(
        &self,
        code: &Code,
        place: usize,
        hot_after: u64,
        credit: &mut i64,
    ) -> Option<(&Chunk, usize)> {
        let number = place / WINDOW;
        if number >= self.chunks.len() {
            return None;
        }
        let chunk = match self.chunks[number].get() {
            Some(chunk) => chunk,
            None => self.warm(code, number, hot_after, credit)?,
        };
        let step = chunk.entries[place % WINDOW];
        if step == NOWHERE {
            None
        } else {
            Some((chunk, step as usize))
        }
    }

    #[inline(never)]
    fn warm(&self, code: &Code, number: usize, hot_after: u64, credit: &mut i64) -> Option<&Chunk> {
        // It doesn't matter if two threads count as one.
        let heat = self.heats[number].load(Ordering::Relaxed);
        if (heat as u64) < hot_after {
            self.heats[number].store(heat + 1, Ordering::Relaxed);
            *credit = (*credit + 1).min(MOST_CREDIT);
            return None;
        }
        // Making a window takes as long as many short runs through it, and new code comes
        // cheap. So what has run byte by byte has to be worth it. How long it takes is only known
        // afterwards, so the last one may still have to be paid for.
        if hot_after != 0 && *credit < 0 {
            *credit += 1;
            return None;
        }
        Some(self.chunks[number].get_or_init(|| {
            let chunk = Builder::new(code, number).build();
            self.size.fetch_add(chunk.size(), Ordering::Relaxed);
            if hot_after != 0 {
                *credit -= PRICE + PRICE_OF_STEP * chunk.steps.len() as i64;
            }
            chunk
        }))
    }
}

/// What an instruction costs that takes two values, gives one and has a fixed price.
fn price_of_two(op: u8) -> Option<u64> {
    match op {
        0x01 | 0x03 | 0x10..=0x14 | 0x16..=0x18 | 0x1a..=0x1d => Some(gas::VERY_LOW),
        0x02 | 0x04..=0x07 | 0x0b => Some(gas::LOW),
        _ => None,
    }
}

/// What such an instruction gives, where `a` is the top of the stack.
fn two(op: u8, a: &U256, b: &U256) -> U256 {
    match op {
        0x01 => a.wrapping_add(b),
        0x02 => a.wrapping_mul(b),
        0x03 => a.wrapping_sub(b),
        0x04 => a.div(b),
        0x05 => a.signed_div(b),
        0x06 => a.rem(b),
        0x07 => a.signed_rem(b),
        0x0b => b.sign_extend(a),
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

/// By how many bits a power of two is shifted.
fn power_of_two(value: &U256) -> Option<u32> {
    let bits = value.bits();
    if bits == 0 {
        return None;
    }
    let mut ones = 0;
    for limb in &value.limbs {
        ones += limb.count_ones();
    }
    if ones == 1 { Some(bits - 1) } else { None }
}

/// A value as a place in memory or in the call's input that isn't far off.
fn small(value: &U256) -> Option<u32> {
    match value.to_u64() {
        Some(value) if value < 1 << 30 => Some(value as u32),
        _ => None,
    }
}

/// Where a value of the stack is while a part is made.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Value {
    Place(i8),
    /// By its place among the builder's words.
    Word(u32),
}

/// A place as an index into the builder's tables.
fn index(place: i32) -> usize {
    (place + 128) as usize
}

/// Makes the steps of a window.
struct Builder<'a> {
    code: &'a Code,
    /// Where the window starts and ends.
    start: usize,
    end: usize,
    chunk: Chunk,
    /// Steps that still have a place in the window where the step to go to belongs.
    jumps: Vec<usize>,
    /// Whether a part is open. Behind a jump or the end of a run, nothing runs before the
    /// next JUMPDEST.
    is_open: bool,
    /// The step that starts the part.
    enter: usize,
    gas: u64,
    /// How much higher the stack is than at the start of the part, and how far down the
    /// part has reached.
    height: i32,
    low: i32,
    /// How far up it has been, for the next part to know what to clear.
    high: i32,
    /// What each place of the stack should hold now.
    values: [Value; 256],
    /// How many values are in each place.
    uses: [u8; 256],
    words: Vec<U256>,
    /// Where each of these is among the window's words, once a step needs it.
    placed: Vec<u32>,
    /// The steps of GAS in this part, with what the part costs up to each.
    gases: Vec<(usize, u64)>,
}

impl<'a> Builder<'a> {
    fn new(code: &'a Code, number: usize) -> Builder<'a> {
        let start = number * WINDOW;
        let end = (start + WINDOW).min(code.bytes.len());
        let mut builder = Builder {
            code,
            start,
            end,
            chunk: Chunk {
                steps: Vec::with_capacity(WINDOW / 2),
                words: Vec::new(),
                entries: vec![NOWHERE; WINDOW],
            },
            jumps: Vec::new(),
            is_open: false,
            enter: 0,
            gas: 0,
            height: 0,
            low: 0,
            high: 0,
            values: [Value::Place(0); 256],
            uses: [0; 256],
            words: Vec::new(),
            placed: Vec::new(),
            gases: Vec::new(),
        };
        for place in -REACH..0 {
            builder.values[index(place)] = Value::Place(place as i8);
            builder.uses[index(place)] = 1;
        }
        builder
    }

    fn step(&mut self, act: Act, to: i8, a: i8, b: i8, more: u32) {
        self.chunk.steps.push(Step {
            act,
            to,
            a,
            b,
            more,
        });
    }

    /// Opens a part, which runs can also go on at.
    fn open(&mut self, place: usize) {
        self.enter = self.chunk.steps.len();
        let inside = place - self.start;
        if inside < WINDOW {
            self.chunk.entries[inside] = self.enter as u16;
        }
        // Where the interpreter goes on if this part can't run. It may be behind the window.
        self.step(Act::Enter, 0, (inside / 128) as i8, (inside % 128) as i8, 0);
        self.is_open = true;
        self.gas = 0;
        self.height = 0;
        self.low = 0;
        self.high = 0;
    }

    /// Ends a part whose last step is there, and forgets which value was where.
    fn close(&mut self) {
        let enter = &mut self.chunk.steps[self.enter];
        enter.to = (-self.low) as i8;
        enter.more = self.gas as u32;
        for (step, so_far) in self.gases.drain(..) {
            self.chunk.steps[step].more = (self.gas - so_far) as u32;
        }
        for place in self.low..self.high {
            self.values[index(place)] = Value::Place(place as i8);
            self.uses[index(place)] = (place < 0) as u8;
        }
        for place in FIRST_SPARE..=LAST_SPARE {
            self.uses[index(place)] = 0;
        }
        self.words.clear();
        self.placed.clear();
        self.is_open = false;
    }

    /// Whether the part could reach too far with one more instruction.
    fn is_long(&self) -> bool {
        self.height > REACH - 4
            || self.height < 20 - REACH
            || self.uses[index(FIRST_SPARE + 6)] != 0
    }

    fn use_place(&mut self, value: Value) {
        if let Value::Place(place) = value {
            self.uses[index(place as i32)] += 1;
        }
    }

    fn release(&mut self, value: Value) {
        if let Value::Place(place) = value {
            self.uses[index(place as i32)] -= 1;
        }
    }

    /// A place that holds nothing.
    fn spare(&mut self) -> i8 {
        let mut place = LAST_SPARE;
        while place > FIRST_SPARE && self.uses[index(place)] != 0 {
            place -= 1;
        }
        place as i8
    }

    /// Takes the top of the stack. Its place counts as in use until it is released.
    fn pop(&mut self) -> Value {
        self.height -= 1;
        self.low = self.low.min(self.height);
        self.values[index(self.height)]
    }

    fn push(&mut self, value: Value) {
        self.values[index(self.height)] = value;
        self.height += 1;
        self.high = self.high.max(self.height);
    }

    /// Where the next value on the stack goes: where it belongs, if nothing else is there.
    fn target(&mut self) -> i8 {
        let own = self.height;
        let place = if self.uses[index(own)] == 0 {
            own as i8
        } else {
            self.spare()
        };
        self.uses[index(place as i32)] += 1;
        self.push(Value::Place(place));
        place
    }

    fn push_word(&mut self, word: U256) {
        self.words.push(word);
        self.placed.push(u32::MAX);
        self.push(Value::Word(self.words.len() as u32 - 1));
    }

    fn word_of(&self, value: Value) -> Option<U256> {
        match value {
            Value::Word(word) => Some(self.words[word as usize]),
            Value::Place(_) => None,
        }
    }

    /// The place among the window's words of one that a step needs.
    fn place_word(&mut self, word: U256) -> u32 {
        self.chunk.words.push(word);
        self.chunk.words.len() as u32 - 1
    }

    /// The same for one that has come from the stack, which gets a place only once.
    fn place_of_word(&mut self, word: u32) -> u32 {
        if self.placed[word as usize] == u32::MAX {
            let value = self.words[word as usize];
            self.placed[word as usize] = self.place_word(value);
        }
        self.placed[word as usize]
    }

    /// Writes a value to a place.
    fn write(&mut self, to: i8, value: Value) {
        match value {
            Value::Place(from) => self.step(Act::Copy, to, from, 0, 0),
            Value::Word(word) => match small(&self.words[word as usize]) {
                Some(small) => self.step(Act::SetSmall, to, 0, 0, small),
                None => {
                    let word = self.place_of_word(word);
                    self.step(Act::SetWord, to, 0, 0, word);
                }
            },
        }
    }

    /// The place of a value that a step needs on the stack.
    fn put(&mut self, value: Value) -> (i8, Value) {
        match value {
            Value::Place(place) => (place, value),
            Value::Word(_) => {
                let place = self.spare();
                self.write(place, value);
                self.uses[index(place as i32)] += 1;
                (place, Value::Place(place))
            }
        }
    }

    /// Puts all values where they belong, since the part ends here. What is still in
    /// `kept` stays readable, maybe in another place.
    fn settle(&mut self, kept: &mut [Value]) {
        loop {
            let mut is_done = true;
            let mut has_moved = false;
            let mut stuck = 0;
            for place in self.low..self.height {
                let value = self.values[index(place)];
                if value == Value::Place(place as i8) {
                    continue;
                }
                if self.uses[index(place)] == 0 {
                    self.write(place as i8, value);
                    self.release(value);
                    self.values[index(place)] = Value::Place(place as i8);
                    self.uses[index(place)] = 1;
                    has_moved = true;
                } else {
                    is_done = false;
                    stuck = place;
                }
            }
            if is_done {
                return;
            }
            if has_moved {
                continue;
            }
            // Each place that is left waits for another. Two that wait for each other swap.
            let here = Value::Place(stuck as i8);
            let value = self.values[index(stuck)];
            if let Value::Place(from) = value {
                let other = from as i32;
                if other < self.height
                    && other >= self.low
                    && self.values[index(other)] == here
                    && self.uses[index(other)] == 1
                    && self.uses[index(stuck)] == 1
                {
                    self.step(Act::Swap, 0, stuck as i8, from, 0);
                    self.values[index(stuck)] = here;
                    self.values[index(other)] = value;
                    continue;
                }
            }
            // Otherwise what is there makes room.
            let spare = self.spare();
            self.step(Act::Copy, spare, stuck as i8, 0, 0);
            for place in self.low..self.height {
                if self.values[index(place)] == here {
                    self.values[index(place)] = Value::Place(spare);
                }
            }
            for value in kept.iter_mut() {
                if *value == here {
                    *value = Value::Place(spare);
                }
            }
            self.uses[index(spare as i32)] = self.uses[index(stuck)];
            self.uses[index(stuck)] = 0;
        }
    }

    /// Ends the part with a step that goes somewhere.
    fn leave(&mut self, act: Act, more: u32) {
        self.settle(&mut []);
        self.step(act, self.height as i8, 0, 0, more);
        self.close();
    }

    /// An instruction that takes two values.
    fn take_two(&mut self, op: u8) {
        let a = self.pop();
        let b = self.pop();
        let (first, second) = (self.word_of(a), self.word_of(b));
        if let (Some(first), Some(second)) = (&first, &second) {
            return self.push_word(two(op, first, second));
        }
        self.release(a);
        self.release(b);
        match (a, b) {
            (Value::Place(a), Value::Place(b)) => {
                let to = self.target();
                let act = match op {
                    0x01 => Act::Add,
                    0x02 => Act::Mul,
                    0x03 => Act::Sub,
                    0x10 => Act::Less,
                    0x11 => Act::Greater,
                    0x14 => Act::Equal,
                    0x16 => Act::And,
                    0x17 => Act::Or,
                    _ => Act::Two,
                };
                self.step(act, to, a, b, op as u32);
            }
            (Value::Word(word), Value::Place(b)) => {
                let value = self.words[word as usize];
                self.take_word(op, word, &value, b);
            }
            (Value::Place(a), Value::Word(word)) => {
                let value = self.words[word as usize];
                let shift = power_of_two(&value);
                match (op, shift) {
                    // Those that are the same the other way round
                    (0x01 | 0x02 | 0x14 | 0x16 | 0x17 | 0x18, _) => {
                        self.take_word(op, word, &value, a)
                    }
                    (0x10, _) => self.take_word(0x11, word, &value, a),
                    (0x11, _) => self.take_word(0x10, word, &value, a),
                    (0x12, _) => self.take_word(0x13, word, &value, a),
                    (0x13, _) => self.take_word(0x12, word, &value, a),
                    (0x03, _) => {
                        let to = self.target();
                        let word = self.place_word(value.wrapping_neg());
                        self.step(Act::AddWord, to, 0, a, word);
                    }
                    (0x04, Some(bits)) => {
                        let to = self.target();
                        self.step(Act::Right, to, a, 0, bits);
                    }
                    (0x06, Some(_)) => {
                        let to = self.target();
                        let word = self.place_word(value.wrapping_sub(&u256::ONE));
                        self.step(Act::AndWord, to, 0, a, word);
                    }
                    _ => {
                        let to = self.target();
                        let word = self.place_of_word(word);
                        self.step(Act::TwoByWord, to, a, op as i8, word);
                    }
                }
            }
            (Value::Word(_), Value::Word(_)) => {}
        }
    }

    /// The same where the first value is a word, and the second at the place `b`.
    fn take_word(&mut self, op: u8, word: u32, value: &U256, b: i8) {
        let to = self.target();
        let shift = power_of_two(value);
        let act = match (op, shift) {
            (0x1b, _) => return self.step(Act::Left, to, b, 0, shift_amount(value) as u32),
            (0x1c, _) => return self.step(Act::Right, to, b, 0, shift_amount(value) as u32),
            (0x02, Some(bits)) => return self.step(Act::Left, to, b, 0, bits),
            (0x01, _) => Act::AddWord,
            (0x02, _) => Act::MulWord,
            (0x03, _) => Act::SubWord,
            (0x10, _) => Act::LessWord,
            (0x11, _) => Act::GreaterWord,
            (0x14, _) => Act::EqualWord,
            (0x16, _) => Act::AndWord,
            (0x17, _) => Act::OrWord,
            _ => Act::TwoWord,
        };
        let word = self.place_of_word(word);
        self.step(act, to, op as i8, b, word);
    }

    /// An instruction that takes one value that has to be on the stack, and gives one.
    fn take_one(&mut self, act: Act, at: Act) {
        let a = self.pop();
        if let Some(place) = self.word_of(a).and_then(|word| small(&word)) {
            let to = self.target();
            return self.step(at, to, 0, 0, place);
        }
        let (place, a) = self.put(a);
        self.release(a);
        let to = self.target();
        self.step(act, to, place, 0, 0);
    }

    /// JUMP.
    fn jump(&mut self) {
        let to = self.pop();
        match self.word_of(to).and_then(|to| self.destination(&to)) {
            Some(to) => {
                let is_near = self.is_near(to);
                if is_near {
                    self.settle(&mut []);
                    self.jumps.push(self.chunk.steps.len());
                }
                self.leave(if is_near { Act::JumpTo } else { Act::JumpFar }, to as u32);
            }
            None => {
                let (_, to) = self.put(to);
                let mut kept = [to];
                self.settle(&mut kept);
                let place = self.place(kept[0]);
                self.step(Act::Jump, self.height as i8, place, 0, 0);
                self.close();
            }
        }
    }

    /// JUMPI, with the part behind it.
    fn jump_if(&mut self, next: usize) {
        let to = self.pop();
        let condition = self.pop();
        let (_, mut condition) = self.put(condition);
        match self.word_of(to).and_then(|to| self.destination(&to)) {
            Some(to) => {
                // An ISZERO just before only turns the condition around.
                let mut is_turned = false;
                while let Some(last) = self.chunk.steps.last().copied() {
                    let is_only =
                        Value::Place(last.to) == condition && self.uses[index(last.to as i32)] == 1;
                    if last.act != Act::IsZero || !is_only {
                        break;
                    }
                    self.chunk.steps.pop();
                    self.release(condition);
                    condition = Value::Place(last.a);
                    self.use_place(condition);
                    is_turned = !is_turned;
                }
                let mut kept = [condition];
                self.settle(&mut kept);
                let place = self.place(kept[0]);
                let is_near = self.is_near(to);
                if is_near {
                    self.jumps.push(self.chunk.steps.len());
                }
                let act = match (is_turned, is_near) {
                    (false, true) => Act::JumpIfTo,
                    (false, false) => Act::JumpIfFar,
                    (true, true) => Act::JumpUnlessTo,
                    (true, false) => Act::JumpUnlessFar,
                };
                self.step(act, self.height as i8, 0, place, to as u32);
            }
            None => {
                let (_, to) = self.put(to);
                let mut kept = [to, condition];
                self.settle(&mut kept);
                let (to, condition) = (self.place(kept[0]), self.place(kept[1]));
                self.step(Act::JumpIf, self.height as i8, to, condition, 0);
            }
        }
        self.close();
        self.open(next);
    }

    fn place(&self, value: Value) -> i8 {
        match value {
            Value::Place(place) => place,
            Value::Word(_) => 0,
        }
    }

    /// The valid destination that a word is, if it is one.
    fn destination(&self, value: &U256) -> Option<usize> {
        match value.to_u64() {
            Some(to) if self.code.is_destination(to as usize) => Some(to as usize),
            _ => None,
        }
    }

    fn is_near(&self, place: usize) -> bool {
        place >= self.start && place < self.end
    }

    fn build(mut self) -> Chunk {
        let code = &self.code.bytes[..];
        let mut place = self.code.first_in_window(self.start);
        if place < self.end && !self.code.is_destination(place) {
            self.open(place);
        }
        while place < self.end {
            let op = code[place];
            let pushed = if op >= 0x60 && op <= 0x7f {
                op as usize - 0x5f
            } else {
                0
            };
            let next = place + 1 + pushed;
            if op == 0x5b {
                if self.is_open {
                    self.leave(Act::Next, 0);
                }
                self.open(place);
                self.gas += gas::JUMPDEST;
                place = next;
                continue;
            }
            if !self.is_open {
                place = next;
                continue;
            }
            if self.is_long() {
                self.leave(Act::Next, 0);
                self.open(place);
            }
            self.add(op, place, next);
            place = next;
        }
        if self.is_open {
            if place < code.len() {
                self.leave(Act::GoOn, place as u32);
            } else {
                // The end of the code, which the interpreter knows how to take.
                self.leave(Act::Exit, place as u32);
            }
        }
        for step in self.jumps.drain(..) {
            let inside = self.chunk.steps[step].more as usize - self.start;
            self.chunk.steps[step].more = self.chunk.entries[inside] as u32;
        }
        self.chunk.steps.shrink_to_fit();
        self.chunk
    }

    /// Adds the instruction at a place to the part, or ends the part with it.
    fn add(&mut self, op: u8, place: usize, next: usize) {
        let code = &self.code.bytes[..];
        match op {
            // PUSH0 to PUSH32, PC and CODESIZE give a value that the code has.
            0x5f => {
                self.gas += gas::BASE;
                self.push_word(u256::ZERO);
            }
            0x60..=0x7f => {
                self.gas += gas::VERY_LOW;
                self.push_word(if next <= code.len() {
                    U256::from_be_slice(&code[place + 1..next])
                } else {
                    // The code may end early, as if zeros followed it.
                    U256::from_be_slice(&code[place + 1..]).shl(8 * (next - code.len()))
                });
            }
            0x58 | 0x38 => {
                self.gas += gas::BASE;
                let value = if op == 0x58 { place } else { code.len() };
                self.push_word(U256::from_u64(value as u64));
            }
            0x50 => {
                self.gas += gas::BASE;
                let value = self.pop();
                self.release(value);
            }
            0x80..=0x8f => {
                self.gas += gas::VERY_LOW;
                let from = self.height - (op as i32 - 0x7f);
                self.low = self.low.min(from);
                let value = self.values[index(from)];
                self.use_place(value);
                self.push(value);
            }
            0x90..=0x9f => {
                self.gas += gas::VERY_LOW;
                let top = self.height - 1;
                let from = top - (op as i32 - 0x8f);
                self.low = self.low.min(from);
                self.values.swap(index(top), index(from));
            }
            0x15 | 0x19 => {
                self.gas += gas::VERY_LOW;
                let a = self.pop();
                if let Some(word) = self.word_of(a) {
                    return self.push_word(if op == 0x15 {
                        U256::from_bool(word.is_zero())
                    } else {
                        word.not()
                    });
                }
                self.release(a);
                let a = self.place(a);
                let to = self.target();
                let act = if op == 0x15 { Act::IsZero } else { Act::Not };
                self.step(act, to, a, 0, 0);
            }
            0x08 | 0x09 => {
                self.gas += gas::MID;
                let a = self.pop();
                let b = self.pop();
                let modulus = self.pop();
                let (first, a) = self.put(a);
                let (second, b) = self.put(b);
                let (third, modulus) = self.put(modulus);
                self.release(a);
                self.release(b);
                self.release(modulus);
                let to = self.target();
                let act = if op == 0x08 { Act::AddMod } else { Act::MulMod };
                self.step(act, to, first, second, third as u32);
            }
            0x0a => {
                self.gas += gas::HIGH;
                let a = self.pop();
                let b = self.pop();
                let (first, a) = self.put(a);
                let (second, b) = self.put(b);
                self.release(a);
                self.release(b);
                let to = self.target();
                self.step(Act::Power, to, first, second, 0);
            }
            0x20 => {
                self.gas += gas::KECCAK;
                let a = self.pop();
                let b = self.pop();
                let offset = self.word_of(a).and_then(|word| small(&word));
                let size = self.word_of(b).and_then(|word| small(&word));
                if let (Some(offset), Some(size)) = (offset, size)
                    && offset < 1 << 16
                    && size < 1 << 16
                {
                    let to = self.target();
                    return self.step(Act::DigestAt, to, 0, 0, offset << 16 | size);
                }
                let (first, a) = self.put(a);
                let (second, b) = self.put(b);
                self.release(a);
                self.release(b);
                let to = self.target();
                self.step(Act::Digest, to, first, second, 0);
            }
            0x35 => {
                self.gas += gas::VERY_LOW;
                self.take_one(Act::Data, Act::DataAt);
            }
            0x51 => {
                self.gas += gas::VERY_LOW;
                self.take_one(Act::Load, Act::LoadAt);
            }
            0x52 | 0x53 => {
                self.gas += gas::VERY_LOW;
                let offset = self.pop();
                let value = self.pop();
                let (from, value) = self.put(value);
                let place = self.word_of(offset).and_then(|word| small(&word));
                if let (0x52, Some(place)) = (op, place) {
                    self.step(Act::StoreAt, 0, 0, from, place);
                } else {
                    let (to, offset) = self.put(offset);
                    self.release(offset);
                    let act = if op == 0x52 {
                        Act::Store
                    } else {
                        Act::StoreByte
                    };
                    self.step(act, 0, to, from, 0);
                }
                self.release(value);
            }
            0x5a => {
                self.gas += gas::BASE;
                let to = self.target();
                self.gases.push((self.chunk.steps.len(), self.gas));
                self.step(Act::Gas, to, 0, 0, 0);
            }
            0x59 => {
                self.gas += gas::BASE;
                let to = self.target();
                self.step(Act::MemorySize, to, 0, 0, 0);
            }
            0x30 | 0x32 | 0x33 | 0x34 | 0x36 | 0x3a | 0x3d => {
                self.gas += gas::BASE;
                let to = self.target();
                self.step(Act::Known, to, 0, 0, op as u32);
            }
            0x56 => {
                self.gas += gas::MID;
                self.jump();
            }
            0x57 => {
                self.gas += gas::HIGH;
                self.jump_if(next);
            }
            _ => match price_of_two(op) {
                Some(price) => {
                    self.gas += price;
                    self.take_two(op);
                }
                None => {
                    self.leave(Act::Other, (place as u32) << 8 | op as u32);
                    if !matches!(op, 0x00 | 0xf3 | 0xfd | 0xfe | 0xff) {
                        self.open(next);
                    }
                }
            },
        }
    }
}

/// The word at a place of the call's input, with zeros past the end.
fn word_at(bytes: &[u8], offset: &U256) -> U256 {
    match offset.to_u64() {
        Some(at) if at < bytes.len() as u64 && bytes.len() - at as usize >= 32 => {
            let at = at as usize;
            U256::from_be_slice(&bytes[at..at + 32])
        }
        _ => {
            let mut word = [0u8; 32];
            let whole = Region { start: 0, size: 32 };
            copy_padded(&mut word, whole, bytes, offset);
            U256::from_be_bytes(&word)
        }
    }
}

/// Pays for a range of memory that some step reads or writes, which mostly is there.
fn reach(frame: &mut Frame, left: &mut u64, offset: &U256, size: usize) -> Result<usize, Halt> {
    if let Some(at) = offset.to_u64()
        && at < frame.memory.len() as u64
        && frame.memory.len() - at as usize >= size
    {
        return Ok(at as usize);
    }
    grow(frame, left, offset, size)
}

#[inline(never)]
fn grow(frame: &mut Frame, left: &mut u64, offset: &U256, size: usize) -> Result<usize, Halt> {
    frame.gas.left = *left;
    let region = frame.region(offset, &U256::from_u64(size as u64), 0)?;
    *left = frame.gas.left;
    Ok(region.start)
}

fn digest(frame: &mut Frame, left: &mut u64, offset: &U256, size: &U256) -> Result<U256, Halt> {
    frame.gas.left = *left;
    let cost = cost_of_words(size, gas::KECCAK_WORD)?;
    let region = frame.region(offset, size, cost)?;
    *left = frame.gas.left;
    Ok(U256::from_be_bytes(&keccak256(frame.read(region))))
}

/// Why the steps of a frame end.
pub(crate) enum End {
    /// The interpreter has to go on byte by byte from the frame's place.
    Byte,
    Leave(Action),
}

impl<'a> Evm<'a> {
    /// Runs steps from the start of a part on.
    pub(crate) fn run_steps(
        &mut self,
        frame: &mut Frame,
        code: &Code,
        fast: &Fast,
        first: (&Chunk, usize),
        depth: usize,
    ) -> End {
        match self.run_parts(frame, code, fast, first, depth) {
            Ok(end) => end,
            Err(Halt) => End::Leave(Action::Halt),
        }
    }

    fn run_parts(
        &mut self,
        frame: &mut Frame,
        code: &Code,
        fast: &Fast,
        first: (&Chunk, usize),
        depth: usize,
    ) -> Result<End, Halt> {
        const LAST: usize = STACK_LIMIT - 1;
        let hot_after = self.state.hot_after;
        let (chunk, mut at) = first;
        let mut steps = &chunk.steps[..];
        let mut words = &chunk.words[..];
        let mut left = frame.gas.left;
        let mut size = frame.stack.size;
        // Where the window starts.
        let mut start = frame.pc / WINDOW * WINDOW;
        // Each time round, a part.
        loop {
            let enter = steps[at];
            at += 1;
            let is_enough = left >= enter.more as u64
                && size >= enter.to as usize
                && size + ROOM <= STACK_LIMIT;
            if !is_enough {
                frame.pc = start + enter.a as usize * 128 + enter.b as usize;
                frame.gas.left = left;
                frame.stack.size = size;
                return Ok(End::Byte);
            }
            left -= enter.more as u64;
            // The place in another window that the part goes on to.
            let far;
            loop {
                let step = steps[at];
                at += 1;
                let stack = &mut frame.stack.values;
                // The places never leave the stack. This also tells the compiler so.
                let to = size.wrapping_add(step.to as usize) & LAST;
                let a = size.wrapping_add(step.a as usize) & LAST;
                let b = size.wrapping_add(step.b as usize) & LAST;
                match step.act {
                    Act::SetWord => stack[to] = words[step.more as usize],
                    Act::SetSmall => stack[to] = U256::from_u64(step.more as u64),
                    Act::Copy => stack[to] = stack[a],
                    Act::Swap => stack.swap(a, b),
                    Act::IsZero => stack[to] = U256::from_bool(stack[a].is_zero()),
                    Act::Not => stack[to] = stack[a].not(),
                    Act::Add => stack[to] = stack[a].wrapping_add(&stack[b]),
                    Act::Sub => stack[to] = stack[a].wrapping_sub(&stack[b]),
                    Act::Mul => stack[to] = stack[a].wrapping_mul(&stack[b]),
                    Act::Less => stack[to] = U256::from_bool(stack[a] < stack[b]),
                    Act::Greater => stack[to] = U256::from_bool(stack[a] > stack[b]),
                    Act::Equal => stack[to] = U256::from_bool(stack[a] == stack[b]),
                    Act::And => stack[to] = stack[a].and(&stack[b]),
                    Act::Or => stack[to] = stack[a].or(&stack[b]),
                    Act::Two => stack[to] = two(step.more as u8, &stack[a], &stack[b]),
                    Act::AddWord => stack[to] = words[step.more as usize].wrapping_add(&stack[b]),
                    Act::SubWord => stack[to] = words[step.more as usize].wrapping_sub(&stack[b]),
                    Act::MulWord => stack[to] = words[step.more as usize].wrapping_mul(&stack[b]),
                    Act::LessWord => {
                        stack[to] = U256::from_bool(words[step.more as usize] < stack[b]);
                    }
                    Act::GreaterWord => {
                        stack[to] = U256::from_bool(words[step.more as usize] > stack[b]);
                    }
                    Act::EqualWord => {
                        stack[to] = U256::from_bool(words[step.more as usize] == stack[b]);
                    }
                    Act::AndWord => stack[to] = words[step.more as usize].and(&stack[b]),
                    Act::OrWord => stack[to] = words[step.more as usize].or(&stack[b]),
                    Act::TwoWord => {
                        stack[to] = two(step.a as u8, &words[step.more as usize], &stack[b]);
                    }
                    Act::TwoByWord => {
                        stack[to] = two(step.b as u8, &stack[a], &words[step.more as usize]);
                    }
                    Act::Left => stack[to] = stack[a].shl(step.more as usize),
                    Act::Right => stack[to] = stack[a].shr(step.more as usize),
                    Act::AddMod | Act::MulMod => {
                        let modulus = stack[size.wrapping_add(step.more as i8 as usize) & LAST];
                        stack[to] = if step.act == Act::AddMod {
                            stack[a].add_mod(&stack[b], &modulus)
                        } else {
                            stack[a].mul_mod(&stack[b], &modulus)
                        };
                    }
                    Act::Power => {
                        if self.must_stop() {
                            return Err(Halt);
                        }
                        let exponent = stack[b];
                        let cost = gas::EXP_BYTE * (exponent.bits() as u64).div_ceil(8);
                        if left < cost {
                            return Err(Halt);
                        }
                        left -= cost;
                        stack[to] = stack[a].wrapping_pow(&exponent);
                    }
                    Act::Digest => {
                        if self.must_stop() {
                            return Err(Halt);
                        }
                        let (offset, length) = (stack[a], stack[b]);
                        frame.stack.values[to] = digest(frame, &mut left, &offset, &length)?;
                    }
                    Act::DigestAt => {
                        if self.must_stop() {
                            return Err(Halt);
                        }
                        let offset = U256::from_u64(step.more as u64 >> 16);
                        let length = U256::from_u64(step.more as u64 & 0xffff);
                        frame.stack.values[to] = digest(frame, &mut left, &offset, &length)?;
                    }
                    Act::Data => stack[to] = word_at(frame.input.bytes(), &stack[a]),
                    Act::DataAt => {
                        let offset = U256::from_u64(step.more as u64);
                        stack[to] = word_at(frame.input.bytes(), &offset);
                    }
                    Act::Load | Act::LoadAt => {
                        let offset = if step.act == Act::Load {
                            stack[a]
                        } else {
                            U256::from_u64(step.more as u64)
                        };
                        let at = reach(frame, &mut left, &offset, 32)?;
                        frame.stack.values[to] = U256::from_be_slice(&frame.memory[at..at + 32]);
                    }
                    Act::Store | Act::StoreAt => {
                        let offset = if step.act == Act::Store {
                            stack[a]
                        } else {
                            U256::from_u64(step.more as u64)
                        };
                        let bytes = stack[b].to_be_bytes();
                        let at = reach(frame, &mut left, &offset, 32)?;
                        frame.memory[at..at + 32].copy_from_slice(&bytes);
                    }
                    Act::StoreByte => {
                        let (offset, value) = (stack[a], stack[b].limbs[0] as u8);
                        let at = reach(frame, &mut left, &offset, 1)?;
                        frame.memory[at] = value;
                    }
                    Act::Gas => stack[to] = U256::from_u64(left + step.more as u64),
                    Act::MemorySize => stack[to] = U256::from_u64(frame.memory.len() as u64),
                    Act::Known => {
                        stack[to] = match step.more {
                            0x30 => U256::from_be_slice(&frame.address),
                            0x32 => U256::from_be_slice(&self.transaction.origin),
                            0x33 => U256::from_be_slice(&frame.caller),
                            0x34 => frame.value,
                            0x36 => U256::from_u64(frame.input.region.size as u64),
                            0x3a => self.transaction.gas_price,
                            _ => U256::from_u64(frame.returned.len() as u64),
                        };
                    }
                    Act::Next => {
                        size = to;
                        far = None;
                        break;
                    }
                    Act::JumpTo => {
                        if self.must_stop() {
                            return Err(Halt);
                        }
                        size = to;
                        at = step.more as usize;
                        far = None;
                        break;
                    }
                    Act::JumpFar => {
                        if self.must_stop() {
                            return Err(Halt);
                        }
                        size = to;
                        far = Some(step.more as usize);
                        break;
                    }
                    Act::JumpIfTo | Act::JumpUnlessTo => {
                        let is_taken = stack[b].is_zero() == (step.act == Act::JumpUnlessTo);
                        size = to;
                        far = None;
                        if is_taken {
                            if self.must_stop() {
                                return Err(Halt);
                            }
                            at = step.more as usize;
                        }
                        break;
                    }
                    Act::JumpIfFar | Act::JumpUnlessFar => {
                        let is_taken = stack[b].is_zero() == (step.act == Act::JumpUnlessFar);
                        size = to;
                        far = if is_taken {
                            if self.must_stop() {
                                return Err(Halt);
                            }
                            Some(step.more as usize)
                        } else {
                            None
                        };
                        break;
                    }
                    Act::Jump | Act::JumpIf => {
                        let target = stack[a];
                        let is_taken = step.act == Act::Jump || !stack[b].is_zero();
                        size = to;
                        far = if is_taken {
                            let target = target.to_u64().ok_or(Halt)? as usize;
                            if self.must_stop() || !code.is_destination(target) {
                                return Err(Halt);
                            }
                            Some(target)
                        } else {
                            None
                        };
                        break;
                    }
                    Act::GoOn => {
                        if self.must_stop() {
                            return Err(Halt);
                        }
                        size = to;
                        far = Some(step.more as usize);
                        break;
                    }
                    Act::Other => {
                        let next = (step.more >> 8) as usize + 1;
                        frame.pc = next;
                        frame.gas.left = left;
                        frame.stack.size = to;
                        match self.other(frame, step.more as u8, depth)? {
                            Flow::Next => {}
                            Flow::Leave(action) => return Ok(End::Leave(action)),
                        }
                        // Some have a byte behind them that says more.
                        if frame.pc != next {
                            return Ok(End::Byte);
                        }
                        left = frame.gas.left;
                        size = frame.stack.size;
                        far = None;
                        break;
                    }
                    Act::Exit | Act::Enter => {
                        frame.pc = step.more as usize;
                        frame.gas.left = left;
                        frame.stack.size = to;
                        return Ok(End::Byte);
                    }
                }
            }
            if let Some(place) = far {
                match fast.step_at(code, place, hot_after, &mut self.state.credit) {
                    Some((chunk, step)) => {
                        steps = &chunk.steps[..];
                        words = &chunk.words[..];
                        at = step;
                        start = place / WINDOW * WINDOW;
                    }
                    None => {
                        frame.pc = place;
                        frame.gas.left = left;
                        frame.stack.size = size;
                        return Ok(End::Byte);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// New code comes cheap, so nobody may get many of its windows for little gas.
    #[test]
    fn windows_are_paid_for() {
        const COUNT: usize = 64;
        // Each window goes on to the next one, and has as many parts as fit behind that.
        let mut bytes = Vec::new();
        for number in 0..COUNT {
            let next = (((number + 1) % COUNT) * WINDOW) as u16;
            bytes.extend([0x5b, 0x61, (next >> 8) as u8, next as u8, 0x56]);
            while bytes.len() % WINDOW != 0 {
                bytes.push(if bytes.len() % 2 == 0 { 0x9f } else { 0x5b });
            }
        }
        let code = Code::new(bytes, [7; 32]);
        let fast = Fast::new(code.bytes.len());
        let (mut credit, mut visits, mut made) = (0, 0, 0);
        while made < COUNT {
            for number in 0..COUNT {
                let is_new = fast.chunks[number].get().is_none();
                let found = fast.step_at(&code, number * WINDOW, 8, &mut credit);
                visits += is_new as i64;
                made += (is_new && found.is_some()) as usize;
            }
        }
        let (mut price, mut most) = (0, 0);
        for chunk in &fast.chunks {
            let one = PRICE + PRICE_OF_STEP * chunk.get().unwrap().steps.len() as i64;
            price += one;
            most = one.max(most);
        }
        assert!(most > 800, "{most}");
        assert!(visits >= price - most, "{visits} visits for {price}");
    }
}
