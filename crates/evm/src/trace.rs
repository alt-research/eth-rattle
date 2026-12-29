// What a transaction does, step by step, for those who want to look into it.
//
// The state holds a `Trace` while somebody asks for one, and the EVM fills it in.
// Otherwise this costs one check each time that a frame starts or goes on.

use std::collections::{BTreeMap, BTreeSet};

use u256::U256;

use crate::calls::{DEPTH_LIMIT, Evm};
use crate::env::Fork;
use crate::frame::{Frame, STACK_LIMIT};
use crate::gas::{CALL_STIPEND, HIGH, MID, Meter};
use crate::interpreter::{Action, added_in, is_pure_instruction};
use crate::state::Log;
use crate::{Address, gas, max_code_size, max_init_code_size};

/// About how many bytes a trace may take. A whole block has to share them.
pub const TRACE_SIZE: usize = 256 << 20;

// About how many bytes the parts of a trace take besides their data, also when
// they are written down.
const STEP_SIZE: usize = 400;
const CALL_SIZE: usize = 1000;
const LOG_SIZE: usize = 400;
const ACCOUNT_SIZE: usize = 400;
const WORD_SIZE: usize = 32;
const SLOT_SIZE: usize = 64;

/// The reason of a call that has failed with REVERT.
pub const REVERTED: &str = "execution reverted";

/// What to record.
#[derive(Clone, Debug, Default)]
pub struct TraceOptions {
    /// The instructions that run.
    pub steps: bool,
    /// Only so many of them, unless this is zero.
    pub limit: usize,
    /// What to keep with each of them.
    pub stack: bool,
    pub memory: bool,
    pub returned: bool,
    pub storage: bool,
    /// What each instruction leaves behind.
    pub effects: bool,
    /// The calls that the transaction's own one makes.
    pub nested: bool,
    /// The code that each call runs.
    pub codes: bool,
    pub logs: bool,
    /// The accounts and slots that the transaction looks at, before and after it.
    pub accounts: bool,
}

/// What an instruction leaves behind. That of a call is there once the call has ended.
#[derive(Clone, Debug)]
pub struct Effects {
    pub gas: u64,
    /// What is new on the stack, with the top at the end.
    pub pushed: Vec<U256>,
    /// The part of the memory that it has written or read, and where that starts.
    pub memory: Option<(usize, Vec<u8>)>,
    /// The slot that it has written, and the new value.
    pub stored: Option<(U256, U256)>,
}

/// One instruction, with what it found.
#[derive(Clone, Debug)]
pub struct Step {
    pub pc: usize,
    pub op: u8,
    pub gas: u64,
    /// With what goes to a call, but not with what goes to a creation.
    pub cost: u64,
    /// Since Amsterdam, the gas that only pays for what adds to the state, and what
    /// this one takes or gives back.
    pub reservoir: u64,
    pub state_cost: i64,
    /// One for the transaction's own call.
    pub depth: usize,
    /// What the transaction gets back so far.
    pub refund: u64,
    pub stack: Vec<U256>,
    pub memory: Vec<u8>,
    /// What the last call from here returned.
    pub returned: Vec<u8>,
    /// For SLOAD and SSTORE, the slots of the contract that the transaction has
    /// used so far, with their values after the instruction.
    pub storage: Option<BTreeMap<U256, U256>>,
    pub effects: Option<Effects>,
    /// Why it has halted.
    pub error: Option<String>,
}

#[derive(Clone, Debug)]
pub struct TracedLog {
    pub log: Log,
    /// How many logs of the block come before it.
    pub index: usize,
    /// How many calls the one that logs this has made before.
    pub position: usize,
}

/// A call or a creation.
#[derive(Clone, Debug)]
pub struct TracedCall {
    /// The instruction for it. For a transaction that is CALL or CREATE.
    pub op: u8,
    /// The place of the call that made this one.
    pub parent: Option<usize>,
    pub from: Address,
    /// There is none for a contract that couldn't be created.
    pub to: Option<Address>,
    pub value: U256,
    pub gas: u64,
    pub gas_used: u64,
    pub input: Vec<u8>,
    /// What it returned, or the code of a new contract.
    pub output: Vec<u8>,
    /// What it runs, unless that is its input.
    pub code: Vec<u8>,
    /// The place of the instruction that made it, if that is recorded.
    pub step: Option<usize>,
    /// Whether it goes to a precompiled contract.
    pub is_builtin: bool,
    /// Why it has failed.
    pub error: Option<String>,
    pub logs: Vec<TracedLog>,
    /// How many calls it has made.
    pub children: usize,
}

impl TracedCall {
    pub fn new(op: u8, from: Address, to: Option<Address>, value: U256, gas: u64) -> TracedCall {
        TracedCall {
            op,
            parent: None,
            from,
            to,
            value,
            gas,
            gas_used: 0,
            input: Vec::new(),
            output: Vec::new(),
            code: Vec::new(),
            step: None,
            is_builtin: false,
            error: None,
            logs: Vec::new(),
            children: 0,
        }
    }

    /// Whether this is CREATE or CREATE2.
    pub fn is_creation(&self) -> bool {
        self.op == 0xf0 || self.op == 0xf5
    }
}

/// What an account has at some moment.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct TracedAccount {
    pub balance: U256,
    pub nonce: u64,
    pub code: Vec<u8>,
    /// Only the slots that the transaction looks at.
    pub slots: BTreeMap<U256, U256>,
}

/// The accounts that a transaction looks at, before and after it.
#[derive(Clone, Debug, Default)]
pub struct TracedAccounts {
    pub before: BTreeMap<Address, TracedAccount>,
    pub after: BTreeMap<Address, TracedAccount>,
    pub destroyed: BTreeSet<Address>,
}

/// What a whole transaction has used.
#[derive(Clone, Copy, Debug, Default)]
pub struct TracedGas {
    /// What it pays for.
    pub paid: u64,
    /// What it takes of the block's gas, and since Amsterdam of its state gas.
    pub gas: u64,
    pub state_gas: u64,
    pub refund: u64,
}

/// An instruction whose call still runs.
#[derive(Clone, Copy, Debug)]
struct Calling {
    step: usize,
    depth: usize,
    memory: Option<(usize, usize)>,
}

#[derive(Clone, Debug, Default)]
pub struct Trace {
    options: TraceOptions,
    pub steps: Vec<Step>,
    /// The transaction's own call, followed by each other one in the order in which
    /// they started.
    pub calls: Vec<TracedCall>,
    pub accounts: TracedAccounts,
    pub gas: TracedGas,
    /// What the transaction's own call has got of its gas, and what it has used before
    /// anything comes back. A frame transaction doesn't have this.
    pub own_gas: Option<(u64, u64)>,
    /// How many more bytes there may be.
    pub room: usize,
    /// Whether there were too many. Then the trace isn't complete.
    pub is_full: bool,

    /// The places of the calls that run, with nothing for those that aren't wanted.
    open: Vec<Option<usize>>,
    /// Why the call fails that ends next.
    reason: Option<String>,
    /// What to add to the cost of the instruction that runs, for a call that fails
    /// before it starts.
    correction: u64,
    /// How many logs of the block came before those that the state has.
    logs_before: usize,
    /// What the transaction's authorizations have earned.
    refund: u64,
    storage: BTreeMap<Address, BTreeMap<U256, U256>>,
    /// The calls that run and were made by instructions that are recorded: the place of
    /// each, and the part of the memory where the answer goes.
    calling: Vec<Calling>,
    touched: BTreeMap<Address, BTreeSet<U256>>,
}

impl Trace {
    /// `room` is a number of bytes, and `logs_before` how many logs the block has had.
    pub fn new(options: &TraceOptions, room: usize, logs_before: usize) -> Trace {
        Trace {
            options: options.clone(),
            room,
            logs_before,
            ..Trace::default()
        }
    }

    /// Whether there is still room for so many bytes, which then are taken.
    pub fn takes(&mut self, size: usize) -> bool {
        if self.is_full || size > self.room {
            self.is_full = true;
            return false;
        }
        self.room -= size;
        true
    }

    /// Records that a call starts. Its input can be long, and isn't always wanted.
    pub fn enter(&mut self, mut call: TracedCall, input: &[u8]) {
        self.reason = None;
        let is_wanted = self.open.is_empty() || self.options.nested;
        if !is_wanted || !self.takes(CALL_SIZE + input.len()) {
            self.open.push(None);
            return;
        }
        call.parent = match self.open.last() {
            Some(parent) => *parent,
            None => None,
        };
        if let Some(parent) = call.parent {
            self.calls[parent].children += 1;
        }
        call.input = input.to_vec();
        call.step = self.steps.len().checked_sub(1);
        self.open.push(Some(self.calls.len()));
        self.calls.push(call);
    }

    /// Records what the last call is about to run.
    pub fn show_code(&mut self, code: &[u8]) {
        let place = match self.open.last() {
            Some(Some(place)) if self.options.codes => *place,
            _ => return,
        };
        if self.takes(code.len()) {
            self.calls[place].code = code.to_vec();
        }
    }

    /// Records that the last call is for a precompiled contract.
    pub fn show_builtin(&mut self) {
        if let Some(Some(place)) = self.open.last() {
            self.calls[*place].is_builtin = true;
        }
    }

    /// Says why the call fails that ends next.
    pub fn fail(&mut self, reason: &str) {
        self.reason = Some(String::from(reason));
    }

    /// Records that the last call has ended which still runs.
    pub fn leave(&mut self, success: bool, gas_left: u64, output: &[u8]) {
        let reason = self.reason.take();
        let place = match self.open.pop() {
            Some(Some(place)) => place,
            _ => return,
        };
        let has_room = self.takes(output.len());
        let call = &mut self.calls[place];
        call.gas_used = call.gas.saturating_sub(gas_left);
        if has_room {
            call.output = output.to_vec();
        }
        if !success {
            call.error = Some(reason.unwrap_or(String::from("out of gas")));
            if call.is_creation() {
                call.to = None;
            }
        }
    }

    /// Records the end of the transaction's own call, and with that of the
    /// transaction.
    pub fn finish(&mut self, success: bool, output: &[u8], gas: TracedGas) {
        self.leave(success, 0, output);
        if let Some(call) = self.calls.first_mut() {
            call.gas_used = gas.paid;
        }
        self.gas = gas;
    }

    /// The same as `leave` for a call that has failed before it could start.
    /// `correction` is what its instruction costs on top of what the caller's gas
    /// says.
    pub fn refuse(&mut self, reason: &str, gas_left: u64, correction: u64) {
        self.fail(reason);
        self.leave(false, gas_left, &[]);
        self.correction = correction;
    }

    /// Records what SELFDESTRUCT does, which counts as a call.
    pub fn destroy(&mut self, own: Address, heir: Address, balance: U256) {
        self.enter(TracedCall::new(0xff, own, Some(heir), balance, 0), &[]);
        self.leave(true, 0, &[]);
    }

    /// Records a log, which is the state's one with this number.
    pub fn add_log(&mut self, log: &Log, number: usize) {
        if !self.options.logs {
            return;
        }
        let place = match self.open.last() {
            Some(Some(place)) => *place,
            _ => return,
        };
        if !self.takes(LOG_SIZE + log.data.len()) {
            return;
        }
        let call = &mut self.calls[place];
        call.logs.push(TracedLog {
            log: log.clone(),
            index: self.logs_before + number,
            position: call.children,
        });
    }

    /// The state has given away so many logs.
    pub fn skip_logs(&mut self, count: usize) {
        self.logs_before += count;
    }

    pub fn set_refund(&mut self, refund: u64) {
        self.refund = refund;
    }

    pub fn has_accounts(&self) -> bool {
        self.options.accounts
    }

    /// Remembers that the transaction looks at an account.
    pub fn touch(&mut self, address: &Address) {
        if self.options.accounts
            && !self.touched.contains_key(address)
            && self.takes(2 * ACCOUNT_SIZE)
        {
            self.touched.insert(*address, BTreeSet::new());
        }
    }

    fn touch_slot(&mut self, address: &Address, key: U256) {
        self.touch(address);
        let is_new = match self.touched.get(address) {
            Some(slots) => !slots.contains(&key),
            None => false,
        };
        if is_new && self.takes(4 * SLOT_SIZE) {
            self.touched.entry(*address).or_default().insert(key);
        }
    }

    /// The accounts and slots that the transaction has looked at.
    pub fn touched(&self) -> &BTreeMap<Address, BTreeSet<U256>> {
        &self.touched
    }

    /// Whether the next instruction is wanted.
    fn has_next(&self) -> bool {
        self.options.steps
            && !self.is_full
            && (self.options.limit == 0 || self.steps.len() < self.options.limit)
    }

    /// Records an instruction before it runs. Returns whether it did.
    fn add_step(&mut self, frame: &Frame, op: u8, depth: usize, refund: u64) -> bool {
        self.correction = 0;
        self.end_calling(frame, depth);
        if !self.has_next() {
            return false;
        }
        let (stack, memory, returned): (&[U256], &[u8], &[u8]) = (
            if self.options.stack {
                &frame.stack
            } else {
                &[]
            },
            if self.options.memory {
                &frame.memory
            } else {
                &[]
            },
            if self.options.returned {
                &frame.returned
            } else {
                &[]
            },
        );
        let size = STEP_SIZE + WORD_SIZE * stack.len() + memory.len() + returned.len();
        if !self.takes(size) {
            return false;
        }
        self.steps.push(Step {
            pc: frame.pc,
            op,
            gas: frame.gas.left,
            cost: 0,
            reservoir: frame.gas.reservoir,
            state_cost: 0,
            depth: depth + 1,
            refund: self.refund + refund,
            stack: stack.to_vec(),
            memory: memory.to_vec(),
            returned: returned.to_vec(),
            storage: None,
            effects: None,
            error: None,
        });
        true
    }

    /// Adds what a call has left behind, now that the frame which made it goes on.
    fn end_calling(&mut self, frame: &Frame, depth: usize) {
        while let Some(calling) = self.calling.last().copied() {
            if calling.depth < depth {
                return;
            }
            self.calling.pop();
            if calling.depth == depth {
                self.add_effects(calling.step, frame, 1, calling.memory);
            }
        }
    }

    /// Adds what the instruction at some place has left behind.
    fn add_effects(
        &mut self,
        step: usize,
        frame: &Frame,
        pushed: usize,
        part: Option<(usize, usize)>,
    ) {
        let first = frame.stack.len().saturating_sub(pushed);
        let memory = match part {
            Some((start, size)) if size <= self.room => {
                let mut bytes = Vec::with_capacity(size);
                for at in start..start + size {
                    bytes.push(frame.memory.get(at).copied().unwrap_or(0));
                }
                Some((start, bytes))
            }
            Some(_) => {
                self.is_full = true;
                return;
            }
            None => None,
        };
        let size = memory.as_ref().map_or(0, |(_, bytes)| bytes.len());
        if !self.takes(WORD_SIZE * (frame.stack.len() - first) + size) {
            return;
        }
        self.steps[step].effects = Some(Effects {
            gas: frame.gas.left,
            pushed: frame.stack[first..].to_vec(),
            memory,
            stored: None,
        });
    }

    /// Adds the slots of a contract to the last step, of which one has this value
    /// now.
    fn add_slot(&mut self, address: &Address, key: U256, value: U256) {
        let slots = self.storage.entry(*address).or_default();
        slots.insert(key, value);
        let size = SLOT_SIZE * slots.len();
        if !self.takes(size) {
            return;
        }
        if let Some(step) = self.steps.last_mut() {
            step.storage = self.storage.get(address).cloned();
        }
    }
}

/// What an instruction found.
struct Before {
    op: u8,
    gas: Meter,
    stack_size: usize,
    /// Its first arguments, with zeros for those that aren't there.
    arguments: [U256; 3],
    /// The part of the memory that it can write, or that it reads for the stack.
    memory: Option<(usize, usize)>,
    is_recorded: bool,
}

impl<'a> Evm<'a> {
    /// The same as `run_frame`, for a trace.
    pub fn trace_frame(&mut self, frame: &mut Frame, depth: usize) -> Action {
        if self.state.code(frame.code).bytes.is_empty() {
            return Action::Return(Vec::new());
        }
        loop {
            // Code ends as if a STOP came after it.
            let code = &self.state.code(frame.code).bytes;
            let op = if frame.pc < code.len() {
                code[frame.pc]
            } else {
                0x00
            };
            let before = self.start_step(frame, op, depth);
            let ended = self.run_code(frame, depth, true);
            self.end_step(frame, &before, &ended, depth);
            if let Some(action) = ended {
                return action;
            }
        }
    }

    fn start_step(&mut self, frame: &Frame, op: u8, depth: usize) -> Before {
        let size = frame.stack.len();
        let mut arguments = [u256::ZERO; 3];
        let mut i = 0;
        while i < 3 && i < size {
            arguments[i] = frame.stack[size - 1 - i];
            i += 1;
        }
        let refund = self.state.refund();
        let refund = if refund > 0 { refund as u64 } else { 0 };
        let mut is_recorded = false;
        if let Some(trace) = &mut self.state.trace {
            is_recorded = trace.add_step(frame, op, depth, refund);
        }
        Before {
            op,
            gas: frame.gas,
            stack_size: size,
            arguments,
            memory: touched_memory(op, &frame.stack),
            is_recorded,
        }
    }

    /// `ended` is how the frame has ended, or what it waits for, if it does.
    fn end_step(&mut self, frame: &Frame, before: &Before, ended: &Option<Action>, depth: usize) {
        let has_halted = matches!(ended, Some(Action::Halt));
        let is_storage = before.op == 0x54 || before.op == 0x55;
        let value = if is_storage && before.is_recorded && !has_halted {
            self.state.slot(&frame.address, &before.arguments[0])
        } else {
            u256::ZERO
        };
        let reason = match ended {
            Some(Action::Halt) => self.reason(frame, before),
            Some(Action::Revert(_)) => String::from(REVERTED),
            _ => String::new(),
        };
        let trace = match &mut self.state.trace {
            Some(trace) => trace,
            None => return,
        };
        if !reason.is_empty() {
            trace.fail(&reason);
        }
        if trace.options.accounts && !has_halted {
            match before.op {
                // SLOAD and SSTORE
                0x54 | 0x55 => trace.touch_slot(&frame.address, before.arguments[0]),
                // BALANCE, EXTCODESIZE, EXTCODECOPY, EXTCODEHASH and SELFDESTRUCT
                0x31 | 0x3b | 0x3c | 0x3f | 0xff => {
                    trace.touch(&before.arguments[0].to_address());
                }
                _ => {}
            }
        }
        if !before.is_recorded {
            return;
        }
        if is_storage && trace.options.storage && !has_halted {
            trace.add_slot(&frame.address, before.arguments[0], value);
        }
        let correction = trace.correction;
        let step = match trace.steps.last_mut() {
            Some(step) => step,
            None => return,
        };
        if has_halted {
            step.error = Some(reason);
            step.cost = before.gas.left.wrapping_sub(frame.gas.left) + frame.unpaid;
            return;
        }
        if trace.options.effects {
            let place = trace.steps.len() - 1;
            if matches!(before.op, 0xf0..=0xf2 | 0xf4 | 0xf5 | 0xfa) {
                trace.calling.push(Calling {
                    step: place,
                    depth,
                    memory: before.memory,
                });
            } else {
                let pushed = match ended {
                    Some(_) => 0,
                    None => {
                        let all = frame.stack.len() + argument_count(before.op);
                        all.saturating_sub(before.stack_size)
                    }
                };
                trace.add_effects(place, frame, pushed, before.memory);
                if before.op == 0x55 {
                    if let Some(effects) = &mut trace.steps[place].effects {
                        effects.stored = Some((before.arguments[0], before.arguments[1]));
                    }
                }
            }
        }
        let step = match trace.steps.last_mut() {
            Some(step) => step,
            None => return,
        };
        // What has gone to a call isn't here anymore.
        let mut reservoir = frame.gas.reservoir;
        let mut left = frame.gas.left.wrapping_sub(correction);
        match ended {
            Some(Action::Call(call)) => reservoir += call.gas.reservoir,
            Some(Action::Create(create)) => {
                reservoir += create.gas.reservoir;
                left += create.gas.left;
            }
            _ => {}
        }
        // Some of the gas may have paid for what adds to the state.
        let spilled = frame.gas.spilled.wrapping_sub(before.gas.spilled);
        let paid = before.gas.left.wrapping_sub(left);
        step.cost = paid.wrapping_sub(spilled);
        step.state_cost = before
            .gas
            .reservoir
            .wrapping_sub(reservoir)
            .wrapping_add(spilled) as i64;
    }

    /// Why an instruction has halted. It doesn't say so itself, since that doesn't
    /// matter to anything else, so this goes by what it found.
    fn reason(&self, frame: &Frame, before: &Before) -> String {
        let op = before.op;
        if op == 0xfe || !is_known(self.fork, op) {
            return match instruction_name(self.fork, op) {
                Some(name) => format!("invalid opcode: {name}"),
                None => format!("invalid opcode: {}", unknown_name(op)),
            };
        }
        let size = before.stack_size;
        let wanted = argument_count(op);
        if size < wanted {
            return format!("stack underflow ({size} <=> {wanted})");
        }
        if size >= STACK_LIMIT && only_adds(op) {
            return format!("stack limit reached {size} ({})", STACK_LIMIT - 1);
        }
        if self.is_pure() && !is_pure_instruction(op) {
            return String::from("not allowed in a proof");
        }
        let left = before.gas.left;
        let third = &before.arguments[2];
        String::from(match op {
            _ if frame.is_static && writes(op, third) => "write protection",
            0x56 if left >= MID => "invalid jump destination",
            0x57 if left >= HIGH => "invalid jump destination",
            0x3e if is_past_end(frame, before) => "return data out of bounds",
            0x55 if self.fork >= Fork::Istanbul && left <= CALL_STIPEND => {
                "not enough gas for reentrancy sentry"
            }
            0xe6..=0xe8 if left >= gas::VERY_LOW => "invalid operand or stack underflow",
            0xf0 | 0xf5 if self.fork >= Fork::Shanghai && is_too_large(self.fork, third) => {
                "max initcode size exceeded"
            }
            _ => "out of gas",
        })
    }

    /// Records a creation that has failed before it could start. `gas` is what it
    /// would have had.
    pub fn trace_refused_creation(
        &mut self,
        op: u8,
        caller: Address,
        value: U256,
        gas: u64,
        code: &[u8],
        depth: usize,
    ) {
        let mut reason = refused_call(depth);
        if self.state.nonce(&caller) == u64::MAX {
            reason = "the nonce can't grow";
        }
        if let Some(trace) = &mut self.state.trace {
            trace.enter(TracedCall::new(op, caller, None, value, gas), code);
            trace.refuse(reason, gas, 0);
        }
    }

    /// Records that a call has ended which an instruction has made. If that has
    /// created a contract, this is its address.
    pub fn trace_end(&mut self, success: bool, gas_left: u64, output: &[u8], created: &Address) {
        let mut trace = match self.state.trace.take() {
            Some(trace) => trace,
            None => return,
        };
        let is_creation = match trace.open.last() {
            Some(Some(place)) => trace.calls[*place].is_creation(),
            _ => false,
        };
        if is_creation && success {
            let code = self.state.code_of(created);
            trace.leave(true, gas_left, &self.state.code(code).bytes);
        } else {
            trace.leave(success, gas_left, output);
        }
        self.state.trace = Some(trace);
    }
}

/// Why a call from so far down has failed before it could start.
pub fn refused_call(depth: usize) -> &'static str {
    if depth >= DEPTH_LIMIT {
        "max call depth exceeded"
    } else {
        "insufficient balance for transfer"
    }
}

/// Why a new contract can't have this code, if it can't.
pub fn refused_code(fork: Fork, code: &[u8]) -> &'static str {
    if fork >= Fork::London && code.first() == Some(&0xef) {
        "invalid code: must not begin with 0xef"
    } else if fork >= Fork::Spurious && code.len() > max_code_size(fork) {
        "max code size exceeded"
    } else {
        "contract creation code storage out of gas"
    }
}

fn is_too_large(fork: Fork, size: &U256) -> bool {
    size.saturating_u64() > max_init_code_size(fork) as u64
}

/// Whether RETURNDATACOPY asks for more than there is.
fn is_past_end(frame: &Frame, before: &Before) -> bool {
    match before.arguments[1].checked_add(&before.arguments[2]) {
        Some(end) => end > U256::from_u64(frame.returned.len() as u64),
        None => true,
    }
}

/// Whether an instruction with this third argument can't run in a static call.
fn writes(op: u8, third: &U256) -> bool {
    match op {
        // CALL with some value
        0xf1 => !third.is_zero(),
        // SSTORE, TSTORE, LOG0 to LOG4, VOUCH, SETSELFDELEGATE, CREATE, CREATE2 and
        // SELFDESTRUCT
        0x55 | 0x5d | 0xa0..=0xa5 | 0xa7 | 0xf0 | 0xf5 | 0xff => true,
        _ => false,
    }
}

/// Whether a fork has an instruction.
pub fn is_known(fork: Fork, op: u8) -> bool {
    let first = match op {
        // CLZ
        0x1e => Fork::Osaka,
        // BLOBHASH, BLOBBASEFEE, TLOAD, TSTORE and MCOPY
        0x49 | 0x4a | 0x5c..=0x5e => Fork::Cancun,
        // SLOTNUM, DUPN, SWAPN and EXCHANGE
        0x4b | 0xe6..=0xe8 => Fork::Amsterdam,
        // PUSH0
        0x5f => Fork::Shanghai,
        // SETSELFDELEGATE, APPROVE, and what asks about frames
        0xa7 | 0xaa | 0xb0..=0xb4 => Fork::Bogota,
        // VOUCH
        0xa5 => Fork::Bogota1,
        _ => added_in(op),
    };
    fork >= first && op != 0xfe && instruction_name(fork, op).is_some()
}

/// What to call a byte that isn't an instruction.
pub fn unknown_name(op: u8) -> String {
    format!("opcode {op:#x} not defined")
}

/// The name of an instruction, also if it comes only with a later fork.
pub fn instruction_name(fork: Fork, op: u8) -> Option<String> {
    let name = match op {
        0x00 => "STOP",
        0x01 => "ADD",
        0x02 => "MUL",
        0x03 => "SUB",
        0x04 => "DIV",
        0x05 => "SDIV",
        0x06 => "MOD",
        0x07 => "SMOD",
        0x08 => "ADDMOD",
        0x09 => "MULMOD",
        0x0a => "EXP",
        0x0b => "SIGNEXTEND",
        0x10 => "LT",
        0x11 => "GT",
        0x12 => "SLT",
        0x13 => "SGT",
        0x14 => "EQ",
        0x15 => "ISZERO",
        0x16 => "AND",
        0x17 => "OR",
        0x18 => "XOR",
        0x19 => "NOT",
        0x1a => "BYTE",
        0x1b => "SHL",
        0x1c => "SHR",
        0x1d => "SAR",
        0x1e => "CLZ",
        0x20 => "KECCAK256",
        0x30 => "ADDRESS",
        0x31 => "BALANCE",
        0x32 => "ORIGIN",
        0x33 => "CALLER",
        0x34 => "CALLVALUE",
        0x35 => "CALLDATALOAD",
        0x36 => "CALLDATASIZE",
        0x37 => "CALLDATACOPY",
        0x38 => "CODESIZE",
        0x39 => "CODECOPY",
        0x3a => "GASPRICE",
        0x3b => "EXTCODESIZE",
        0x3c => "EXTCODECOPY",
        0x3d => "RETURNDATASIZE",
        0x3e => "RETURNDATACOPY",
        0x3f => "EXTCODEHASH",
        0x40 => "BLOCKHASH",
        0x41 => "COINBASE",
        0x42 => "TIMESTAMP",
        0x43 => "NUMBER",
        0x44 if fork < Fork::Paris => "DIFFICULTY",
        0x44 => "PREVRANDAO",
        0x45 => "GASLIMIT",
        0x46 => "CHAINID",
        0x47 => "SELFBALANCE",
        0x48 => "BASEFEE",
        0x49 => "BLOBHASH",
        0x4a => "BLOBBASEFEE",
        0x4b => "SLOTNUM",
        0x50 => "POP",
        0x51 => "MLOAD",
        0x52 => "MSTORE",
        0x53 => "MSTORE8",
        0x54 => "SLOAD",
        0x55 => "SSTORE",
        0x56 => "JUMP",
        0x57 => "JUMPI",
        0x58 => "PC",
        0x59 => "MSIZE",
        0x5a => "GAS",
        0x5b => "JUMPDEST",
        0x5c => "TLOAD",
        0x5d => "TSTORE",
        0x5e => "MCOPY",
        0x5f..=0x7f => return Some(format!("PUSH{}", op - 0x5f)),
        0x80..=0x8f => return Some(format!("DUP{}", op - 0x7f)),
        0x90..=0x9f => return Some(format!("SWAP{}", op - 0x8f)),
        0xa0..=0xa4 => return Some(format!("LOG{}", op - 0xa0)),
        0xa5 => "VOUCH",
        0xa7 => "SETSELFDELEGATE",
        0xaa => "APPROVE",
        0xb0 => "TXPARAM",
        0xb1 => "FRAMEDATALOAD",
        0xb2 => "FRAMEDATACOPY",
        0xb3 => "FRAMEPARAM",
        0xb4 => "HASCLAIM",
        0xe6 => "DUPN",
        0xe7 => "SWAPN",
        0xe8 => "EXCHANGE",
        0xf0 => "CREATE",
        0xf1 => "CALL",
        0xf2 => "CALLCODE",
        0xf3 => "RETURN",
        0xf4 => "DELEGATECALL",
        0xf5 => "CREATE2",
        0xfa => "STATICCALL",
        0xfd => "REVERT",
        0xfe => "INVALID",
        0xff if fork >= Fork::Bogota1 => "SENDALL",
        0xff => "SELFDESTRUCT",
        _ => return None,
    };
    Some(String::from(name))
}

/// How many items an instruction needs on the stack. Those that reach further down
/// by a byte after them aren't in here.
fn argument_count(op: u8) -> usize {
    match op {
        0x15 | 0x19 | 0x1e | 0x31 | 0x35 | 0x3b | 0x3f | 0x40 | 0x49 => 1,
        0x50 | 0x51 | 0x54 | 0x56 | 0x5c | 0xa7 | 0xb0 | 0xff => 1,
        0x08 | 0x09 | 0x37 | 0x39 | 0x3e | 0x5e | 0xaa | 0xb4 | 0xf0 => 3,
        0x01..=0x1d | 0x20 | 0x52 | 0x53 | 0x55 | 0x57 | 0x5d => 2,
        0xa5 | 0xb1 | 0xb3 | 0xf3 | 0xfd => 2,
        0x3c | 0xb2 | 0xf5 => 4,
        0x80..=0x8f => op as usize - 0x7f,
        0x90..=0x9f => op as usize - 0x8e,
        0xa0..=0xa4 => op as usize - 0x9e,
        0xf1 | 0xf2 => 7,
        0xf4 | 0xfa => 6,
        _ => 0,
    }
}

/// Where in the memory an instruction puts something, or what MLOAD reads. If it doesn't
/// halt, there is so much.
fn touched_memory(op: u8, stack: &[U256]) -> Option<(usize, usize)> {
    let (start, size) = match op {
        0x51 | 0x52 => return Some((argument(stack, 0), 32)),
        0x53 => return Some((argument(stack, 0), 1)),
        0x37 | 0x39 | 0x3e | 0x5e => (argument(stack, 0), argument(stack, 2)),
        0x3c => (argument(stack, 1), argument(stack, 3)),
        0xf1 | 0xf2 => (argument(stack, 5), argument(stack, 6)),
        0xf4 | 0xfa => (argument(stack, 4), argument(stack, 5)),
        _ => return None,
    };
    if size == 0 { None } else { Some((start, size)) }
}

/// An argument of an instruction, or zero if it isn't there.
fn argument(stack: &[U256], place: usize) -> usize {
    if place < stack.len() {
        stack[stack.len() - 1 - place].saturating_u64() as usize
    } else {
        0
    }
}

/// Whether an instruction adds to the stack without taking anything from it.
fn only_adds(op: u8) -> bool {
    matches!(op, 0x30 | 0x32..=0x34 | 0x36 | 0x38 | 0x3a | 0x3d | 0x41..=0x48 | 0x4a | 0x4b
        | 0x58..=0x5a | 0x5f..=0x8f | 0xe6)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::{Input, Purpose};
    use crate::{Block, State, Transaction};

    const OWN: Address = [1; 20];

    fn block() -> Block {
        Block {
            chain_id: 1,
            number: 0,
            timestamp: 0,
            coinbase: [0; 20],
            gas_limit: 0,
            base_fee: u256::ZERO,
            prev_randao: [0; 32],
            blob_base_fee: u256::ZERO,
            slot_number: 0,
            hashes: Vec::new(),
            has_all_hashes: false,
        }
    }

    /// Runs one instruction on a stack with so many zeros.
    fn runs(fork: Fork, op: u8, size: usize) -> bool {
        let mut state = State::new();
        // Any jump goes to the JUMPDEST.
        let code = state.add_code(vec![0x5b, op]);
        let mut frame = Frame {
            code,
            pc: 1,
            unpaid: 0,
            gas: Meter::new(1_000_000, 0),
            stack: vec![u256::ZERO; size],
            memory: Vec::new(),
            input: Input::default(),
            returned: Vec::new(),
            address: OWN,
            caller: OWN,
            value: u256::ZERO,
            is_static: false,
            purpose: Purpose::Create {
                adds_account: false,
            },
            snapshot: state.snapshot(),
        };
        let transaction = Transaction {
            origin: OWN,
            gas_price: u256::ZERO,
            blob_hashes: Vec::new(),
        };
        let mut evm = Evm {
            state: &mut state,
            block: &block(),
            transaction: &transaction,
            fork,
            frames: None,
        };
        !matches!(evm.run_code(&mut frame, 0, true), Some(Action::Halt))
    }

    /// What this file says about the instructions has to fit how they run.
    #[test]
    fn knows_the_instructions() {
        for fork in [
            Fork::Frontier,
            Fork::Homestead,
            Fork::Byzantium,
            Fork::Constantinople,
            Fork::Istanbul,
            Fork::London,
            Fork::Paris,
            Fork::Shanghai,
            Fork::Cancun,
            Fork::Prague,
            Fork::Osaka,
            Fork::Amsterdam,
            Fork::Bogota,
            Fork::Bogota1,
            Fork::Bogota9000,
            Fork::Bogota8288,
            Fork::Bogota8288V2,
        ] {
            for op in 0..=255 {
                // These need a delegation or a transaction with frames, or reach
                // further down the stack.
                if fork >= Fork::Amsterdam && matches!(op, 0xa7 | 0xaa | 0xb0..=0xb4 | 0xe6..=0xe8)
                {
                    continue;
                }
                let wanted = argument_count(op);
                let place = format!("{op:#x} in {fork:?}");
                assert_eq!(runs(fork, op, wanted), is_known(fork, op), "{place}");
                if is_known(fork, op) {
                    assert!(wanted == 0 || !runs(fork, op, wanted - 1), "{place}");
                    assert_eq!(runs(fork, op, STACK_LIMIT), !only_adds(op), "{place}");
                }
            }
        }
    }

    /// Runs a contract for a trace that can take so many bytes.
    fn trace(code: Vec<u8>, limit: usize, room: usize) -> Trace {
        let options = TraceOptions {
            steps: true,
            stack: true,
            storage: true,
            limit,
            ..TraceOptions::default()
        };
        let mut state = State::new();
        state.insert_account(OWN, 1, u256::ZERO, code, BTreeMap::new());
        state.trace = Some(Box::new(Trace::new(&options, room, 0)));
        let transaction = Transaction {
            origin: OWN,
            gas_price: u256::ZERO,
            blob_hashes: Vec::new(),
        };
        let outcome = Evm {
            state: &mut state,
            block: &block(),
            transaction: &transaction,
            fork: Fork::Osaka,
            frames: None,
        }
        .call(
            OWN,
            OWN,
            u256::ZERO,
            Vec::new(),
            Meter::new(100_000, 0),
            false,
        );
        assert!(!outcome.unwrap().success);
        *state.trace.unwrap()
    }

    /// SSTORE writes 5 to slot 3, then SLOAD reads slot 4, and ADD lacks an
    /// argument.
    #[test]
    fn records_steps() {
        let code = vec![
            0x60, 0x05, 0x60, 0x03, 0x55, 0x60, 0x04, 0x54, 0x01, 0x00, 0x00,
        ];
        let trace = trace(code, 0, TRACE_SIZE);
        let mut found = Vec::new();
        for step in &trace.steps {
            found.push((step.pc, step.op, step.gas, step.cost, step.stack.len()));
        }
        assert_eq!(
            found,
            [
                (0, 0x60, 100_000, 3, 0),
                (2, 0x60, 99_997, 3, 1),
                (4, 0x55, 99_994, 22_100, 2),
                (5, 0x60, 77_894, 3, 0),
                (7, 0x54, 77_891, 2100, 1),
                (8, 0x01, 75_791, 3, 1),
            ]
        );
        let slots = trace.steps[4].storage.as_ref().unwrap();
        assert_eq!(slots.len(), 2);
        assert_eq!(slots[&U256::from_u64(3)], U256::from_u64(5));
        assert_eq!(slots[&U256::from_u64(4)], u256::ZERO);
        let error = trace.steps[5].error.as_ref().unwrap();
        assert_eq!(error, "stack underflow (1 <=> 2)");
    }

    /// JUMPDEST, PUSH0 and JUMP run in a circle until the gas is gone.
    #[test]
    fn has_a_limit() {
        let code = vec![0x5b, 0x5f, 0x56];
        let all = trace(code.clone(), 0, TRACE_SIZE);
        assert!(!all.is_full && all.steps.len() > 20_000);
        let some = trace(code.clone(), 5, TRACE_SIZE);
        assert!(!some.is_full && some.steps.len() == 5);
        let full = trace(code, 0, 100_000);
        assert!(full.is_full && full.steps.len() <= 100_000 / STEP_SIZE);
    }
}
