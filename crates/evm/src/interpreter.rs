// The instructions, apart from those about calls.

use hashes::keccak256;
use u256::U256;

use crate::calls::{Call, Create, Evm};
use crate::env::Fork;
use crate::frame::{Frame, Region, STACK_LIMIT, copy_padded, cost_of_words};
use crate::gas::Meter;
use crate::state::Log;
use crate::steps::{self, End};
use crate::{Address, Halt, gas};

/// What a frame leaves to its caller.
#[derive(Debug)]
pub enum Action {
    Return(Vec<u8>),
    Revert(Vec<u8>),
    Halt,
    Call(Call),
    Create(Create),
}

/// What to do after an instruction.
pub(crate) enum Flow {
    Next,
    Leave(Action),
}

impl<'a> Evm<'a> {
    /// Runs until the frame ends or makes a call. `depth` is the number of
    /// frames that wait for this one.
    pub fn run_frame(&mut self, frame: &mut Frame, depth: usize) -> Action {
        if self.must_stop() {
            return Action::Halt;
        }
        if self.state.trace.is_some() {
            return self.trace_frame(frame, depth);
        }
        let mut action = self.run_code(frame, depth, false).unwrap_or(Action::Halt);
        // With what a scout has made up, checks fail that wouldn't really, and nobody would see
        // what comes behind them. So it goes back and takes the other way.
        while matches!(action, Action::Revert(_) | Action::Halt)
            && self.state.has_guessed()
            && !self.must_stop()
            && frame.turn_back()
        {
            action = self.run_code(frame, depth, false).unwrap_or(Action::Halt);
        }
        action
    }

    /// The same without a trace. With `only_one` this stops after one instruction,
    /// and gives nothing if the frame goes on. Both are in one loop, since the
    /// compiler makes that faster than a `step` with two callers.
    pub fn run_code(&mut self, frame: &mut Frame, depth: usize, only_one: bool) -> Option<Action> {
        let is_pure = self.is_pure();
        let is_old = self.fork < Fork::London;
        // Most of the time, this is the only check before an instruction.
        let is_special = is_pure || is_old || only_one;
        let has_push0 = self.fork >= Fork::Shanghai;
        let mut is_first = true;
        // No instruction changes the code that runs.
        let shared = self.state.shared_code(frame.code);
        let code = &shared.bytes[..];
        // The frame's own are behind while the most common instructions run.
        let mut pc = frame.pc;
        let mut left = frame.gas.left;
        // Code that runs often is faster in another form. Its instructions are the same
        // in all forks since Shanghai.
        let hot_after = self.state.hot_after;
        let is_scouting = self.state.is_scouting();
        let may_be_fast = !is_special
            && !is_scouting
            && has_push0
            && hot_after != u64::MAX
            && code.len() < steps::MOST_CODE;
        let fast = if may_be_fast {
            Some(shared.fast())
        } else {
            None
        };
        // A run starts there, and goes on there behind a call.
        if let Some(fast) = fast
            && let Some(first) = fast.step_at(&shared, pc, hot_after, &mut self.state.credit)
        {
            if let End::Leave(action) = self.run_steps(frame, &shared, fast, first, depth) {
                return Some(action);
            }
            pc = frame.pc;
            left = frame.gas.left;
        }
        loop {
            if pc >= code.len() {
                frame.pc = pc;
                frame.gas.left = left;
                if only_one && !is_first {
                    return None;
                }
                return Some(Action::Return(Vec::new()));
            }
            let op = code[pc];
            if is_special {
                let is_over = only_one && !is_first;
                is_first = false;
                let is_refused =
                    (is_pure && !is_pure_instruction(op)) || (is_old && self.fork < added_in(op));
                if is_over || is_refused {
                    frame.pc = pc;
                    frame.gas.left = left;
                    return if is_over { None } else { Some(Action::Halt) };
                }
            }
            pc += 1;
            let stack = &mut frame.stack;
            let size = stack.len();
            // The most common ones, which do the same as in `step`. Each first sees
            // whether there is the gas and the stack for it.
            // Which kind it is, by its first digit and with the most common first: a
            // long list of cases would be tried one after another. 0 is for one that
            // can't pay or has the wrong stack, 1 for one that is done, and 2 for
            // all others.
            let kind = op >> 4;
            let state = if kind == 0x6 || kind == 0x7 {
                if op == 0x60 {
                    // PUSH1
                    let is_done = {
                        let is_done = left >= gas::VERY_LOW && size < STACK_LIMIT;
                        if is_done {
                            left -= gas::VERY_LOW;
                            // The code may end early, as if zeros followed it.
                            let value = if pc < code.len() { code[pc] } else { 0 };
                            pc += 1;
                            stack.push(U256::from_u64(value as u64));
                        }
                        is_done
                    };
                    is_done as u8
                } else {
                    // PUSH2 to PUSH32
                    let is_done = {
                        let is_done = left >= gas::VERY_LOW && size < STACK_LIMIT;
                        if is_done {
                            left -= gas::VERY_LOW;
                            let end = pc + (op as usize - 0x5f);
                            let value = if end <= code.len() {
                                U256::from_be_slice(&code[pc..end])
                            } else {
                                let missing = end - code.len();
                                U256::from_be_slice(&code[pc..]).shl(8 * missing)
                            };
                            pc = end;
                            stack.push(value);
                        }
                        is_done
                    };
                    is_done as u8
                }
            } else if kind == 0x8 {
                // DUP1 to DUP16
                let is_done = {
                    let from_top = op as usize - 0x7f;
                    let is_done = left >= gas::VERY_LOW && size >= from_top && size < STACK_LIMIT;
                    if is_done {
                        left -= gas::VERY_LOW;
                        let value = stack[size - from_top];
                        stack.push(value);
                    }
                    is_done
                };
                is_done as u8
            } else if kind == 0x9 {
                // SWAP1 to SWAP16
                let is_done = {
                    let from_top = op as usize - 0x8f;
                    let is_done = left >= gas::VERY_LOW && size > from_top;
                    if is_done {
                        left -= gas::VERY_LOW;
                        stack.swap(size - 1, size - 1 - from_top);
                    }
                    is_done
                };
                is_done as u8
            } else if kind == 0x5 {
                if op == 0x5b {
                    // JUMPDEST
                    let is_done = {
                        let is_done = left >= gas::JUMPDEST;
                        if is_done {
                            left -= gas::JUMPDEST;
                        }
                        is_done
                    };
                    is_done as u8
                } else if op == 0x50 {
                    // POP
                    let is_done = {
                        let is_done = left >= gas::BASE && size > 0;
                        if is_done {
                            left -= gas::BASE;
                            stack.truncate(size - 1);
                        }
                        is_done
                    };
                    is_done as u8
                } else if op == 0x56 || op == 0x57 {
                    // JUMP and JUMPI
                    let is_done = {
                        let (cost, taken) = if op == 0x56 {
                            (gas::MID, 1)
                        } else {
                            (gas::HIGH, 2)
                        };
                        let is_done = left >= cost && size >= taken;
                        if is_done {
                            left -= cost;
                            let to = stack[size - 1];
                            let is_taken = op == 0x56 || !stack[size - 2].is_zero();
                            stack.truncate(size - taken);
                            if is_scouting && op == 0x57 {
                                let other = if is_taken {
                                    Some(pc)
                                } else {
                                    let to = to.to_u64().map(|to| to as usize);
                                    to.filter(|to| shared.is_destination(*to))
                                };
                                if let Some(other) = other {
                                    frame.note_other_way(other);
                                }
                            }
                            if is_taken {
                                match to.to_u64() {
                                    Some(to)
                                        if !self.must_stop()
                                            && shared.is_destination(to as usize) =>
                                    {
                                        pc = to as usize;
                                        if let Some(fast) = fast
                                            && let Some(first) = fast.step_at(
                                                &shared,
                                                pc,
                                                hot_after,
                                                &mut self.state.credit,
                                            )
                                        {
                                            frame.pc = pc;
                                            frame.gas.left = left;
                                            let end =
                                                self.run_steps(frame, &shared, fast, first, depth);
                                            if let End::Leave(action) = end {
                                                return Some(action);
                                            }
                                            pc = frame.pc;
                                            left = frame.gas.left;
                                        }
                                    }
                                    _ => {
                                        frame.pc = pc;
                                        frame.gas.left = left;
                                        return Some(Action::Halt);
                                    }
                                }
                            }
                        }
                        is_done
                    };
                    is_done as u8
                } else if op == 0x5a || op == 0x58 || op == 0x59 || (op == 0x5f && has_push0) {
                    // GAS, PC, MSIZE and PUSH0
                    let is_done = left >= gas::BASE && size < STACK_LIMIT;
                    if is_done {
                        left -= gas::BASE;
                        let value = match op {
                            0x5a => left,
                            0x58 => pc as u64 - 1,
                            0x59 => frame.memory.len() as u64,
                            _ => 0,
                        };
                        stack.push(U256::from_u64(value));
                    }
                    is_done as u8
                } else {
                    2
                }
            } else if kind <= 0x1 {
                if op == 0x15 || op == 0x19 {
                    // ISZERO and NOT
                    let is_done = {
                        let is_done = left >= gas::VERY_LOW && size > 0;
                        if is_done {
                            left -= gas::VERY_LOW;
                            let a = stack[size - 1];
                            stack[size - 1] = if op == 0x15 {
                                U256::from_bool(a.is_zero())
                            } else {
                                a.not()
                            };
                        }
                        is_done
                    };
                    is_done as u8
                } else if op == 0x01 || op == 0x03 || (op >= 0x10 && op <= 0x1d) {
                    // ADD, SUB, the comparisons, AND, OR, XOR, BYTE and the shifts
                    let is_done = {
                        let is_done = left >= gas::VERY_LOW && size > 1;
                        if is_done {
                            left -= gas::VERY_LOW;
                            let a = stack[size - 1];
                            let b = stack[size - 2];
                            stack.truncate(size - 1);
                            stack[size - 2] = match op {
                                0x01 => a.wrapping_add(&b),
                                0x03 => a.wrapping_sub(&b),
                                0x10 => U256::from_bool(a < b),
                                0x11 => U256::from_bool(a > b),
                                0x12 => U256::from_bool(a.signed_less(&b)),
                                0x13 => U256::from_bool(b.signed_less(&a)),
                                0x14 => U256::from_bool(a == b),
                                0x16 => a.and(&b),
                                0x17 => a.or(&b),
                                0x18 => a.xor(&b),
                                0x1a => b.byte(&a),
                                0x1b => b.shl(shift_amount(&a)),
                                0x1c => b.shr(shift_amount(&a)),
                                _ => b.sar(shift_amount(&a)),
                            };
                        }
                        is_done
                    };
                    is_done as u8
                } else {
                    2
                }
            } else if kind == 0x3 && (COMMON[op as usize] != 0) {
                // What the frame and the transaction know: ADDRESS, ORIGIN, CALLER,
                // CALLVALUE, CALLDATASIZE, CODESIZE, GASPRICE and RETURNDATASIZE
                let is_done = left >= gas::BASE && size < STACK_LIMIT;
                if is_done {
                    left -= gas::BASE;
                    let value = match op {
                        0x30 => U256::from_be_slice(&frame.address),
                        0x32 => U256::from_be_slice(&self.transaction.origin),
                        0x33 => U256::from_be_slice(&frame.caller),
                        0x34 => frame.value,
                        0x36 => U256::from_u64(frame.input.region.size as u64),
                        0x38 => U256::from_u64(code.len() as u64),
                        0x3a => self.transaction.gas_price,
                        _ => U256::from_u64(frame.returned.len() as u64),
                    };
                    stack.push(value);
                }
                is_done as u8
            } else {
                2
            };
            if state == 2 {
                frame.pc = pc;
                frame.gas.left = left;
                let flow = self.other(frame, op, depth);
                match flow {
                    Ok(Flow::Next) => {}
                    Ok(Flow::Leave(action)) => return Some(action),
                    Err(Halt) => return Some(Action::Halt),
                }
                pc = frame.pc;
                left = frame.gas.left;
            }
            let is_done = state != 0;
            if !is_done {
                // Either it can't pay, or it has paid and the stack is wrong.
                let cost = COMMON[op as usize] as u64;
                if left < cost {
                    frame.unpaid = cost;
                } else {
                    left -= cost;
                }
                frame.pc = pc;
                frame.gas.left = left;
                return Some(Action::Halt);
            }
        }
    }

    /// The others, by their first digit. PUSH, DUP and SWAP are all in `run_code`.
    ///
    /// These can take long, and code can have thousands of them without a jump or a call.
    pub(crate) fn other(&mut self, frame: &mut Frame, op: u8, depth: usize) -> Result<Flow, Halt> {
        if self.must_stop() {
            return Err(Halt);
        }
        match op >> 4 {
            0x0 | 0x1 => {
                if op == 0x00 {
                    Ok(Flow::Leave(Action::Return(Vec::new())))
                } else {
                    next(self.compute(frame, op))
                }
            }
            0x2 => next(hash(frame, op)),
            0x3 => next(self.surroundings(frame, op)),
            0x4 => next(self.block_values(frame, op)),
            0x5 => {
                if op == 0x54 || op == 0x55 || op == 0x5c || op == 0x5d {
                    next(self.storage(frame, op))
                } else {
                    next(self.memory_and_flow(frame, op))
                }
            }
            0xa => {
                if op == 0xaa && self.fork >= Fork::Bogota {
                    match self.approve(frame) {
                        Ok(action) => Ok(Flow::Leave(action)),
                        Err(Halt) => Err(Halt),
                    }
                } else if op == 0xa7 && self.fork >= Fork::Bogota {
                    match self.set_self_delegate(frame) {
                        Ok(()) => Ok(Flow::Leave(Action::Return(Vec::new()))),
                        Err(Halt) => Err(Halt),
                    }
                } else if op == 0xa5 && self.fork >= Fork::Bogota1 {
                    next(self.vouch(frame))
                } else {
                    next(self.log(frame, op as usize - 0xa0))
                }
            }
            0xb if self.fork >= Fork::Bogota => next(self.frame_values(frame, op)),
            0xe if self.fork >= Fork::Amsterdam => next(self.reach(frame, op)),
            0xf => self.system(frame, op, depth),
            _ => Err(Halt),
        }
    }

    /// Arithmetic, comparisons and bits.
    fn compute(&mut self, frame: &mut Frame, op: u8) -> Result<(), Halt> {
        // ISZERO, NOT and CLZ take one argument.
        if op == 0x15 || op == 0x19 || op == 0x1e {
            if op == 0x1e && self.fork < Fork::Osaka {
                return Err(Halt);
            }
            frame.charge(if op == 0x1e { gas::LOW } else { gas::VERY_LOW })?;
            let a = frame.pop()?;
            return frame.push(match op {
                0x15 => U256::from_bool(a.is_zero()),
                0x19 => a.not(),
                _ => U256::from_u64(256 - a.bits() as u64),
            });
        }
        // ADDMOD and MULMOD take three.
        if op == 0x08 || op == 0x09 {
            frame.charge(gas::MID)?;
            let a = frame.pop()?;
            let b = frame.pop()?;
            let modulus = frame.pop()?;
            return frame.push(if op == 0x08 {
                a.add_mod(&b, &modulus)
            } else {
                a.mul_mod(&b, &modulus)
            });
        }
        let cost = match op {
            0x01 | 0x03 | 0x10..=0x14 | 0x16..=0x18 | 0x1a..=0x1d => gas::VERY_LOW,
            0x02 | 0x04..=0x07 | 0x0b => gas::LOW,
            0x0a => gas::HIGH,
            _ => return Err(Halt),
        };
        frame.charge(cost)?;
        let a = frame.pop()?;
        let b = frame.pop()?;
        let result = match op {
            0x01 => a.wrapping_add(&b),
            0x02 => a.wrapping_mul(&b),
            0x03 => a.wrapping_sub(&b),
            0x04 => a.div(&b),
            0x05 => a.signed_div(&b),
            0x06 => a.rem(&b),
            0x07 => a.signed_rem(&b),
            0x0a => {
                let bytes = (b.bits() as u64).div_ceil(8);
                frame.charge(gas::exp_byte(self.fork) * bytes)?;
                a.wrapping_pow(&b)
            }
            0x0b => b.sign_extend(&a),
            0x10 => U256::from_bool(a < b),
            0x11 => U256::from_bool(a > b),
            0x12 => U256::from_bool(a.signed_less(&b)),
            0x13 => U256::from_bool(b.signed_less(&a)),
            0x14 => U256::from_bool(a == b),
            0x16 => a.and(&b),
            0x17 => a.or(&b),
            0x18 => a.xor(&b),
            0x1a => b.byte(&a),
            0x1b => b.shl(shift_amount(&a)),
            0x1c => b.shr(shift_amount(&a)),
            _ => b.sar(shift_amount(&a)),
        };
        frame.push(result)
    }

    /// The call's own values, its code, and other accounts.
    fn surroundings(&mut self, frame: &mut Frame, op: u8) -> Result<(), Halt> {
        match op {
            0x31 | 0x3b | 0x3f => {
                let address = frame.pop()?.to_address();
                let mut cost = self.account_cost(op, &address);
                if op == 0x3b {
                    cost += self.code_cost();
                }
                frame.charge(cost)?;
                let value = if op == 0x31 {
                    self.state.balance(&address)
                } else if op == 0x3b {
                    let code = self.state.code_of(&address);
                    U256::from_u64(self.state.code(code).bytes.len() as u64)
                } else if self.state.is_alive(&address) {
                    U256::from_be_bytes(&self.state.code_hash(&address))
                } else {
                    u256::ZERO
                };
                frame.push(value)
            }
            0x35 => {
                frame.charge(gas::VERY_LOW)?;
                let offset = frame.pop()?;
                let mut word = [0u8; 32];
                let whole = Region { start: 0, size: 32 };
                copy_padded(&mut word, whole, frame.input.bytes(), &offset);
                frame.push(U256::from_be_bytes(&word))
            }
            0x37 | 0x39 | 0x3c | 0x3e => self.copy(frame, op),
            _ => {
                frame.charge(gas::BASE)?;
                let value = match op {
                    0x30 => U256::from_be_slice(&frame.address),
                    0x32 => U256::from_be_slice(&self.transaction.origin),
                    0x33 => U256::from_be_slice(&frame.caller),
                    0x34 => frame.value,
                    0x36 => U256::from_u64(frame.input.region.size as u64),
                    0x38 => U256::from_u64(self.state.code(frame.code).bytes.len() as u64),
                    0x3a => self.transaction.gas_price,
                    _ => U256::from_u64(frame.returned.len() as u64),
                };
                frame.push(value)
            }
        }
    }

    /// What it costs since Amsterdam to read an account's code, after the
    /// account itself.
    fn code_cost(&self) -> u64 {
        if self.fork >= Fork::Amsterdam {
            gas::WARM_ACCESS
        } else {
            0
        }
    }

    /// CALLDATACOPY, CODECOPY, EXTCODECOPY and RETURNDATACOPY.
    fn copy(&mut self, frame: &mut Frame, op: u8) -> Result<(), Halt> {
        let mut cost = gas::VERY_LOW;
        let mut other = None;
        if op == 0x3c {
            let address = frame.pop()?.to_address();
            cost = self.account_cost(op, &address) + self.code_cost();
            other = Some(address);
        }
        let to = frame.pop()?;
        let from = frame.pop()?;
        let size = frame.pop()?;
        cost += cost_of_words(&size, gas::COPY_WORD)?;
        let region = frame.region(&to, &size, cost)?;
        if op == 0x37 {
            copy_padded(&mut frame.memory, region, frame.input.bytes(), &from);
        } else if op == 0x3e {
            // Unlike the others, this can't read past the end.
            let end = from.checked_add(&size).ok_or(Halt)?;
            if end > U256::from_u64(frame.returned.len() as u64) {
                return Err(Halt);
            }
            copy_padded(&mut frame.memory, region, &frame.returned, &from);
        } else {
            let code = match other {
                Some(address) => self.state.code_of(&address),
                None => frame.code,
            };
            frame.copy_in(region, &self.state.code(code).bytes, &from);
        }
        Ok(())
    }

    fn block_values(&mut self, frame: &mut Frame, op: u8) -> Result<(), Halt> {
        if op == 0x40 {
            frame.charge(gas::BLOCK_HASH)?;
            let number = frame.pop()?;
            if let Some(number) = self.block.in_reach(&number) {
                self.state.use_block(number);
            }
            let hash = match self.block.hash_of(&number) {
                Ok(hash) => hash,
                Err(unknown) => {
                    self.state.note(unknown);
                    u256::ZERO
                }
            };
            return frame.push(hash);
        }
        if op == 0x49 && self.fork >= Fork::Cancun {
            frame.charge(gas::VERY_LOW)?;
            let index = frame.pop()?.saturating_u64();
            let hashes = &self.transaction.blob_hashes;
            return frame.push(if index < hashes.len() as u64 {
                U256::from_be_bytes(&hashes[index as usize])
            } else {
                u256::ZERO
            });
        }
        let value = match op {
            0x41 => U256::from_be_slice(&self.block.coinbase),
            0x42 => U256::from_u64(self.block.timestamp),
            0x43 => U256::from_u64(self.block.number),
            0x44 => U256::from_be_bytes(&self.block.prev_randao),
            0x45 => U256::from_u64(self.block.gas_limit),
            0x46 => U256::from_u64(self.block.chain_id),
            0x47 => {
                frame.charge(gas::LOW - gas::BASE)?;
                self.state.balance(&frame.address)
            }
            0x48 => self.block.base_fee,
            0x4a if self.fork >= Fork::Cancun => self.block.blob_base_fee,
            0x4b if self.fork >= Fork::Amsterdam => U256::from_u64(self.block.slot_number),
            _ => return Err(Halt),
        };
        frame.charge(gas::BASE)?;
        frame.push(value)
    }

    fn memory_and_flow(&mut self, frame: &mut Frame, op: u8) -> Result<(), Halt> {
        match op {
            // POP
            0x50 => {
                frame.charge(gas::BASE)?;
                frame.pop()?;
                Ok(())
            }
            // MLOAD
            0x51 => {
                let offset = frame.pop()?;
                let region = frame.region(&offset, &U256::from_u64(32), gas::VERY_LOW)?;
                let value = U256::from_be_slice(frame.read(region));
                frame.push(value)
            }
            // MSTORE
            0x52 => {
                let offset = frame.pop()?;
                let value = frame.pop()?;
                let region = frame.region(&offset, &U256::from_u64(32), gas::VERY_LOW)?;
                frame.copy_in(region, &value.to_be_bytes(), &u256::ZERO);
                Ok(())
            }
            // MSTORE8
            0x53 => {
                let offset = frame.pop()?;
                let value = frame.pop()?;
                let region = frame.region(&offset, &u256::ONE, gas::VERY_LOW)?;
                frame.memory[region.start] = value.limbs[0] as u8;
                Ok(())
            }
            // JUMP
            0x56 => {
                frame.charge(gas::MID)?;
                let to = frame.pop()?;
                self.jump(frame, &to)
            }
            // JUMPI
            0x57 => {
                frame.charge(gas::HIGH)?;
                let to = frame.pop()?;
                let condition = frame.pop()?;
                if condition.is_zero() {
                    Ok(())
                } else {
                    self.jump(frame, &to)
                }
            }
            // PC, MSIZE and GAS
            0x58 => {
                frame.charge(gas::BASE)?;
                frame.push(U256::from_u64(frame.pc as u64 - 1))
            }
            0x59 => {
                frame.charge(gas::BASE)?;
                frame.push(U256::from_u64(frame.memory.len() as u64))
            }
            0x5a => {
                frame.charge(gas::BASE)?;
                frame.push(U256::from_u64(frame.gas.left))
            }
            // JUMPDEST
            0x5b => frame.charge(gas::JUMPDEST),
            // MCOPY
            0x5e if self.fork >= Fork::Cancun => {
                let to = frame.pop()?;
                let from = frame.pop()?;
                let size = frame.pop()?;
                frame.charge(gas::VERY_LOW + cost_of_words(&size, gas::COPY_WORD)?)?;
                let (source, target) = frame.two_regions((&from, &size), (&to, &size))?;
                frame
                    .memory
                    .copy_within(source.start..source.start + source.size, target.start);
                Ok(())
            }
            // PUSH0
            0x5f if self.fork >= Fork::Shanghai => {
                frame.charge(gas::BASE)?;
                frame.push(u256::ZERO)
            }
            _ => Err(Halt),
        }
    }

    /// Whether a brake ends this call. This has to be asked at each jump, and before each
    /// instruction that can take long.
    pub(crate) fn must_stop(&mut self) -> bool {
        self.state.must_stop()
    }

    fn jump(&mut self, frame: &mut Frame, to: &U256) -> Result<(), Halt> {
        if self.must_stop() {
            return Err(Halt);
        }
        let to = to.to_u64().ok_or(Halt)? as usize;
        if !self.state.code(frame.code).is_destination(to) {
            return Err(Halt);
        }
        frame.pc = to;
        Ok(())
    }

    /// Permanent storage, and the transient one of EIP-1153.
    fn storage(&mut self, frame: &mut Frame, op: u8) -> Result<(), Halt> {
        let address = frame.address;
        let key = frame.pop()?;
        if op == 0x54 {
            let cost = if self.fork < Fork::Berlin {
                gas::before_berlin(self.fork, op)
            } else if self.state.warm_slot(&address, &key) {
                gas::WARM_ACCESS
            } else {
                gas::COLD_SLOT
            };
            frame.charge(cost)?;
            self.state.start_place(frame.code, frame.pc);
            let value = self.state.slot(&address, &key);
            self.state.end_place(&value);
            return frame.push(value);
        }
        if op == 0x55 {
            let value = frame.pop()?;
            return self.store(frame, key, value);
        }
        if self.fork < Fork::Cancun {
            return Err(Halt);
        }
        frame.charge(gas::WARM_ACCESS)?;
        if op == 0x5c {
            return frame.push(self.state.transient(&address, &key));
        }
        let value = frame.pop()?;
        if frame.is_static {
            return Err(Halt);
        }
        self.state.set_transient(&address, key, value);
        Ok(())
    }

    /// VOUCH, from EIP-8565: the account lets ecRecover return its address for
    /// one signature, until the transaction ends.
    fn vouch(&mut self, frame: &mut Frame) -> Result<(), Halt> {
        let key = frame.pop()?;
        let value = frame.pop()?;
        frame.charge(gas::WARM_ACCESS)?;
        if frame.is_static {
            return Err(Halt);
        }
        self.state.set_vouch(&frame.address, key, value);
        Ok(())
    }

    /// SSTORE, except since Amsterdam.
    fn store(&mut self, frame: &mut Frame, key: U256, value: U256) -> Result<(), Halt> {
        if frame.is_static {
            return Err(Halt);
        }
        if self.fork >= Fork::Amsterdam {
            return self.store_since_amsterdam(&frame.address, &mut frame.gas, key, value);
        }
        let address = frame.address;
        let costs = gas::store_costs(self.fork);
        if self.fork < Fork::Constantinople || self.fork == Fork::Petersburg {
            let current = self.state.slot(&address, &key);
            if current.is_zero() && !value.is_zero() {
                frame.charge(gas::SLOT_SET)?;
            } else {
                frame.charge(costs.reset)?;
            }
            if !current.is_zero() && value.is_zero() {
                self.state.add_refund(costs.clear_refund);
            }
            self.state.set_slot(&address, key, value);
            return Ok(());
        }
        if self.fork >= Fork::Istanbul && frame.gas.left <= gas::CALL_STIPEND {
            return Err(Halt);
        }
        let mut cost = 0;
        if self.fork >= Fork::Berlin && !self.state.warm_slot(&address, &key) {
            cost = gas::COLD_SLOT;
        }
        let original = self.state.original_slot(&address, &key);
        let current = self.state.slot(&address, &key);
        let undo = if original.is_zero() {
            gas::SLOT_SET
        } else {
            costs.reset
        };
        if original == current && current != value {
            cost += undo;
        } else {
            cost += costs.again;
        }
        frame.charge(cost)?;
        if current != value {
            if !original.is_zero() {
                if current.is_zero() {
                    self.state.add_refund(-costs.clear_refund);
                } else if value.is_zero() {
                    self.state.add_refund(costs.clear_refund);
                }
            }
            if original == value {
                self.state.add_refund((undo - costs.again) as i64);
            }
        }
        self.state.set_slot(&address, key, value);
        Ok(())
    }

    /// The same with the prices of EIP-8037 and 8038, where a new slot costs
    /// state gas.
    pub fn store_since_amsterdam(
        &mut self,
        address: &Address,
        meter: &mut Meter,
        key: U256,
        value: U256,
    ) -> Result<(), Halt> {
        if meter.left <= gas::CALL_STIPEND {
            return Err(Halt);
        }
        let mut cost = if self.state.warm_slot(address, &key) {
            gas::WARM_ACCESS
        } else {
            gas::COLD_SLOT
        };
        let original = self.state.original_slot(address, &key);
        let current = self.state.slot(address, &key);
        let mut is_new = false;
        if original == current && current != value {
            cost += gas::SLOT_WRITE;
            is_new = original.is_zero();
        }
        if current != value {
            if !original.is_zero() {
                if current.is_zero() {
                    self.state
                        .add_refund(-gas::SLOT_CLEAR_REFUND_SINCE_AMSTERDAM);
                } else if value.is_zero() {
                    self.state
                        .add_refund(gas::SLOT_CLEAR_REFUND_SINCE_AMSTERDAM);
                }
            }
            if original == value {
                self.state.add_refund(gas::SLOT_WRITE as i64);
                if original.is_zero() {
                    self.refund_slot(address, meter, &key);
                }
            }
        }
        meter.charge(cost)?;
        if is_new {
            self.charge_state(meter, gas::NEW_SLOT_STATE)?;
            if let Some(run) = &self.frames {
                let payer = Some(run.current);
                self.state.set_slot_payer(address, &key, payer);
            }
        }
        self.state.set_slot(address, key, value);
        Ok(())
    }

    /// Gives back what was paid for a slot that is zero again, if need be to an
    /// earlier frame of the transaction.
    fn refund_slot(&mut self, address: &Address, meter: &mut Meter, key: &U256) {
        let current = match &self.frames {
            Some(run) => run.current,
            None => return meter.refund_state(gas::NEW_SLOT_STATE),
        };
        let payer = match self.state.slot_payer(address, key) {
            Some(payer) => payer,
            None => return,
        };
        self.state.set_slot_payer(address, key, None);
        if payer == current {
            self.state.set_pool(self.state.pool() + gas::NEW_SLOT_STATE);
        } else {
            let used = self.state.state_gas(payer);
            self.state.set_state_gas(payer, used - gas::NEW_SLOT_STATE);
        }
    }

    /// DUPN, SWAPN and EXCHANGE, which reach further down the stack. The byte
    /// after them says how far, by EIP-8024.
    fn reach(&mut self, frame: &mut Frame, op: u8) -> Result<(), Halt> {
        if op < 0xe6 || op > 0xe8 {
            return Err(Halt);
        }
        frame.charge(gas::VERY_LOW)?;
        let code = &self.state.code(frame.code).bytes;
        let byte = if frame.pc < code.len() {
            code[frame.pc] as usize
        } else {
            0
        };
        frame.pc += 1;
        // The bytes between these would look like a JUMPDEST or a PUSH.
        let last = if op == 0xe8 { 81 } else { 90 };
        if byte > last && byte < 128 {
            return Err(Halt);
        }
        let size = frame.stack.len();
        if op == 0xe8 {
            let high = (byte ^ 143) / 16;
            let low = (byte ^ 143) % 16;
            let (a, b) = if high < low {
                (high + 1, low + 1)
            } else {
                (low + 1, 29 - high)
            };
            if size <= a || size <= b {
                return Err(Halt);
            }
            frame.stack.swap(size - 1 - a, size - 1 - b);
            return Ok(());
        }
        let depth = (byte + 145) % 256;
        if op == 0xe6 {
            if size < depth {
                return Err(Halt);
            }
            return frame.push(frame.stack[size - depth]);
        }
        if size <= depth {
            return Err(Halt);
        }
        frame.stack.swap(size - 1, size - 1 - depth);
        Ok(())
    }

    fn log(&mut self, frame: &mut Frame, count: usize) -> Result<(), Halt> {
        if count > 4 {
            return Err(Halt);
        }
        let offset = frame.pop()?;
        let size = frame.pop()?;
        let mut topics = Vec::new();
        while topics.len() < count {
            topics.push(frame.pop()?.to_be_bytes());
        }
        let region = frame.region(&offset, &size, gas::LOG + gas::LOG_TOPIC * count as u64)?;
        frame.charge(gas::LOG_BYTE * region.size as u64)?;
        if frame.is_static {
            return Err(Halt);
        }
        self.state.add_log(Log {
            address: frame.address,
            topics,
            data: frame.read(region).to_vec(),
        });
        Ok(())
    }

    fn system(&mut self, frame: &mut Frame, op: u8, depth: usize) -> Result<Flow, Halt> {
        match op {
            0xf0 | 0xf5 => Ok(match self.prepare_create(frame, op, depth)? {
                Some(create) => Flow::Leave(Action::Create(create)),
                None => Flow::Next,
            }),
            0xf1 | 0xf2 | 0xf4 | 0xfa => Ok(match self.prepare_call(frame, op, depth)? {
                Some(call) => Flow::Leave(Action::Call(call)),
                None => Flow::Next,
            }),
            0xf3 | 0xfd => {
                let offset = frame.pop()?;
                let size = frame.pop()?;
                let region = frame.region(&offset, &size, 0)?;
                let output = frame.read(region).to_vec();
                Ok(Flow::Leave(if op == 0xf3 {
                    Action::Return(output)
                } else {
                    Action::Revert(output)
                }))
            }
            0xff => {
                self.self_destruct(frame)?;
                Ok(Flow::Leave(Action::Return(Vec::new())))
            }
            _ => Err(Halt),
        }
    }
}

/// Whether the result of an instruction depends on nothing but the call's input
/// and gas. Those that write halt in a static call anyway.
pub fn is_pure_instruction(op: u8) -> bool {
    matches!(op, 0x00..=0x0b | 0x10..=0x1e | 0x20 | 0x34..=0x39 | 0x3d | 0x3e | 0x50..=0x53
        | 0x56..=0x5b | 0x5e..=0x9f | 0xe6..=0xe8 | 0xf3 | 0xfa | 0xfd)
}

/// The fork that an instruction came with, as far as London. Later ones are
/// checked where they run.
pub fn added_in(op: u8) -> Fork {
    match op {
        // DELEGATECALL
        0xf4 => Fork::Homestead,
        // RETURNDATASIZE, RETURNDATACOPY, STATICCALL and REVERT
        0x3d | 0x3e | 0xfa | 0xfd => Fork::Byzantium,
        // SHL, SHR, SAR, EXTCODEHASH and CREATE2
        0x1b..=0x1d | 0x3f | 0xf5 => Fork::Constantinople,
        // CHAINID and SELFBALANCE
        0x46 | 0x47 => Fork::Istanbul,
        // BASEFEE
        0x48 => Fork::London,
        _ => Fork::Frontier,
    }
}

/// A number of bits to shift by, where any from 256 on are the same.
pub(crate) fn shift_amount(by: &U256) -> usize {
    match by.to_u64() {
        Some(amount) if amount < 256 => amount as usize,
        _ => 256,
    }
}

/// KECCAK256, which is alone in its row.
fn hash(frame: &mut Frame, op: u8) -> Result<(), Halt> {
    if op != 0x20 {
        return Err(Halt);
    }
    let offset = frame.pop()?;
    let size = frame.pop()?;
    let cost = gas::KECCAK + cost_of_words(&size, gas::KECCAK_WORD)?;
    let region = frame.region(&offset, &size, cost)?;
    let digest = keccak256(frame.read(region));
    frame.push(U256::from_be_bytes(&digest))
}

/// That the frame goes on, if an instruction went well.
fn next(result: Result<(), Halt>) -> Result<Flow, Halt> {
    match result {
        Ok(()) => Ok(Flow::Next),
        Err(Halt) => Err(Halt),
    }
}

/// What the most common instructions cost, and zero for the others.
const COMMON: [u8; 256] = {
    let mut costs = [0; 256];
    let mut op = 0x60;
    // PUSH1 to PUSH32, DUP1 to DUP16 and SWAP1 to SWAP16
    while op < 0xa0 {
        costs[op] = gas::VERY_LOW as u8;
        op += 1;
    }
    // ADD and SUB
    costs[0x01] = gas::VERY_LOW as u8;
    costs[0x03] = gas::VERY_LOW as u8;
    // The comparisons, the operations on bits, and the shifts
    op = 0x10;
    while op < 0x1e {
        costs[op] = gas::VERY_LOW as u8;
        op += 1;
    }
    // What the frame and the transaction know
    costs[0x30] = gas::BASE as u8;
    costs[0x32] = gas::BASE as u8;
    costs[0x33] = gas::BASE as u8;
    costs[0x34] = gas::BASE as u8;
    costs[0x36] = gas::BASE as u8;
    costs[0x38] = gas::BASE as u8;
    costs[0x3a] = gas::BASE as u8;
    costs[0x3d] = gas::BASE as u8;
    costs[0x58] = gas::BASE as u8;
    costs[0x59] = gas::BASE as u8;
    // POP, GAS and PUSH0
    costs[0x50] = gas::BASE as u8;
    costs[0x5a] = gas::BASE as u8;
    costs[0x5f] = gas::BASE as u8;
    costs[0x56] = gas::MID as u8;
    costs[0x57] = gas::HIGH as u8;
    costs[0x5b] = gas::JUMPDEST as u8;
    costs
};
