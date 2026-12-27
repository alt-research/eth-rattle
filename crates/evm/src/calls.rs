// Calls between contracts, and their creation and destruction.
//
// The calls in progress are kept in a list, so that a deep chain of them uses
// no more of the native stack than a single one.

use hashes::keccak256;
use rlp::{put_bytes, put_list, put_u64};
use u256::U256;

use crate::brake::Stop;
use crate::env::{Block, Fork, Transaction};
use crate::frame::{Frame, Input, Purpose, cost_of_words};
use crate::frames::{FrameRun, is_protocol_verifier};
use crate::gas::Meter;
use crate::interpreter::Action;
use crate::precompiles::{given_if_right, is_precompile, run_precompile};
use crate::state::{EMPTY_CODE, Log, State};
use crate::trace::{TracedCall, refused_call, refused_code};
use crate::{Address, Halt, Hash, gas, max_code_size, max_init_code_size};

/// How many calls may wait for another one.
pub const DEPTH_LIMIT: usize = 1024;

const CREATE2: u8 = 0xf5;
const CALL: u8 = 0xf1;
const CALLCODE: u8 = 0xf2;
const DELEGATECALL: u8 = 0xf4;
const STATICCALL: u8 = 0xfa;

/// Where the logs of EIP-7708 come from, which tell of ether that moves.
const SYSTEM_ADDRESS: Address = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xfe,
];
/// The hash of `Transfer(address,address,uint256)`.
/// What other clients name as the contract of ether, in the logs that they show
/// for it.
pub const ETHER: Address = [0xee; 20];
const TRANSFER: Hash = [
    0xdd, 0xf2, 0x52, 0xad, 0x1b, 0xe2, 0xc8, 0x9b, 0x69, 0xc2, 0xb0, 0x68, 0xfc, 0x37, 0x8d, 0xaa,
    0x95, 0x2b, 0xa7, 0xf1, 0x63, 0xc4, 0xa1, 0x16, 0x28, 0xf5, 0x5a, 0x4d, 0xf5, 0x23, 0xb3, 0xef,
];

/// A call that is about to start.
#[derive(Debug)]
pub struct Call {
    pub gas: Meter,
    /// Whose code to run, after following a delegation.
    pub code_address: Address,
    /// Whether that came from a delegation, which can't lead to a precompiled
    /// contract.
    pub is_delegated: bool,
    pub address: Address,
    pub caller: Address,
    pub value: U256,
    /// Whether the value moves, or is only what the code sees.
    pub transfers: bool,
    pub is_static: bool,
    pub input: Input,
    pub purpose: Purpose,
}

/// A contract that is about to be created.
#[derive(Debug)]
pub struct Create {
    pub gas: Meter,
    pub address: Address,
    pub caller: Address,
    pub value: U256,
    pub code: Vec<u8>,
    pub purpose: Purpose,
}

/// How a call ended.
#[derive(Debug)]
pub struct Outcome {
    pub success: bool,
    /// What is left of the gas.
    pub gas: Meter,
    pub output: Vec<u8>,
    /// Whether it has failed without a revert, such as with too little gas.
    pub halted: bool,
}

enum Started {
    Running(Frame),
    Ended(Outcome),
}

pub struct Evm<'a> {
    pub state: &'a mut State,
    pub block: &'a Block,
    pub transaction: &'a Transaction,
    pub fork: Fork,
    /// The transaction's frames, if it is one of EIP-8141.
    pub frames: Option<FrameRun<'a>>,
}

impl<'a> Evm<'a> {
    fn is_amsterdam(&self) -> bool {
        self.fork >= Fork::Amsterdam
    }

    /// Pays for what adds to the state. Each frame of a frame transaction has
    /// gas of its own for that.
    pub fn charge_state(&mut self, gas: &mut Meter, amount: u64) -> Result<(), Halt> {
        if self.frames.is_some() {
            return self.state.charge_pool(amount);
        }
        gas.charge_state(amount)
    }

    fn refund_state(&mut self, gas: &mut Meter, amount: u64) {
        if self.frames.is_some() {
            self.state.set_pool(self.state.pool() + amount);
        } else {
            gas.refund_state(amount);
        }
    }

    /// Runs a whole transaction's call, or a system call. It can halt before it
    /// starts, which nothing undoes here.
    pub fn call(
        &mut self,
        caller: Address,
        to: Address,
        value: U256,
        input: Vec<u8>,
        mut gas: Meter,
        is_static: bool,
    ) -> Result<Outcome, Halt> {
        if self.is_amsterdam() && !value.is_zero() && !self.state.is_alive(&to) {
            self.charge_state(&mut gas, gas::NEW_ACCOUNT_STATE)?;
        }
        let mut code_address = to;
        let mut is_delegated = false;
        if let Some(target) = self.delegate_of(&to) {
            code_address = target;
            is_delegated = true;
            let cost = self.access_cost(&target);
            if self.is_amsterdam() {
                gas.charge(cost)?;
            }
        }
        if self.is_amsterdam() {
            // The access list has the code's account even if nothing runs.
            self.state.code_of(&code_address);
        }
        let mut call = Call {
            gas,
            code_address,
            is_delegated,
            address: to,
            caller,
            value,
            transfers: true,
            is_static,
            input: Input::new(input),
            purpose: Purpose::Call {
                offset: 0,
                size: 0,
                adds_account: false,
            },
        };
        let started = self.start_call(&mut call);
        Ok(self.run_to_end(started))
    }

    /// Runs a whole transaction's creation of a contract at `address`. Like a
    /// call it can halt before it starts.
    pub fn create(
        &mut self,
        caller: Address,
        address: Address,
        value: U256,
        code: Vec<u8>,
        mut gas: Meter,
    ) -> Result<Outcome, Halt> {
        if !self.state.is_free(self.fork, &address) {
            self.trace_failure("contract address collision");
            return Err(Halt);
        }
        if self.is_amsterdam() && !self.state.is_alive(&address) {
            self.charge_state(&mut gas, gas::NEW_ACCOUNT_STATE)?;
        }
        let started = self.start_create(Create {
            gas,
            address,
            caller,
            value,
            code,
            purpose: Purpose::Create {
                adds_account: false,
            },
        });
        Ok(self.run_to_end(started))
    }

    /// Says why a call fails, if somebody wants to know.
    fn trace_failure(&mut self, reason: &str) {
        if let Some(trace) = &mut self.state.trace {
            trace.fail(reason);
        }
    }

    fn run_to_end(&mut self, started: Started) -> Outcome {
        let outcome = self.run(started);
        if outcome.success {
            self.state.commit_delegations();
        } else {
            self.state.forget_touch();
        }
        outcome
    }

    fn run(&mut self, started: Started) -> Outcome {
        let mut current = match started {
            Started::Running(frame) => frame,
            Started::Ended(outcome) => return outcome,
        };
        let mut waiting: Vec<Frame> = Vec::new();
        loop {
            let started = match self.run_frame(&mut current, waiting.len()) {
                Action::Call(mut call) => {
                    let purpose = call.purpose;
                    let started = self.start_call(&mut call);
                    if let Started::Ended(_) = started {
                        current.memory = call.input.memory;
                    }
                    (started, purpose, None)
                }
                Action::Create(create) => {
                    let address = create.address;
                    let purpose = create.purpose;
                    (self.start_create(create), purpose, Some(address))
                }
                ended => {
                    let purpose = current.purpose;
                    let address = current.address;
                    let borrowed = std::mem::take(&mut current.input.memory);
                    let outcome = self.finish(current, ended);
                    match waiting.pop() {
                        None => return outcome,
                        Some(parent) => {
                            current = parent;
                            if let Purpose::Call { .. } = purpose {
                                current.memory = borrowed;
                            }
                            self.resume(&mut current, outcome, purpose, &address);
                            continue;
                        }
                    }
                }
            };
            match started {
                (Started::Running(child), _, _) => {
                    waiting.push(current);
                    current = child;
                }
                (Started::Ended(outcome), purpose, address) => {
                    self.resume(&mut current, outcome, purpose, &address.unwrap_or([0; 20]));
                }
            }
        }
    }

    fn transfer(&mut self, from: &Address, to: &Address, value: &U256) -> bool {
        transfer(self.state, self.fork, from, to, value)
    }

    /// Starts a call. If it runs, it takes the input along.
    fn start_call(&mut self, call: &mut Call) -> Started {
        let snapshot = self.state.snapshot();
        if self.fork < Fork::Paris {
            self.state.touch(&call.address);
        }
        if call.transfers && !self.transfer(&call.caller, &call.address, &call.value) {
            return Started::Ended(Outcome {
                success: false,
                gas: call.gas,
                output: Vec::new(),
                halted: true,
            });
        }
        if !call.is_delegated && self.is_builtin(&call.code_address) {
            if let Some(trace) = &mut self.state.trace {
                trace.show_builtin();
            }
            return Started::Ended(match self.run_builtin(call) {
                Ok((gas_left, output)) => {
                    let mut gas = call.gas;
                    gas.left = gas_left;
                    Outcome {
                        success: true,
                        gas,
                        output,
                        halted: false,
                    }
                }
                Err(Halt) => {
                    self.state.revert(&snapshot);
                    self.trace_failure("the precompiled contract has failed");
                    Outcome {
                        success: false,
                        gas: call.gas.after_failure(false),
                        output: Vec::new(),
                        halted: true,
                    }
                }
            });
        }
        let code = self.state.code_of(&call.code_address);
        // A delegation to a precompile or protocol verifier executes neither
        // the builtin nor any code stored at its address.
        if code == EMPTY_CODE || (call.is_delegated && self.is_builtin(&call.code_address)) {
            return Started::Ended(Outcome {
                success: true,
                gas: call.gas,
                output: Vec::new(),
                halted: false,
            });
        }
        if let Some(mut trace) = self.state.trace.take() {
            trace.show_code(&self.state.code(code).bytes);
            self.state.trace = Some(trace);
        }
        Started::Running(Frame {
            code,
            pc: 0,
            unpaid: 0,
            gas: call.gas,
            stack: self.state.take_stack(),
            memory: Vec::new(),
            input: std::mem::take(&mut call.input),
            returned: Vec::new(),
            address: call.address,
            caller: call.caller,
            value: call.value,
            is_static: call.is_static,
            purpose: call.purpose,
            snapshot,
            other_ways: Vec::new(),
        })
    }

    fn start_create(&mut self, create: Create) -> Started {
        let snapshot = self.state.snapshot();
        if self.is_amsterdam() {
            self.state.clear_storage(&create.address);
        }
        self.state.mark_created(&create.address);
        if self.fork < Fork::Spurious {
            self.state.touch(&create.address);
        } else {
            self.state.set_nonce(&create.address, 1);
        }
        if !self.transfer(&create.caller, &create.address, &create.value) {
            self.state.revert(&snapshot);
            return Started::Ended(Outcome {
                success: false,
                gas: create.gas,
                output: Vec::new(),
                halted: true,
            });
        }
        let code = self.state.hold_code(create.code);
        Started::Running(Frame {
            code,
            pc: 0,
            unpaid: 0,
            gas: create.gas,
            stack: self.state.take_stack(),
            memory: Vec::new(),
            input: Input::default(),
            returned: Vec::new(),
            address: create.address,
            caller: create.caller,
            value: create.value,
            is_static: false,
            purpose: create.purpose,
            snapshot,
            other_ways: Vec::new(),
        })
    }

    /// Ends a frame, and undoes what it did if it failed.
    fn finish(&mut self, mut frame: Frame, how: Action) -> Outcome {
        let outcome = self.end_frame(&mut frame, how);
        self.state.keep_stack(frame.stack);
        outcome
    }

    fn end_frame(&mut self, frame: &mut Frame, how: Action) -> Outcome {
        if let Purpose::Create { .. } = frame.purpose {
            self.state.drop_code(frame.code);
        }
        let mut is_revert = false;
        let mut output = Vec::new();
        match how {
            Action::Return(returned) => match frame.purpose {
                Purpose::Call { .. } => {
                    return Outcome {
                        success: true,
                        gas: frame.gas,
                        output: returned,
                        halted: false,
                    };
                }
                Purpose::Create { .. } => {
                    let reason = refused_code(self.fork, &returned);
                    if self.deposit(frame, returned).is_ok() {
                        return Outcome {
                            success: true,
                            gas: frame.gas,
                            output: Vec::new(),
                            halted: false,
                        };
                    }
                    self.trace_failure(reason);
                }
            },
            Action::Revert(returned) => {
                is_revert = true;
                output = returned;
            }
            _ => {}
        }
        self.state.revert(&frame.snapshot);
        Outcome {
            success: false,
            gas: frame.gas.after_failure(is_revert),
            output,
            halted: !is_revert,
        }
    }

    /// Stores the code of a new contract.
    fn deposit(&mut self, frame: &mut Frame, returned: Vec<u8>) -> Result<(), Halt> {
        // EIP-3541 reserves this first byte.
        if self.fork >= Fork::London && !returned.is_empty() && returned[0] == 0xef {
            return Err(Halt);
        }
        let mut code = returned;
        if self.state.next_delegation(&frame.address).is_some() {
            // It has asked to delegate instead, by EIP-7851.
            if !code.is_empty() {
                return Err(Halt);
            }
            if let Some(target) = self.state.take_next_delegation(&frame.address) {
                code = keyless_delegation_to(&target);
            }
        }
        let size = code.len() as u64;
        if self.is_amsterdam() {
            if code.len() > max_code_size(self.fork) {
                return Err(Halt);
            }
            frame.charge(gas::KECCAK_WORD * gas::words(size))?;
            self.charge_state(&mut frame.gas, gas::STATE_BYTE * size)?;
        } else {
            let paid = frame.charge(gas::CODE_BYTE * size);
            if paid.is_err() && self.fork == Fork::Frontier {
                // The contract is there, but without its code.
                return Ok(());
            }
            paid?;
            if self.fork >= Fork::Spurious && code.len() > max_code_size(self.fork) {
                return Err(Halt);
            }
        }
        self.state.set_code(&frame.address, code);
        Ok(())
    }

    /// Whether the protocol itself has what runs at this address.
    fn is_builtin(&self, address: &Address) -> bool {
        self.state.precompile_at(self.fork, address).is_some()
            || is_protocol_verifier(self.fork, address)
    }

    /// Runs a precompiled contract.
    fn run_builtin(&mut self, call: &Call) -> Result<(u64, Vec<u8>), Halt> {
        // Only a proof frame can make use of a verifier.
        if is_protocol_verifier(self.fork, &call.code_address) {
            return Err(Halt);
        }
        let gas = call.gas.left;
        let moved = self.state.precompile_at(self.fork, &call.code_address);
        let address = moved.ok_or(Halt)?;
        let (left, output) = self.run_in_time(&address, call.input.bytes(), gas)?;
        if self.fork >= Fork::Bogota && is_ecrecover(&address) && !output.is_empty() {
            return self.check_recovered(call.input.bytes(), left, output);
        }
        Ok((left, output))
    }

    /// Runs the precompiled contract at an address. If a brake leaves too little time for
    /// the gas that it may need, it gets less, and if that isn't enough, the brake is on.
    fn run_in_time(
        &mut self,
        address: &Address,
        input: &[u8],
        gas: u64,
    ) -> Result<(u64, Vec<u8>), Halt> {
        let room = match &self.state.brake {
            Some(brake) => brake.room(),
            None => u64::MAX,
        };
        if gas <= room {
            return self.run_or_recall(address, input, gas);
        }
        match self.run_or_recall(address, input, room) {
            Ok((left, output)) => Ok((left + (gas - room), output)),
            Err(halt) => {
                // Maybe its input was wrong instead. There is no need to know.
                if let Some(brake) = &mut self.state.brake {
                    brake.stop = Some(Stop::Time);
                }
                Err(halt)
            }
        }
    }

    /// Runs the precompiled contract at an address, unless it is known what it gives.
    fn run_or_recall(
        &mut self,
        address: &Address,
        input: &[u8],
        gas: u64,
    ) -> Result<(u64, Vec<u8>), Halt> {
        let known = match &self.state.known {
            Some(known) => known,
            None => return run_precompile(self.fork, address, input, gas),
        };
        if let Some((cost, output)) = known.get(address, input, gas) {
            let left = gas.checked_sub(cost).ok_or(Halt)?;
            return Ok((left, output));
        }
        if let Some(assumed) = given_if_right(self.fork, address, input) {
            // Without enough gas it fails, whatever the proof is. Nobody may look for the answer
            // then, since nobody pays for that.
            let left = gas.checked_sub(assumed.0).ok_or(Halt)?;
            if self.state.is_scouting() {
                // Nobody has to find out at all, since nothing that a scout does counts.
                return Ok((left, assumed.1));
            }
            if let Some(brake) = self.state.brake.as_mut().filter(|brake| brake.trusts())
                && let Some(check) = known.assume(self.fork, address, input, &assumed)
            {
                brake.assume(check);
                return Ok((left, assumed.1));
            }
            if let Some(real) = known.real(address, input) {
                let (cost, output) = real.ok_or(Halt)?;
                let left = gas.checked_sub(cost).ok_or(Halt)?;
                return Ok((left, output));
            }
        }
        if self.state.has_guessed() {
            // The input may be made up, so nobody else would ask for this.
            return run_precompile(self.fork, address, input, gas);
        }
        let (left, output) = run_precompile(self.fork, address, input, gas)?;
        known.add(address, input, gas - left, &output);
        Ok((left, output))
    }

    /// Holds back a recovered address if that account has code of its own, or
    /// has turned off its key, unless it vouches for this signature. From
    /// EIP-8151.
    fn check_recovered(
        &mut self,
        input: &[u8],
        left: u64,
        output: Vec<u8>,
    ) -> Result<(u64, Vec<u8>), Halt> {
        let address = U256::from_be_slice(&output).to_address();
        // One more access is for the code.
        let cost = self.access_cost(&address) + gas::WARM_ACCESS;
        let left = left.checked_sub(cost).ok_or(Halt)?;
        let code = self.state.code_of(&address);
        let bytes = &self.state.code(code).bytes;
        let is_open = bytes.is_empty() || (bytes.len() == 23 && bytes[..3] == [0xef, 0x01, 0x00]);
        if !is_open && !self.is_vouched(&address, &crate::precompiles::padded(input, 0, 128)) {
            return Ok((left, Vec::new()));
        }
        Ok((left, output))
    }

    /// Whether an account that can't be recovered vouches for a signature. That
    /// has instructions of its own since EIP-8565.
    fn is_vouched(&self, address: &Address, signature: &[u8]) -> bool {
        if self.fork >= Fork::Bogota1 {
            let key = U256::from_be_slice(&keccak256(signature));
            return !self.state.vouch(address, &key).is_zero();
        }
        let mut message = keccak256(b"EIP-8151 vouch").to_vec();
        message.extend_from_slice(signature);
        let key = U256::from_be_slice(&keccak256(&message));
        !self.state.transient(address, &key).is_zero()
    }

    /// Where the account's code points to, by EIP-7702.
    fn delegate_of(&mut self, address: &Address) -> Option<Address> {
        if self.fork < Fork::Prague || is_protocol_verifier(self.fork, address) {
            return None;
        }
        let code = self.state.code_of(address);
        delegated_to(self.fork, &self.state.code(code).bytes)
    }

    /// What an instruction pays to use an account.
    pub fn account_cost(&mut self, op: u8, address: &Address) -> u64 {
        if self.fork < Fork::Berlin {
            return gas::before_berlin(self.fork, op);
        }
        self.state.use_address(address);
        self.access_cost(address)
    }

    pub fn access_cost(&mut self, address: &Address) -> u64 {
        if self.state.warm_address(address) {
            gas::WARM_ACCESS
        } else {
            gas::cold_account(self.fork)
        }
    }

    /// CALL, CALLCODE, DELEGATECALL and STATICCALL. Returns nothing if the
    /// call fails before it starts.
    pub fn prepare_call(
        &mut self,
        frame: &mut Frame,
        op: u8,
        depth: usize,
    ) -> Result<Option<Call>, Halt> {
        let wanted = frame.pop()?;
        let to = frame.pop()?.to_address();
        let has_value = op == CALL || op == CALLCODE;
        let value = if has_value { frame.pop()? } else { u256::ZERO };
        let input_offset = frame.pop()?;
        let input_size = frame.pop()?;
        let output_offset = frame.pop()?;
        let output_size = frame.pop()?;
        let (input, output) =
            frame.two_regions((&input_offset, &input_size), (&output_offset, &output_size))?;

        if op == CALL && frame.is_static && !value.is_zero() {
            return Err(Halt);
        }
        // What checks a proof can call nothing that looks at the state.
        if self.is_pure() && (!is_precompile(self.fork, &to) || is_ecrecover(&to)) {
            return Err(Halt);
        }
        // What doesn't depend on the account is charged before it is read, so
        // that a call that can't pay for it needs less of the state.
        let mut cost = self.account_cost(op, &to);
        if !value.is_zero() {
            cost += if self.is_amsterdam() {
                gas::CALL_VALUE_SINCE_AMSTERDAM
            } else {
                gas::CALL_VALUE
            };
        }
        frame.charge(cost)?;
        let may_add = op == CALL && !value.is_zero();
        if self.fork < Fork::Spurious {
            if op == CALL && !self.state.exists(&to) {
                frame.charge(gas::NEW_ACCOUNT)?;
            }
        } else if may_add && !self.is_amsterdam() && !self.state.is_alive(&to) {
            frame.charge(gas::NEW_ACCOUNT)?;
        }
        let mut code_address = to;
        let mut is_delegated = false;
        if let Some(target) = self.delegate_of(&to) {
            let cost = self.access_cost(&target);
            frame.charge(cost)?;
            code_address = target;
            is_delegated = true;
        }

        let mut adds_account = false;
        if self.is_amsterdam() {
            // The access list has the code's account even if nothing runs.
            self.state.code_of(&code_address);
            if may_add && !self.state.is_alive(&to) {
                self.charge_state(&mut frame.gas, gas::NEW_ACCOUNT_STATE)?;
                adds_account = true;
            }
        }

        let available = self.most_to_send(frame);
        let wanted = wanted.saturating_u64();
        let mut sent = if wanted < available || self.fork < Fork::Tangerine {
            wanted
        } else {
            available
        };
        frame.charge(sent)?;
        if !value.is_zero() {
            sent += gas::CALL_STIPEND;
        }
        frame.returned = Vec::new();
        if let Some(trace) = &mut self.state.trace {
            let shown = if op == DELEGATECALL {
                frame.value
            } else {
                value
            };
            let input = frame.read(input);
            trace.touch(&to);
            trace.touch(&code_address);
            let call = TracedCall::new(op, frame.address, Some(to), shown, sent);
            trace.enter(call, input);
        }
        if depth >= DEPTH_LIMIT || !self.state.can_pay(&frame.address, &value) {
            if let Some(trace) = &mut self.state.trace {
                trace.refuse(refused_call(depth), sent, sent);
            }
            frame.gas.left += sent;
            if adds_account {
                self.refund_state(&mut frame.gas, gas::NEW_ACCOUNT_STATE);
            }
            frame.push(u256::ZERO)?;
            return Ok(None);
        }
        let (address, caller, seen_value) = if op == DELEGATECALL {
            (frame.address, frame.caller, frame.value)
        } else if op == CALLCODE {
            (frame.address, frame.address, value)
        } else {
            (to, frame.address, value)
        };
        let reservoir = std::mem::take(&mut frame.gas.reservoir);
        Ok(Some(Call {
            gas: Meter::new(sent, reservoir),
            code_address,
            is_delegated,
            address,
            caller,
            value: seen_value,
            transfers: op == CALL,
            is_static: frame.is_static || op == STATICCALL,
            input: Input {
                memory: std::mem::take(&mut frame.memory),
                region: input,
            },
            purpose: Purpose::Call {
                offset: output.start,
                size: output.size,
                adds_account,
            },
        }))
    }

    /// How much gas a call from here can get. Since EIP-150 at least a 64th
    /// stays.
    fn most_to_send(&self, frame: &Frame) -> u64 {
        let left = frame.gas.left;
        if self.fork < Fork::Tangerine {
            left
        } else {
            left - left / 64
        }
    }

    /// CREATE and CREATE2. Returns nothing if the creation fails before it
    /// starts.
    pub fn prepare_create(
        &mut self,
        frame: &mut Frame,
        op: u8,
        depth: usize,
    ) -> Result<Option<Create>, Halt> {
        let value = frame.pop()?;
        let offset = frame.pop()?;
        let size = frame.pop()?;
        let mut cost = if self.is_amsterdam() {
            gas::CREATE_ACCESS
        } else {
            gas::CREATE
        };
        let mut salt = None;
        if op == CREATE2 {
            salt = Some(frame.pop()?);
            cost += cost_of_words(&size, gas::KECCAK_WORD)?;
        }
        if self.fork >= Fork::Shanghai {
            cost += cost_of_words(&size, gas::INIT_CODE_WORD)?;
        }
        let region = frame.region(&offset, &size, cost)?;
        if self.fork >= Fork::Shanghai && region.size > max_init_code_size(self.fork) {
            return Err(Halt);
        }
        if frame.is_static {
            return Err(Halt);
        }
        let code = frame.read(region).to_vec();
        frame.returned = Vec::new();

        let caller = frame.address;
        let nonce = self.state.nonce(&caller);
        if !self.state.can_pay(&caller, &value) || nonce == u64::MAX || depth >= DEPTH_LIMIT {
            // Other clients show this only before Amsterdam too.
            if self.state.trace.is_some() && !self.is_amsterdam() {
                let sent = self.most_to_send(frame);
                self.trace_refused_creation(op, caller, value, sent, &code, depth);
            }
            frame.push(u256::ZERO)?;
            return Ok(None);
        }
        let address = match salt {
            Some(salt) => create2_address(&caller, &salt, &code),
            None => create_address(&caller, nonce),
        };
        self.state.warm_address(&address);
        let adds_account = self.is_amsterdam() && !self.state.is_alive(&address);
        if adds_account {
            self.charge_state(&mut frame.gas, gas::NEW_ACCOUNT_STATE)?;
        }
        let sent = self.most_to_send(frame);
        frame.charge(sent)?;
        self.state.set_nonce(&caller, nonce + 1);
        if let Some(trace) = &mut self.state.trace {
            trace.touch(&address);
            let call = TracedCall::new(op, caller, Some(address), value, sent);
            trace.enter(call, &code);
        }
        if !self.state.is_free(self.fork, &address) {
            if let Some(trace) = &mut self.state.trace {
                // The gas is gone, but not for the instruction itself.
                trace.refuse("contract address collision", 0, sent.wrapping_neg());
            }
            frame.push(u256::ZERO)?;
            return Ok(None);
        }
        let reservoir = std::mem::take(&mut frame.gas.reservoir);
        Ok(Some(Create {
            gas: Meter::new(sent, reservoir),
            address,
            caller,
            value,
            code,
            purpose: Purpose::Create { adds_account },
        }))
    }

    pub fn self_destruct(&mut self, frame: &mut Frame) -> Result<(), Halt> {
        let heir = frame.pop()?.to_address();
        let own = frame.address;
        if frame.is_static {
            return Err(Halt);
        }
        let mut cost = if self.fork < Fork::Tangerine {
            0
        } else {
            gas::SELF_DESTRUCT
        };
        self.state.use_address(&heir);
        if self.fork >= Fork::Berlin && !self.state.warm_address(&heir) {
            cost += gas::cold_account(self.fork);
        }
        frame.charge(cost)?;
        if self.fork < Fork::London && !self.state.is_destroyed(&own) {
            self.state.add_refund(gas::SELF_DESTRUCT_REFUND);
        }
        let balance = self.state.balance(&own);
        if self.fork < Fork::Spurious {
            if self.fork == Fork::Tangerine && !self.state.exists(&heir) {
                frame.charge(gas::NEW_ACCOUNT)?;
            }
        } else if !self.state.is_alive(&heir) && !balance.is_zero() {
            if self.is_amsterdam() {
                frame.charge(gas::ACCOUNT_WRITE)?;
                self.charge_state(&mut frame.gas, gas::NEW_ACCOUNT_STATE)?;
            } else {
                frame.charge(gas::NEW_ACCOUNT)?;
            }
        }
        if self.fork < Fork::Paris {
            self.state.touch(&heir);
        }
        self.transfer(&own, &heir, &balance);
        if let Some(trace) = &mut self.state.trace {
            trace.destroy(own, heir, balance);
        }
        // EIP-6780 limits deletion to contracts created in this transaction.
        // With SENDALL (EIP-4758) even those contracts survive.
        if self.fork < Fork::Cancun || self.fork < Fork::Bogota1 && self.state.was_created(&own) {
            // This burns what it left to itself, until EIP-8246 in Amsterdam.
            if !self.is_amsterdam() {
                self.state.set_balance(&own, u256::ZERO);
            }
            self.state.mark_destroyed(&own);
        }
        Ok(())
    }

    /// Gives the result of a call to the frame that made it.
    fn resume(&mut self, frame: &mut Frame, outcome: Outcome, purpose: Purpose, address: &Address) {
        if self.state.trace.is_some() {
            self.trace_end(outcome.success, outcome.gas.left, &outcome.output, address);
        }
        frame.gas.absorb(&outcome.gas, outcome.success);
        let (result, added_account) = match purpose {
            Purpose::Call {
                offset,
                size,
                adds_account,
            } => {
                let mut count = outcome.output.len();
                if count > size {
                    count = size;
                }
                frame.memory[offset..offset + count].copy_from_slice(&outcome.output[..count]);
                (U256::from_bool(outcome.success), adds_account)
            }
            Purpose::Create { adds_account } => {
                let result = if outcome.success {
                    U256::from_be_slice(address)
                } else {
                    u256::ZERO
                };
                (result, adds_account)
            }
        };
        if added_account && !outcome.success {
            self.refund_state(&mut frame.gas, gas::NEW_ACCOUNT_STATE);
        }
        frame.returned = outcome.output;
        // The arguments of the call have left room for it.
        frame.stack.push(result);
    }
}

/// Moves ether, and since Amsterdam logs that.
pub fn transfer(state: &mut State, fork: Fork, from: &Address, to: &Address, value: &U256) -> bool {
    if !state.transfer(from, to, value) {
        return false;
    }
    let is_shown = fork < Fork::Amsterdam && state.shows_ether();
    if !value.is_zero() && (is_shown || fork >= Fork::Amsterdam && from != to) {
        state.add_log(Log {
            address: if is_shown { ETHER } else { SYSTEM_ADDRESS },
            topics: vec![TRANSFER, to_word(from), to_word(to)],
            data: value.to_be_bytes().to_vec(),
        });
    }
    true
}

fn is_ecrecover(address: &Address) -> bool {
    U256::from_be_slice(address) == u256::ONE
}

/// An address in a word of 32 bytes.
pub fn to_word(address: &Address) -> Hash {
    U256::from_be_slice(address).to_be_bytes()
}

pub fn create_address(caller: &Address, nonce: u64) -> Address {
    let mut payload = Vec::new();
    put_bytes(&mut payload, caller);
    put_u64(&mut payload, nonce);
    let mut list = Vec::new();
    put_list(&mut list, &payload);
    last_20(&keccak256(&list))
}

fn create2_address(caller: &Address, salt: &U256, code: &[u8]) -> Address {
    let mut bytes = vec![0xff];
    bytes.extend_from_slice(caller);
    bytes.extend_from_slice(&salt.to_be_bytes());
    bytes.extend_from_slice(&keccak256(code));
    last_20(&keccak256(&bytes))
}

fn last_20(hash: &Hash) -> Address {
    let mut out = [0u8; 20];
    out.copy_from_slice(&hash[12..]);
    out
}

/// The address in an EIP-7702 delegation, if the code is one. Since Bogota it can
/// also be one of EIP-7851.
pub fn delegated_to(fork: Fork, code: &[u8]) -> Option<Address> {
    if code.len() != 23 || code[0] != 0xef || code[1] != 0x01 {
        return None;
    }
    if code[2] != 0x00 && !(code[2] == 0x01 && fork >= Fork::Bogota) {
        return None;
    }
    let mut out = [0u8; 20];
    out.copy_from_slice(&code[3..]);
    Some(out)
}

/// The code that delegates to an address.
pub fn delegation_to(address: &Address) -> Vec<u8> {
    let mut code = vec![0xef, 0x01, 0x00];
    code.extend_from_slice(address);
    code
}

/// The same for an account whose own key counts no longer, from EIP-7851.
pub fn keyless_delegation_to(address: &Address) -> Vec<u8> {
    let mut code = vec![0xef, 0x01, 0x01];
    code.extend_from_slice(address);
    code
}
