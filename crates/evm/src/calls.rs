// Calls between contracts, and their creation and destruction.
//
// The calls in progress are kept in a list, so that a deep chain of them uses
// no more of the native stack than a single one.

use hashes::keccak256;
use rlp::{put_bytes, put_list, put_u64};
use u256::U256;

use crate::env::{Block, Fork, Transaction};
use crate::frame::{Frame, Purpose, cost_of_words};
use crate::interpreter::Action;
use crate::precompiles::{is_precompile, run_precompile};
use crate::state::{EMPTY_CODE, State};
use crate::{Address, Halt, Hash, MAX_CODE_SIZE, MAX_INIT_CODE_SIZE, gas};

/// How many calls may wait for another one.
const DEPTH_LIMIT: usize = 1024;

const CREATE2: u8 = 0xf5;
const CALL: u8 = 0xf1;
const CALLCODE: u8 = 0xf2;
const DELEGATECALL: u8 = 0xf4;
const STATICCALL: u8 = 0xfa;

/// A call that is about to start.
#[derive(Debug)]
pub struct Call {
    pub gas: u64,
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
    pub input: Vec<u8>,
    pub purpose: Purpose,
}

/// A contract that is about to be created.
#[derive(Debug)]
pub struct Create {
    pub gas: u64,
    pub address: Address,
    pub caller: Address,
    pub value: U256,
    pub code: Vec<u8>,
}

/// How a call ended.
#[derive(Debug)]
pub struct Outcome {
    pub success: bool,
    pub gas_left: u64,
    pub output: Vec<u8>,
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
}

impl<'a> Evm<'a> {
    /// Runs a whole transaction's call, or a system call.
    pub fn call(
        &mut self,
        caller: Address,
        to: Address,
        value: U256,
        input: Vec<u8>,
        gas: u64,
    ) -> Outcome {
        let mut code_address = to;
        let mut is_delegated = false;
        if let Some(target) = self.delegate_of(&to) {
            code_address = target;
            is_delegated = true;
            self.state.warm_address(&target);
        }
        let started = self.start_call(Call {
            gas,
            code_address,
            is_delegated,
            address: to,
            caller,
            value,
            transfers: true,
            is_static: false,
            input,
            purpose: Purpose::Call { offset: 0, size: 0 },
        });
        self.run(started)
    }

    /// Runs a whole transaction's creation of a contract at `address`.
    pub fn create(
        &mut self,
        caller: Address,
        address: Address,
        value: U256,
        code: Vec<u8>,
        gas: u64,
    ) -> Outcome {
        if !self.state.is_vacant(&address) {
            return Outcome {
                success: false,
                gas_left: 0,
                output: Vec::new(),
            };
        }
        let started = self.start_create(Create {
            gas,
            address,
            caller,
            value,
            code,
        });
        self.run(started)
    }

    fn run(&mut self, started: Started) -> Outcome {
        let mut current = match started {
            Started::Running(frame) => frame,
            Started::Ended(outcome) => return outcome,
        };
        let mut waiting: Vec<Frame> = Vec::new();
        loop {
            let started = match self.run_frame(&mut current, waiting.len()) {
                Action::Call(call) => {
                    let purpose = call.purpose;
                    (self.start_call(call), purpose, None)
                }
                Action::Create(create) => {
                    let address = create.address;
                    (self.start_create(create), Purpose::Create, Some(address))
                }
                ended => {
                    let purpose = current.purpose;
                    let address = current.address;
                    let outcome = self.finish(current, ended);
                    match waiting.pop() {
                        None => return outcome,
                        Some(parent) => {
                            current = parent;
                            resume(&mut current, outcome, purpose, &address);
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
                    resume(&mut current, outcome, purpose, &address.unwrap_or([0; 20]));
                }
            }
        }
    }

    fn start_call(&mut self, call: Call) -> Started {
        let snapshot = self.state.snapshot();
        if call.transfers
            && !self
                .state
                .transfer(&call.caller, &call.address, &call.value)
        {
            return Started::Ended(Outcome {
                success: false,
                gas_left: call.gas,
                output: Vec::new(),
            });
        }
        if !call.is_delegated && is_precompile(self.fork, &call.code_address) {
            let result = run_precompile(self.fork, &call.code_address, &call.input, call.gas);
            return Started::Ended(match result {
                Ok((gas_left, output)) => Outcome {
                    success: true,
                    gas_left,
                    output,
                },
                Err(Halt) => {
                    self.state.revert(&snapshot);
                    Outcome {
                        success: false,
                        gas_left: 0,
                        output: Vec::new(),
                    }
                }
            });
        }
        let code = self.state.code_of(&call.code_address);
        if code == EMPTY_CODE {
            return Started::Ended(Outcome {
                success: true,
                gas_left: call.gas,
                output: Vec::new(),
            });
        }
        Started::Running(Frame {
            code,
            pc: 0,
            gas: call.gas,
            stack: Vec::new(),
            memory: Vec::new(),
            input: call.input,
            returned: Vec::new(),
            address: call.address,
            caller: call.caller,
            value: call.value,
            is_static: call.is_static,
            purpose: call.purpose,
            snapshot,
        })
    }

    fn start_create(&mut self, create: Create) -> Started {
        let snapshot = self.state.snapshot();
        self.state.mark_created(&create.address);
        self.state.set_nonce(&create.address, 1);
        if !self
            .state
            .transfer(&create.caller, &create.address, &create.value)
        {
            self.state.revert(&snapshot);
            return Started::Ended(Outcome {
                success: false,
                gas_left: create.gas,
                output: Vec::new(),
            });
        }
        let code = self.state.add_code(create.code);
        Started::Running(Frame {
            code,
            pc: 0,
            gas: create.gas,
            stack: Vec::new(),
            memory: Vec::new(),
            input: Vec::new(),
            returned: Vec::new(),
            address: create.address,
            caller: create.caller,
            value: create.value,
            is_static: false,
            purpose: Purpose::Create,
            snapshot,
        })
    }

    /// Ends a frame, and undoes what it did if it failed.
    fn finish(&mut self, mut frame: Frame, how: Action) -> Outcome {
        let failure = match how {
            Action::Return(output) => match frame.purpose {
                Purpose::Call { .. } => {
                    return Outcome {
                        success: true,
                        gas_left: frame.gas,
                        output,
                    };
                }
                Purpose::Create => {
                    if self.deposit(&mut frame, output).is_ok() {
                        return Outcome {
                            success: true,
                            gas_left: frame.gas,
                            output: Vec::new(),
                        };
                    }
                    Outcome {
                        success: false,
                        gas_left: 0,
                        output: Vec::new(),
                    }
                }
            },
            Action::Revert(output) => Outcome {
                success: false,
                gas_left: frame.gas,
                output,
            },
            _ => Outcome {
                success: false,
                gas_left: 0,
                output: Vec::new(),
            },
        };
        self.state.revert(&frame.snapshot);
        failure
    }

    /// Stores the code of a new contract.
    fn deposit(&mut self, frame: &mut Frame, code: Vec<u8>) -> Result<(), Halt> {
        // EIP-3541 reserves this first byte.
        if !code.is_empty() && code[0] == 0xef {
            return Err(Halt);
        }
        frame.charge(gas::CODE_BYTE * code.len() as u64)?;
        if code.len() > MAX_CODE_SIZE {
            return Err(Halt);
        }
        self.state.set_code(&frame.address, code);
        Ok(())
    }

    /// Where the account's code points to, by EIP-7702.
    fn delegate_of(&mut self, address: &Address) -> Option<Address> {
        if self.fork < Fork::Prague {
            return None;
        }
        let code = self.state.code_of(address);
        delegated_to(&self.state.code(code).bytes)
    }

    fn access_cost(&mut self, address: &Address) -> u64 {
        if self.state.warm_address(address) {
            gas::WARM_ACCESS
        } else {
            gas::COLD_ACCOUNT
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
        // What doesn't depend on the account is charged before it is read, so
        // that a call that can't pay for it needs less of the state.
        let mut cost = self.access_cost(&to);
        if !value.is_zero() {
            cost += gas::CALL_VALUE;
        }
        frame.charge(cost)?;
        if op == CALL && !value.is_zero() && !self.state.is_alive(&to) {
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

        // At least a 64th of the gas stays here.
        let available = frame.gas - frame.gas / 64;
        let wanted = wanted.saturating_u64();
        let mut sent = if wanted < available {
            wanted
        } else {
            available
        };
        frame.charge(sent)?;
        if !value.is_zero() {
            sent += gas::CALL_STIPEND;
        }
        frame.returned = Vec::new();
        if depth >= DEPTH_LIMIT || self.state.balance(&frame.address) < value {
            frame.gas += sent;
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
        Ok(Some(Call {
            gas: sent,
            code_address,
            is_delegated,
            address,
            caller,
            value: seen_value,
            transfers: op == CALL,
            is_static: frame.is_static || op == STATICCALL,
            input: frame.read(input).to_vec(),
            purpose: Purpose::Call {
                offset: output.start,
                size: output.size,
            },
        }))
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
        let mut cost = gas::CREATE;
        let mut salt = None;
        if op == CREATE2 {
            salt = Some(frame.pop()?);
            cost += cost_of_words(&size, gas::KECCAK_WORD)?;
        }
        if self.fork >= Fork::Shanghai {
            cost += cost_of_words(&size, gas::INIT_CODE_WORD)?;
        }
        let region = frame.region(&offset, &size, cost)?;
        if self.fork >= Fork::Shanghai && region.size > MAX_INIT_CODE_SIZE {
            return Err(Halt);
        }
        if frame.is_static {
            return Err(Halt);
        }
        let code = frame.read(region).to_vec();
        let sent = frame.gas - frame.gas / 64;
        frame.charge(sent)?;
        frame.returned = Vec::new();

        let caller = frame.address;
        let nonce = self.state.nonce(&caller);
        if self.state.balance(&caller) < value || nonce == u64::MAX || depth >= DEPTH_LIMIT {
            frame.gas += sent;
            frame.push(u256::ZERO)?;
            return Ok(None);
        }
        let address = match salt {
            Some(salt) => create2_address(&caller, &salt, &code),
            None => create_address(&caller, nonce),
        };
        self.state.warm_address(&address);
        self.state.set_nonce(&caller, nonce + 1);
        if !self.state.is_vacant(&address) {
            frame.push(u256::ZERO)?;
            return Ok(None);
        }
        Ok(Some(Create {
            gas: sent,
            address,
            caller,
            value,
            code,
        }))
    }

    pub fn self_destruct(&mut self, frame: &mut Frame) -> Result<(), Halt> {
        let heir = frame.pop()?.to_address();
        let own = frame.address;
        if frame.is_static {
            return Err(Halt);
        }
        let balance = self.state.balance(&own);
        let mut cost = gas::SELF_DESTRUCT;
        if !self.state.warm_address(&heir) {
            cost += gas::COLD_ACCOUNT;
        }
        frame.charge(cost)?;
        if !balance.is_zero() && !self.state.is_alive(&heir) {
            frame.charge(gas::NEW_ACCOUNT)?;
        }
        self.state.transfer(&own, &heir, &balance);
        // Since EIP-6780 only a contract that is as young as the transaction
        // goes away.
        if self.fork < Fork::Cancun || self.state.was_created(&own) {
            // This burns what it left to itself.
            self.state.set_balance(&own, u256::ZERO);
            self.state.mark_destroyed(&own);
        }
        Ok(())
    }
}

/// Gives the result of a call to the frame that made it.
fn resume(frame: &mut Frame, outcome: Outcome, purpose: Purpose, address: &Address) {
    frame.gas += outcome.gas_left;
    let result = match purpose {
        Purpose::Call { offset, size } => {
            let mut count = outcome.output.len();
            if count > size {
                count = size;
            }
            frame.memory[offset..offset + count].copy_from_slice(&outcome.output[..count]);
            U256::from_bool(outcome.success)
        }
        Purpose::Create => {
            if outcome.success {
                U256::from_be_slice(address)
            } else {
                u256::ZERO
            }
        }
    };
    frame.returned = outcome.output;
    // The arguments of the call have left room for it.
    frame.stack.push(result);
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

/// The address in an EIP-7702 delegation, if the code is one.
pub fn delegated_to(code: &[u8]) -> Option<Address> {
    if code.len() != 23 || code[0] != 0xef || code[1] != 0x01 || code[2] != 0x00 {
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
