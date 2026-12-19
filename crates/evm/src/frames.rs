// The transactions of EIP-8141, which are made of frames. Some frames prove
// something, some agree to what the transaction does or to pay for it, and the
// others do it.

use u256::U256;

use crate::calls::{Evm, delegated_to, keyless_delegation_to, to_word};
use crate::env::{Block, Fork, Transaction};
use crate::frame::{Frame, cost_of_words};
use crate::gas::Meter;
use crate::interpreter::Action;
use crate::precompiles::is_precompile;
use crate::state::{EMPTY_CODE, Log, Snapshot, State};
use crate::{Address, Halt, Hash, gas, warm_precompiles};

// What a frame is for.
pub const VERIFY: u8 = 1;
pub const SENDER: u8 = 2;
pub const PROOF: u8 = 3;

// What a frame's flags say.
pub const APPROVE_PAYMENT: u8 = 1;
pub const APPROVE_EXECUTION: u8 = 2;
/// Both of them.
pub const APPROVE_SCOPE: u8 = 3;
/// The next frame belongs together with this one: they all succeed, or none has
/// any effect.
pub const ATOMIC_BATCH: u8 = 4;

// How a frame ended.
pub const FAILURE: u8 = 0;
pub const SUCCESS: u8 = 1;
pub const SKIPPED: u8 = 2;

/// The bytes at the start of a proof frame's data: a key and a message.
pub const CLAIM_SIZE: usize = 64;

/// The caller of the frames that don't come from the sender.
const ENTRY_POINT: Address = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xaa,
];
const SECP256K1_VERIFIER: Address = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x81, 0xa1,
];
const SPHINCS_VERIFIER: Address = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x81, 0xa3,
];
const SECP256K1_VERIFIER_GAS: u64 = 3000;
const SPHINCS_VERIFIER_GAS: u64 = 21200;

/// The first bytes of a call by which an account without code asks to delegate.
const SET_DELEGATE: [u8; 4] = [0xca, 0x5e, 0xb5, 0xe1];

#[derive(Clone, Debug)]
pub struct TransactionFrame {
    pub mode: u8,
    pub flags: u8,
    /// Nothing, for the sender.
    pub to: Option<Address>,
    pub gas: u64,
    /// Gas that only pays for what adds to the state.
    pub state_gas: u64,
    pub value: U256,
    pub data: Vec<u8>,
    /// Whether its proof holds, if that was checked before the transaction runs.
    pub is_proved: Option<bool>,
}

/// What a frame transaction has besides the fields that other types have too.
#[derive(Clone, Debug)]
pub struct FrameTransaction {
    pub sender: Address,
    pub nonce: u64,
    /// The most that it can cost in all, with its blobs.
    pub max_fee: U256,
    pub max_priority_fee: U256,
    /// The hash of everything but the proofs.
    pub signature_hash: Hash,
    pub frames: Vec<TransactionFrame>,
}

/// What a frame leaves behind.
#[derive(Clone, Debug)]
pub struct FrameReceipt {
    pub status: u8,
    pub gas: u64,
    pub state_gas: u64,
    pub logs: Vec<Log>,
}

/// The frame under way, with those before it.
#[derive(Clone, Copy)]
pub struct FrameRun<'a> {
    pub transaction: &'a FrameTransaction,
    pub current: usize,
    pub receipts: &'a [FrameReceipt],
    /// What the account that pays has to have.
    pub max_cost: U256,
}

/// Why a transaction isn't valid because of its frames.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FrameError {
    /// A frame of the sender comes before the sender has agreed to it.
    NotApproved,
    /// A proof doesn't hold.
    Proof,
    /// A frame that has to succeed has failed.
    Verification,
    /// Nobody has agreed to pay.
    NoPayer,
}

impl FrameTransaction {
    /// The account that a frame is about.
    fn target(&self, frame: &TransactionFrame) -> Address {
        frame.to.unwrap_or(self.sender)
    }

    /// The key and the message of a proof frame.
    fn claim(&self, frame: &TransactionFrame) -> (Hash, Hash) {
        let mut key = [0u8; 32];
        key.copy_from_slice(&frame.data[..32]);
        let mut message = [0u8; 32];
        message.copy_from_slice(&frame.data[32..CLAIM_SIZE]);
        if message == [0u8; 32] {
            message = self.signature_hash;
        }
        (key, message)
    }

    /// Checks the proofs that the protocol checks itself, which takes no state, so
    /// that it needn't be done while the transaction runs. `spend` gets the gas for
    /// each and says whether to check it now.
    pub fn check_proofs(&mut self, mut spend: impl FnMut(u64) -> bool) {
        let mut i = 0;
        while i < self.frames.len() {
            let frame = &self.frames[i];
            if frame.mode == PROOF && frame.data.len() >= CLAIM_SIZE {
                let verifier = self.target(frame);
                let gas = verifier_gas(&verifier);
                if gas > 0 && frame.gas >= gas && spend(gas) {
                    let is_proved = self.holds(&verifier, frame);
                    self.frames[i].is_proved = Some(is_proved);
                }
            }
            i += 1;
        }
    }

    /// Whether the proof of a frame holds, for a verifier of the protocol.
    fn holds(&self, verifier: &Address, frame: &TransactionFrame) -> bool {
        if let Some(is_proved) = frame.is_proved {
            return is_proved;
        }
        let (key, message) = self.claim(frame);
        let proof = &frame.data[CLAIM_SIZE..];
        if *verifier == SECP256K1_VERIFIER {
            is_key_proof(&key, &message, proof)
        } else {
            is_sphincs_proof(&key, &message, proof)
        }
    }

    /// Whether one of the frames proves this. All proofs were checked before
    /// anything can ask.
    fn has_claim(&self, verifier: &Hash, key: &Hash, message: &Hash) -> bool {
        for frame in &self.frames {
            if frame.mode == PROOF
                && to_word(&self.target(frame)) == *verifier
                && self.claim(frame) == (*key, *message)
            {
                return true;
            }
        }
        false
    }

    /// Whether the account's own key has signed the transaction.
    fn is_signed_by(&self, address: &Address) -> bool {
        self.has_claim(
            &to_word(&SECP256K1_VERIFIER),
            &to_word(address),
            &self.signature_hash,
        )
    }
}

/// Whether the protocol checks this kind of proof itself.
pub fn is_protocol_verifier(fork: Fork, address: &Address) -> bool {
    fork >= Fork::Bogota && (*address == SECP256K1_VERIFIER || *address == SPHINCS_VERIFIER)
}

/// What a check by the protocol costs, or 0 for other verifiers.
fn verifier_gas(verifier: &Address) -> u64 {
    if *verifier == SECP256K1_VERIFIER {
        SECP256K1_VERIFIER_GAS
    } else if *verifier == SPHINCS_VERIFIER {
        SPHINCS_VERIFIER_GAS
    } else {
        0
    }
}

/// What a batch of frames goes back to if one of them fails.
struct Batch {
    first: usize,
    snapshot: Snapshot,
}

/// How a frame ended, where a failure has no effect.
struct Ended {
    success: bool,
    gas_left: u64,
}

const HALTED: Ended = Ended {
    success: false,
    gas_left: 0,
};

struct Runner<'a> {
    state: &'a mut State,
    block: &'a Block,
    fork: Fork,
    transaction: &'a FrameTransaction,
    /// What all frames see of the transaction, but for its origin.
    common: &'a Transaction,
    max_cost: U256,
    receipts: Vec<FrameReceipt>,
}

/// Runs all frames, and returns their receipts. If there is an error, the state
/// has to go back to what it was.
pub fn run_frames(
    state: &mut State,
    block: &Block,
    fork: Fork,
    transaction: &FrameTransaction,
    common: &Transaction,
    max_cost: U256,
) -> Result<Vec<FrameReceipt>, FrameError> {
    state.start_frames(transaction.frames.len());
    state.warm_address(&transaction.sender);
    let mut runner = Runner {
        state,
        block,
        fork,
        transaction,
        common,
        max_cost,
        receipts: Vec::new(),
    };
    runner.run()?;
    if runner.state.approval().payer.is_none() {
        return Err(FrameError::NoPayer);
    }
    let receipts = runner.receipts;
    Ok(with_state_gas(state, receipts))
}

/// Fills in the state gas, which can change after a frame has ended, if a later
/// one undoes what it has paid for.
fn with_state_gas(state: &State, mut receipts: Vec<FrameReceipt>) -> Vec<FrameReceipt> {
    let mut i = 0;
    while i < receipts.len() {
        receipts[i].state_gas = state.state_gas(i);
        i += 1;
    }
    receipts
}

impl<'a> Runner<'a> {
    fn run(&mut self) -> Result<(), FrameError> {
        let mut batch: Option<Batch> = None;
        let mut is_skipping = false;
        let mut index = 0;
        while index < self.transaction.frames.len() {
            let transaction = self.transaction;
            let frame = &transaction.frames[index];
            let is_last = frame.flags & ATOMIC_BATCH == 0;
            if is_skipping {
                self.end(SKIPPED, 0, Vec::new());
                if is_last {
                    is_skipping = false;
                }
                index += 1;
                continue;
            }
            if !is_last && batch.is_none() {
                batch = Some(Batch {
                    first: index,
                    snapshot: self.state.snapshot(),
                });
            }
            if frame.mode == SENDER && !self.state.approval().execution {
                return Err(FrameError::NotApproved);
            }
            self.state.clear_transient();
            self.state.set_pool(frame.state_gas);
            if frame.mode == PROOF {
                if !self.proves(index, frame) {
                    return Err(FrameError::Proof);
                }
                self.end(SUCCESS, frame.gas, Vec::new());
                index += 1;
                continue;
            }

            let ended = self.run_frame(index, frame);
            let logs = self.state.take_logs();
            if ended.success {
                self.state
                    .set_state_gas(index, frame.state_gas - self.state.pool());
                self.end(SUCCESS, frame.gas - ended.gas_left, logs);
            } else {
                if frame.mode == VERIFY {
                    return Err(FrameError::Verification);
                }
                self.end(FAILURE, frame.gas - ended.gas_left, Vec::new());
                if let Some(batch) = &batch {
                    self.state.revert(&batch.snapshot);
                    let mut i = batch.first;
                    while i <= index {
                        self.receipts[i].logs = Vec::new();
                        i += 1;
                    }
                    is_skipping = !is_last;
                }
                if is_skipping {
                    batch = None;
                }
            }
            if is_last {
                batch = None;
            }
            index += 1;
        }
        Ok(())
    }

    fn end(&mut self, status: u8, gas: u64, logs: Vec<Log>) {
        self.receipts.push(FrameReceipt {
            status,
            gas,
            state_gas: 0,
            logs,
        });
    }

    /// Runs some code for a frame.
    fn call(
        &mut self,
        index: usize,
        caller: Address,
        to: Address,
        frame: &TransactionFrame,
        input: Vec<u8>,
        gas: Meter,
    ) -> Result<Ended, Halt> {
        let common = Transaction {
            origin: caller,
            ..self.common.clone()
        };
        let outcome = Evm {
            state: &mut *self.state,
            block: self.block,
            transaction: &common,
            fork: self.fork,
            frames: Some(FrameRun {
                transaction: self.transaction,
                current: index,
                receipts: &self.receipts,
                max_cost: self.max_cost,
            }),
        }
        .call(
            caller,
            to,
            frame.value,
            input,
            gas,
            frame.mode == VERIFY || frame.mode == PROOF,
        )?;
        Ok(Ended {
            success: outcome.success,
            gas_left: outcome.gas.left,
        })
    }

    /// Whether the proof of a frame holds.
    fn proves(&mut self, index: usize, frame: &TransactionFrame) -> bool {
        let verifier = self.transaction.target(frame);
        let is_known = is_protocol_verifier(self.fork, &verifier);
        let is_precompile = is_precompile(self.fork, &verifier);
        let mut gas = Meter::new(frame.gas, 0);
        let cost = if is_known || is_precompile {
            gas::WARM_ACCESS
        } else {
            gas::cold_account(self.fork)
        };
        if gas.charge(cost).is_err() || is_precompile {
            return false;
        }
        if is_known {
            return gas.charge(verifier_gas(&verifier)).is_ok()
                && self.transaction.holds(&verifier, frame);
        }
        let (key, message) = self.transaction.claim(frame);
        let proof = &frame.data[CLAIM_SIZE..];
        let code = self.state.code_of(&verifier);
        let bytes = &self.state.code(code).bytes;
        if bytes.is_empty() || delegated_to(self.fork, bytes).is_some() {
            return false;
        }
        let mut input = key.to_vec();
        input.extend_from_slice(&message);
        input.extend_from_slice(proof);
        let snapshot = self.state.snapshot();
        warm_precompiles(self.state, self.fork);
        let ended = self.call(index, ENTRY_POINT, verifier, frame, input, gas);
        // It can't have changed anything but what costs less from now on.
        self.state.revert(&snapshot);
        match ended {
            Ok(ended) => ended.success,
            Err(Halt) => false,
        }
    }

    /// Runs a frame that isn't a proof. If it fails, it has no effect.
    fn run_frame(&mut self, index: usize, frame: &TransactionFrame) -> Ended {
        let snapshot = self.state.snapshot();
        let ended = match self.enter_frame(index, frame) {
            Ok(ended) => ended,
            Err(Halt) => HALTED,
        };
        if !ended.success {
            self.state.revert(&snapshot);
        }
        ended
    }

    fn enter_frame(&mut self, index: usize, frame: &TransactionFrame) -> Result<Ended, Halt> {
        let sender = self.transaction.sender;
        let target = self.transaction.target(frame);
        self.state.warm_address(&self.block.coinbase);
        warm_precompiles(self.state, self.fork);
        let mut gas = Meter::new(frame.gas, 0);
        gas.charge(if self.state.warm_address(&target) {
            gas::WARM_ACCESS
        } else {
            gas::cold_account(self.fork)
        })?;

        let has_code = self.state.code_of(&target) != EMPTY_CODE
            || is_protocol_verifier(self.fork, &target)
            || is_precompile(self.fork, &target);
        if frame.mode == VERIFY && !has_code {
            // An account without code agrees if its key has signed.
            let scope = frame.flags & APPROVE_SCOPE;
            let success = frame.data.is_empty()
                && self.transaction.is_signed_by(&target)
                && approve(self.state, self.transaction, &self.max_cost, frame, scope)?;
            return Ok(Ended {
                success,
                gas_left: gas.left,
            });
        }
        let caller = if frame.mode == SENDER {
            sender
        } else {
            ENTRY_POINT
        };
        if !frame.value.is_zero() && self.state.balance(&caller) < frame.value {
            return Ok(Ended {
                success: false,
                gas_left: gas.left,
            });
        }
        let is_empty = self.state.code_of(&target) == EMPTY_CODE;
        if frame.mode == SENDER
            && target == sender
            && is_empty
            && frame.data.len() >= 4
            && frame.data[..4] == SET_DELEGATE
        {
            return self.set_delegate(frame, gas);
        }
        self.call(index, caller, target, frame, frame.data.clone(), gas)
    }

    /// Makes the sender's account delegate to another one, and turns off its
    /// key.
    fn set_delegate(&mut self, frame: &TransactionFrame, mut gas: Meter) -> Result<Ended, Halt> {
        let sender = self.transaction.sender;
        let mut target = [0u8; 20];
        let is_whole = frame.data.len() == 24;
        if is_whole {
            target.copy_from_slice(&frame.data[4..]);
        }
        if !is_whole || target == [0u8; 20] || !self.transaction.is_signed_by(&sender) {
            return Ok(Ended {
                success: false,
                gas_left: gas.left,
            });
        }
        if !self.state.is_alive(&sender) {
            self.state.charge_pool(gas::NEW_ACCOUNT_STATE)?;
        }
        gas.charge(gas::ACCOUNT_WRITE)?;
        self.state.charge_pool(gas::NEW_DELEGATION_STATE)?;
        self.state.set_code(&sender, keyless_delegation_to(&target));
        Ok(Ended {
            success: true,
            gas_left: gas.left,
        })
    }
}

/// Agrees to what `scope` says, on behalf of the frame's account. Returns
/// whether that is allowed.
fn approve(
    state: &mut State,
    transaction: &FrameTransaction,
    max_cost: &U256,
    frame: &TransactionFrame,
    scope: u8,
) -> Result<bool, Halt> {
    let target = transaction.target(frame);
    let mut approval = state.approval();
    if scope == 0 || scope & !(frame.flags & APPROVE_SCOPE) != 0 {
        return Ok(false);
    }
    if scope & APPROVE_EXECUTION != 0 {
        if approval.execution || target != transaction.sender {
            return Ok(false);
        }
        approval.execution = true;
    }
    if scope & APPROVE_PAYMENT == 0 {
        state.set_approval(approval);
        return Ok(true);
    }
    if approval.payer.is_some() || !approval.execution {
        return Ok(false);
    }
    let rest = match state.balance(&target).checked_sub(max_cost) {
        Some(rest) => rest,
        None => return Ok(false),
    };
    approval.payer = Some(target);
    state.set_approval(approval);
    if !state.is_alive(&transaction.sender) {
        state.charge_pool(gas::NEW_ACCOUNT_STATE)?;
    }
    let nonce = state.nonce(&transaction.sender);
    state.set_nonce(&transaction.sender, nonce + 1);
    state.set_balance(&target, rest);
    Ok(true)
}

/// Whether `proof` is a signature of `message` by the key whose address is
/// `key`.
fn is_key_proof(key: &Hash, message: &Hash, proof: &[u8]) -> bool {
    if proof.len() != 65 || proof[0] > 1 {
        return false;
    }
    let mut r = [0u8; 32];
    r.copy_from_slice(&proof[1..33]);
    let mut s = [0u8; 32];
    s.copy_from_slice(&proof[33..]);
    if !curves::is_low_s(&s) {
        return false;
    }
    match curves::recover(message, &r, &s, proof[0] == 1) {
        Some(public) => {
            let mut address = hashes::keccak256(&public);
            address[..12].fill(0);
            address == *key
        }
        None => false,
    }
}

/// The same for a leanSPHINCS signature, which comes after its public key. Here
/// `key` is the public key's hash.
fn is_sphincs_proof(key: &Hash, message: &Hash, proof: &[u8]) -> bool {
    if proof.len() != sphincs::PUBLIC_KEY_SIZE + sphincs::SIGNATURE_SIZE {
        return false;
    }
    let (public, signature) = proof.split_at(sphincs::PUBLIC_KEY_SIZE);
    if hashes::keccak256(public) != *key {
        return false;
    }
    let mut padded = [0u8; sphincs::MESSAGE_SIZE];
    padded[..32].copy_from_slice(message);
    sphincs::verify(public, &padded, signature)
}

// The instructions about frames.

impl<'a> Evm<'a> {
    /// Whether this checks a proof, which must not depend on anything but the
    /// proof itself.
    pub fn is_pure(&self) -> bool {
        match &self.frames {
            Some(run) => run.transaction.frames[run.current].mode == PROOF,
            None => false,
        }
    }

    /// APPROVE.
    pub fn approve(&mut self, frame: &mut Frame) -> Result<Action, Halt> {
        let offset = frame.pop()?;
        let size = frame.pop()?;
        let scope = frame.pop()?;
        let region = frame.region(&offset, &size, 0)?;
        let run = self.frames.ok_or(Halt)?;
        let current = &run.transaction.frames[run.current];
        let scope = match scope.to_u64() {
            Some(scope) if scope <= APPROVE_SCOPE as u64 => scope as u8,
            _ => return Ok(Action::Revert(Vec::new())),
        };
        if frame.address != run.transaction.target(current)
            || !approve(self.state, run.transaction, &run.max_cost, current, scope)?
        {
            return Ok(Action::Revert(Vec::new()));
        }
        Ok(Action::Return(frame.read(region).to_vec()))
    }

    /// TXPARAM, FRAMEDATALOAD, FRAMEDATACOPY, FRAMEPARAM and HASCLAIM.
    pub fn frame_values(&mut self, frame: &mut Frame, op: u8) -> Result<(), Halt> {
        let run = self.frames.ok_or(Halt)?;
        match op {
            0xb0 => {
                frame.charge(gas::BASE)?;
                let index = frame.pop()?;
                let value = self.transaction_value(&run, &index)?;
                frame.push(value)
            }
            0xb1 => {
                frame.charge(gas::VERY_LOW)?;
                let offset = frame.pop()?;
                let index = frame.pop()?;
                let data = frame_data(&run, &index)?;
                let mut word = [0u8; 32];
                let whole = crate::frame::Region { start: 0, size: 32 };
                crate::frame::copy_padded(&mut word, whole, data, &offset);
                frame.push(U256::from_be_slice(&word))
            }
            0xb2 => {
                let to = frame.pop()?;
                let from = frame.pop()?;
                let size = frame.pop()?;
                let index = frame.pop()?;
                let cost = gas::VERY_LOW + cost_of_words(&size, gas::COPY_WORD)?;
                let region = frame.region(&to, &size, cost)?;
                frame.copy_in(region, frame_data(&run, &index)?, &from);
                Ok(())
            }
            0xb3 => {
                frame.charge(gas::BASE)?;
                let index = frame.pop()?;
                let parameter = frame.pop()?;
                let value = self.frame_value(&run, &index, &parameter)?;
                frame.push(value)
            }
            0xb4 => {
                frame.charge(gas::VERY_LOW)?;
                let verifier = frame.pop()?.to_be_bytes();
                let key = frame.pop()?.to_be_bytes();
                let message = frame.pop()?.to_be_bytes();
                let found = run.transaction.has_claim(&verifier, &key, &message);
                frame.push(U256::from_bool(found))
            }
            _ => Err(Halt),
        }
    }

    fn transaction_value(&self, run: &FrameRun, index: &U256) -> Result<U256, Halt> {
        let transaction = run.transaction;
        Ok(match index.to_u64() {
            Some(0x00) => U256::from_u64(6),
            Some(0x01) => U256::from_u64(transaction.nonce),
            Some(0x02) => U256::from_be_slice(&transaction.sender),
            Some(0x03) => transaction.max_priority_fee,
            Some(0x04) => transaction.max_fee,
            Some(0x07) => U256::from_u64(self.transaction.blob_hashes.len() as u64),
            Some(0x08) => U256::from_be_slice(&transaction.signature_hash),
            Some(0x09) => U256::from_u64(transaction.frames.len() as u64),
            Some(0x0a) => U256::from_u64(run.current as u64),
            Some(0x0b) => U256::from_u64(self.state.pool()),
            _ => return Err(Halt),
        })
    }

    fn frame_value(&self, run: &FrameRun, index: &U256, parameter: &U256) -> Result<U256, Halt> {
        let index = index.saturating_u64();
        if index >= run.transaction.frames.len() as u64 {
            return Err(Halt);
        }
        let index = index as usize;
        let frame = &run.transaction.frames[index];
        let parameter = parameter.saturating_u64();
        // Only a frame that has ended has these.
        if (parameter == 0x05 || parameter == 0x0a || parameter == 0x0b) && index >= run.current {
            return Err(Halt);
        }
        Ok(match parameter {
            0x00 => U256::from_be_slice(&run.transaction.target(frame)),
            0x01 => U256::from_u64(frame.gas),
            0x02 => U256::from_u64(frame.mode as u64),
            0x03 => U256::from_u64(frame.flags as u64),
            0x04 => U256::from_u64(frame.data.len() as u64),
            0x05 => U256::from_u64(run.receipts[index].status as u64),
            0x06 => U256::from_u64((frame.flags & APPROVE_SCOPE) as u64),
            0x07 => U256::from_bool(frame.flags & ATOMIC_BATCH != 0),
            0x08 => frame.value,
            0x09 => U256::from_u64(frame.state_gas),
            0x0a => U256::from_u64(run.receipts[index].gas),
            0x0b => U256::from_u64(self.state.state_gas(index)),
            _ => return Err(Halt),
        })
    }

    /// SETSELFDELEGATE, from EIP-7851. The code changes when the whole call
    /// ends.
    pub fn set_self_delegate(&mut self, frame: &mut Frame) -> Result<(), Halt> {
        let target = frame.pop()?.to_address();
        if frame.is_static {
            return Err(Halt);
        }
        let place = self.state.code_of(&frame.address);
        let code = self.state.code(place).bytes.clone();
        if delegated_to(self.fork, &code).is_none() || target == [0u8; 20] {
            return Err(Halt);
        }
        let is_same = match self.state.next_delegation(&frame.address) {
            Some(next) => next == target,
            None => code == keyless_delegation_to(&target),
        };
        frame.charge(if is_same {
            gas::WARM_ACCESS
        } else {
            gas::WARM_ACCESS + gas::ACCOUNT_WRITE
        })?;
        self.state.set_next_delegation(&frame.address, &target);
        Ok(())
    }
}

/// The data of a frame, which a proof can neither read nor offer.
fn frame_data<'a>(run: &FrameRun<'a>, index: &U256) -> Result<&'a [u8], Halt> {
    let index = index.saturating_u64();
    let frames = &run.transaction.frames;
    if frames[run.current].mode == PROOF || index >= frames.len() as u64 {
        return Err(Halt);
    }
    let frame = &frames[index as usize];
    if frame.mode == PROOF {
        return Err(Halt);
    }
    Ok(&frame.data)
}
