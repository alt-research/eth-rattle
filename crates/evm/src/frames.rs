// The transactions of EIP-8141, which are made of frames. Some frames prove
// something, some agree to what the transaction does or to pay for it, and the
// others do it.

use u256::U256;

use crate::calls::{Evm, delegated_to, keyless_delegation_to, to_word, transfer};
use crate::env::{Block, Fork, Transaction};
use crate::frame::{Frame, cost_of_words};
use crate::gas::Meter;
use crate::interpreter::Action;
use crate::precompiles::is_precompile;
use crate::state::{EMPTY_CODE, Log, Snapshot, State};
use crate::trace::TracedCall;
use crate::{Address, Halt, Hash, gas, warm_precompiles};

// What a frame is for.
pub const VERIFY: u8 = 1;
pub const SENDER: u8 = 2;
pub const PROOF: u8 = 3;
/// Reserved for the isolated mode-5 draft interpreter.
pub const DEP_VERIFY: u8 = 5;

// What a frame's flags say.
pub const APPROVE_PAYMENT: u8 = 1;
pub const APPROVE_EXECUTION: u8 = 2;
/// Both of them.
pub const APPROVE_SCOPE: u8 = 3;
/// The next frame belongs together with this one: they all succeed, or none has
/// any effect.
pub const ATOMIC_BATCH: u8 = 4;

/// The flag of a frame whose proof isn't there, as in the message that the proofs
/// are about. Only a transaction in a block may have it, with EIP-8288.
pub const ELIDED: u8 = 0x40;

// How a frame ended.
pub const FAILURE: u8 = 0;
pub const SUCCESS: u8 = 1;
pub const SKIPPED: u8 = 2;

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

/// Who delegates to this address has the same rules as an account without code,
/// since hegota-devnet-1.
const DEFAULT_ACCOUNT: Address = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x81, 0x41,
];

// EIP-8141 gives each operation of the default code one byte since hegota-devnet-1.
const OLD_SET_DELEGATE: [u8; 4] = [0xca, 0x5e, 0xb5, 0xe1];
const SET_DELEGATE: u8 = 0;
const SET_KEY: u8 = 1;
const VOUCH: u8 = 2;

/// The first of the slots with that key.
const KEY_SLOT: Hash = [
    0x4c, 0xf1, 0x10, 0xaf, 0x06, 0x14, 0xb7, 0xab, 0xfd, 0xf5, 0xbf, 0xd6, 0x05, 0x16, 0xd2, 0xaf,
    0x65, 0x41, 0xbc, 0x1d, 0x8b, 0xea, 0x93, 0x8b, 0x41, 0x79, 0xb8, 0xd8, 0xc4, 0x95, 0xc5, 0x00,
];
/// The longest key that fits into two slots, after the verifier's address and
/// the key's length.
const SHORT_KEY: usize = 43;

// How long a key or a message can be, and the two lengths of the signature hash.
const LEAST_PART: usize = 32;
const MOST_PART: usize = 64;
const HASH: usize = 32;
const WIDE_HASH: usize = 40;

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
    /// How many bytes of a proof come after the data in the transaction, but aren't here.
    /// The block that this one is in has a proof for all such frames (EIP-8288).
    pub left_out: usize,
    /// Whether its proof holds, if that was checked before the transaction runs.
    pub is_proved: Option<bool>,
}

impl TransactionFrame {
    /// Its flags and its data as they are in the transaction.
    pub fn as_encoded(&self) -> (u8, Vec<u8>) {
        let mut data = self.data.clone();
        if self.left_out == 0 {
            return (self.flags, data);
        }
        data.extend_from_slice(&(self.left_out as u32).to_be_bytes());
        (self.flags | ELIDED, data)
    }

    /// How many bytes of data it has, with a proof that isn't here.
    pub fn size(&self) -> usize {
        self.data.len() + self.left_out
    }
}

/// How many bytes a message and a key of leanSPHINCS have together.
pub const SIGNED: usize = 80;
/// A message and then the key that has signed it, in the order that EIP-8288 sorts them.
pub type Signed = [u8; SIGNED];

/// What a frame transaction has besides the fields that other types have too.
#[derive(Clone, Debug)]
pub struct FrameTransaction {
    pub sender: Address,
    pub nonce: u64,
    /// The most that it can cost in all, with its blobs.
    pub max_fee: U256,
    pub max_priority_fee: U256,
    /// The hash of everything but the proofs. On hegota-devnet-0 it has only 32
    /// bytes, with zeros after them.
    pub signature_hash: [u8; WIDE_HASH],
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
    /// Policy only. Block execution never sets this flag.
    pub public_validation: bool,
    pub transaction: &'a FrameTransaction,
    pub current: usize,
    pub claims: &'a [Claim],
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

/// What a proof frame proves, and who checks that.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Claim {
    verifier: Address,
    /// A key and a message, since hegota-devnet-1 after the length of each.
    bytes: Vec<u8>,
}

/// Where the parts of the claim are that these bytes start with, if they do: the
/// starts of the key and of the message, and the end.
fn claim_parts(fork: Fork, data: &[u8]) -> Option<(usize, usize, usize)> {
    let mut start = 0;
    let mut key = HASH;
    let mut message = HASH;
    if fork >= Fork::Bogota1 {
        if data.len() < 2 {
            return None;
        }
        start = 2;
        key = data[0] as usize;
        message = data[1] as usize;
    }
    if key < LEAST_PART || key > MOST_PART || message < LEAST_PART || message > MOST_PART {
        return None;
    }
    let end = start + key + message;
    if data.len() < end || is_zero(&data[start..start + key]) {
        return None;
    }
    Some((start, start + key, end))
}

/// The size of the claim at the start of a proof frame's data, if it can be one.
pub fn claim_size(fork: Fork, data: &[u8]) -> Option<usize> {
    let (_, _, end) = claim_parts(fork, data)?;
    Some(end)
}

fn is_zero(bytes: &[u8]) -> bool {
    for byte in bytes {
        if *byte != 0 {
            return false;
        }
    }
    true
}

/// A key of at most 64 bytes with a message, in the form of a claim.
fn join_claim(fork: Fork, key: &[u8], message: &[u8]) -> Vec<u8> {
    let mut claim = Vec::new();
    if fork >= Fork::Bogota1 {
        claim.push(key.len() as u8);
        claim.push(message.len() as u8);
    }
    claim.extend_from_slice(key);
    claim.extend_from_slice(message);
    claim
}

impl FrameTransaction {
    /// The account that a frame is about.
    fn target(&self, frame: &TransactionFrame) -> Address {
        frame.to.unwrap_or(self.sender)
    }

    /// The claim that these bytes start with. A message of zeros that is as long
    /// as a signature hash stands for that hash.
    fn resolve(&self, fork: Fork, data: &[u8]) -> Option<Vec<u8>> {
        let (_, start, end) = claim_parts(fork, data)?;
        let mut claim = data[..end].to_vec();
        let size = end - start;
        if (size == HASH || size == WIDE_HASH) && is_zero(&data[start..end]) {
            claim[start..].copy_from_slice(&self.signature_hash[..size]);
        }
        Some(claim)
    }

    /// The EIP-7851 default account is resolved by the protocol.
    pub fn uses_protocol_default(fork: Fork, code: &[u8]) -> bool {
        fork >= Fork::Bogota1 && code == keyless_delegation_to(&DEFAULT_ACCOUNT)
    }

    /// Checks the proofs that the protocol checks itself, which takes no state, so
    /// that it needn't be done while the transaction runs. `spend` gets the gas for
    /// each and says whether to check it now.
    pub fn check_proofs(&mut self, fork: Fork, mut spend: impl FnMut(u64) -> bool) {
        let mut i = 0;
        while i < self.frames.len() {
            let frame = &self.frames[i];
            if frame.mode == PROOF && frame.is_proved.is_none() {
                let verifier = self.target(frame);
                let gas = verifier_gas(fork, &verifier);
                if let Some(claim) = self.resolve(fork, &frame.data) {
                    // The PROOF frame pays for warm access before the protocol verifier.
                    // Reject an underfunded proof even when the precheck budget is spent.
                    if fork >= Fork::Bogota8288 && gas > 0 && frame.gas < gas::WARM_ACCESS + gas {
                        self.frames[i].is_proved = Some(false);
                        return;
                    } else if gas > 0 && frame.gas >= gas && spend(gas) {
                        let is_proved = holds(fork, &verifier, frame, &claim);
                        self.frames[i].is_proved = Some(is_proved);
                        if !is_proved {
                            return;
                        }
                    }
                }
            }
            i += 1;
        }
    }

    /// Whether the proof of a frame can be a part of a block's one proof, by EIP-8288. That
    /// needs a signature of leanSPHINCS with a claim of the right form.
    pub fn can_leave_out(&self, fork: Fork, frame: &TransactionFrame) -> bool {
        if fork < Fork::Bogota8288 || frame.mode != PROOF {
            return false;
        }
        if frame.flags != 0 || frame.state_gas != 0 || !frame.value.is_zero() {
            return false;
        }
        let scheme = sphincs::BITS_160;
        let is_whole = match claim_parts(fork, &frame.data) {
            Some((key, message, end)) => {
                message - key == scheme.key_size()
                    && end - message == scheme.message_size()
                    && frame.size() - end == scheme.signature_size()
            }
            None => false,
        };
        let gas = gas::WARM_ACCESS + sphincs_verifier_gas(fork);
        is_whole && self.target(frame) == SPHINCS_VERIFIER && frame.gas >= gas
    }

    /// What the signature of such a frame says: a message and the key that has signed it.
    pub fn signed_by(&self, fork: Fork, frame: &TransactionFrame) -> Option<Signed> {
        if !self.can_leave_out(fork, frame) {
            return None;
        }
        let claim = self.resolve(fork, &frame.data)?;
        let (key, message, end) = claim_parts(fork, &claim)?;
        let mut out = [0u8; SIGNED];
        let size = end - message;
        out[..size].copy_from_slice(&claim[message..end]);
        out[size..].copy_from_slice(&claim[key..message]);
        Some(out)
    }

    /// What all proof frames prove. Each of them has to be valid.
    fn claims(&self, fork: Fork) -> Option<Vec<Claim>> {
        let mut claims = Vec::new();
        for frame in &self.frames {
            if frame.mode == PROOF {
                claims.push(Claim {
                    verifier: self.target(frame),
                    bytes: self.resolve(fork, &frame.data)?,
                });
            }
        }
        Some(claims)
    }
}

/// Whether one of the frames proves this. All proofs were checked before
/// anything can ask.
fn has_claim(claims: &[Claim], verifier: &Address, bytes: &[u8]) -> bool {
    for claim in claims {
        if claim.verifier == *verifier && claim.bytes == bytes {
            return true;
        }
    }
    false
}

/// Whether the protocol itself is the one who checks proofs at this address, for
/// the signatures that EIP-8141 has a lower price for.
pub fn is_signature_verifier(address: &Address) -> bool {
    *address == SECP256K1_VERIFIER || *address == SPHINCS_VERIFIER
}

/// Whether the protocol checks this kind of proof itself.
pub fn is_protocol_verifier(fork: Fork, address: &Address) -> bool {
    fork >= Fork::Bogota && is_signature_verifier(address)
}

/// What a check by the protocol costs, or 0 for other verifiers.
fn verifier_gas(fork: Fork, verifier: &Address) -> u64 {
    if *verifier == SECP256K1_VERIFIER {
        SECP256K1_VERIFIER_GAS
    } else if *verifier == SPHINCS_VERIFIER {
        sphincs_verifier_gas(fork)
    } else {
        0
    }
}

/// Whether the proof of a frame holds, for a verifier of the protocol. The frame's data
/// starts with as many bytes as the claim has.
fn holds(fork: Fork, verifier: &Address, frame: &TransactionFrame, claim: &[u8]) -> bool {
    if let Some(is_proved) = frame.is_proved {
        return is_proved;
    }
    let proof = &frame.data[claim.len()..];
    if *verifier == SECP256K1_VERIFIER {
        is_key_proof(fork, claim, proof)
    } else {
        is_sphincs_proof(fork, claim, proof)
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
    public_validation: bool,
    stop_at_payment: bool,
    state: &'a mut State,
    block: &'a Block,
    fork: Fork,
    transaction: &'a FrameTransaction,
    /// What all frames see of the transaction, but for its origin.
    common: &'a Transaction,
    max_cost: U256,
    claims: Vec<Claim>,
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
    run(state, block, fork, transaction, common, max_cost, None)
}

/// Check a pool prefix with the entire original transaction visible to FRAMEPARAM.
/// The private builder can accept a wider prefix than the public network.
pub fn validate_prefix(
    state: &mut State,
    block: &Block,
    fork: Fork,
    transaction: &FrameTransaction,
    common: &Transaction,
    public: bool,
) -> Result<Vec<FrameReceipt>, FrameError> {
    run(
        state,
        block,
        fork,
        transaction,
        common,
        transaction.max_fee,
        Some(public),
    )
}

fn run(
    state: &mut State,
    block: &Block,
    fork: Fork,
    transaction: &FrameTransaction,
    common: &Transaction,
    max_cost: U256,
    prefix: Option<bool>,
) -> Result<Vec<FrameReceipt>, FrameError> {
    state.start_frames(transaction.frames.len());
    state.warm_address(&transaction.sender);
    let claims = transaction.claims(fork).ok_or(FrameError::Proof)?;
    let mut runner = Runner {
        stop_at_payment: prefix.is_some(),
        public_validation: prefix == Some(true),
        state,
        block,
        fork,
        transaction,
        common,
        max_cost,
        claims,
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
            if frame.mode == DEP_VERIFY {
                // The draft adapter sets this only after checking the entire
                // statement. An ordinary transaction cannot declare mode 5.
                if frame.is_proved != Some(true) || self.fork != Fork::Bogota9000 {
                    return Err(FrameError::Proof);
                }
                self.end(SUCCESS, frame.gas, Vec::new());
                index += 1;
                continue;
            }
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
            if self.public_validation && !ended.success {
                return Err(FrameError::Verification);
            }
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
            if self.stop_at_payment && self.state.approval().payer.is_some() {
                break;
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
        let is_static = frame.mode == VERIFY || frame.mode == PROOF;
        if let Some(trace) = &mut self.state.trace {
            let op = if is_static { 0xfa } else { 0xf1 };
            trace.touch(&to);
            let call = TracedCall::new(op, caller, Some(to), frame.value, gas.left);
            trace.enter(call, &input);
        }
        let outcome = Evm {
            state: &mut *self.state,
            block: self.block,
            transaction: &common,
            fork: self.fork,
            frames: Some(FrameRun {
                // The pool has checked the exact expiry runtime. Only that contract
                // can inspect TIMESTAMP during public validation.
                public_validation: self.public_validation
                    && !(frame.mode == VERIFY && frame.flags == 0),
                transaction: self.transaction,
                current: index,
                claims: &self.claims,
                receipts: &self.receipts,
                max_cost: self.max_cost,
            }),
        }
        .call(caller, to, frame.value, input, gas, is_static);
        if let Some(trace) = &mut self.state.trace {
            match &outcome {
                Ok(outcome) => trace.leave(outcome.success, outcome.gas.left, &outcome.output),
                Err(Halt) => trace.leave(false, 0, &[]),
            }
        }
        let outcome = outcome?;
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
        let input = match self.transaction.resolve(self.fork, &frame.data) {
            Some(claim) => claim,
            None => return false,
        };
        if is_known {
            return gas.charge(verifier_gas(self.fork, &verifier)).is_ok()
                && holds(self.fork, &verifier, frame, &input);
        }
        let mut input = input;
        let proof = &frame.data[input.len()..];
        let code = self.state.code_of(&verifier);
        let bytes = &self.state.code(code).bytes;
        if bytes.is_empty() || delegated_to(self.fork, bytes).is_some() {
            return false;
        }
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

        let is_empty = self.state.code_of(&target) == EMPTY_CODE;
        let has_default_code = (is_empty || self.is_keyed(&target))
            && !is_protocol_verifier(self.fork, &target)
            && !is_precompile(self.fork, &target);
        if frame.mode == VERIFY && has_default_code {
            // An account without code agrees if its key has signed.
            let scope = frame.flags & APPROVE_SCOPE;
            let success = scope != 0
                && frame.data.is_empty()
                && self.is_signed_by(&target, &mut gas)?
                && approve(self.state, self.transaction, &self.max_cost, frame, scope)?;
            return Ok(end(success, &gas));
        }
        let caller = if frame.mode == SENDER {
            sender
        } else {
            ENTRY_POINT
        };
        if !frame.value.is_zero() && self.state.balance(&caller) < frame.value {
            return Ok(end(false, &gas));
        }
        if frame.mode == SENDER && target == sender && has_default_code && !frame.data.is_empty() {
            let data = &frame.data;
            if self.fork >= Fork::Bogota1 {
                match data[0] {
                    SET_DELEGATE => return self.set_delegate(&data[1..], gas),
                    SET_KEY => return self.set_key(index, &data[1..], gas),
                    VOUCH => return self.vouch(&data[1..], gas),
                    _ => {}
                }
            } else if data.len() >= 4 && data[..4] == OLD_SET_DELEGATE {
                return self.set_delegate(&data[4..], gas);
            }
        }
        if has_default_code && !is_empty {
            // Nothing runs, and nothing looks at the account it delegates to.
            transfer(self.state, self.fork, &caller, &target, &frame.value);
            return Ok(end(true, &gas));
        }
        self.call(index, caller, target, frame, frame.data.clone(), gas)
    }

    /// Only an account that turned off its first key uses the default code.
    /// An ordinary EIP-7702 delegation to the same address follows it as usual.
    fn is_keyed(&mut self, address: &Address) -> bool {
        let code = self.state.code_of(address);
        FrameTransaction::uses_protocol_default(self.fork, &self.state.code(code).bytes)
    }

    /// Reads one of the slots with an account's key, for the price of SLOAD.
    fn load_key(
        &mut self,
        address: &Address,
        index: u64,
        gas: &mut Meter,
    ) -> Result<[u8; 32], Halt> {
        let slot = key_slot(index);
        gas.charge(if self.state.warm_slot(address, &slot) {
            gas::WARM_ACCESS
        } else {
            gas::COLD_SLOT
        })?;
        Ok(self.state.slot(address, &slot).to_be_bytes())
    }

    /// Whether the key of an account without code of its own has signed the
    /// transaction.
    fn is_signed_by(&mut self, address: &Address, gas: &mut Meter) -> Result<bool, Halt> {
        if !self.is_keyed(address) {
            return Ok(self.proves_key(&SECP256K1_VERIFIER, &to_word(address)));
        }
        let mut record = self.load_key(address, 0, gas)?.to_vec();
        record.extend_from_slice(&self.load_key(address, 1, gas)?);
        let size = record[20] as usize;
        if size < LEAST_PART || size > MOST_PART {
            return Ok(false);
        }
        if size > SHORT_KEY {
            record.extend_from_slice(&self.load_key(address, 2, gas)?);
        }
        let mut verifier = [0u8; 20];
        verifier.copy_from_slice(&record[..20]);
        Ok(self.proves_key(&verifier, &record[21..21 + size]))
    }

    /// Whether a key of this verifier has signed the transaction, by either of its
    /// two hashes.
    fn proves_key(&self, verifier: &Address, key: &[u8]) -> bool {
        let hash = &self.transaction.signature_hash;
        let short = join_claim(self.fork, key, &hash[..HASH]);
        if has_claim(&self.claims, verifier, &short) {
            return true;
        }
        self.fork >= Fork::Bogota1
            && has_claim(&self.claims, verifier, &join_claim(self.fork, key, hash))
    }

    /// Makes the sender's account delegate to another one, and turns off its
    /// first key.
    fn set_delegate(&mut self, data: &[u8], mut gas: Meter) -> Result<Ended, Halt> {
        let sender = self.transaction.sender;
        if data.len() != 20 {
            return Ok(end(false, &gas));
        }
        let mut target = [0u8; 20];
        target.copy_from_slice(data);
        if target == [0u8; 20]
            || (target == DEFAULT_ACCOUNT && self.fork >= Fork::Bogota1)
            || !self.is_signed_by(&sender, &mut gas)?
        {
            return Ok(end(false, &gas));
        }
        self.write_delegation(&target, &mut gas)?;
        Ok(end(true, &gas))
    }

    fn write_delegation(&mut self, target: &Address, gas: &mut Meter) -> Result<(), Halt> {
        let sender = self.transaction.sender;
        if !self.state.is_alive(&sender) {
            self.state.charge_pool(gas::NEW_ACCOUNT_STATE)?;
        }
        gas.charge(gas::ACCOUNT_WRITE)?;
        if self.state.code_of(&sender) == EMPTY_CODE {
            self.state.charge_pool(gas::NEW_DELEGATION_STATE)?;
        }
        self.state.set_code(&sender, keyless_delegation_to(target));
        Ok(())
    }

    /// Gives the sender's account another key, which has to have signed the
    /// transaction too, and turns off its first one.
    fn set_key(&mut self, index: usize, data: &[u8], mut gas: Meter) -> Result<Ended, Halt> {
        let sender = self.transaction.sender;
        let size = data.len();
        if size < 20 + LEAST_PART || size > 20 + MOST_PART {
            return Ok(end(false, &gas));
        }
        let mut verifier = [0u8; 20];
        verifier.copy_from_slice(&data[..20]);
        let key = &data[20..];
        if !self.is_signed_by(&sender, &mut gas)? || !self.proves_key(&verifier, key) {
            return Ok(end(false, &gas));
        }
        if !self.is_keyed(&sender) {
            self.write_delegation(&DEFAULT_ACCOUNT, &mut gas)?;
        }
        let mut record = verifier.to_vec();
        record.push(key.len() as u8);
        record.extend_from_slice(key);
        let words = if key.len() > SHORT_KEY { 3 } else { 2 };
        record.resize(32 * words, 0);
        let mut i = 0;
        while i < words {
            let value = U256::from_be_slice(&record[32 * i..32 * i + 32]);
            self.store(index, key_slot(i as u64), value, &mut gas)?;
            i += 1;
        }
        Ok(end(true, &gas))
    }

    /// Vouches for a signature for the rest of this transaction, or clears it.
    fn vouch(&mut self, data: &[u8], mut gas: Meter) -> Result<Ended, Halt> {
        let sender = self.transaction.sender;
        if data.len() != 64 || !self.is_signed_by(&sender, &mut gas)? {
            return Ok(end(false, &gas));
        }
        gas.charge(gas::WARM_ACCESS)?;
        let key = U256::from_be_slice(&data[..32]);
        let value = U256::from_be_slice(&data[32..]);
        self.state.set_vouch(&sender, key, value);
        Ok(end(true, &gas))
    }

    /// Writes a slot of the sender as SSTORE does.
    fn store(
        &mut self,
        index: usize,
        slot: U256,
        value: U256,
        gas: &mut Meter,
    ) -> Result<(), Halt> {
        Evm {
            state: &mut *self.state,
            block: self.block,
            transaction: self.common,
            fork: self.fork,
            frames: Some(FrameRun {
                public_validation: self.public_validation,
                transaction: self.transaction,
                current: index,
                claims: &self.claims,
                receipts: &self.receipts,
                max_cost: self.max_cost,
            }),
        }
        .store_since_amsterdam(&self.transaction.sender, gas, slot, value)
    }
}

fn end(success: bool, gas: &Meter) -> Ended {
    Ended {
        success,
        gas_left: gas.left,
    }
}

fn key_slot(index: u64) -> U256 {
    U256::from_be_slice(&KEY_SLOT).wrapping_add(&U256::from_u64(index))
}

fn sphincs_verifier_gas(fork: Fork) -> u64 {
    if fork >= Fork::Bogota1 { 23500 } else { 21200 }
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
    // A creation in an earlier frame can have used the last nonce.
    let nonce = state.nonce(&transaction.sender);
    if nonce == u64::MAX {
        return Err(Halt);
    }
    approval.payer = Some(target);
    state.set_approval(approval);
    if !state.is_alive(&transaction.sender) {
        state.charge_pool(gas::NEW_ACCOUNT_STATE)?;
    }
    state.set_nonce(&transaction.sender, nonce + 1);
    state.set_balance(&target, rest);
    Ok(true)
}

/// Whether `proof` is a signature as the claim says. Its key is an address.
fn is_key_proof(fork: Fork, claim: &[u8], proof: &[u8]) -> bool {
    let (key, message) = match claim_parts(fork, claim) {
        Some((key, message, end)) => (&claim[key..message], &claim[message..end]),
        None => return false,
    };
    if key.len() != HASH || message.len() != HASH || proof.len() != 65 || proof[0] > 1 {
        return false;
    }
    let mut hash = [0u8; 32];
    hash.copy_from_slice(message);
    let mut r = [0u8; 32];
    r.copy_from_slice(&proof[1..33]);
    let mut s = [0u8; 32];
    s.copy_from_slice(&proof[33..]);
    if !curves::is_low_s(&s) {
        return false;
    }
    match curves::recover(&hash, &r, &s, proof[0] == 1) {
        Some(public) => {
            let mut address = hashes::keccak256(&public);
            address[..12].fill(0);
            address == *key
        }
        None => false,
    }
}

/// The same for a leanSPHINCS signature. On hegota-devnet-0 its public key comes
/// before it, and the claim has only that key's hash.
fn is_sphincs_proof(fork: Fork, claim: &[u8], proof: &[u8]) -> bool {
    let (key, message) = match claim_parts(fork, claim) {
        Some((key, message, end)) => (&claim[key..message], &claim[message..end]),
        None => return false,
    };
    if fork >= Fork::Bogota1 {
        return sphincs::BITS_160.verify(key, message, proof);
    }
    let scheme = sphincs::BITS_144;
    if proof.len() != scheme.key_size() + scheme.signature_size() {
        return false;
    }
    let (public, signature) = proof.split_at(scheme.key_size());
    if hashes::keccak256(public) != *key {
        return false;
    }
    let mut padded = message.to_vec();
    padded.resize(scheme.message_size(), 0);
    scheme.verify(public, &padded, signature)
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
        if self.fork >= Fork::Bogota1 && frame.is_static && current.mode != VERIFY {
            return Err(Halt);
        }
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
                let verifier = frame.pop()?;
                let found = if self.fork >= Fork::Bogota1 {
                    self.has_claim_in_memory(&run, frame, &verifier)?
                } else {
                    frame.charge(gas::VERY_LOW)?;
                    let mut claim = frame.pop()?.to_be_bytes().to_vec();
                    claim.extend_from_slice(&frame.pop()?.to_be_bytes());
                    is_claimed(&run, &verifier, &claim)
                };
                frame.push(U256::from_bool(found))
            }
            _ => Err(Halt),
        }
    }

    /// HASCLAIM since hegota-devnet-1, after its first argument: whether the claim
    /// in a part of the memory is proved.
    fn has_claim_in_memory(
        &self,
        run: &FrameRun,
        frame: &mut Frame,
        verifier: &U256,
    ) -> Result<bool, Halt> {
        let offset = frame.pop()?;
        let size = frame.pop()?;
        let least = (2 + 2 * LEAST_PART) as u64;
        let most = (2 + 2 * MOST_PART) as u64;
        if size < U256::from_u64(least) || size > U256::from_u64(most) {
            frame.charge(gas::VERY_LOW)?;
            return Ok(false);
        }
        let cost = gas::VERY_LOW + cost_of_words(&size, gas::COPY_WORD)?;
        let region = frame.region(&offset, &size, cost)?;
        let data = frame.read(region);
        Ok(match run.transaction.resolve(self.fork, data) {
            Some(claim) => claim.len() == data.len() && is_claimed(run, verifier, &claim),
            None => false,
        })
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
            Some(0x08) if self.fork < Fork::Bogota1 => {
                U256::from_be_slice(&transaction.signature_hash[..HASH])
            }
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
            0x04 => U256::from_u64(frame.size() as u64),
            0x05 => U256::from_u64(run.receipts[index].status as u64),
            0x06 => U256::from_u64((frame.flags & APPROVE_SCOPE) as u64),
            0x07 => U256::from_bool(frame.flags & ATOMIC_BATCH != 0),
            0x08 => frame.value,
            0x09 => U256::from_u64(frame.state_gas),
            0x0a if !run.public_validation => U256::from_u64(run.receipts[index].gas),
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
        // Only an account that is being created has no code while some runs. It
        // pays for its code when that is stored.
        let is_new = code.is_empty() && self.fork >= Fork::Bogota1;
        if (delegated_to(self.fork, &code).is_none() && !is_new) || target == [0u8; 20] {
            return Err(Halt);
        }
        let is_same = match self.state.next_delegation(&frame.address) {
            Some(next) => next == target,
            None => code == keyless_delegation_to(&target),
        };
        frame.charge(if is_same || is_new {
            gas::WARM_ACCESS
        } else {
            gas::WARM_ACCESS + gas::ACCOUNT_WRITE
        })?;
        self.state.set_next_delegation(&frame.address, &target);
        Ok(())
    }
}

/// Whether a claim is proved, where the verifier is a word that may be too large
/// for an address.
fn is_claimed(run: &FrameRun, verifier: &U256, claim: &[u8]) -> bool {
    let address = verifier.to_address();
    U256::from_be_slice(&address) == *verifier && has_claim(run.claims, &address, claim)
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
