// Running a transaction of EIP-8141, with its fees.

use evm::{
    APPROVE_EXECUTION, APPROVE_SCOPE, ATOMIC_BATCH, Address, Block, Fork, FrameReceipt,
    FrameTransaction, PROOF, SENDER, State, TracedGas, VERIFY, claim_size, is_signature_verifier,
    run_frames,
};
use u256::U256;

use crate::config::{BLOB_GAS, Rules};
use crate::error::TransactionError;
use crate::execute::{
    BASE_GAS_SINCE_AMSTERDAM, BLOB_CAP, GAS_CAP, TOKEN_GAS, Usage, VALUE_GAS, WHOLE_GAS_CAP,
    check_room, count_tokens, times,
};
use crate::receipt::Receipt;
use crate::trace::{end_trace, start_trace};
use crate::transaction::{Transaction, frame_size};

const MAX_FRAMES: usize = 64;
const FRAME_GAS: u64 = 475;
const FRAME_BYTE_FLOOR_GAS: u64 = 64;
/// For the bytes of a signature that the protocol itself checks, since
/// hegota-devnet-1.
const SIGNATURE_BYTE_FLOOR_GAS: u64 = 48;

/// A contract that fails once some time has passed. A frame that calls it has
/// to have a fixed form, so that everybody can see when the transaction ends.
pub const EXPIRY_VERIFIER: Address = [
    0x81, 0x41, 0x3f, 0x0c, 0xf1, 0x2e, 0x9b, 0x6a, 0x49, 0xb1, 0xd0, 0x43, 0x9e, 0x08, 0x1c, 0x57,
    0x7d, 0x57, 0xff, 0xff,
];
const EXPIRY_SIZE: usize = 8;

/// What a transaction can use.
pub struct Limits {
    /// Before any frame runs.
    pub intrinsic: u64,
    /// The least that it uses, besides state gas.
    pub floor: u64,
    /// The sums over all frames.
    gas: u64,
    pub state_gas: u64,
}

impl Limits {
    /// The most gas that it can pay for.
    pub fn most(&self) -> u64 {
        let run = self.intrinsic + self.gas;
        let least = if run < self.floor { self.floor } else { run };
        least + self.state_gas
    }
}

/// Checks what takes neither the block nor the state.
pub fn check_frames(fork: Fork, transaction: &Transaction) -> Result<Limits, TransactionError> {
    frame_limits(fork, transaction, None)
}

pub(crate) fn frame_limits(
    fork: Fork,
    transaction: &Transaction,
    draft: Option<u64>,
) -> Result<Limits, TransactionError> {
    let sender = transaction.sender;
    let inner = match &transaction.frames {
        Some(inner) => inner,
        None => return Err(TransactionError::Type),
    };
    let frames = &inner.frames;
    let wrong = |what| Err(TransactionError::Frames(what));
    if transaction.nonce == u64::MAX {
        return Err(TransactionError::NonceIsMax);
    }
    if fork >= Fork::Bogota1 && (inner.max_fee.bits() > 128 || inner.max_priority_fee.bits() > 128)
    {
        return Err(TransactionError::Encoding(rlp::RlpError::WrongLength));
    }
    if transaction.blob_hashes.len() > BLOB_CAP {
        return Err(TransactionError::TooManyBlobs);
    }
    for hash in &transaction.blob_hashes {
        if hash[0] != 1 {
            return Err(TransactionError::BlobHashVersion);
        }
    }
    if frames.is_empty() || frames.len() > MAX_FRAMES {
        return wrong("their number");
    }

    // The ECDSA recovery allowance is absent from both sides of the new price.
    let base = match fork {
        Fork::Bogota9000 | Fork::Bogota8288V2 => 9_000,
        _ => BASE_GAS_SINCE_AMSTERDAM,
    };
    let base = base + draft.unwrap_or_default();
    let mut intrinsic = base + FRAME_GAS * frames.len() as u64;
    let mut size = 0;
    let mut signatures = 0;
    let mut gas = 0u64;
    let mut state_gas = 0u64;
    let mut has_expiry = false;
    let mut i = 0;
    while i < frames.len() {
        let frame = &frames[i];
        if frame.mode > PROOF && draft.is_none() {
            return wrong("mode");
        }
        // Reject oversized components before summing them. Even when the
        // sum would overflow, this is a gas limit error on devnet-1.
        if fork >= Fork::Bogota1 && (frame.gas > GAS_CAP || frame.state_gas > WHOLE_GAS_CAP) {
            return Err(TransactionError::GasOverCap);
        }
        gas = match gas.checked_add(frame.gas) {
            Some(gas) => gas,
            None => return wrong("gas"),
        };
        state_gas = match state_gas.checked_add(frame.state_gas) {
            Some(state_gas) if state_gas <= u64::MAX - gas => state_gas,
            _ => return wrong("gas"),
        };
        if frame.mode != SENDER && !frame.value.is_zero() {
            return wrong("value");
        }
        let mut claim = frame.data.as_slice();
        if frame.mode == PROOF {
            if i > 0 && frames[i - 1].mode != PROOF {
                return wrong("a proof after another frame");
            }
            if frame.flags != 0 || frame.state_gas != 0 {
                return wrong("flags or state gas of a proof");
            }
            claim = match claim_size(fork, &frame.data) {
                Some(size) => &frame.data[..size],
                None => return wrong("the claim of a proof"),
            };
        }
        let is_for_other = match frame.to {
            Some(to) => to != sender,
            None => false,
        };
        if frame.flags & APPROVE_EXECUTION != 0 && is_for_other {
            return wrong("approval by another account");
        }
        let goes_on = frame.flags & ATOMIC_BATCH != 0;
        if goes_on
            && (frame.mode == VERIFY || i + 1 == frames.len() || frames[i + 1].mode == VERIFY)
        {
            return wrong("a batch");
        }
        let is_in_batch = goes_on || (i > 0 && frames[i - 1].flags & ATOMIC_BATCH != 0);
        if is_in_batch && frame.flags & APPROVE_SCOPE != 0 {
            return wrong("approval in a batch");
        }
        if frame.mode == VERIFY && frame.to == Some(EXPIRY_VERIFIER) {
            if has_expiry
                || frame.flags != 0
                || frame.state_gas != 0
                || frame.data.len() != EXPIRY_SIZE
            {
                return wrong("the expiry");
            }
            has_expiry = true;
        }

        // The signature hash has only the length of a proof.
        let proof_size = frame.size() - claim.len();
        intrinsic += TOKEN_GAS * (count_tokens(claim) + 4 * proof_size as u64);
        if let Some(to) = &frame.to {
            if is_signature_verifier(to) && fork >= Fork::Bogota1 {
                signatures += proof_size as u64;
            }
        }
        if !frame.value.is_zero() && is_for_other {
            intrinsic += VALUE_GAS;
        }
        size += frame_size(frame) as u64;
        i += 1;
    }
    let floor =
        base + FRAME_BYTE_FLOOR_GAS * (size - signatures) + SIGNATURE_BYTE_FLOOR_GAS * signatures;
    if gas > GAS_CAP || intrinsic + gas > GAS_CAP || floor > GAS_CAP {
        return Err(TransactionError::GasOverCap);
    }
    // The sums of all kinds of gas have to stay in 64 bits.
    if state_gas > u64::MAX - 2 * GAS_CAP {
        return wrong("gas");
    }
    let limits = Limits {
        intrinsic,
        floor,
        gas,
        state_gas,
    };
    if fork >= Fork::Bogota1 && limits.most() > WHOLE_GAS_CAP {
        return Err(TransactionError::GasOverCap);
    }
    Ok(limits)
}

fn least(a: U256, b: U256) -> U256 {
    if a < b { a } else { b }
}

/// Whether a transaction has succeeded as a whole, which its receipt doesn't say.
pub fn all_succeeded(receipts: &[FrameReceipt]) -> bool {
    for receipt in receipts {
        if receipt.status != 1 {
            return false;
        }
    }
    true
}

/// A transaction's limit for everything that it pays, in a block with its prices.
struct Budget<'a> {
    frames: &'a FrameTransaction,
    base_fee: U256,
    blob_fee: U256,
    /// What has to be there in the beginning.
    max_cost: U256,
    /// How much of that is for the block's builder.
    tip: U256,
}

impl<'a> Budget<'a> {
    /// `gas` is the most that the transaction can use. Gives nothing if it can't pay
    /// that.
    fn new(
        frames: &'a FrameTransaction,
        gas: u64,
        blob_gas: u64,
        base_fee: &U256,
        blob_base_fee: &U256,
    ) -> Option<Budget<'a>> {
        let mut budget = Budget {
            frames,
            base_fee: *base_fee,
            blob_fee: times(blob_base_fee, blob_gas),
            max_cost: u256::ZERO,
            tip: u256::ZERO,
        };
        let required = budget.cost(gas)?;
        let room = frames.max_fee.checked_sub(&required)?;
        budget.tip = budget.tip(gas, room);
        budget.max_cost = required.wrapping_add(&budget.tip);
        Some(budget)
    }

    /// The fee for so much gas and the blobs, without a tip.
    fn cost(&self, gas: u64) -> Option<U256> {
        let fee = self.base_fee.checked_mul(&U256::from_u64(gas))?;
        fee.checked_add(&self.blob_fee)
    }

    fn tip(&self, gas: u64, most: U256) -> U256 {
        match self
            .frames
            .max_priority_fee
            .checked_mul(&U256::from_u64(gas))
        {
            Some(tip) => least(tip, most),
            None => most,
        }
    }

    /// What is left of the cost after the fees for so much gas, and the tip that is
    /// taken from that.
    fn settle(&self, gas: u64) -> (U256, U256) {
        let cost = self.cost(gas).unwrap_or(self.max_cost);
        let rest = self.max_cost.wrapping_sub(&cost);
        (rest, self.tip(gas, rest))
    }
}

/// The most gas that a transaction of frames can use.
pub fn most_frame_gas(fork: Fork, transaction: &Transaction) -> Option<u64> {
    Some(check_frames(fork, transaction).ok()?.most())
}

/// What a transaction of frames pays for each unit of gas if it uses so much.
pub fn frame_gas_price(
    fork: Fork,
    transaction: &Transaction,
    gas_used: u64,
    base_fee: &U256,
    blob_base_fee: &U256,
) -> Option<U256> {
    let frames = transaction.frames.as_ref()?;
    let most = most_frame_gas(fork, transaction)?;
    if gas_used == 0 {
        return None;
    }
    let blob_gas = BLOB_GAS * transaction.blob_hashes.len() as u64;
    let budget = Budget::new(frames, most, blob_gas, base_fee, blob_base_fee)?;
    let (_, tip) = budget.settle(gas_used);
    base_fee.checked_add(&tip.div(&U256::from_u64(gas_used)))
}

/// Runs a transaction, and adds what it uses to `used`. After an error the
/// state may have changed.
pub fn execute_frames(
    state: &mut State,
    block: &Block,
    rules: &Rules,
    transaction: &Transaction,
    frames: &FrameTransaction,
    used: &mut Usage,
) -> Result<Receipt, TransactionError> {
    let limits = check_frames(rules.fork, transaction)?;
    execute_with_limits(state, block, rules, transaction, frames, used, limits)
}

pub(crate) fn execute_with_limits(
    state: &mut State,
    block: &Block,
    rules: &Rules,
    transaction: &Transaction,
    frames: &FrameTransaction,
    used: &mut Usage,
    limits: Limits,
) -> Result<Receipt, TransactionError> {
    if transaction.chain_id != Some(block.chain_id) {
        return Err(TransactionError::ChainId);
    }
    let most = limits.most();
    let blob_gas = BLOB_GAS * transaction.blob_hashes.len() as u64;
    check_room(
        block,
        rules,
        used,
        most - limits.state_gas,
        limits.state_gas,
        blob_gas,
    )?;
    let budget = Budget::new(
        frames,
        most,
        blob_gas,
        &block.base_fee,
        &block.blob_base_fee,
    )
    .ok_or(TransactionError::MaxFeeUnderBaseFee)?;
    let max_cost = budget.max_cost;
    let gas_price = block
        .base_fee
        .wrapping_add(&budget.tip.div(&U256::from_u64(most)));

    let nonce = state.nonce(&transaction.sender);
    if transaction.nonce < nonce {
        return Err(TransactionError::NonceTooLow);
    }
    if transaction.nonce > nonce {
        return Err(TransactionError::NonceTooHigh);
    }

    if state.trace.is_some() {
        start_trace(state, block, rules, transaction, most);
    }
    let common = evm::Transaction {
        origin: transaction.sender,
        gas_price,
        blob_hashes: transaction.blob_hashes.clone(),
    };
    let receipts = run_frames(state, block, rules.fork, frames, &common, max_cost)
        .map_err(TransactionError::Frame)?;
    let payer = state.approval().payer.unwrap_or(transaction.sender);

    let mut gas = limits.intrinsic;
    let mut state_gas = 0;
    let mut logs = Vec::new();
    for receipt in &receipts {
        gas += receipt.gas;
        state_gas += receipt.state_gas;
        logs.extend_from_slice(&receipt.logs);
    }
    let mut refund = state.refund() as u64;
    if refund > (gas + state_gas) / 5 {
        refund = (gas + state_gas) / 5;
    }
    // The state gas can't come back, and the floor is only about the rest.
    let mut paid_gas = gas.saturating_sub(refund);
    if paid_gas < limits.floor {
        paid_gas = limits.floor;
    }
    if gas < limits.floor {
        gas = limits.floor;
    }
    let gas_used = paid_gas + state_gas;

    let (rest, tip) = budget.settle(gas_used);
    state.add_balance(&payer, &rest.wrapping_sub(&tip));
    state.add_balance(&block.coinbase, &tip);

    used.gas += gas;
    used.state_gas += state_gas;
    used.paid_gas += gas_used;
    used.fees = used.fees.wrapping_add(&tip);
    used.blob_gas += blob_gas;
    if state.trace.is_some() {
        let gas = TracedGas {
            paid: gas_used,
            gas,
            state_gas,
            refund,
        };
        end_trace(state, transaction, true, &[], gas);
    }
    if let Some(trace) = &mut state.trace {
        trace.touch(&payer);
    }
    state.finish_transaction(rules.fork);
    Ok(Receipt {
        kind: transaction.kind,
        success: all_succeeded(&receipts),
        state_root: None,
        cumulative_gas: used.paid_gas,
        logs,
        frames: Some((payer, receipts)),
    })
}
