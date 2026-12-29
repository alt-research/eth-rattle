// Running one transaction, with its fees.

use std::collections::BTreeSet;

use evm::{
    ACCOUNT_WRITE, Address, Block, COLD_ACCOUNT_SINCE_AMSTERDAM, CREATE_ACCESS, EMPTY_CODE, Evm,
    Fork, Halt, Log, Meter, NEW_ACCOUNT_STATE, NEW_DELEGATION_STATE, Outcome, State, TracedGas,
    create_address, delegated_to, delegation_to, init_code_cost, max_init_code_size,
    warm_precompiles,
};
use u256::U256;

use crate::config::{BLOB_GAS, Rules};
use crate::error::TransactionError;
use crate::frames::{check_frames, execute_frames};
use crate::receipt::Receipt;
use crate::trace::{end_trace, start_trace};
use crate::transaction::{Authorization, Transaction, has_type};

const BASE_GAS: u64 = 21_000;
const CREATE_GAS: u64 = 32_000;
/// A byte that isn't zero counts as four tokens, and a zero as one.
pub const TOKEN_GAS: u64 = 4;
/// What a byte of data that isn't zero costs more than that before Istanbul.
const OLD_BYTE_GAS: u64 = 68 - 4 * TOKEN_GAS;
const TOKEN_FLOOR_GAS: u64 = 10;
const ACCESS_ADDRESS_GAS: u64 = 2400;
const ACCESS_SLOT_GAS: u64 = 1900;
const AUTHORIZATION_GAS: u64 = 25_000;
/// What comes back if the account of an authorization exists.
const AUTHORIZATION_REFUND: u64 = 12_500;
/// EIP-7825's limit for one transaction. Since Amsterdam it isn't about state
/// gas.
pub const GAS_CAP: u64 = 1 << 24;
/// The most gas that a call can use for anything but new state if it isn't a transaction.
pub const CALL_GAS_CAP: u64 = 50_000_000;
/// EIP-7594's limit for one transaction.
pub const BLOB_CAP: usize = 6;

// Since Amsterdam, where the floor counts each byte as four tokens.
pub const BASE_GAS_SINCE_AMSTERDAM: u64 = 12_000;
/// For ether that goes to another account.
pub const VALUE_GAS: u64 = 6000;
const BYTE_FLOOR_GAS: u64 = 64;
const ACCESS_ADDRESS_GAS_SINCE_AMSTERDAM: u64 = 2900 + 20 * BYTE_FLOOR_GAS;
const ACCESS_SLOT_GAS_SINCE_AMSTERDAM: u64 = 2000 + 32 * BYTE_FLOOR_GAS;
const AUTHORIZATION_GAS_SINCE_AMSTERDAM: u64 = 7816;
pub(crate) const WHOLE_GAS_CAP: u64 = (1 << 32) - 1;

/// What the block's transactions have used so far.
#[derive(Clone, Copy, Debug, Default)]
pub struct Usage {
    pub gas: u64,
    /// What has gone into new state, which only counts since Amsterdam.
    pub state_gas: u64,
    /// What was paid for, after refunds.
    pub paid_gas: u64,
    pub blob_gas: u64,
    /// What the coinbase has got.
    pub fees: U256,
}

impl Usage {
    /// Adds what a transaction has used by itself.
    pub(crate) fn add(&mut self, other: &Usage) {
        self.gas += other.gas;
        self.state_gas += other.state_gas;
        self.paid_gas += other.paid_gas;
        self.blob_gas += other.blob_gas;
        self.fees = self.fees.wrapping_add(&other.fees);
    }

    /// What the block's header says. The two kinds of gas have the same limit.
    pub fn in_header(&self) -> u64 {
        if self.gas < self.state_gas {
            self.state_gas
        } else {
            self.gas
        }
    }
}

pub fn count_tokens(data: &[u8]) -> u64 {
    let mut tokens = 0;
    for &byte in data {
        tokens += if byte == 0 { 1 } else { 4 };
    }
    tokens
}

/// The gas that a transaction takes before it runs, and the least that it
/// takes in all.
fn intrinsic_gas(fork: Fork, transaction: &Transaction) -> (u64, u64) {
    if fork >= Fork::Amsterdam {
        return intrinsic_gas_since_amsterdam(transaction);
    }
    let tokens = count_tokens(&transaction.data);
    let mut gas = BASE_GAS + tokens * TOKEN_GAS;
    if fork < Fork::Istanbul {
        // Each such byte has three tokens more than a zero has.
        gas += (tokens - transaction.data.len() as u64) / 3 * OLD_BYTE_GAS;
    }
    if transaction.to.is_none() && fork >= Fork::Homestead {
        gas += CREATE_GAS;
        if fork >= Fork::Shanghai {
            gas += init_code_cost(transaction.data.len());
        }
    }
    for access in &transaction.access_list {
        gas += ACCESS_ADDRESS_GAS + ACCESS_SLOT_GAS * access.slots.len() as u64;
    }
    gas += AUTHORIZATION_GAS * transaction.authorizations.len() as u64;
    let floor = if fork >= Fork::Prague {
        BASE_GAS + tokens * TOKEN_FLOOR_GAS
    } else {
        0
    };
    (gas, floor)
}

/// The same with the prices of EIP-2780, 7976 and 7981.
fn intrinsic_gas_since_amsterdam(transaction: &Transaction) -> (u64, u64) {
    let mut base = BASE_GAS_SINCE_AMSTERDAM;
    let mut gas = TOKEN_GAS * count_tokens(&transaction.data);
    match transaction.to {
        None => {
            base += CREATE_ACCESS;
            gas += init_code_cost(transaction.data.len());
        }
        Some(to) if to != transaction.sender => {
            base += COLD_ACCOUNT_SINCE_AMSTERDAM;
            if !transaction.value.is_zero() {
                base += VALUE_GAS;
            }
        }
        Some(_) => {}
    }
    let mut floor = base + BYTE_FLOOR_GAS * transaction.data.len() as u64;
    gas += base;
    for access in &transaction.access_list {
        let slots = access.slots.len() as u64;
        gas += ACCESS_ADDRESS_GAS_SINCE_AMSTERDAM + ACCESS_SLOT_GAS_SINCE_AMSTERDAM * slots;
        floor += BYTE_FLOOR_GAS * (20 + 32 * slots);
    }
    gas += AUTHORIZATION_GAS_SINCE_AMSTERDAM * transaction.authorizations.len() as u64;
    (gas, floor)
}

/// Checks what takes neither the block nor the state, and returns the
/// intrinsic gas with the floor.
pub fn check_alone(
    rules: &Rules,
    transaction: &Transaction,
) -> Result<(u64, u64), TransactionError> {
    check_fields(rules, transaction, true)
}

/// The same, where EIP-7825's limit may not hold.
fn check_fields(
    rules: &Rules,
    transaction: &Transaction,
    has_cap: bool,
) -> Result<(u64, u64), TransactionError> {
    if !has_type(rules.fork, transaction.kind) {
        return Err(TransactionError::Type);
    }
    if transaction.kind == 6 {
        let limits = check_frames(rules.fork, transaction)?;
        return Ok((limits.intrinsic, limits.floor));
    }
    let (intrinsic, floor) = intrinsic_gas(rules.fork, transaction);
    if intrinsic > transaction.gas {
        return Err(TransactionError::IntrinsicGas);
    }
    if floor > transaction.gas {
        return Err(TransactionError::FloorGas);
    }
    if rules.fork >= Fork::Shanghai
        && transaction.to.is_none()
        && transaction.data.len() > max_init_code_size(rules.fork)
    {
        return Err(TransactionError::InitCodeSize);
    }
    if rules.fork >= Fork::Amsterdam {
        if transaction.gas > WHOLE_GAS_CAP {
            return Err(TransactionError::GasOverCap);
        }
        if has_cap && (intrinsic > GAS_CAP || floor > GAS_CAP) {
            return Err(TransactionError::IntrinsicGasOverCap);
        }
    } else if rules.fork >= Fork::Osaka && transaction.gas > GAS_CAP && has_cap {
        return Err(TransactionError::GasOverCap);
    }
    if transaction.nonce == u64::MAX {
        return Err(TransactionError::NonceIsMax);
    }
    if transaction.max_fee < transaction.max_priority_fee {
        return Err(TransactionError::PriorityFeeOverMaxFee);
    }
    if transaction.kind >= 3 && transaction.to.is_none() {
        return Err(TransactionError::Creation);
    }
    if transaction.kind == 3 {
        if transaction.blob_hashes.is_empty() {
            return Err(TransactionError::NoBlobs);
        }
        for hash in &transaction.blob_hashes {
            if hash[0] != 1 {
                return Err(TransactionError::BlobHashVersion);
            }
        }
    }
    if transaction.kind == 4 && transaction.authorizations.is_empty() {
        return Err(TransactionError::NoAuthorizations);
    }
    let blob_gas = BLOB_GAS.saturating_mul(transaction.blob_hashes.len() as u64);
    if most_fees(transaction, blob_gas).is_none() {
        return Err(TransactionError::Funds);
    }
    Ok((intrinsic, floor))
}

/// Checks that the block has room for so much gas of each kind.
pub fn check_room(
    block: &Block,
    rules: &Rules,
    used: &Usage,
    gas: u64,
    state_gas: u64,
    blob_gas: u64,
) -> Result<(), TransactionError> {
    if gas > block.gas_limit - used.gas || state_gas > block.gas_limit - used.state_gas {
        return Err(TransactionError::GasOverBlock);
    }
    if used.blob_gas + blob_gas > BLOB_GAS * rules.blob_max {
        return Err(TransactionError::BlobGasOverBlock);
    }
    Ok(())
}

/// Checks that the block has room for a transaction, which has been checked alone.
pub(crate) fn check_block_room(
    block: &Block,
    rules: &Rules,
    transaction: &Transaction,
    used: &Usage,
) -> Result<(), TransactionError> {
    let blob_gas = BLOB_GAS * transaction.blob_hashes.len() as u64;
    if transaction.kind == 6 {
        let limits = check_frames(rules.fork, transaction)?;
        let gas = limits.most() - limits.state_gas;
        return check_room(block, rules, used, gas, limits.state_gas, blob_gas);
    }
    if rules.fork < Fork::Amsterdam {
        return check_room(block, rules, used, transaction.gas, 0, blob_gas);
    }
    // Any part of the gas may become state gas.
    let gas = std::cmp::min(transaction.gas, GAS_CAP);
    check_room(block, rules, used, gas, transaction.gas, blob_gas)
}

/// Checks the transaction against the block and its sender's account, and
/// returns the gas price.
fn check_in_place(
    state: &mut State,
    block: &Block,
    rules: &Rules,
    transaction: &Transaction,
    used: &Usage,
) -> Result<U256, TransactionError> {
    check_block_room(block, rules, transaction, used)?;
    let blob_gas = BLOB_GAS * transaction.blob_hashes.len() as u64;
    if rules.fork >= Fork::Osaka && transaction.blob_hashes.len() > BLOB_CAP {
        return Err(TransactionError::TooManyBlobs);
    }
    let gas_price = price(block, transaction)?;
    if transaction.kind == 3 && transaction.max_blob_fee < block.blob_base_fee {
        return Err(TransactionError::MaxBlobFeeUnderBlobBaseFee);
    }

    let nonce = state.nonce(&transaction.sender);
    if transaction.nonce < nonce {
        return Err(TransactionError::NonceTooLow);
    }
    if transaction.nonce > nonce {
        return Err(TransactionError::NonceTooHigh);
    }
    match most_cost(transaction, blob_gas) {
        Some(cost) if state.can_pay(&transaction.sender, &cost) => {}
        _ => return Err(TransactionError::Funds),
    }
    let code = state.code_of(&transaction.sender);
    if code != EMPTY_CODE
        && (rules.fork < Fork::Prague || !has_key(rules.fork, &state.code(code).bytes))
    {
        return Err(TransactionError::SenderIsContract);
    }
    Ok(gas_price)
}

/// Whether an account with this code still has a key that can sign for it, which
/// means that the code delegates, but not in the way of EIP-7851.
fn has_key(fork: Fork, code: &[u8]) -> bool {
    delegated_to(fork, code).is_some() && code[2] == 0
}

/// The most that a transaction can pay for its gas, unless that is more than
/// anyone can have.
fn most_fees(transaction: &Transaction, blob_gas: u64) -> Option<U256> {
    let gas = transaction
        .max_fee
        .checked_mul(&U256::from_u64(transaction.gas))?;
    let blobs = transaction
        .max_blob_fee
        .checked_mul(&U256::from_u64(blob_gas))?;
    gas.checked_add(&blobs)
}

/// The same together with what it sends.
pub(crate) fn most_cost(transaction: &Transaction, blob_gas: u64) -> Option<U256> {
    most_fees(transaction, blob_gas)?.checked_add(&transaction.value)
}

pub fn times(price: &U256, gas: u64) -> U256 {
    price.wrapping_mul(&U256::from_u64(gas))
}

/// Marks what costs less to use from the start.
fn warm_up(state: &mut State, block: &Block, fork: Fork, transaction: &Transaction, to: &Address) {
    state.warm_address(&transaction.sender);
    state.warm_address(to);
    if fork >= Fork::Shanghai {
        state.warm_address(&block.coinbase);
    }
    warm_precompiles(state, fork);
    for access in &transaction.access_list {
        state.warm_address(&access.address);
        for slot in &access.slots {
            state.warm_slot(&access.address, slot);
        }
    }
}

/// The account of an authorization, unless it isn't valid.
fn authority(
    state: &mut State,
    fork: Fork,
    chain_id: u64,
    authorization: &Authorization,
) -> Option<Address> {
    if !authorization.chain_id.is_zero() && authorization.chain_id != U256::from_u64(chain_id) {
        return None;
    }
    if authorization.nonce == u64::MAX {
        return None;
    }
    let account = authorization.signer()?;
    state.warm_address(&account);
    let code = state.code_of(&account);
    if code != EMPTY_CODE && !has_key(fork, &state.code(code).bytes) {
        return None;
    }
    if state.nonce(&account) != authorization.nonce {
        return None;
    }
    Some(account)
}

/// Sets the code that an authorization asks for.
fn delegate(state: &mut State, account: &Address, authorization: &Authorization) {
    let code = if authorization.address == [0u8; 20] {
        Vec::new()
    } else {
        delegation_to(&authorization.address)
    };
    state.set_code(account, code);
    state.set_nonce(account, authorization.nonce + 1);
}

/// Goes through all authorizations, and returns the refund.
fn authorize(state: &mut State, fork: Fork, chain_id: u64, all: &[Authorization]) -> u64 {
    let mut refund = 0;
    for authorization in all {
        if let Some(account) = authority(state, fork, chain_id, authorization) {
            if state.exists(&account) {
                refund += AUTHORIZATION_REFUND;
            }
            delegate(state, &account, authorization);
        }
    }
    refund
}

/// The same since Amsterdam, where each authorization is paid for when it is
/// clear what it adds to the state.
fn authorize_since_amsterdam(
    state: &mut State,
    fork: Fork,
    chain_id: u64,
    transaction: &Transaction,
    gas: &mut Meter,
) -> Result<(), Halt> {
    // The accounts whose change is paid for, and those that have had a
    // delegation.
    let mut changed = BTreeSet::new();
    changed.insert(transaction.sender);
    if let Some(to) = transaction.to {
        if !transaction.value.is_zero() {
            changed.insert(to);
        }
    }
    let mut delegated = BTreeSet::new();
    for authorization in &transaction.authorizations {
        let account = match authority(state, fork, chain_id, authorization) {
            Some(account) => account,
            None => continue,
        };
        if !state.exists(&account) {
            gas.charge_state(NEW_ACCOUNT_STATE)?;
        }
        if !changed.contains(&account) {
            gas.charge(ACCOUNT_WRITE)?;
            changed.insert(account);
        }
        if state.code_of(&account) != EMPTY_CODE {
            delegated.insert(account);
        }
        if authorization.address != [0u8; 20] && !delegated.contains(&account) {
            gas.charge_state(NEW_DELEGATION_STATE)?;
            delegated.insert(account);
        }
        delegate(state, &account, authorization);
    }
    Ok(())
}

/// Checks a transaction without frames. Returns the gas that it needs at least, in two
/// ways, and the gas price.
fn check(
    state: &mut State,
    block: &Block,
    rules: &Rules,
    transaction: &Transaction,
    used: &Usage,
) -> Result<(u64, u64, U256), TransactionError> {
    if let Some(chain_id) = transaction.chain_id {
        if chain_id != block.chain_id {
            return Err(TransactionError::ChainId);
        }
    }
    let (intrinsic, floor) = check_alone(rules, transaction)?;
    let gas_price = check_in_place(state, block, rules, transaction, used)?;
    Ok((intrinsic, floor, gas_price))
}

/// Whether a transaction without frames could come next in the block. Nothing changes.
pub(crate) fn could_run(
    state: &mut State,
    block: &Block,
    rules: &Rules,
    transaction: &Transaction,
    used: &Usage,
) -> bool {
    let is_valid = check(state, block, rules, transaction, used).is_ok();
    state.drop_transaction();
    is_valid
}

/// Runs a transaction, and adds what it uses to `used`. If it isn't valid,
/// nothing changes.
pub fn execute_transaction(
    state: &mut State,
    block: &Block,
    rules: &Rules,
    transaction: &Transaction,
    used: &mut Usage,
) -> Result<Receipt, TransactionError> {
    if let Some(frames) = &transaction.frames {
        if rules.fork < Fork::Bogota {
            return Err(TransactionError::Type);
        }
        let result = execute_frames(state, block, rules, transaction, frames, used);
        if result.is_err() {
            state.drop_transaction();
        }
        return result;
    }
    let (intrinsic, floor, gas_price) = match check(state, block, rules, transaction, used) {
        Ok(checked) => checked,
        Err(error) => {
            state.drop_transaction();
            return Err(error);
        }
    };
    let (receipt, _) = pay_and_run(
        state,
        block,
        rules,
        transaction,
        (gas_price, true),
        (intrinsic, floor),
        used,
    );
    Ok(receipt)
}

/// What a transaction would do.
#[derive(Clone, Debug)]
pub struct Trial {
    pub success: bool,
    /// Whether it has failed without a revert, such as with too little gas.
    pub halted: bool,
    /// Why, if somebody has watched it.
    pub problem: Option<String>,
    pub gas_used: u64,
    /// The same before anything comes back for what it has cleared.
    pub most_gas_used: u64,
    /// What the call returns, or why it has failed. For a new contract this is
    /// its code.
    pub output: Vec<u8>,
    pub logs: Vec<Log>,
}

/// What a transaction that nobody has signed still has to keep to.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Limits {
    /// Its nonce has to be right and its fees enough. Otherwise any nonce will do,
    /// and if it names no price, gas costs nothing.
    pub as_in_a_block: bool,
    /// EIP-7825's limit for its gas.
    pub gas_cap: bool,
    /// Somebody has signed it, so everything has to be as in a block.
    pub is_signed: bool,
}

/// Runs a transaction that nobody has signed, and adds what it uses to `used`. If
/// it isn't valid, nothing changes.
pub fn try_transaction(
    state: &mut State,
    block: &Block,
    rules: &Rules,
    transaction: &Transaction,
    limits: Limits,
    used: &mut Usage,
) -> Result<(Receipt, Trial), TransactionError> {
    if transaction.frames.is_some() {
        return Err(TransactionError::Type);
    }
    if limits.is_signed {
        let checked = check(state, block, rules, transaction, used);
        state.drop_transaction();
        checked?;
    }
    let nonce = state.nonce(&transaction.sender);
    if limits.as_in_a_block && transaction.nonce < nonce {
        return Err(TransactionError::NonceTooLow);
    }
    if limits.as_in_a_block && transaction.nonce > nonce {
        return Err(TransactionError::NonceTooHigh);
    }
    if nonce == u64::MAX {
        return Err(TransactionError::NonceIsMax);
    }
    let mut transaction = transaction.clone();
    transaction.nonce = nonce;
    let (intrinsic, floor) = check_fields(rules, &transaction, limits.gas_cap)?;
    if rules.fork >= Fork::Osaka && transaction.blob_hashes.len() > BLOB_CAP {
        return Err(TransactionError::TooManyBlobs);
    }
    let is_free = !limits.as_in_a_block && transaction.max_fee.is_zero();
    let gas_price = if is_free {
        u256::ZERO
    } else {
        price(block, &transaction)?
    };
    let blob_gas = BLOB_GAS * transaction.blob_hashes.len() as u64;
    let has_free_blobs = !limits.as_in_a_block && transaction.max_blob_fee.is_zero();
    if blob_gas > 0 && !has_free_blobs && transaction.max_blob_fee < block.blob_base_fee {
        return Err(TransactionError::MaxBlobFeeUnderBlobBaseFee);
    }
    match most_cost(&transaction, blob_gas) {
        Some(cost) if state.can_pay(&transaction.sender, &cost) => {}
        _ => return Err(TransactionError::Funds),
    }
    let before = used.paid_gas;
    let (receipt, trial) = pay_and_run(
        state,
        block,
        rules,
        &transaction,
        (gas_price, limits.gas_cap),
        (intrinsic, floor),
        used,
    );
    let mut trial = trial;
    trial.logs = receipt.logs.clone();
    trial.gas_used = used.paid_gas - before;
    if transaction.to.is_none() && receipt.success {
        // What a new contract gives is its code.
        let created = create_address(&transaction.sender, transaction.nonce);
        let place = state.code_of(&created);
        trial.output = state.code(place).bytes.clone();
    }
    Ok((receipt, trial))
}

/// What a transaction pays for each unit of gas.
fn price(block: &Block, transaction: &Transaction) -> Result<U256, TransactionError> {
    let most_tip = match transaction.max_fee.checked_sub(&block.base_fee) {
        Some(most_tip) => most_tip,
        None => return Err(TransactionError::MaxFeeUnderBaseFee),
    };
    let tip = if transaction.max_priority_fee < most_tip {
        transaction.max_priority_fee
    } else {
        most_tip
    };
    Ok(block.base_fee.wrapping_add(&tip))
}

/// Runs a transaction that has been checked, with all that is paid for it.
fn pay_and_run(
    state: &mut State,
    block: &Block,
    rules: &Rules,
    transaction: &Transaction,
    (gas_price, has_cap): (U256, bool),
    (intrinsic, floor): (u64, u64),
    used: &mut Usage,
) -> (Receipt, Trial) {
    let sender = transaction.sender;
    if state.trace.is_some() {
        start_trace(state, block, rules, transaction, transaction.gas);
    }

    // The sender pays for all of the gas first.
    let blob_gas = BLOB_GAS * transaction.blob_hashes.len() as u64;
    let payment =
        times(&gas_price, transaction.gas).wrapping_add(&times(&block.blob_base_fee, blob_gas));
    state.pay(&sender, &payment);
    state.set_nonce(&sender, transaction.nonce + 1);

    // What is over EIP-7825's limit can only be state gas. A call that doesn't have to
    // keep to that limit has a higher one, so that nobody can make it run for longer.
    let mut left = transaction.gas - intrinsic;
    if rules.fork >= Fork::Amsterdam {
        let cap = if has_cap { GAS_CAP } else { CALL_GAS_CAP };
        let most = cap.saturating_sub(intrinsic);
        if left > most {
            left = most;
        }
    }
    let reservoir = transaction.gas - intrinsic - left;
    let start = state.snapshot();
    let gas = Meter::new(left, reservoir);
    let (outcome, earned, spilled) = match run(state, block, rules, transaction, gas_price, gas) {
        Ok(result) => result,
        Err(Halt) => {
            // It didn't get as far as to start.
            state.revert(&start);
            let outcome = Outcome {
                success: false,
                gas: Meter::new(0, reservoir),
                output: Vec::new(),
                halted: true,
            };
            (outcome, 0, 0)
        }
    };

    // What is left comes back, with a part of what was used.
    let rest = outcome.gas;
    let mut gas_used = transaction.gas - rest.left - rest.reservoir;
    // This is zero before Amsterdam.
    let state_gas = (reservoir + rest.spilled + spilled).saturating_sub(rest.reservoir);
    let mut gas = gas_used - state_gas;
    if gas < floor {
        gas = floor;
    }
    let most_gas_used = if gas_used < floor { floor } else { gas_used };
    let mut refund = earned + state.refund() as u64;
    // EIP-3529 has made this less.
    let most_refund = gas_used / if rules.fork < Fork::London { 2 } else { 5 };
    if refund > most_refund {
        refund = most_refund;
    }
    gas_used -= refund;
    if gas_used < floor {
        gas_used = floor;
    }
    state.add_balance(&sender, &times(&gas_price, transaction.gas - gas_used));
    // The price of a trial can be zero.
    let tip = gas_price.checked_sub(&block.base_fee);
    let tip = tip.unwrap_or(u256::ZERO);
    let tips = times(&tip, gas_used);
    if rules.fork < Fork::Paris {
        state.touch(&block.coinbase);
    }
    state.add_balance(&block.coinbase, &tips);

    // A block has less room since Amsterdam, where refunds don't count for it.
    used.gas += if rules.fork < Fork::Amsterdam {
        gas_used
    } else {
        gas
    };
    used.state_gas += state_gas;
    used.paid_gas += gas_used;
    used.fees = used.fees.wrapping_add(&tips);
    used.blob_gas += blob_gas;
    if let Some(trace) = &mut state.trace {
        if let Some((all, used)) = &mut trace.own_gas {
            *used = all.saturating_sub(rest.left);
        }
    }
    if state.trace.is_some() {
        let gas = TracedGas {
            paid: gas_used,
            gas,
            state_gas,
            refund,
        };
        end_trace(state, transaction, outcome.success, &outcome.output, gas);
    }
    let receipt = Receipt {
        kind: transaction.kind,
        success: outcome.success,
        state_root: None,
        cumulative_gas: used.paid_gas,
        logs: state.finish_transaction(rules.fork),
        frames: None,
    };
    let trial = Trial {
        success: outcome.success,
        halted: outcome.halted,
        problem: None,
        gas_used,
        most_gas_used,
        output: outcome.output,
        logs: Vec::new(),
    };
    (receipt, trial)
}

/// Does what a transaction is for, after its sender has paid. Also returns the
/// refund for its authorizations, and how much of the gas that isn't state gas
/// has paid for what they add to the state.
fn run(
    state: &mut State,
    block: &Block,
    rules: &Rules,
    transaction: &Transaction,
    gas_price: U256,
    mut gas: Meter,
) -> Result<(Outcome, u64, u64), Halt> {
    let sender = transaction.sender;
    let to = match transaction.to {
        Some(to) => to,
        None => create_address(&sender, transaction.nonce),
    };
    warm_up(state, block, rules.fork, transaction, &to);
    let mut refund = 0;
    if rules.fork < Fork::Amsterdam {
        let all = &transaction.authorizations;
        refund = authorize(state, rules.fork, block.chain_id, all);
        if let Some(trace) = &mut state.trace {
            trace.set_refund(refund);
        }
    } else {
        authorize_since_amsterdam(state, rules.fork, block.chain_id, transaction, &mut gas)?;
    }
    let spilled = gas.commit();
    if let Some(trace) = &mut state.trace {
        trace.own_gas = Some((gas.left, 0));
    }

    let environment = evm::Transaction {
        origin: sender,
        gas_price,
        blob_hashes: transaction.blob_hashes.clone(),
    };
    let mut machine = Evm {
        state,
        block,
        transaction: &environment,
        fork: rules.fork,
        frames: None,
    };
    machine.state.restart_uses();
    let data = transaction.data.clone();
    let outcome = if transaction.to.is_some() {
        machine.call(sender, to, transaction.value, data, gas, false)?
    } else {
        machine.create(sender, to, transaction.value, data, gas)?
    };
    Ok((outcome, refund, spilled))
}
