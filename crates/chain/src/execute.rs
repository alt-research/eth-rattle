// Running one transaction, with its fees.

use evm::{
    Address, Block, EMPTY_CODE, Evm, Fork, MAX_INIT_CODE_SIZE, State, create_address, delegated_to,
    delegation_to, init_code_cost, is_precompile,
};
use u256::U256;

use crate::config::{BLOB_GAS, Rules};
use crate::error::TransactionError;
use crate::receipt::Receipt;
use crate::transaction::{Authorization, Transaction};

const BASE_GAS: u64 = 21_000;
const CREATE_GAS: u64 = 32_000;
/// A byte that isn't zero counts as four tokens, and a zero as one.
const TOKEN_GAS: u64 = 4;
const TOKEN_FLOOR_GAS: u64 = 10;
const ACCESS_ADDRESS_GAS: u64 = 2400;
const ACCESS_SLOT_GAS: u64 = 1900;
const AUTHORIZATION_GAS: u64 = 25_000;
/// What comes back if the account of an authorization exists.
const AUTHORIZATION_REFUND: u64 = 12_500;
/// EIP-7825's limit for one transaction.
const GAS_CAP: u64 = 1 << 24;
/// EIP-7594's limit for one transaction.
const BLOB_CAP: usize = 6;

/// What the block's transactions have used so far.
#[derive(Clone, Copy, Debug, Default)]
pub struct Usage {
    pub gas: u64,
    pub blob_gas: u64,
}

/// The gas that a transaction takes before it runs, and the least that it
/// takes in all.
fn intrinsic_gas(fork: Fork, transaction: &Transaction) -> (u64, u64) {
    let mut tokens = 0;
    for &byte in &transaction.data {
        tokens += if byte == 0 { 1 } else { 4 };
    }
    let mut gas = BASE_GAS + tokens * TOKEN_GAS;
    if transaction.to.is_none() {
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

/// Checks what takes neither the block nor the state, and returns the
/// intrinsic gas with the floor.
pub fn check_alone(
    rules: &Rules,
    transaction: &Transaction,
) -> Result<(u64, u64), TransactionError> {
    if (transaction.kind == 3 && rules.fork < Fork::Cancun)
        || (transaction.kind == 4 && rules.fork < Fork::Prague)
    {
        return Err(TransactionError::Type);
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
        && transaction.data.len() > MAX_INIT_CODE_SIZE
    {
        return Err(TransactionError::InitCodeSize);
    }
    if rules.fork >= Fork::Osaka && transaction.gas > GAS_CAP {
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
    Ok((intrinsic, floor))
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
    if transaction.gas > block.gas_limit - used.gas {
        return Err(TransactionError::GasOverBlock);
    }
    let blob_gas = BLOB_GAS * transaction.blob_hashes.len() as u64;
    if used.blob_gas + blob_gas > BLOB_GAS * rules.blob_max {
        return Err(TransactionError::BlobGasOverBlock);
    }
    if rules.fork >= Fork::Osaka && transaction.blob_hashes.len() > BLOB_CAP {
        return Err(TransactionError::TooManyBlobs);
    }
    if let Some(chain_id) = transaction.chain_id {
        if chain_id != block.chain_id {
            return Err(TransactionError::ChainId);
        }
    }
    let most_tip = match transaction.max_fee.checked_sub(&block.base_fee) {
        Some(most_tip) => most_tip,
        None => return Err(TransactionError::MaxFeeUnderBaseFee),
    };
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
        Some(cost) if cost <= state.balance(&transaction.sender) => {}
        _ => return Err(TransactionError::Funds),
    }
    let code = state.code_of(&transaction.sender);
    if code != EMPTY_CODE
        && (rules.fork < Fork::Prague || delegated_to(&state.code(code).bytes).is_none())
    {
        return Err(TransactionError::SenderIsContract);
    }
    let tip = if transaction.max_priority_fee < most_tip {
        transaction.max_priority_fee
    } else {
        most_tip
    };
    Ok(block.base_fee.wrapping_add(&tip))
}

/// The most that a transaction can cost its sender, unless that is more than
/// anyone can have.
fn most_cost(transaction: &Transaction, blob_gas: u64) -> Option<U256> {
    let gas = transaction
        .max_fee
        .checked_mul(&U256::from_u64(transaction.gas))?;
    let blobs = transaction
        .max_blob_fee
        .checked_mul(&U256::from_u64(blob_gas))?;
    gas.checked_add(&blobs)?.checked_add(&transaction.value)
}

fn times(price: &U256, gas: u64) -> U256 {
    price.wrapping_mul(&U256::from_u64(gas))
}

/// Marks what costs less to use from the start.
fn warm_up(state: &mut State, block: &Block, fork: Fork, transaction: &Transaction, to: &Address) {
    state.warm_address(&transaction.sender);
    state.warm_address(to);
    if fork >= Fork::Shanghai {
        state.warm_address(&block.coinbase);
    }
    let mut number = 0u16;
    while number <= 0x100 {
        let mut address = [0u8; 20];
        address[18] = (number >> 8) as u8;
        address[19] = number as u8;
        if is_precompile(fork, &address) {
            state.warm_address(&address);
        }
        number += 1;
    }
    for access in &transaction.access_list {
        state.warm_address(&access.address);
        for slot in &access.slots {
            state.warm_slot(&access.address, slot);
        }
    }
}

/// Sets the code that an authorization asks for, and returns the refund. One
/// that isn't valid does nothing.
fn authorize(state: &mut State, chain_id: u64, authorization: &Authorization) -> u64 {
    if !authorization.chain_id.is_zero() && authorization.chain_id != U256::from_u64(chain_id) {
        return 0;
    }
    if authorization.nonce == u64::MAX {
        return 0;
    }
    let account = match authorization.signer() {
        Some(account) => account,
        None => return 0,
    };
    state.warm_address(&account);
    let code = state.code_of(&account);
    if code != EMPTY_CODE && delegated_to(&state.code(code).bytes).is_none() {
        return 0;
    }
    if state.nonce(&account) != authorization.nonce {
        return 0;
    }
    let refund = if state.exists(&account) {
        AUTHORIZATION_REFUND
    } else {
        0
    };
    let code = if authorization.address == [0u8; 20] {
        Vec::new()
    } else {
        delegation_to(&authorization.address)
    };
    state.set_code(&account, code);
    state.set_nonce(&account, authorization.nonce + 1);
    refund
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
    let (intrinsic, floor) = check_alone(rules, transaction)?;
    let gas_price = check_in_place(state, block, rules, transaction, used)?;
    let sender = transaction.sender;

    // The sender pays for all of the gas first.
    let blob_gas = BLOB_GAS * transaction.blob_hashes.len() as u64;
    let payment =
        times(&gas_price, transaction.gas).wrapping_add(&times(&block.blob_base_fee, blob_gas));
    let balance = state.balance(&sender).wrapping_sub(&payment);
    state.set_balance(&sender, balance);
    state.set_nonce(&sender, transaction.nonce + 1);

    let to = match transaction.to {
        Some(to) => to,
        None => create_address(&sender, transaction.nonce),
    };
    warm_up(state, block, rules.fork, transaction, &to);
    let mut refund = 0;
    for authorization in &transaction.authorizations {
        refund += authorize(state, block.chain_id, authorization);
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
    };
    let gas = transaction.gas - intrinsic;
    let data = transaction.data.clone();
    let outcome = if transaction.to.is_some() {
        machine.call(sender, to, transaction.value, data, gas)
    } else {
        machine.create(sender, to, transaction.value, data, gas)
    };

    // What is left comes back, with a part of what was used.
    let mut gas_used = transaction.gas - outcome.gas_left;
    refund += state.refund() as u64;
    if refund > gas_used / 5 {
        refund = gas_used / 5;
    }
    gas_used -= refund;
    if gas_used < floor {
        gas_used = floor;
    }
    state.add_balance(&sender, &times(&gas_price, transaction.gas - gas_used));
    let tip = gas_price.wrapping_sub(&block.base_fee);
    state.add_balance(&block.coinbase, &times(&tip, gas_used));

    used.gas += gas_used;
    used.blob_gas += blob_gas;
    Ok(Receipt {
        kind: transaction.kind,
        success: outcome.success,
        cumulative_gas: used.gas,
        logs: state.finish_transaction(),
    })
}
