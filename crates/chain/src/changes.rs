// What somebody wants to be different for a call that isn't a transaction: in the
// accounts, and in the block that it runs in.

use evm::{Address, Block, Fork, Hash, State};
use u256::U256;

use crate::config::{Config, Rules};
use crate::error::ChangeError;
use crate::header::Header;

/// What is different in an account.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct AccountChange {
    pub address: Address,
    pub nonce: Option<u64>,
    pub balance: Option<U256>,
    pub code: Option<Vec<u8>>,
    /// All of its slots.
    pub storage: Option<Vec<(U256, U256)>>,
    /// Only some of them.
    pub slots: Vec<(U256, U256)>,
    /// Where a precompiled contract goes from here.
    pub moves_to: Option<Address>,
}

/// What is different in a block.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct BlockChange {
    pub number: Option<u64>,
    /// Only a block from before the merge can have one.
    pub difficulty: Option<U256>,
    pub timestamp: Option<u64>,
    pub gas_limit: Option<u64>,
    pub coinbase: Option<Address>,
    pub prev_randao: Option<Hash>,
    pub base_fee: Option<U256>,
    pub blob_base_fee: Option<U256>,
}

#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Changes {
    /// Sorted by their addresses.
    pub accounts: Vec<AccountChange>,
    pub block: BlockChange,
}

impl BlockChange {
    /// The rules for the changed block.
    pub fn rules(&self, config: &Config, header: &Header) -> Option<Rules> {
        config.rules_of(
            self.number.unwrap_or(header.number),
            self.timestamp.unwrap_or(header.timestamp),
            &header.difficulty,
        )
    }
}

pub(crate) fn change_block(block: &mut Block, rules: &Rules, change: &BlockChange) {
    if let Some(number) = change.number {
        block.number = number;
    }
    if let Some(timestamp) = change.timestamp {
        block.timestamp = timestamp;
    }
    if let Some(gas_limit) = change.gas_limit {
        block.gas_limit = gas_limit;
    }
    if let Some(coinbase) = change.coinbase {
        block.coinbase = coinbase;
    }
    if rules.fork < Fork::Paris {
        if let Some(difficulty) = change.difficulty {
            block.prev_randao = difficulty.to_be_bytes();
        }
    } else if let Some(prev_randao) = change.prev_randao {
        block.prev_randao = prev_randao;
    }
    if let Some(base_fee) = change.base_fee {
        block.base_fee = base_fee;
    }
    if let Some(blob_base_fee) = change.blob_base_fee {
        block.blob_base_fee = blob_base_fee;
    }
}

/// Changes the accounts, as if a transaction had done it.
pub(crate) fn change_accounts(
    state: &mut State,
    fork: Fork,
    changes: &[AccountChange],
) -> Result<(), ChangeError> {
    for change in changes {
        let address = change.address;
        let precompile = state.precompile_at(fork, &address);
        if let Some(to) = change.moves_to {
            if precompile.is_none() {
                return Err(ChangeError::NotPrecompile(address));
            }
            for other in changes {
                if other.address == to {
                    return Err(ChangeError::AlreadyChanged(to));
                }
            }
            state.move_precompile(&to, precompile);
        }
        // An account with changes is like any other, with the code that it has.
        if precompile.is_some() {
            state.move_precompile(&address, None);
        }
        if let Some(nonce) = change.nonce {
            state.set_nonce(&address, nonce);
        }
        if let Some(code) = &change.code {
            state.set_code(&address, code.clone());
        }
        if let Some(balance) = change.balance {
            state.set_balance(&address, balance);
        }
        if let Some(slots) = &change.storage {
            state.set_storage(&address, slots);
        }
        for (key, value) in &change.slots {
            state.set_slot(&address, *key, *value);
        }
    }
    // This leaves no account that is empty now.
    state.finish_transaction(fork);
    Ok(())
}
