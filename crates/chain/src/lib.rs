// What the protocol does with blocks and transactions, around the EVM.

mod block;
mod config;
mod dao;
mod error;
mod execute;
mod frames;
mod header;
mod ommers;
mod receipt;
mod requests;
mod transaction;

pub use block::{Attributes, Body, Built, Head, Traces, decode_block, encode_block, execute_block};
pub use config::{BLOB_GAS, Config, MAINNET_DEPOSIT_CONTRACT, Rules};
pub use error::{Error, TransactionError};
pub use execute::{
    BLOB_CAP, GAS_CAP, Trial, Usage, check_alone, execute_transaction, try_transaction,
};
pub use header::{FIRST_BASE_FEE, Header, NO_OMMERS, next_base_fee, next_difficulty};
pub use ommers::{MAX_AGE, Past};
pub use receipt::{Receipt, add_to_bloom, logs_bloom, logs_hash};
pub use requests::requests_hash;
pub use transaction::{Access, Authorization, Transaction, transaction_hash};
