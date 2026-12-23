// What can be done before a block runs, since it needs no state: reading its
// transactions, finding out who has signed them, and checking the proofs in their
// frames. That is most of the work for many blocks, so several threads share it.

use std::sync::atomic::{AtomicU64, Ordering};

use evm::Fork;
use threads::{processors, share_out};

use crate::error::TransactionError;
use crate::transaction::Transaction;

/// With fewer transactions, the threads would cost more than they save.
const FEWEST: usize = 8;
const MOST_THREADS: usize = 16;

pub(crate) type Decoded = Result<Transaction, TransactionError>;

/// Reads the transactions of a block. All that is wrong with one is in its place,
/// as if they were read one after the other. The proofs that are checked are worth
/// no more than `most_gas`, and the rest is left for later.
pub fn decode_all(raw: &[&[u8]], fork: Fork, most_gas: u64) -> Vec<Decoded> {
    let spent = AtomicU64::new(0);
    share_out(
        raw.len(),
        threads_to_decode(raw.len()),
        || (),
        |_, index| decode(raw[index], fork, most_gas, &spent),
    )
}

/// How many threads are good for so many transactions.
pub(crate) fn threads_to_decode(transactions: usize) -> usize {
    if transactions >= FEWEST {
        std::cmp::min(processors(), MOST_THREADS)
    } else {
        1
    }
}

pub(crate) fn decode(bytes: &[u8], fork: Fork, most_gas: u64, spent: &AtomicU64) -> Decoded {
    let mut transaction = Transaction::decode_in_block(bytes, fork)?;
    if fork >= Fork::Bogota {
        if let Some(frames) = &mut transaction.frames {
            frames.check_proofs(fork, |gas| {
                let before = spent.fetch_add(gas, Ordering::Relaxed);
                before.saturating_add(gas) <= most_gas
            });
        }
    }
    Ok(transaction)
}
