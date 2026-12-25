// What can be done before a block runs, since it needs no state: reading its
// transactions, finding out who has signed them, and checking the proofs in their
// frames. That is most of the work for many blocks, so several threads share it.

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use evm::Fork;
use rlp::RlpError;
use threads::{processors, share_out};

use crate::error::TransactionError;
use crate::seen::Seen;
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

/// The transactions of a block. Whoever first needs one reads it, so that nobody has to wait
/// for all of them. It has its own copy of them, for threads that outlive the block.
pub struct Incoming {
    /// Nothing for one whose bytes nobody could get.
    raw: Vec<OnceLock<Option<Vec<u8>>>>,
    fork: Fork,
    most_gas: u64,
    spent: AtomicU64,
    decoded: Vec<OnceLock<Decoded>>,
    /// Those whose signatures needn't be checked again.
    seen: Arc<Seen>,
}

impl fmt::Debug for Incoming {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} transactions", self.raw.len())
    }
}

impl Incoming {
    /// So many transactions of a block in this fork, whose bytes come later. `most_gas` is as
    /// for `decode_all`.
    pub fn expect(count: usize, fork: Fork, most_gas: u64, seen: &Arc<Seen>) -> Incoming {
        let mut raw = Vec::with_capacity(count);
        let mut decoded = Vec::with_capacity(count);
        for _ in 0..count {
            raw.push(OnceLock::new());
            decoded.push(OnceLock::new());
        }
        Incoming {
            raw,
            fork,
            most_gas,
            spent: AtomicU64::new(0),
            decoded,
            seen: Arc::clone(seen),
        }
    }

    pub(crate) fn new(raw: &[&[u8]], fork: Fork, most_gas: u64, seen: &Arc<Seen>) -> Incoming {
        let new = Incoming::expect(raw.len(), fork, most_gas, seen);
        for (index, bytes) in raw.iter().enumerate() {
            new.bytes(index, || Some(bytes.to_vec()));
        }
        new
    }

    /// The bytes of a transaction. If nobody has them yet, `read` gets them.
    pub fn bytes(&self, index: usize, read: impl FnOnce() -> Option<Vec<u8>>) -> Option<&[u8]> {
        self.raw[index].get_or_init(read).as_deref()
    }

    /// The bytes of them all, if they are all there.
    pub fn all_bytes(&self) -> Option<Vec<&[u8]>> {
        let mut all = Vec::with_capacity(self.raw.len());
        for bytes in &self.raw {
            all.push(bytes.get()?.as_deref()?);
        }
        Some(all)
    }

    /// Reads a transaction now, so that it is there for whoever runs the block.
    pub fn prepare(&self, index: usize) {
        self.get(index);
    }

    /// The same with all that nobody has read yet.
    pub(crate) fn prepare_all(&self) {
        let count = self.len();
        share_out(
            count,
            threads_to_decode(count),
            || (),
            |_, index| self.prepare(index),
        );
    }

    /// Whether these are the transactions of a block, as far as their lengths show.
    pub(crate) fn are_for(&self, raw: &[&[u8]], fork: Fork, most_gas: u64) -> bool {
        let is_same = |all: Vec<&[u8]>| {
            all.len() == raw.len()
                && all
                    .iter()
                    .zip(raw)
                    .all(|(one, other)| one.len() == other.len())
        };
        self.fork == fork && self.most_gas == most_gas && self.all_bytes().is_some_and(is_same)
    }

    pub(crate) fn len(&self) -> usize {
        self.decoded.len()
    }

    pub(crate) fn get(&self, index: usize) -> &Decoded {
        self.decoded[index].get_or_init(|| match self.raw[index].get() {
            Some(Some(bytes)) => match self.seen.read(bytes, self.fork) {
                Some(transaction) => Ok(transaction),
                None => decode(bytes, self.fork, self.most_gas, &self.spent),
            },
            _ => Err(TransactionError::Encoding(RlpError::TooShort)),
        })
    }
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
    let mut transaction = Transaction::decode(bytes, fork)?;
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
