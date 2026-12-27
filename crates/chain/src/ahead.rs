// What can be done before a block runs, since it needs no state: reading its
// transactions, finding out who has signed them, and checking the proofs in their
// frames. That is most of the work for many blocks, so several threads share it.

use std::collections::VecDeque;
use std::fmt;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use evm::Fork;
use rlp::RlpError;
use threads::{processors, share_out};

use crate::error::TransactionError;
use crate::seen::Seen;
use crate::transaction::{Transaction, gas_limit};

/// With fewer transactions, the threads would cost more than they save.
const FEWEST: usize = 8;
const MOST_THREADS: usize = 16;
/// A transaction with more authorizations than this leaves them to all threads, which take so
/// many at a time.
const SIGNERS_AT_ONCE: usize = 4;

/// A transaction that may use this much gas counts as long, and how many of those there are at
/// most.
const LONG: u64 = 2_000_000;
const MOST_LONG: usize = 16;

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
    /// Which authorizations nobody has begun to find the signers of: the transaction, and the
    /// first of a few. The number of these is also there without the lock.
    unsigned: Mutex<VecDeque<(usize, usize)>>,
    left: AtomicUsize,
    longest: OnceLock<Vec<usize>>,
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
            unsigned: Mutex::new(VecDeque::new()),
            left: AtomicUsize::new(0),
            longest: OnceLock::new(),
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
        self.find_signers();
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

    /// The transactions that may take much longer than others, the longest first, as far as their
    /// gas shows. A block is over when the last of these is, so they had better begin first.
    pub(crate) fn longest(&self) -> &[usize] {
        self.longest.get_or_init(|| {
            let mut all = Vec::new();
            for (index, bytes) in self.raw.iter().enumerate() {
                let bytes = bytes.get().and_then(Option::as_ref);
                match bytes.and_then(|bytes| gas_limit(bytes)) {
                    Some(gas) if gas >= LONG => all.push((u64::MAX - gas, index)),
                    _ => {}
                }
            }
            all.sort();
            all.truncate(MOST_LONG);
            all.into_iter().map(|(_, index)| index).collect()
        })
    }

    pub(crate) fn len(&self) -> usize {
        self.decoded.len()
    }

    pub(crate) fn get(&self, index: usize) -> &Decoded {
        self.decoded[index].get_or_init(|| {
            let decoded = match self.raw[index].get() {
                Some(Some(bytes)) => match self.seen.read(bytes, self.fork) {
                    Some(transaction) => Ok(transaction),
                    None => decode(bytes, self.fork, self.most_gas, &self.spent),
                },
                _ => Err(TransactionError::Encoding(RlpError::TooShort)),
            };
            if let Ok(transaction) = &decoded {
                self.leave_to_all(index, transaction.authorizations.len());
            }
            decoded
        })
    }

    fn leave_to_all(&self, index: usize, count: usize) {
        if count <= SIGNERS_AT_ONCE {
            return;
        }
        if let Ok(mut unsigned) = self.unsigned.lock() {
            for first in (0..count).step_by(SIGNERS_AT_ONCE) {
                unsigned.push_back((index, first));
            }
            self.left.store(unsigned.len(), Ordering::Relaxed);
        }
    }

    /// Finds out who has signed authorizations, until somebody has begun with all that are known.
    /// A transaction with many of them would keep one thread busy for longer than all the rest of
    /// a block, so whoever is about to run one does this first.
    pub(crate) fn find_signers(&self) {
        while self.left.load(Ordering::Relaxed) > 0 {
            let next = match self.unsigned.lock() {
                Ok(mut unsigned) => {
                    let next = unsigned.pop_front();
                    self.left.store(unsigned.len(), Ordering::Relaxed);
                    next
                }
                Err(_) => None,
            };
            let Some((index, first)) = next else {
                return;
            };
            if let Ok(transaction) = self.get(index) {
                let all = &transaction.authorizations;
                for one in all.iter().skip(first).take(SIGNERS_AT_ONCE) {
                    if one.may_count(transaction.chain_id) {
                        one.signer();
                    }
                }
            }
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transaction::tests::with_authorizations;
    use rlp::{put_list, put_u64};

    /// The start of a transaction of this type that may use so much gas.
    fn with_gas(kind: u8, gas: u64) -> Vec<u8> {
        let mut fields = Vec::new();
        for _ in 0..[2, 3, 4, 4, 4][kind as usize] {
            put_u64(&mut fields, 1 << 40);
        }
        put_u64(&mut fields, gas);
        put_u64(&mut fields, 7);
        let mut out = if kind == 0 { Vec::new() } else { vec![kind] };
        put_list(&mut out, &fields);
        out
    }

    #[test]
    fn long_ones_come_first() {
        let find = |raw: &[Vec<u8>]| {
            let raw: Vec<&[u8]> = raw.iter().map(Vec::as_slice).collect();
            let block = Incoming::new(&raw, Fork::Osaka, 0, &Arc::new(Seen::default()));
            block.longest().to_vec()
        };
        let mut raw: Vec<Vec<u8>> = (0..5).map(|kind| with_gas(kind, LONG)).collect();
        raw.push(with_gas(2, LONG - 1));
        raw.push(with_gas(4, LONG + 1));
        raw.push(vec![6, 0xc1, 1]);
        raw.push(Vec::new());
        raw.push(vec![2, 0xc1, 1]);
        raw.push(with_gas(0, u64::MAX));
        assert_eq!(find(&raw), [10, 6, 0, 1, 2, 3, 4]);
        let many: Vec<Vec<u8>> = (0..40).map(|i| with_gas(2, LONG + i)).collect();
        assert_eq!(find(&many), (24..40).rev().collect::<Vec<usize>>());
    }

    /// All that count have a signer afterwards, whoever has looked for it.
    #[test]
    fn all_threads_find_signers() {
        let counts = [0, 4, 5, 300, 1, 64, 299];
        let block = Incoming::expect(counts.len(), Fork::Osaka, 0, &Arc::new(Seen::default()));
        for (index, count) in counts.into_iter().enumerate() {
            let transaction = with_authorizations(count);
            block.leave_to_all(index, transaction.authorizations.len());
            block.decoded[index].set(Ok(transaction)).unwrap();
        }
        assert_eq!(block.left.load(Ordering::Relaxed), 2 + 75 + 16 + 75);
        std::thread::scope(|scope| {
            for _ in 0..5 {
                scope.spawn(|| block.find_signers());
            }
        });
        assert_eq!(block.left.load(Ordering::Relaxed), 0);
        for index in 0..counts.len() {
            let transaction = block.get(index).as_ref().unwrap();
            let is_shared = transaction.authorizations.len() > SIGNERS_AT_ONCE;
            for one in &transaction.authorizations {
                let is_wanted = is_shared && one.may_count(Some(1));
                assert_eq!(one.has_signer(), is_wanted);
            }
        }
    }
}
