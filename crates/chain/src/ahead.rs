// What can be done before a block runs, since it needs no state: reading its
// transactions, finding out who has signed them, and checking the proofs in their
// frames. That is most of the work for many blocks, so several threads share it.

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::thread;

use evm::Fork;

use crate::error::TransactionError;
use crate::transaction::Transaction;

type Decoded = Result<Transaction, TransactionError>;

/// With fewer transactions, the threads would cost more than they save.
const FEWEST: usize = 8;
const MOST_THREADS: usize = 8;

/// Reads the transactions of a block. All that is wrong with one is in its place,
/// as if they were read one after the other. The proofs that are checked are worth
/// no more than `most_gas`, and the rest is left for later.
pub fn decode_all(raw: &[&[u8]], fork: Fork, most_gas: u64) -> Vec<Decoded> {
    let spent = AtomicU64::new(0);
    let mut threads = 1;
    if raw.len() >= FEWEST {
        if let Ok(count) = thread::available_parallelism() {
            threads = std::cmp::min(count.get(), MOST_THREADS);
        }
    }
    if threads < 2 {
        let mut out = Vec::with_capacity(raw.len());
        for bytes in raw {
            out.push(decode(bytes, fork, most_gas, &spent));
        }
        return out;
    }

    let next = AtomicUsize::new(0);
    let work = || {
        let mut done = Vec::new();
        loop {
            let index = next.fetch_add(1, Ordering::Relaxed);
            if index >= raw.len() {
                return done;
            }
            done.push((index, decode(raw[index], fork, most_gas, &spent)));
        }
    };
    let mut places: Vec<Option<Decoded>> = Vec::with_capacity(raw.len());
    for _ in raw {
        places.push(None);
    }
    thread::scope(|scope| {
        let mut others = Vec::with_capacity(threads);
        for _ in 1..threads {
            others.push(scope.spawn(work));
        }
        for (index, decoded) in work() {
            places[index] = Some(decoded);
        }
        for other in others {
            // What a thread that has died had done is done again below.
            for (index, decoded) in other.join().unwrap_or_default() {
                places[index] = Some(decoded);
            }
        }
    });
    let mut out = Vec::with_capacity(raw.len());
    for (index, place) in places.into_iter().enumerate() {
        out.push(match place {
            Some(decoded) => decoded,
            None => decode(raw[index], fork, most_gas, &spent),
        });
    }
    out
}

fn decode(bytes: &[u8], fork: Fork, most_gas: u64, spent: &AtomicU64) -> Decoded {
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
