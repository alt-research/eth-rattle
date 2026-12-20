// The transactions that the consensus layer wants to see in a block (EIP-7805). A block
// that leaves some of them out is still valid, but the consensus layer builds on it only if
// none of those could have come after its last transaction.

use evm::{Fork, State};

use crate::ahead::decode_all;
use crate::block::{Results, Run};
use crate::execute::could_run;
use crate::transaction::Transaction;

/// A payload with more bytes than this has no room for another transaction. It is the
/// largest size of a block without 4096 bytes for what isn't counted here.
const MOST_BYTES: usize = (8 << 20) - (1 << 12);
/// What a transaction takes besides its own bytes.
const FRAMING: usize = 4;

/// Whether an encoded transaction counts in a list. Those with blobs and those with frames
/// don't.
pub fn counts(raw: &[u8]) -> bool {
    !raw.is_empty() && raw[0] != 3 && raw[0] != 6
}

/// The transactions of a list that a block can leave out only if they don't fit.
pub(crate) fn missing<'a>(listed: &'a [Vec<u8>], there: &[&[u8]]) -> Vec<&'a [u8]> {
    let mut missing: Vec<&[u8]> = Vec::new();
    for raw in listed {
        if counts(raw) && !there.contains(&raw.as_slice()) && !missing.contains(&raw.as_slice()) {
            missing.push(raw);
        }
    }
    missing
}

/// Reads the transactions of a list. Each sender's are in the order in which they can run.
pub(crate) fn read_listed(listed: &[Vec<u8>], fork: Fork) -> Vec<(&[u8], Transaction)> {
    let all = missing(listed, &[]);
    let decoded = decode_all(&all, fork, 0);
    let mut out = Vec::with_capacity(all.len());
    for (raw, transaction) in all.into_iter().zip(decoded) {
        if let Ok(transaction) = transaction {
            out.push((raw, transaction));
        }
    }
    out.sort_by_key(|(_, transaction)| (transaction.sender, transaction.nonce));
    out
}

/// How long the shortest one of these transactions is that could come next in a block.
pub(crate) fn shortest(run: &Run, state: &mut State, missing: &[&[u8]]) -> Option<usize> {
    let mut shortest = None;
    let decoded = decode_all(missing, run.rules.fork, 0);
    for (raw, transaction) in missing.iter().zip(decoded) {
        if shortest.is_some_and(|size| size <= raw.len()) {
            continue;
        }
        if let Ok(transaction) = transaction {
            if could_run(state, &run.block, &run.rules, &transaction, &run.used) {
                shortest = Some(raw.len());
            }
        }
    }
    shortest
}

/// Whether one more transaction of this size fits into a block that is complete.
pub(crate) fn has_room(transactions: &[&[u8]], found: &Results, size: usize) -> bool {
    let mut all = size + FRAMING + found.access_list.len();
    for transaction in transactions {
        all += transaction.len() + FRAMING;
    }
    for request in &found.requests {
        if request.len() > 1 {
            all += request.len();
        }
    }
    all <= MOST_BYTES
}
