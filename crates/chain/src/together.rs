// Running the transactions of a block at the same time, with the help of its access list
// (EIP-7928).
//
// The list says what each transaction changes, so each can start from the state that those
// before it leave. The header has the hash of the list, but that doesn't make it right. So
// the list is made again from what the transactions really did. If it is the same, then
// each has run as it would have after the others.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use evm::{Accesses, Address, Code, Encoded, Hash, Lookup, Plan, State, Unknown};
use threads::{processors, share_out};
use trie::{EMPTY_ROOT, TrieError};
use u256::U256;

use crate::block::Run;
use crate::error::{Error, TransactionError};
use crate::execute::{Usage, check_block_room, execute_transaction};
use crate::receipt::Receipt;
use crate::transaction::Transaction;

const MOST_THREADS: usize = 32;
/// Threads that read from a disk mostly wait for it, so there can be more of them.
const MOST_READERS: usize = 64;
/// How much there has to be for each thread, so that starting it is worth it.
const GAS_PER_THREAD: u64 = 1 << 20;
const READS_PER_THREAD: usize = 32;
/// How many slots a thread reads at a time.
const SLOTS_AT_ONCE: usize = 16;

/// What has come of a transaction.
enum Outcome {
    Done(Box<Done>),
    Invalid(TransactionError),
    /// It has read something that the list doesn't have.
    OffPlan,
    Unknown(Unknown),
    /// It didn't have to run anymore.
    Nothing,
}

/// What a transaction has done.
struct Done {
    receipt: Receipt,
    used: Usage,
    accesses: Accesses,
    codes: Vec<Arc<Code>>,
}

/// How many threads are good for the transactions of a block that takes so much gas.
pub(crate) fn threads_for(transactions: usize, gas: u64) -> usize {
    let worth = gas / GAS_PER_THREAD + 1;
    let most = std::cmp::min(processors(), MOST_THREADS);
    std::cmp::min(transactions, std::cmp::min(most as u64, worth) as usize)
}

/// Runs the transactions. Returns whether it has, and `false` if they have to run one after
/// another. `run` and `state` are as they would be then.
pub(crate) fn run_together(
    run: &mut Run,
    state: &mut State,
    transactions: &[Result<Transaction, TransactionError>],
    list: &Accesses,
    threads: usize,
) -> Result<bool, Error> {
    let plan = match make_plan(state, list)? {
        Some(plan) => Arc::new(plan),
        None => return Ok(false),
    };

    // Once something is wrong with one, those after it don't matter. The same goes for all
    // once they have taken more gas than a block has.
    let last = AtomicUsize::new(usize::MAX);
    let is_over = AtomicBool::new(false);
    let (gas, state_gas) = (AtomicU64::new(0), AtomicU64::new(0));
    let (block, rules) = (&run.block, &run.rules);
    let results = share_out(
        transactions.len(),
        threads,
        || state.follow(&plan),
        |own, index| {
            if is_over.load(Ordering::Relaxed) || index > last.load(Ordering::Relaxed) {
                return Outcome::Nothing;
            }
            let stop = |outcome: Outcome| {
                last.fetch_min(index, Ordering::Relaxed);
                outcome
            };
            let transaction = match &transactions[index] {
                Ok(transaction) => transaction,
                Err(error) => return stop(Outcome::Invalid(*error)),
            };
            let own = match own {
                Ok(own) => own,
                Err(_) => return stop(Outcome::Unknown(Unknown::Trie(TrieError::Disk))),
            };
            own.start_part(index as u64 + 1);
            let mut used = Usage::default();
            let result = execute_transaction(own, block, rules, transaction, &mut used);
            own.end_part();
            if own.is_off_plan() {
                return stop(Outcome::OffPlan);
            }
            let receipt = match (result, own.problem()) {
                (_, Some(problem)) => return stop(Outcome::Unknown(problem)),
                (Err(error), None) => return stop(Outcome::Invalid(error)),
                (Ok(receipt), None) => receipt,
            };
            let before = gas.fetch_add(used.gas, Ordering::Relaxed);
            let state_before = state_gas.fetch_add(used.state_gas, Ordering::Relaxed);
            if before.saturating_add(used.gas) > block.gas_limit
                || state_before.saturating_add(used.state_gas) > block.gas_limit
            {
                is_over.store(true, Ordering::Relaxed);
            }
            Outcome::Done(Box::new(Done {
                receipt,
                used,
                accesses: own.take_accesses(),
                codes: own.take_loaded(),
            }))
        },
    );
    for (index, (outcome, transaction)) in results.into_iter().zip(transactions).enumerate() {
        // If the list is right so far, then this one has begun with the right state.
        let done = match (outcome, transaction) {
            (Outcome::Nothing, _) => return Err(Error::GasUsed),
            (_, Err(error)) => Err(Error::Transaction(index, *error)),
            (outcome, Ok(transaction)) => {
                let room = check_block_room(&run.block, &run.rules, transaction, &run.used);
                match (room, outcome) {
                    (Err(error), _) | (Ok(()), Outcome::Invalid(error)) => {
                        Err(Error::Transaction(index, error))
                    }
                    (Ok(()), Outcome::Done(done)) => Ok(done),
                    (Ok(()), Outcome::Unknown(problem)) => Err(Error::Unknown(problem)),
                    (Ok(()), Outcome::OffPlan) if state.agrees_with(list) => {
                        // The list is wrong, but maybe the transaction is too.
                        state.change_accounts(&plan);
                        match run.add(state, transaction) {
                            Ok(()) => Err(Error::AccessListHash),
                            Err(error) => return Err(Error::Transaction(index, error)),
                        }
                    }
                    (Ok(()), _) => Err(Error::AccessListHash),
                }
            }
        };
        let done = match done {
            Ok(done) => done,
            Err(_) if !state.agrees_with(list) => return Err(Error::AccessListHash),
            Err(error) => return Err(error),
        };
        run.keep_part(done.receipt, &done.used);
        state.add_part(done.accesses);
        for code in done.codes {
            state.keep_loaded(code);
        }
    }
    if !state.agrees_with(list) {
        return Err(Error::AccessListHash);
    }
    state.change_accounts(&plan);
    Ok(true)
}

/// Looks up all that the list names. Returns nothing if the block can't go by a plan.
fn make_plan(state: &State, list: &Accesses) -> Result<Option<Plan>, Error> {
    let unknown = |error: TrieError| Error::Unknown(Unknown::Trie(error));
    let mut plan = Plan::new(list);

    let mut addresses: Vec<&Address> = Vec::with_capacity(list.accounts.len());
    addresses.extend(list.accounts.keys());
    let found = share_out(
        addresses.len(),
        readers_for(addresses.len()),
        || state.lookup(),
        |own: &mut Result<Lookup, String>, index| match own {
            Ok(own) => own.account(addresses[index]),
            Err(_) => Err(TrieError::Disk),
        },
    );
    let mut wanted: Vec<(&Address, Hash, Vec<U256>)> = Vec::new();
    let mut count = 0;
    for (address, found) in addresses.into_iter().zip(found) {
        let account: Option<Encoded> = found.map_err(unknown)?;
        let root = match &account {
            Some(account) => account.storage_root,
            None => EMPTY_ROOT,
        };
        if !plan.add_account(address, account) {
            return Ok(None);
        }
        let mut keys = Vec::new();
        if let Some(touched) = list.accounts.get(address) {
            keys.extend(touched.slots.keys().copied());
        }
        count += keys.len();
        for some in keys.chunks(SLOTS_AT_ONCE) {
            wanted.push((address, root, some.to_vec()));
        }
    }
    let found = share_out(
        wanted.len(),
        readers_for(count),
        || state.lookup(),
        |own: &mut Result<Lookup, String>, index| match own {
            Ok(own) => own.slots(&wanted[index].1, &wanted[index].2),
            Err(_) => Err(TrieError::Disk),
        },
    );
    for ((address, _, keys), values) in wanted.iter().zip(found) {
        plan.add_slots(address, keys, values.map_err(unknown)?);
    }
    plan.add_codes(state);
    Ok(Some(plan))
}

fn readers_for(reads: usize) -> usize {
    let most = std::cmp::min(4 * processors(), MOST_READERS);
    std::cmp::min(reads / READS_PER_THREAD + 1, most)
}
