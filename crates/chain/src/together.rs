// Running the transactions of a block at the same time, with the help of its access list
// (EIP-7928).
//
// The list says what each transaction changes, so each can start from the state that those
// before it leave. The header has the hash of the list, but that doesn't make it right. So
// the list is made again from what the transactions really did. If it is the same, then
// each has run as it would have after the others.

use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use evm::{
    Accesses, Address, Block, Brake, Code, EMPTY_CODE_HASH, Encoded, Fork, Hash, Lookup, Plan,
    State, Unknown,
};
use threads::{processors, share_out};
use trie::{EMPTY_ROOT, TrieError};
use u256::U256;

use crate::ahead::{Decoded, decode, threads_to_decode};
use crate::block::Run;
use crate::config::Rules;
use crate::error::{Error, TransactionError};
use crate::execute::{Usage, check_block_room, execute_transaction};
use crate::receipt::Receipt;
use crate::transaction::Transaction;

const MOST_THREADS: usize = 32;
/// Threads that read from a disk mostly wait for it, so there can be more of them.
const MOST_READERS: usize = 32;
/// How much there has to be for each thread, so that starting it is worth it.
const GAS_PER_THREAD: u64 = 1 << 20;
const READS_PER_THREAD: usize = 4;
/// How many slots a thread reads at a time.
const SLOTS_AT_ONCE: usize = 16;
/// How many bytes of code are read ahead. A list can name far more than its block can run.
const MOST_CODE_AHEAD: usize = 16 << 20;
/// How many threads run transactions ahead, only to read the state from the disk.
const MOST_WARMERS: usize = 16;
/// How many seconds a transaction may run ahead. That is a whole slot.
const MOST_AHEAD: u64 = 12;
/// How many changes one thread can make to the state while others run the block. For more
/// than that, it is better to wait and to use them all.
const MOST_EARLY: usize = 512;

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

/// Runs the transactions by a plan. `run` and `state` are as they would be if they ran one
/// after another.
pub(crate) fn run_together(
    run: &mut Run,
    state: &mut State,
    transactions: &[Result<Transaction, TransactionError>],
    list: &Accesses,
    plan: &Arc<Plan>,
    threads: usize,
) -> Result<(), Error> {
    // Once something is wrong with one, those after it don't matter. The same goes for all
    // once they have taken more gas than a block has.
    let last = AtomicUsize::new(usize::MAX);
    let is_over = AtomicBool::new(false);
    let (gas, state_gas) = (AtomicU64::new(0), AtomicU64::new(0));
    let (block, rules) = (&run.block, &run.rules);
    let results = share_out(
        transactions.len(),
        threads,
        || state.follow(plan),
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
                        state.change_accounts(plan);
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
    state.change_accounts(plan);
    Ok(())
}

/// A piece of the work before a block.
enum Piece {
    Transaction(Box<Decoded>),
    /// An account, the first of its slots, and its code if that wasn't in memory.
    Account(
        Result<(Option<Encoded>, Vec<U256>), TrieError>,
        Option<Arc<Code>>,
    ),
}

/// Reads the transactions of a block, and looks up all that its list names. Returns no plan if
/// the block can't go by one. It costs some time to start threads, so the same ones do both.
pub(crate) fn prepare(
    raw: &[&[u8]],
    fork: Fork,
    most_gas: u64,
    state: &mut State,
    list: &Accesses,
) -> Result<(Vec<Decoded>, Option<Plan>), Error> {
    let unknown = |error: TrieError| Error::Unknown(Unknown::Trie(error));
    let mut wanted: Vec<(&Address, Vec<U256>)> = Vec::with_capacity(list.accounts.len());
    let mut count = list.accounts.len();
    for (address, touched) in &list.accounts {
        count += touched.slots.len();
        wanted.push((address, touched.slots.keys().copied().collect()));
    }
    let spent = AtomicU64::new(0);
    let loaded = AtomicUsize::new(0);
    let known = &*state;
    // Each transaction has a signature, which takes as long as some reads.
    let threads = std::cmp::max(readers_for(count), threads_to_decode(raw.len()));
    let mut found = share_out(
        raw.len() + wanted.len(),
        threads,
        || known.lookup(),
        |own: &mut Result<Lookup, String>, index| {
            if index < raw.len() {
                return Piece::Transaction(Box::new(decode(raw[index], fork, most_gas, &spent)));
            }
            let (address, keys) = &wanted[index - raw.len()];
            let own = match own {
                Ok(own) => own,
                Err(_) => return Piece::Account(Err(TrieError::Disk), None),
            };
            let found = read(own, address, keys);
            let mut code = None;
            if let Ok((Some(account), _)) = &found {
                let hash = &account.code_hash;
                if *hash != EMPTY_CODE_HASH
                    && known.held_code(hash).is_none()
                    && loaded.load(Ordering::Relaxed) < MOST_CODE_AHEAD
                {
                    code = own.code(hash);
                }
                if let Some(code) = &code {
                    loaded.fetch_add(code.bytes.len(), Ordering::Relaxed);
                }
            }
            Piece::Account(found, code)
        },
    );
    let accounts = found.split_off(raw.len());
    let mut transactions = Vec::with_capacity(raw.len());
    for piece in found {
        if let Piece::Transaction(transaction) = piece {
            transactions.push(*transaction);
        }
    }

    let mut plan = Plan::new(list);
    let mut rest: Vec<(&Address, Hash, &[U256])> = Vec::new();
    let mut count = 0;
    for ((address, keys), piece) in wanted.iter().zip(accounts) {
        let (account, values) = match piece {
            Piece::Account(found, code) => {
                if let Some(code) = code {
                    state.keep_loaded(code);
                }
                found.map_err(unknown)?
            }
            Piece::Transaction(_) => continue,
        };
        let root = match &account {
            Some(account) => account.storage_root,
            None => EMPTY_ROOT,
        };
        if !plan.add_account(address, account) {
            return Ok((transactions, None));
        }
        let (first, others) = keys.split_at(values.len());
        plan.add_slots(address, first, values);
        count += others.len();
        for some in others.chunks(SLOTS_AT_ONCE) {
            rest.push((address, root, some));
        }
    }
    let found = share_out(
        rest.len(),
        readers_for(count),
        || state.lookup(),
        |own: &mut Result<Lookup, String>, index| match own {
            Ok(own) => own.slots(&rest[index].1, rest[index].2),
            Err(_) => Err(TrieError::Disk),
        },
    );
    for ((address, _, keys), values) in rest.iter().zip(found) {
        plan.add_slots(address, keys, values.map_err(unknown)?);
    }
    plan.add_codes(state);
    Ok((transactions, Some(plan)))
}

/// An account and its first slots.
fn read(
    own: &mut Lookup,
    address: &Address,
    keys: &[U256],
) -> Result<(Option<Encoded>, Vec<U256>), TrieError> {
    let account = own.account(address)?;
    let root = match &account {
        Some(account) => account.storage_root,
        None => EMPTY_ROOT,
    };
    let values = own.slots(&root, &keys[..std::cmp::min(keys.len(), SLOTS_AT_ONCE)])?;
    Ok((account, values))
}

/// States for the threads that run a block's transactions ahead, if that is worth it. Only a
/// block without a list needs that, and only if the state comes from a disk. Before
/// Byzantium, each transaction changes the tries, which these states would share.
pub(crate) fn warmers(state: &State, fork: Fork, transactions: usize) -> Vec<State> {
    let mut states = Vec::new();
    if !state.has_disk() || transactions < 2 || fork < Fork::Byzantium {
        return states;
    }
    let count = std::cmp::min(std::cmp::min(processors(), MOST_WARMERS), transactions - 1);
    for _ in 0..count {
        match state.start_early() {
            Ok(own) => states.push(own),
            Err(_) => break,
        }
    }
    states
}

/// Runs transactions on states of their own while the block runs them one after another,
/// so that what they read comes from the disk at the same time. What they do doesn't count.
/// Those that the block has begun already are left out, and once `is_over` isn't 0, all end.
pub(crate) fn warm_up(
    states: Vec<State>,
    transactions: &[Decoded],
    block: &Block,
    rules: &Rules,
    begun: &AtomicUsize,
    is_over: &Arc<AtomicUsize>,
) {
    let count = states.len();
    let states = Mutex::new(states);
    share_out(
        transactions.len(),
        count,
        || match states.lock() {
            Ok(mut states) => states.pop(),
            Err(_) => None,
        },
        |own: &mut Option<State>, index| {
            if is_over.load(Ordering::Relaxed) > 0 || index < begun.load(Ordering::Relaxed) {
                return;
            }
            if let (Some(own), Ok(transaction)) = (own, &transactions[index]) {
                let root = own.root();
                let brake = Brake::ahead(Arc::clone(is_over), Duration::from_secs(MOST_AHEAD));
                own.brake = Some(Box::new(brake));
                let _ = run_ahead(own, block, rules, transaction);
                own.go_to(root);
            }
        },
    );
}

/// Runs a transaction as if its sender's earlier ones in the block were done already.
/// Otherwise its nonce would be wrong, and nothing would run.
fn run_ahead(
    state: &mut State,
    block: &Block,
    rules: &Rules,
    transaction: &Transaction,
) -> Result<Receipt, TransactionError> {
    state.set_nonce(&transaction.sender, transaction.nonce);
    execute_transaction(state, block, rules, transaction, &mut Usage::default())
}

/// Whether the changes are few enough to make them while the block runs.
pub(crate) fn is_early(list: &Accesses) -> bool {
    let mut changes = list.accounts.len();
    for touched in list.accounts.values() {
        for slot in touched.slots.values() {
            if !slot.is_empty() {
                changes += 1;
            }
        }
    }
    changes <= MOST_EARLY
}

fn readers_for(reads: usize) -> usize {
    let most = std::cmp::min(4 * processors(), MOST_READERS);
    std::cmp::min(reads / READS_PER_THREAD + 1, most)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// All transactions of a sender run ahead at the same time, and not only the first.
    #[test]
    fn runs_later_transactions_of_a_sender_ahead() {
        let (sender, contract) = ([1; 20], [2; 20]);
        let mut state = State::new();
        state.set_balance(&sender, U256::from_u64(1 << 60));
        // Reads slot 1 and stops.
        state.set_code(&contract, vec![0x60, 1, 0x54, 0]);
        state.finish_transaction(Fork::Osaka);
        let block = Block {
            chain_id: 1,
            number: 1,
            timestamp: 1,
            coinbase: [0; 20],
            gas_limit: 30_000_000,
            base_fee: u256::ZERO,
            prev_randao: [0; 32],
            blob_base_fee: u256::ZERO,
            slot_number: 0,
            hashes: Vec::new(),
            has_all_hashes: false,
        };
        let transaction = Transaction {
            kind: 0,
            chain_id: Some(1),
            nonce: 3,
            max_priority_fee: u256::ONE,
            max_fee: u256::ONE,
            gas: 100_000,
            to: Some(contract),
            value: u256::ZERO,
            data: Vec::new(),
            access_list: Vec::new(),
            max_blob_fee: u256::ZERO,
            blob_hashes: Vec::new(),
            authorizations: Vec::new(),
            sender,
            frames: None,
        };
        let mut rules = Rules::FRONTIER;
        rules.fork = Fork::Osaka;
        let mut used = Usage::default();
        let alone = execute_transaction(&mut state, &block, &rules, &transaction, &mut used);
        assert!(alone.is_err());
        assert!(run_ahead(&mut state, &block, &rules, &transaction).is_ok());
    }
}
