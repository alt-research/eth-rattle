// Running the transactions of a block at the same time, with the help of its access list
// (EIP-7928).
//
// The list says what each transaction changes, so each can start from the state that those
// before it leave. The header has the hash of the list, but that doesn't make it right. So
// the list is made again from what the transactions really did. If it is the same, then
// each has run as it would have after the others.

use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use evm::{
    Accesses, Address, Block, Brake, Code, EMPTY_CODE_HASH, Encoded, Fork, Guesses, Hash, Known,
    Left, Lookup, Plan, State, Unknown,
};
use threads::{processors, share_out};
use trie::{EMPTY_ROOT, TrieError};
use u256::U256;

use crate::ahead::{Decoded, Incoming, decode, threads_to_decode};
use crate::block::Run;
use crate::config::Rules;
use crate::error::{Error, TransactionError};
use crate::execute::{Usage, check_block_room, execute_transaction};
use crate::receipt::{Prepared, Receipt};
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
/// How many threads run transactions ahead. Those that wait for the disk leave room for others.
const MOST_WARMERS: usize = 16;
const MOST_ON_DISK: usize = 32;
/// How often a transaction may run ahead.
const TIMES_AHEAD: usize = 8;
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
    prepared: Prepared,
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
    transactions: &Incoming,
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
            let transaction = match transactions.get(index) {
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
                prepared: receipt.prepare(),
                receipt,
                used,
                accesses: own.take_accesses(),
                codes: own.take_loaded(),
            }))
        },
    );
    for (index, outcome) in results.into_iter().enumerate() {
        // If the list is right so far, then this one has begun with the right state.
        let done = match (outcome, transactions.get(index)) {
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
        run.keep_part(done.receipt, &done.prepared, &done.used);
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

/// What has come of a transaction that runs ahead.
enum Turn {
    Waiting,
    /// Nobody needs to run it ahead any more, since the block has come to it, or that was of
    /// no use.
    Taken,
    /// Also how often it has run.
    Done(Box<Finished>, usize),
}

pub(crate) struct Finished {
    pub receipt: Receipt,
    pub prepared: Prepared,
    pub used: Usage,
    pub left: Left,
}

/// The transactions of a block that run ahead while it runs them one after another. A thread
/// that runs one holds its lock.
pub(crate) struct Turns {
    turns: Vec<Mutex<Turn>>,
    is_under_way: Vec<AtomicBool>,
    /// The first one that the block hasn't come to.
    next: AtomicUsize,
    guesses: Arc<Guesses>,
    /// How often a guess has changed. Threads with nothing to do wait for the next time.
    changes: Mutex<usize>,
    has_changed: Condvar,
    /// Whether no transaction runs ahead again.
    is_once: AtomicBool,
    /// Not 0 once the block needs no more of them.
    is_over: Arc<AtomicUsize>,
}

impl Turns {
    pub fn new(transactions: usize) -> Turns {
        let mut turns = Vec::with_capacity(transactions);
        let mut is_under_way = Vec::with_capacity(transactions);
        for _ in 0..transactions {
            turns.push(Mutex::new(Turn::Waiting));
            is_under_way.push(AtomicBool::new(false));
        }
        Turns {
            turns,
            is_under_way,
            next: AtomicUsize::new(0),
            guesses: Arc::new(Guesses::new()),
            changes: Mutex::new(0),
            has_changed: Condvar::new(),
            is_once: AtomicBool::new(false),
            is_over: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// From now on, no transaction runs ahead a second time. The first time still brings what it
    /// reads from the disk.
    pub fn run_once(&self) {
        self.is_once.store(true, Ordering::Relaxed);
    }

    /// Says that some guesses have changed. One thread looks for what that makes old, and
    /// calls another if it finds something.
    fn tell(&self) {
        if let Ok(mut changes) = self.changes.lock() {
            *changes += 1;
        }
        self.has_changed.notify_one();
    }

    /// Ends all threads that run transactions ahead.
    pub fn end(&self) {
        // With the lock, no thread is between looking at this and waiting.
        let changes = self.changes.lock();
        self.is_over.store(1, Ordering::Relaxed);
        drop(changes);
        self.has_changed.notify_all();
    }

    fn has_ended(&self) -> bool {
        self.is_over.load(Ordering::Relaxed) > 0
    }

    /// Shows to the others what a transaction has written now that the block itself had to
    /// run it, after what it did ahead was of no use.
    pub fn correct(&self, index: usize, left: &Left, state: &State) {
        if state.correct(left, &self.guesses, index) {
            self.tell();
        }
    }

    /// Takes what a transaction has done. If it is under way and `waits` is set, this waits
    /// for it, which is sooner than to begin again. Also says whether it had to.
    pub fn take(&self, index: usize, waits: bool) -> (Option<Box<Finished>>, bool) {
        let Some(turn) = self.turns.get(index) else {
            return (None, false);
        };
        self.next.store(index + 1, Ordering::Relaxed);
        let has_waited = self.is_under_way[index].load(Ordering::Relaxed);
        if has_waited && !waits {
            return (None, false);
        }
        let Ok(mut turn) = turn.lock() else {
            return (None, has_waited);
        };
        match std::mem::replace(&mut *turn, Turn::Taken) {
            Turn::Done(finished, _) => (Some(finished), has_waited),
            _ => (None, has_waited),
        }
    }

    /// Runs a transaction ahead, unless the block has come to it. It runs again only if it
    /// would find something else now. Says whether it has run.
    fn run(&self, index: usize, work: impl FnOnce() -> Option<Finished>) -> bool {
        let Ok(mut turn) = self.turns[index].try_lock() else {
            return false;
        };
        let (old, times) = match &*turn {
            Turn::Waiting => (None, 0),
            Turn::Done(old, times)
                if *times < TIMES_AHEAD
                    && !self.is_once.load(Ordering::Relaxed)
                    && old.left.is_old() =>
            {
                (Some(&old.left), *times)
            }
            _ => return false,
        };
        self.is_under_way[index].store(true, Ordering::Relaxed);
        if old.is_some() {
            self.has_changed.notify_one();
        }
        let finished = work();
        let has_changed = finished.as_ref().is_some_and(|new| new.left.show(old));
        *turn = match finished {
            Some(finished) => Turn::Done(Box::new(finished), times + 1),
            None => Turn::Taken,
        };
        self.is_under_way[index].store(false, Ordering::Relaxed);
        drop(turn);
        if has_changed {
            self.tell();
        }
        true
    }

    /// Runs each transaction ahead once, and again whenever its guesses have changed, until
    /// the block has ended.
    fn run_all(&self, mut work: impl FnMut(usize) -> Option<Finished>) {
        loop {
            let before = match self.changes.lock() {
                Ok(changes) => *changes,
                Err(_) => return,
            };
            let mut has_run = false;
            for index in self.next.load(Ordering::Relaxed)..self.turns.len() {
                if self.has_ended() {
                    return;
                }
                has_run |= self.run(index, || work(index));
            }
            if has_run {
                continue;
            }
            let Ok(mut changes) = self.changes.lock() else {
                return;
            };
            while *changes == before && !self.has_ended() {
                changes = match self.has_changed.wait(changes) {
                    Ok(changes) => changes,
                    Err(_) => return,
                };
            }
            if self.has_ended() {
                return;
            }
        }
    }
}

/// States for the threads that run a block's transactions ahead, if that is worth it. Only a
/// block without a list needs that. Before Byzantium, each transaction changes the tries,
/// which these states would share.
pub(crate) fn warmers(state: &mut State, fork: Fork, transactions: usize) -> Vec<State> {
    let mut states = Vec::new();
    let is_worth_it = state.has_disk() || (processors() > 1 && state.takes_plan());
    if !is_worth_it || transactions < 2 || fork < Fork::Byzantium {
        return states;
    }
    let known = Arc::new(Known::new());
    state.known = Some(Arc::clone(&known));
    let most = if state.has_disk() {
        std::cmp::min(2 * processors(), MOST_ON_DISK)
    } else {
        std::cmp::min(processors(), MOST_WARMERS)
    };
    let count = std::cmp::min(most, transactions - 1);
    for _ in 0..count {
        match state.share() {
            Ok(mut own) => {
                own.known = Some(Arc::clone(&known));
                states.push(own);
            }
            Err(_) => break,
        }
    }
    states
}

/// Runs transactions on states of their own while the block runs them one after another, so
/// that what they read comes from the disk at the same time. If nothing that one has seen is
/// different when its turn comes, the block takes what it has done. Those that the block has
/// come to already are left out. These threads also read the transactions, each just before
/// it runs.
pub(crate) fn warm_up(
    states: Vec<State>,
    transactions: &Incoming,
    block: &Block,
    rules: &Rules,
    turns: &Turns,
) {
    std::thread::scope(|scope| {
        for mut own in states {
            scope.spawn(move || {
                turns.run_all(|index| {
                    let transaction = transactions.get(index).as_ref().ok()?;
                    let is_over = Arc::clone(&turns.is_over);
                    let brake = Brake::ahead(is_over, Duration::from_secs(MOST_AHEAD));
                    own.brake = Some(Box::new(brake));
                    let guesses = Arc::clone(&turns.guesses);
                    run_ahead(&mut own, block, rules, transaction, Some((guesses, index)))
                });
            });
        }
    });
}

/// Runs a transaction as if its sender's earlier ones in the block were done already.
/// Otherwise its nonce would be wrong, and nothing would run.
fn run_ahead(
    state: &mut State,
    block: &Block,
    rules: &Rules,
    transaction: &Transaction,
    guesses: Option<(Arc<Guesses>, usize)>,
) -> Option<Finished> {
    let mut used = Usage::default();
    state.start_ahead(&transaction.sender, transaction.nonce, guesses);
    let result = execute_transaction(state, block, rules, transaction, &mut used);
    let left = state.end_ahead();
    let receipt = result.ok()?;
    Some(Finished {
        prepared: receipt.prepare(),
        receipt,
        used,
        left: left?,
    })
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
        state.commit().unwrap();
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
        assert!(run_ahead(&mut state, &block, &rules, &transaction, None).is_some());
    }
    /// Numbers that look random, but are the same each time.
    struct Dice(u64);

    impl Dice {
        fn below(&mut self, limit: u64) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 >> 11) % limit
        }

        /// Senders, contracts, accounts with nothing, and the one that gets the fees.
        fn address(&mut self) -> Address {
            [self.below(13) as u8 + 1; 20]
        }

        fn slot(&mut self) -> u8 {
            self.below(4) as u8
        }
    }

    const COINBASE: Address = [13; 20];

    fn push_address(code: &mut Vec<u8>, address: &Address) {
        code.push(0x73);
        code.extend_from_slice(address);
    }

    /// Code that looks at things and changes them, and mostly ends well.
    fn some_code(dice: &mut Dice) -> Vec<u8> {
        let mut code = Vec::new();
        for _ in 0..dice.below(6) + 1 {
            let (from, to) = (dice.slot(), dice.slot());
            match dice.below(14) {
                // Adds 1 to a slot, and puts that into another one.
                0..=2 => code.extend([0x60, from, 0x54, 0x60, 1, 0x01, 0x60, to, 0x55]),
                // Clears a slot, or fills it.
                3 => code.extend([0x60, dice.below(2) as u8, 0x60, to, 0x55]),
                // Stores a balance, the size of some code, or its hash.
                4 | 5 => {
                    push_address(&mut code, &dice.address());
                    let op = [0x31, 0x3b, 0x3f][dice.below(3) as usize];
                    code.extend([op, 0x60, to, 0x55]);
                }
                6 => code.extend([0x47, 0x60, to, 0x55]),
                // Calls something with some ether, and stores whether that has worked.
                7..=9 => {
                    code.extend([0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0]);
                    code.extend([0x61, 0, dice.below(3) as u8]);
                    push_address(&mut code, &dice.address());
                    code.extend([0x61, 0x60, 0, 0xf1, 0x60, to, 0x55]);
                }
                // Creates a contract with nothing, or at the same address each time.
                10 => code.extend([0x60, 0, 0x60, 0, 0x60, from, 0xf0, 0x60, to, 0x55]),
                11 => code.extend([0x60, 1, 0x60, 0, 0x60, 0, 0x60, from, 0xf5, 0x50]),
                // Reverts if a slot has a value.
                12 => {
                    let after = code.len() as u8 + 12;
                    code.extend([0x60, from, 0x54, 0x15, 0x60, after]);
                    code.extend([0x57, 0x60, 0, 0x60, 0, 0xfd, 0x5b]);
                }
                _ => {
                    if dice.below(3) == 0 {
                        push_address(&mut code, &dice.address());
                        code.push(0xff);
                    }
                }
            }
        }
        code
    }

    fn some_transaction(dice: &mut Dice) -> Transaction {
        let to = dice.address();
        let creates = dice.below(8) == 0;
        let value = match dice.below(4) {
            0 => dice.below(5),
            1 => dice.below(3_000_000),
            _ => 0,
        };
        Transaction {
            kind: 0,
            chain_id: Some(1),
            nonce: 0,
            max_priority_fee: u256::ONE,
            max_fee: u256::ONE,
            gas: 60_000 + dice.below(400_000),
            to: if creates { None } else { Some(to) },
            value: U256::from_u64(value),
            data: if creates { some_code(dice) } else { Vec::new() },
            access_list: Vec::new(),
            max_blob_fee: u256::ZERO,
            blob_hashes: Vec::new(),
            authorizations: Vec::new(),
            sender: [dice.below(4) as u8 + 1; 20],
            frames: None,
        }
    }

    /// Runs many blocks as a whole and with what other states have done ahead, in any order
    /// and with some left out, and compares all that comes of it.
    #[test]
    fn takes_only_what_would_be_the_same() {
        let forks = [
            Fork::Byzantium,
            Fork::Istanbul,
            Fork::London,
            Fork::Shanghai,
            Fork::Cancun,
            Fork::Osaka,
        ];
        let (mut taken, mut refused, mut again) = (0, 0, 0);
        for seed in 1..1500u64 {
            let mut dice = Dice(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
            let mut rules = Rules::FRONTIER;
            rules.fork = forks[dice.below(6) as usize];
            let block = Block {
                chain_id: 1,
                number: 1,
                timestamp: 1,
                coinbase: COINBASE,
                gas_limit: 30_000_000,
                base_fee: u256::ZERO,
                prev_randao: [0; 32],
                blob_base_fee: u256::ZERO,
                slot_number: 0,
                hashes: Vec::new(),
                has_all_hashes: false,
            };
            let mut state = State::new();
            for number in 1..=4 {
                let balance = 400_000 + dice.below(8_000_000);
                state.set_balance(&[number; 20], U256::from_u64(balance));
            }
            // If the account for the fees is new, no two transactions go together.
            if dice.below(8) > 0 {
                state.set_balance(&COINBASE, U256::from_u64(dice.below(1000) + 1));
            }
            for number in 5..=9 {
                state.set_balance(&[number; 20], U256::from_u64(dice.below(4)));
                state.set_nonce(&[number; 20], dice.below(2));
                state.set_code(&[number; 20], some_code(&mut dice));
                let slot = U256::from_u64(dice.slot() as u64);
                state.set_slot(&[number; 20], slot, U256::from_u64(dice.below(3)));
            }
            state.finish_transaction(rules.fork);
            state.commit().unwrap();

            // Those that can be in the block, and what they do there.
            let mut alone = state.share().unwrap();
            let (mut transactions, mut expected) = (Vec::new(), Vec::new());
            for _ in 0..dice.below(12) + 2 {
                let mut transaction = some_transaction(&mut dice);
                transaction.nonce = alone.nonce(&transaction.sender);
                let mut used = Usage::default();
                let result =
                    execute_transaction(&mut alone, &block, &rules, &transaction, &mut used);
                if let Ok(receipt) = result {
                    transactions.push(transaction);
                    expected.push(format!("{receipt:?} {used:?}"));
                }
            }

            let turns = Turns::new(transactions.len());
            let mut own = state.share().unwrap();
            let ahead = |own: &mut State, index: usize| {
                let guesses = Some((Arc::clone(&turns.guesses), index));
                turns.run(index, || {
                    run_ahead(own, &block, &rules, &transactions[index], guesses)
                });
            };
            for _ in 0..dice.below(3 * transactions.len() as u64 + 1) {
                ahead(&mut own, dice.below(transactions.len() as u64) as usize);
            }
            for (index, transaction) in transactions.iter().enumerate() {
                let finished = turns.take(index, true).0;
                let (receipt, used) = match finished {
                    Some(finished) if state.could_take(&finished.left) => {
                        taken += 1;
                        state.take_left(finished.left);
                        (finished.receipt, finished.used)
                    }
                    finished => {
                        let mut used = Usage::default();
                        let receipt =
                            execute_transaction(&mut state, &block, &rules, transaction, &mut used);
                        if let Some(finished) = finished {
                            refused += 1;
                            turns.correct(index, &finished.left, &state);
                        }
                        (receipt.unwrap(), used)
                    }
                };
                let found = format!("{receipt:?} {used:?}");
                assert_eq!(found, expected[index], "seed {seed}, transaction {index}");
                if index + 1 < transactions.len() && dice.below(2) == 0 {
                    let rest = (transactions.len() - index - 1) as u64;
                    ahead(&mut own, index + 1 + dice.below(rest) as usize);
                    again += 1;
                }
            }
            let roots = (state.commit().unwrap(), alone.commit().unwrap());
            assert_eq!(roots.0, roots.1, "seed {seed}");
        }
        assert!(taken > 2000 && refused > 2000 && again > 2000);
    }
}
