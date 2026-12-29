// Running the transactions of a block at the same time, with the help of its access list
// (EIP-7928).
//
// The list says what each transaction changes, so each can start from the state that those
// before it leave. The header has the hash of the list, but that doesn't make it right. So
// the list is made again from what the transactions really did. If it is the same, then
// each has run as it would have after the others.

use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use evm::{
    Accesses, Block, Brake, Changes, Draft, Drafting, Fork, Guesses, Hash, Known, Lead, Left, Plan,
    State,
};
use evm::{
    Caller, Calls, Errand, Errands, GUESSES, Guess, Quest, Slots, Unknown, Walker, Ways, named_in,
};
use threads::{Begun, Crew, Work, processors};
use trie::{TrieError, ordered_root};

use crate::ahead::{Incoming, threads_to_decode};
use crate::block::Run;
use crate::config::{BLOB_GAS, Rules};
use crate::error::{Error, TransactionError};
use crate::execute::{Usage, check_block_room, execute_transaction, most_cost};
use crate::expected::{Expected, follow, let_go};
use crate::receipt::{Prepared, Receipt};
use crate::transaction::Transaction;

const MOST_THREADS: usize = 32;
/// How much there has to be for each thread, so that starting it is worth it.
const GAS_PER_THREAD: u64 = 1 << 20;
/// How many threads run transactions ahead. Those that wait for the disk leave room for others.
const MOST_WARMERS: usize = 16;
const MOST_ON_DISK: usize = 32;
/// One in so many processors is left to the other threads. If there are more threads than
/// processors, the system stops some for a few milliseconds each, also if the block waits for
/// just what they have.
const LEFT_TO_OTHERS: usize = 8;
/// How often a transaction may run ahead.
const TIMES_AHEAD: usize = 8;
/// How many seconds a transaction may run ahead. That is a whole slot.
const MOST_AHEAD: u64 = 12;

/// For how many transactions there are scouts at the same time, and how many threads read what
/// they find.
const MOST_QUESTS: usize = 4;
const READERS: usize = 32;
/// How many threads read what the next root needs, if there is a flat state.
///
/// A cloud disk gives the most with about 32 reads at once, and most of these threads have nothing
/// to do in most blocks. In those that change a lot, the block waits for them.
const WALKERS: usize = 48;
/// How many threads check the proofs that transactions which run ahead have taken to be right.
const CHECKERS: usize = 4;
/// How many milliseconds a run with a guess may take, and how many microseconds later each guess
/// begins than the last one, since most transactions that call for a scout are done soon.
const MOST_LOOKING: u64 = 50;
const LATER: u64 = 1500;
/// For how many microseconds the guesses for a transaction may run it in all, and for how many more
/// after each read from the disk that they have found. Others need the processors too. A read that
/// takes at least `FROM_DISK` microseconds has come from there.
const FREE_LOOKS: u64 = 20_000;
const WORTH: u64 = 1000;
const FROM_DISK: u128 = 80;

/// How many threads make the next tries while the last transactions run: one for so many
/// processors, up to a number.
const PROCESSORS_PER_DRAFTER: usize = 4;
const MOST_DRAFTERS: usize = 8;
/// How many microseconds they sleep if nothing has changed.
const DRAFTER_SLEEPS: u64 = 200;
/// How many transactions a block needs for that, and how many of them may be under way then.
const FEWEST_TO_DRAFT: usize = 8;
const MOST_UNDER_WAY: usize = 8;
/// How often they do that for a block. Each time makes the search for a node longer, and blocks of
/// mainnet need at most 12.
const MOST_DRAFTS: usize = 24;

/// From how many threads on whoever runs a block leaves its transactions to them.
const FEWEST_APART: usize = 8;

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
}

/// How many threads are good for the transactions of a block that takes so much gas.
pub(crate) fn threads_for(transactions: usize, gas: u64) -> usize {
    let worth = gas / GAS_PER_THREAD + 1;
    let most = std::cmp::min(processors(), MOST_THREADS);
    std::cmp::min(transactions, std::cmp::min(most as u64, worth) as usize)
}

/// A block's transactions, as the threads that share them see them.
struct Together {
    plan: Arc<Plan>,
    transactions: Arc<Incoming>,
    block: Block,
    rules: Rules,
    /// Once something is wrong with one, those after it don't matter. The same goes for all
    /// once they have taken more gas than a block has.
    last: AtomicUsize,
    is_over: AtomicBool,
    gas: AtomicU64,
    state_gas: AtomicU64,
    /// What each thread makes its state from, until all are done.
    lead: Mutex<Option<Arc<Lead>>>,
}

/// A block's transactions that the crew has begun to run, for `run_together`. After that,
/// or if there is no need for it, `end` has to come before anything else changes the state.
pub(crate) struct Started {
    begun: Begun<Together>,
    together: Arc<Together>,
    /// Whether this thread should run some of them too.
    helps: bool,
}

impl Started {
    /// Waits until no helper has anything of the state.
    pub fn end(self) {
        self.together.is_over.store(true, Ordering::Relaxed);
        self.begun.end();
        let_go(&self.together.lead);
    }
}

/// The receipts of a block, for their root.
struct Listing {
    receipts: Arc<Vec<Vec<u8>>>,
}

impl Work for Listing {
    type Own = ();
    type Done = Hash;

    fn start(&self) {}

    fn piece(&self, _: &mut (), _: usize) -> Hash {
        ordered_root(&self.receipts)
    }
}

/// The root of a block's receipts that a helper has begun to make.
pub(crate) struct Listed {
    begun: Begun<Listing>,
}

pub(crate) fn start_listing(crew: &Crew, receipts: &Arc<Vec<Vec<u8>>>) -> Listed {
    let listing = Listing {
        receipts: Arc::clone(receipts),
    };
    Listed {
        begun: crew.begin(Arc::new(listing), 1, 1),
    }
}

impl Listed {
    pub fn end(self) -> Option<Hash> {
        self.begun.finish().pop()
    }
}

impl Work for Together {
    type Own = Result<State, String>;
    type Done = Outcome;

    fn start(&self) -> Result<State, String> {
        follow(&self.lead)
    }

    fn piece(&self, own: &mut Result<State, String>, index: usize) -> Outcome {
        if self.plan.is_unusual() {
            return Outcome::Nothing;
        }
        if self.is_over.load(Ordering::Relaxed) || index > self.last.load(Ordering::Relaxed) {
            return Outcome::Nothing;
        }
        let stop = |outcome: Outcome| {
            self.last.fetch_min(index, Ordering::Relaxed);
            outcome
        };
        let transaction = match self.transactions.get(index) {
            Ok(transaction) => transaction,
            Err(error) => return stop(Outcome::Invalid(*error)),
        };
        self.transactions.find_signers();
        let own = match own {
            Ok(own) => own,
            Err(_) => return stop(Outcome::Unknown(Unknown::Trie(TrieError::Disk))),
        };
        own.start_part(index as u64 + 1);
        let mut used = Usage::default();
        let result = execute_transaction(own, &self.block, &self.rules, transaction, &mut used);
        own.end_part();
        if own.is_off_plan() {
            return stop(Outcome::OffPlan);
        }
        let receipt = match (result, own.problem()) {
            (_, Some(problem)) => return stop(Outcome::Unknown(problem)),
            (Err(error), None) => return stop(Outcome::Invalid(error)),
            (Ok(receipt), None) => receipt,
        };
        let before = self.gas.fetch_add(used.gas, Ordering::Relaxed);
        let state_before = self.state_gas.fetch_add(used.state_gas, Ordering::Relaxed);
        if before.saturating_add(used.gas) > self.block.gas_limit
            || state_before.saturating_add(used.state_gas) > self.block.gas_limit
        {
            self.is_over.store(true, Ordering::Relaxed);
        }
        Outcome::Done(Box::new(Done {
            prepared: receipt.prepare(),
            receipt,
            used,
            accesses: own.take_accesses(),
        }))
    }
}

/// Lets the crew begin to run the transactions by a plan. The plan also has what the block
/// changes before them, so this thread can do that meanwhile. Others may still read what the block
/// needs, and what a transaction lacks it reads itself.
pub(crate) fn start_together(
    crew: &Crew,
    expected: &Expected,
    transactions: &Arc<Incoming>,
    block: Block,
    rules: Rules,
    threads: usize,
) -> Started {
    let together = Arc::new(Together {
        plan: Arc::clone(&expected.plan),
        transactions: Arc::clone(transactions),
        block,
        rules,
        last: AtomicUsize::new(usize::MAX),
        is_over: AtomicBool::new(false),
        gas: AtomicU64::new(0),
        state_gas: AtomicU64::new(0),
        lead: Mutex::new(Some(Arc::clone(&expected.lead))),
    });
    // If they are few, this thread is one of them, but it comes later. Else it takes what each
    // transaction has done as soon as it can.
    let helps = threads < FEWEST_APART;
    let others = threads.saturating_sub(helps as usize);
    Started {
        begun: crew.begin(Arc::clone(&together), transactions.len(), others),
        together,
        helps,
    }
}

/// Does the rest of what `start_together` has begun. `run` and `state` are as they would be if
/// the transactions ran one after another. Returns whether that has worked. If not, the block
/// can't go by a plan, and nothing has changed.
pub(crate) fn run_together(
    run: &mut Run,
    state: &mut State,
    transactions: &Arc<Incoming>,
    started: &Started,
    expected: &mut Expected,
) -> Result<bool, Error> {
    if let Err(problem) = expected.finish_reading() {
        return Err(Error::Unknown(Unknown::Trie(problem)));
    }
    let (list, plan) = (&expected.list, &expected.plan);
    // Now somebody has read every account in the list.
    if plan.is_unusual() {
        return Ok(false);
    }
    let mut result = Ok(());
    let count = transactions.len();
    started
        .begun
        .each(0..count, started.helps, |index, outcome| {
            let transaction = transactions.get(index).as_ref().map_err(|error| *error);
            result = keep(run, state, index, transaction, outcome, list, plan);
            result.is_ok()
        });
    result?;
    keep_codes(state, plan);
    if !state.agrees_with(list) {
        return Err(Error::AccessListHash);
    }
    state.follow(plan);
    Ok(true)
}

fn keep_codes(state: &mut State, plan: &Plan) {
    for code in plan.take_loaded() {
        state.keep_loaded(code);
    }
}

/// Adds what a transaction has done to the block. If the list is right so far, then it has begun
/// with the right state.
fn keep(
    run: &mut Run,
    state: &mut State,
    index: usize,
    transaction: Result<&Transaction, TransactionError>,
    outcome: Outcome,
    list: &Accesses,
    plan: &Arc<Plan>,
) -> Result<(), Error> {
    let done = match (outcome, transaction) {
        (Outcome::Nothing, _) => return Err(Error::GasUsed),
        (_, Err(error)) => Err(Error::Transaction(index, error)),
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
                    keep_codes(state, plan);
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
    Ok(())
}

/// What has come of a transaction that runs ahead.
enum Turn {
    /// Nothing has come of it yet, however often it has begun.
    Waiting(usize),
    /// Nobody needs to run it ahead any more, since the block has come to it, or that was of
    /// no use.
    Taken,
    /// Also how often it has run.
    Done(Box<Finished>, usize),
}

/// Why nothing has come of a run.
enum Miss {
    /// Others have changed something that it has read.
    Old,
    Other,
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
    /// One more than the number of changes after which somebody has found each one still right.
    /// Without this, all threads would look at all of them after each change. If it runs again
    /// later, then it starts from no fewer changes.
    checked: Vec<AtomicUsize>,
    /// The first one that the block hasn't come to.
    next: AtomicUsize,
    guesses: Arc<Guesses>,
    /// Which transactions need a scout.
    calls: Arc<Calls>,
    /// What these want to be read.
    errands: Arc<Errands>,
    /// How often a guess has changed. Threads with nothing to do wait for the next time.
    changes: Mutex<usize>,
    has_changed: Condvar,
    /// Whether no transaction runs ahead again.
    is_once: AtomicBool,
    /// How often one has run ahead.
    runs: AtomicUsize,
    /// Whether some thread makes the next tries, or has, and what that has given.
    has_drafter: AtomicBool,
    draft: Mutex<Option<Draft>>,
    /// Not 0 once the block needs no more of them.
    is_over: Arc<AtomicUsize>,
}

impl Turns {
    pub fn new(transactions: usize) -> Turns {
        let mut turns = Vec::with_capacity(transactions);
        let mut is_under_way = Vec::with_capacity(transactions);
        let mut checked = Vec::with_capacity(transactions);
        for _ in 0..transactions {
            turns.push(Mutex::new(Turn::Waiting(0)));
            is_under_way.push(AtomicBool::new(false));
            checked.push(AtomicUsize::new(0));
        }
        Turns {
            turns,
            is_under_way,
            checked,
            next: AtomicUsize::new(0),
            guesses: Arc::new(Guesses::new()),
            calls: Arc::new(Calls::new()),
            errands: Arc::new(Errands::new()),
            changes: Mutex::new(0),
            has_changed: Condvar::new(),
            is_once: AtomicBool::new(false),
            runs: AtomicUsize::new(0),
            has_drafter: AtomicBool::new(
                transactions < FEWEST_TO_DRAFT || processors() < PROCESSORS_PER_DRAFTER,
            ),
            draft: Mutex::new(None),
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
        self.calls.end();
        self.errands.end();
    }

    /// Lets others read what the block itself is going to need.
    pub fn read_first(&self, errands: Vec<Errand>) {
        let quest = Arc::new(Quest::new(self.turns.len()));
        for errand in errands {
            self.errands.add(errand, &quest);
        }
    }

    /// Says that nobody has to look at this transaction any more.
    pub fn end_quest(&self, index: usize) {
        self.calls.finish(index);
    }

    /// Calls a scout if this transaction has to wait for many slots.
    pub fn caller(&self, index: usize) -> Caller {
        Caller::new(&self.calls, index)
    }

    fn has_ended(&self) -> bool {
        self.is_over.load(Ordering::Relaxed) > 0
    }

    /// Makes the tries as they will be if no transaction leaves anything else any more, and again
    /// whenever one does, until the block has ended. This begins when nearly all have run.
    /// `state` is one that only reads.
    fn make_drafts(&self, state: State, ways: Option<&Ways>) {
        let threads = (processors() / PROCESSORS_PER_DRAFTER).clamp(1, MOST_DRAFTERS);
        let is_open = |way: &&AtomicBool| way.load(Ordering::Relaxed);
        let mut drafting = Drafting::new(state);
        let is_over = || self.has_ended();
        let (mut before, mut count) = (0, 0);
        while count < MOST_DRAFTS && !self.has_ended() {
            let runs = self.runs.load(Ordering::Acquire);
            let under_way = self.is_under_way.iter().filter(is_open).count();
            let is_quiet = ways.is_none_or(Ways::is_quiet);
            if runs == before || under_way > MOST_UNDER_WAY || !is_quiet {
                std::thread::sleep(Duration::from_micros(DRAFTER_SLEEPS));
                continue;
            }
            before = runs;
            count += 1;
            if let Some(ways) = ways {
                drafting.learn(ways);
            }
            drafting.go_on(&self.guesses, threads, &is_over, &|made| {
                if let Ok(mut draft) = self.draft.lock() {
                    *draft = Some(made);
                }
            });
        }
    }

    /// The last draft of the next tries.
    pub fn take_draft(&self) -> Option<Draft> {
        self.draft.lock().ok()?.take()
    }

    /// Shows to the others what a transaction has written now that the block itself had to
    /// run it, after what it did ahead, if anything, was of no use.
    pub fn correct(&self, index: usize, left: Option<&Left>, state: &State) {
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
    /// would find something else now, as far as its thread knows, and at once if it ends because
    /// of that. Says whether it has run.
    fn run(
        &self,
        index: usize,
        known: &Changes,
        mut work: impl FnMut() -> Result<Finished, Miss>,
    ) -> bool {
        // The block itself may wait for this lock, so nobody takes it for nothing.
        if self.is_under_way[index].load(Ordering::Relaxed)
            || self.checked[index].load(Ordering::Relaxed) > known.count()
        {
            return false;
        }
        let Ok(mut turn) = self.turns[index].try_lock() else {
            return false;
        };
        let may_run = |times: usize| times < TIMES_AHEAD && !self.is_once.load(Ordering::Relaxed);
        let (old, mut times) = match std::mem::replace(&mut *turn, Turn::Taken) {
            Turn::Waiting(times) if times == 0 || may_run(times) => (None, times),
            Turn::Done(mut old, times) => {
                if !may_run(times) || !old.left.has_become_old(known) {
                    *turn = Turn::Done(old, times);
                    self.checked[index].store(known.count() + 1, Ordering::Relaxed);
                    return false;
                }
                (Some(old), times)
            }
            other => {
                *turn = other;
                return false;
            }
        };
        self.is_under_way[index].store(true, Ordering::Relaxed);
        if old.is_some() {
            self.has_changed.notify_one();
        }
        let finished = loop {
            let finished = work();
            times += 1;
            let has_come = self.next.load(Ordering::Relaxed) > index;
            if !matches!(finished, Err(Miss::Old)) || has_come || !may_run(times) {
                break finished;
            }
        };
        self.end_quest(index);
        let mut has_changed = false;
        *turn = match (finished, old) {
            (Ok(finished), old) => {
                has_changed = finished.left.show(old.as_ref().map(|old| &old.left));
                Turn::Done(Box::new(finished), times)
            }
            // What this has shown stays until the block itself has run the transaction.
            (Err(_), Some(old)) => Turn::Done(old, TIMES_AHEAD),
            (Err(_), None) => Turn::Taken,
        };
        self.is_under_way[index].store(false, Ordering::Relaxed);
        self.runs.fetch_add(1, Ordering::Release);
        drop(turn);
        if has_changed {
            self.tell();
        }
        true
    }

    /// Runs each transaction ahead once, and again whenever its guesses have changed, until
    /// the block has ended. Those in `first` begin before all others. The first thread that has
    /// nothing to run does `draft`.
    fn run_all(
        &self,
        first: &[usize],
        mut work: impl FnMut(usize) -> Result<Finished, Miss>,
        draft: impl FnOnce(),
    ) {
        let mut draft = Some(draft);
        let mut known = Changes::default();
        for &index in first {
            if index >= self.next.load(Ordering::Relaxed) && !self.has_ended() {
                self.run(index, &known, || work(index));
            }
        }
        loop {
            let before = match self.changes.lock() {
                Ok(changes) => *changes,
                Err(_) => return,
            };
            self.guesses.show_changes(&mut known);
            let mut has_run = false;
            for index in self.next.load(Ordering::Relaxed)..self.turns.len() {
                if self.has_ended() {
                    return;
                }
                has_run |= self.run(index, &known, || work(index));
            }
            if has_run {
                continue;
            }
            if !self.has_drafter.swap(true, Ordering::Relaxed) {
                if let Some(draft) = draft.take() {
                    draft();
                }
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
/// which these states would share. `slots` are those that somebody has read already.
pub(crate) fn warmers(
    state: &mut State,
    fork: Fork,
    transactions: usize,
    slots: Option<Arc<Slots>>,
) -> Vec<State> {
    let mut states = Vec::new();
    let is_worth_it = state.has_disk() || (processors() > 1 && state.takes_plan());
    if !is_worth_it || transactions < 2 || fork < Fork::Byzantium {
        return states;
    }
    let known = Arc::new(Known::new());
    state.known = Some(Arc::clone(&known));
    if state.has_disk() {
        let slots = slots.unwrap_or_else(|| Arc::new(Slots::new(state.root())));
        state.slots = Some(slots);
        // Otherwise reading an account or a slot brings the nodes too.
        if state.flat().is_some() {
            state.ways = Some(Arc::new(Ways::new()));
        }
    }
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
                own.slots = state.slots.clone();
                own.ways = state.ways.clone();
                states.push(own);
            }
            Err(_) => break,
        }
    }
    states
}

/// What one of the threads does that help a block without a list.
enum Role {
    /// Runs transactions ahead.
    Runner(State),
    /// The same, once others wait for the disk.
    Spare(State),
    /// Finds out what they are going to need.
    Scout,
    /// Reads that.
    Reader,
    /// Reads what the next root needs.
    Walker(Walker),
    /// Checks proofs.
    Checker(Arc<Known>),
}

/// Runs transactions on states of their own while the block runs them one after another, so
/// that what they read comes from the disk at the same time. If nothing that one has seen is
/// different when its turn comes, the block takes what it has done. Those that the block has
/// come to already are left out. These threads also read the transactions, each just before
/// it runs.
///
/// The block doesn't wait for them in the end. Each has a state of its own, so what they still
/// do then changes nothing, and they notice soon.
pub(crate) struct Helpers {
    roles: Vec<Mutex<Option<Role>>>,
    /// For whoever makes the next tries.
    reader: Mutex<Option<State>>,
    /// The scouts and those who read for them take theirs from this, once there is something to
    /// do. Most blocks need only a few of them.
    base: Option<Mutex<State>>,
    transactions: Arc<Incoming>,
    block: Block,
    rules: Rules,
    turns: Arc<Turns>,
    ways: Option<Arc<Ways>>,
}

impl Helpers {
    pub fn new(
        states: Vec<State>,
        transactions: &Arc<Incoming>,
        block: Block,
        rules: &Rules,
        turns: &Arc<Turns>,
    ) -> Helpers {
        let mut roles = Vec::new();
        let first = states.first();
        let ways = first.and_then(|first| first.ways.clone());
        let reader = first.map(State::share_on);
        // Those that come from the disk are worth a scout.
        let base = first.filter(|first| first.slots.is_some());
        let base = base.map(|first| Mutex::new(first.share_on()));
        if let (Some(first), Some(_)) = (first, &ways) {
            for _ in 0..WALKERS {
                roles.push(Role::Walker(first.walker()));
            }
        }
        if let Some(known) = first.and_then(|first| first.known.as_ref()) {
            for _ in 0..std::cmp::min(CHECKERS, processors() / 2) {
                roles.push(Role::Checker(Arc::clone(known)));
            }
        }
        if base.is_some() {
            roles.extend((0..MOST_QUESTS * GUESSES).map(|_| Role::Scout));
            roles.extend((0..READERS).map(|_| Role::Reader));
        }
        // The runners begin first.
        let count = match base {
            Some(_) => processors() - processors() / LEFT_TO_OTHERS,
            None => states.len(),
        };
        let mut states = states.into_iter();
        let mut all: Vec<Role> = states.by_ref().take(count).map(Role::Runner).collect();
        all.append(&mut roles);
        all.extend(states.map(Role::Spare));
        Helpers {
            roles: all.into_iter().map(|role| Mutex::new(Some(role))).collect(),
            reader: Mutex::new(reader),
            base,
            transactions: Arc::clone(transactions),
            block,
            rules: *rules,
            turns: Arc::clone(turns),
            ways,
        }
    }

    /// Lets the crew begin, with a thread for each role.
    pub fn start(self, crew: &Crew) -> Begun<Helpers> {
        let count = self.roles.len();
        crew.begin(Arc::new(self), count, count)
    }

    /// The brake of whoever helps until the block has ended.
    fn brake(&self, trusts: bool) -> Brake {
        let time = Duration::from_secs(MOST_AHEAD);
        Brake::ahead(Arc::clone(&self.turns.is_over), time, trusts)
    }

    fn run(&self, mut own: State) {
        let work = |index: usize| {
            let Ok(transaction) = self.transactions.get(index).as_ref() else {
                return Err(Miss::Other);
            };
            self.transactions.find_signers();
            let mut run = |trusts: bool| {
                own.brake = Some(Box::new(self.brake(trusts).ending_when_old()));
                own.caller = own.slots.is_some().then(|| self.turns.caller(index));
                let guesses = Some((Arc::clone(&self.turns.guesses), index));
                let done = run_ahead(&mut own, &self.block, &self.rules, transaction, guesses);
                let brake = own.brake.as_ref();
                let miss = match brake.is_some_and(|brake| brake.was_old) {
                    true => Miss::Old,
                    false => Miss::Other,
                };
                (done.ok_or(miss), brake.is_some_and(|brake| brake.was_wrong))
            };
            match run(true) {
                // A proof is wrong. Now all results are waited for.
                (_, true) => run(false).0,
                (done, false) => done,
            }
        };
        let draft = || {
            let reader = self.reader.lock().ok().and_then(|mut reader| reader.take());
            if let Some(reader) = reader {
                self.turns.make_drafts(reader, self.ways.as_deref());
            }
        };
        self.turns.run_all(self.transactions.longest(), work, draft);
    }

    /// A state for a scout, or for somebody who reads for one.
    fn state(&self) -> Option<State> {
        let mut state = self.base.as_ref()?.lock().ok()?.share_on();
        state.brake = Some(Box::new(self.brake(false)));
        Some(state)
    }

    fn look_ahead(&self) {
        let mut own = None;
        while let Some((quest, nth)) = self.turns.calls.next() {
            let Ok(transaction) = self.transactions.get(quest.index).as_ref() else {
                continue;
            };
            if own.is_none() {
                own = self.state();
            }
            let Some(own) = &mut own else {
                return;
            };
            let guesses = Some((Arc::clone(&self.turns.guesses), quest.index));
            let errands = &self.turns.errands;
            scout(&quest, nth, &transaction.data, errands, &mut |guess| {
                let time = Duration::from_millis(MOST_LOOKING);
                let is_over = Arc::clone(&quest.is_over);
                own.brake = Some(Box::new(Brake::ahead(is_over, time, false)));
                own.start_scouting(guess, errands, &quest);
                let guesses = guesses.clone();
                let run = run_ahead(own, &self.block, &self.rules, transaction, guesses);
                (own.end_scouting(), run.is_some())
            });
        }
    }

    fn read_for_scouts(&self) {
        let mut own = None;
        self.turns.errands.work(&mut |errand, quest| {
            if own.is_none() {
                own = self.state();
            }
            own.as_mut().is_some_and(|own| read_for(own, errand, quest))
        });
    }
}

impl Work for Helpers {
    type Own = ();
    type Done = ();

    fn start(&self) {}

    fn piece(&self, _: &mut (), index: usize) {
        let Some(role) = self.roles[index]
            .lock()
            .ok()
            .and_then(|mut role| role.take())
        else {
            return;
        };
        match (role, &self.ways) {
            (Role::Runner(own), _) => self.run(own),
            (Role::Spare(own), _) => {
                if self.turns.calls.wait_for_disk() {
                    self.run(own);
                }
            }
            (Role::Scout, _) => self.look_ahead(),
            (Role::Reader, _) => self.read_for_scouts(),
            (Role::Checker(known), _) => known.work(),
            (Role::Walker(walker), Some(ways)) => walker.work(ways),
            (Role::Walker(_), None) => {}
        }
    }
}

/// What the scouts of a transaction take unknown slots to hold. With 1, most checks pass. If the
/// transaction fails, maybe it wants something that isn't there yet. The same place in a loop mostly
/// reads slots with about the same. Three more guesses, with large numbers, made no block faster.
fn guesses() -> [Guess; GUESSES] {
    let guess = |answer, goes_by_place, skips_accounts| Guess {
        answer,
        goes_by_place,
        skips_accounts,
    };
    [
        guess(u256::ONE, true, false),
        guess(u256::ONE, false, true),
        guess(u256::ZERO, true, true),
    ]
}

/// Finds out what a transaction will need, as long as that is worth it: runs it with a guess for
/// what nobody has read yet, and again once that is known. Others read what this finds. `look`
/// does a run. It says how far to wait for what wasn't known, and whether it has come to its end.
fn scout(
    quest: &Arc<Quest>,
    nth: usize,
    input: &[u8],
    errands: &Errands,
    look: &mut dyn FnMut(Guess) -> (Option<usize>, bool),
) {
    if !quest.has_named.swap(true, Ordering::Relaxed) {
        for address in named_in(input) {
            errands.add(Errand::Account(address), quest);
        }
    }
    let first = Duration::from_micros(LATER * nth as u64);
    loop {
        let left = first.saturating_sub(quest.start.elapsed());
        if left.is_zero() || quest.has_ended() {
            break;
        }
        std::thread::sleep(std::cmp::min(left, Duration::from_micros(LATER)));
    }
    let is_worth_it = || {
        let most = FREE_LOOKS + WORTH * quest.slow.load(Ordering::Relaxed);
        quest.spent.load(Ordering::Relaxed) < most
    };
    while is_worth_it() && !quest.has_ended() {
        let start = Instant::now();
        let (missing, has_come_to_end) = look(guesses()[nth]);
        let spent = start.elapsed().as_micros() as u64;
        quest.spent.fetch_add(spent, Ordering::Relaxed);
        match missing {
            // There were too many errands already.
            Some(0) => return,
            Some(end) => errands.wait(end),
            None => {
                // The others would find nothing more.
                if has_come_to_end {
                    quest.end();
                }
                return;
            }
        }
    }
}

/// Reads something for a scout, unless nobody needs it any more.
fn read_for(own: &mut State, errand: &Errand, quest: &Quest) -> bool {
    if quest.has_ended() {
        return false;
    }
    let start = Instant::now();
    own.fetch(errand);
    if start.elapsed().as_micros() >= FROM_DISK {
        quest.slow.fetch_add(1, Ordering::Relaxed);
    }
    true
}

/// Runs a transaction as if its sender's earlier ones in the block were done already.
/// Otherwise its nonce would be wrong, and nothing would run.
pub(crate) fn run_ahead(
    state: &mut State,
    block: &Block,
    rules: &Rules,
    transaction: &Transaction,
    guesses: Option<(Arc<Guesses>, usize)>,
) -> Option<Finished> {
    let mut used = Usage::default();
    let is_in_block = guesses.is_some();
    state.start_ahead(&transaction.sender, transaction.nonce, guesses);
    // With frames, somebody else may pay.
    if is_in_block && transaction.frames.is_none() {
        let blob_gas = BLOB_GAS.saturating_mul(transaction.blob_hashes.len() as u64);
        if let Some(needs) = most_cost(transaction, blob_gas) {
            state.fund(&transaction.sender, transaction.nonce, &needs);
        }
    }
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

/// How many threads are good for a block that goes by its list, if its transactions need
/// `threads`. Each one also has a signature.
pub(crate) fn threads_with_signatures(threads: usize, transactions: usize) -> usize {
    std::cmp::max(threads, threads_to_decode(transactions))
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use evm::Address;
    use u256::U256;

    use super::*;

    type Look<'a> =
        &'a (dyn Fn(&mut State, Guess, &Arc<Errands>, &Arc<Quest>) -> (Option<usize>, bool) + Sync);

    /// Scouts for one transaction, with threads that read for them.
    fn scout_all(base: &State, quest: &Arc<Quest>, look: Look<'_>) {
        let errands = &Arc::new(Errands::new());
        std::thread::scope(|scope| {
            for _ in 0..8 {
                let mut own = base.share_on();
                scope.spawn(move || {
                    errands.work(&mut |errand, quest| read_for(&mut own, errand, quest));
                });
            }
            let scouts: Vec<_> = (0..GUESSES)
                .map(|nth| {
                    let mut own = base.share_on();
                    scope.spawn(move || {
                        scout(quest, nth, &[], errands, &mut |guess| {
                            look(&mut own, guess, errands, quest)
                        });
                    })
                })
                .collect();
            for scout in scouts {
                scout.join().unwrap();
            }
            errands.end();
        });
    }

    /// A list whose length and items are in slots, and each item says where another slot is.
    #[test]
    fn scouts_find_all_slots() {
        let (sender, contract) = ([1; 20], [2; 20]);
        let mut state = State::new();
        state.set_balance(&sender, U256::from_u64(1 << 60));
        // Reads the slot of slot n for each n from what slot 0 holds down to 1.
        let code = [
            0x5f, 0x54, 0x5b, 0x80, 0x15, 0x60, 19, 0x57, 0x80, 0x54, 0x54, 0x50, 0x60, 1, 0x90,
            0x03, 0x60, 2, 0x56, 0x5b, 0x00,
        ];
        state.set_code(&contract, code.to_vec());
        let number = U256::from_u64;
        state.set_slot(&contract, u256::ZERO, number(600));
        for i in 1..=600 {
            state.set_slot(&contract, number(i), number(i * i + 1000));
            state.set_slot(&contract, number(i * i + 1000), number(i));
        }
        state.finish_transaction(Fork::Osaka);
        state.commit().unwrap();
        let block = some_block();
        let transaction = Transaction {
            gas: 10_000_000,
            to: Some(contract),
            sender,
            ..some_transaction(&mut Dice(1))
        };
        let mut rules = Rules::FRONTIER;
        rules.fork = Fork::Osaka;

        let mut own = state.share().unwrap();
        let slots = Arc::new(Slots::new(state.root()));
        own.slots = Some(Arc::clone(&slots));
        let base = own.share_on();
        let runs = AtomicUsize::new(0);
        let look = |own: &mut State, guess, errands: &Arc<Errands>, quest: &Arc<Quest>| {
            runs.fetch_add(1, Ordering::Relaxed);
            own.start_scouting(guess, errands, quest);
            let run = run_ahead(own, &block, &rules, &transaction, None);
            (own.end_scouting(), run.is_some())
        };
        // Nobody does anything if the transaction has ended already.
        let quest = Arc::new(Quest::new(0));
        quest.end();
        scout_all(&base, &quest, &look);
        assert_eq!(runs.load(Ordering::Relaxed), 0);
        // On a busy machine they would give up before they have found all.
        let quest = Arc::new(Quest::new(0));
        quest.slow.store(1 << 30, Ordering::Relaxed);
        scout_all(&base, &quest, &look);
        let count = runs.load(Ordering::Relaxed);
        assert!((1..=40).contains(&count), "{count}");
        // Now each guess finds all of them.
        for guess in guesses() {
            let errands = Arc::new(Errands::new());
            let found = look(&mut own, guess, &errands, &Arc::new(Quest::new(0)));
            assert_eq!(found, (None, true));
        }
        let (_, root) = state
            .prove_account(&contract)
            .map(|(root, _)| ((), root))
            .unwrap();
        assert_eq!(slots.get(&(contract, root, u256::ZERO)), Some(number(600)));
        assert_eq!(
            slots.get(&(contract, root, number(361_000))),
            Some(number(600))
        );
        assert_eq!(slots.get(&(contract, root, number(601))), None);
    }

    /// Takes that many errands, and says which slots they are for.
    fn slots_of(errands: &Errands, count: usize) -> Vec<U256> {
        let mut keys = Vec::new();
        std::thread::scope(|scope| {
            let keys = &mut keys;
            scope.spawn(move || {
                errands.work(&mut |errand, _| {
                    if let Errand::Slot((_, _, key)) = errand {
                        keys.push(*key);
                    }
                    true
                });
            });
            errands.wait(count);
            errands.end();
        });
        keys
    }

    /// No guess gives what the code wants of the first slot, and only then it reads the second.
    #[test]
    fn a_scout_goes_on_past_a_check_that_fails() {
        let (sender, contract) = ([1; 20], [2; 20]);
        let mut state = State::new();
        state.set_balance(&sender, U256::from_u64(1 << 60));
        // Reverts unless slot 0 holds 12345, and reads slot 7.
        let code = [
            0x5f, 0x54, 0x61, 0x30, 0x39, 0x14, 0x60, 12, 0x57, 0x5f, 0x5f, 0xfd, 0x5b, 0x60, 7,
            0x54, 0x50, 0x00,
        ];
        state.set_code(&contract, code.to_vec());
        state.set_slot(&contract, u256::ZERO, U256::from_u64(12345));
        state.set_slot(&contract, U256::from_u64(7), u256::ONE);
        state.finish_transaction(Fork::Osaka);
        state.commit().unwrap();
        let root = state.root();
        let block = some_block();
        let transaction = Transaction {
            gas: 1_000_000,
            to: Some(contract),
            sender,
            ..some_transaction(&mut Dice(1))
        };
        let mut rules = Rules::FRONTIER;
        rules.fork = Fork::Osaka;
        // The others don't even know yet that the contract is there.
        for guess in guesses().into_iter().filter(|guess| !guess.skips_accounts) {
            let mut own = state.share().unwrap();
            own.slots = Some(Arc::new(Slots::new(root)));
            let errands = Arc::new(Errands::new());
            own.start_scouting(guess, &errands, &Arc::new(Quest::new(0)));
            run_ahead(&mut own, &block, &rules, &transaction, None);
            assert_eq!(own.end_scouting(), Some(2));
            assert_eq!(slots_of(&errands, 2), [u256::ZERO, U256::from_u64(7)]);
        }
    }

    fn bytes(text: &str) -> Vec<u8> {
        let digit = |at: usize| u8::from_str_radix(&text[at..at + 2], 16).unwrap();
        (0..text.len() / 2).map(|i| digit(2 * i)).collect()
    }

    /// Calls of contracts that check proofs: which contract, its input, and whether it says yes.
    fn some_proofs() -> Vec<(u8, Vec<u8>, bool)> {
        let one = "0000000000000000000000000000000000000000000000000000000000000001";
        let two = "0000000000000000000000000000000000000000000000000000000000000002";
        let less = "30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd45";
        let other = "198e9393920d483a7260bfb731fb5d25f1aa493335a9e71297e485b7aef312c2\
            1800deef121f1e76426a00665e5c4479674322d4f75edadd46debd5cd992f6ed\
            090689d0585ff075ec9e99ad690c3395bc4b313370b38ef355acdadcd122975b\
            12c85ea5db8c6deb4aab71808dcb408fe3d1e7690c43d37b4ce6cc0166fa7daa";
        let first = bytes(&format!("{one}{two}{other}"));
        let both = [first.clone(), bytes(&format!("{one}{less}{other}"))].concat();
        let mut off_curve = first.clone();
        off_curve[63] = 3;
        // A blob of zeros, and what it holds at 0.
        let mut nothing = vec![0; 48];
        nothing[0] = 0xc0;
        let mut name = hashes::sha256(&nothing).to_vec();
        name[0] = 1;
        let blob = |value: u8| {
            let mut words = [0; 64];
            words[63] = value;
            [&name[..], &words, &nothing, &nothing].concat()
        };
        vec![
            (8, vec![0; 192], true),
            (8, both.clone(), true),
            (8, first, false),
            (8, off_curve, false),
            (8, both[..383].to_vec(), false),
            (8, Vec::new(), true),
            (10, blob(0), true),
            (10, blob(1), false),
            (10, vec![0; 192], false),
            (10, blob(0)[..191].to_vec(), false),
            (15, vec![0; 384], true),
            (15, vec![1; 384], false),
        ]
    }

    /// A scout only has to find out what comes after a proof, so it doesn't work out whether that
    /// is right.
    #[test]
    fn a_scout_takes_each_proof_to_be_right() {
        let (sender, contract) = ([1; 20], [0x22; 20]);
        // Reads the slot whose number the pairing gives.
        let code = bytes("365f5f3760205f365f60085afa505f51545000");
        let (_, input, is_right) = some_proofs().swap_remove(2);
        assert!(!is_right);
        let mut state = State::new();
        state.set_balance(&sender, U256::from_u64(1 << 60));
        state.set_code(&contract, code);
        state.set_slot(&contract, U256::from_u64(7), u256::ONE);
        state.finish_transaction(Fork::Osaka);
        state.commit().unwrap();
        let transaction = Transaction {
            gas: 1_000_000,
            to: Some(contract),
            data: input,
            sender,
            ..some_transaction(&mut Dice(1))
        };
        let mut rules = Rules::FRONTIER;
        rules.fork = Fork::Osaka;
        let mut base = state.share().unwrap();
        base.slots = Some(Arc::new(Slots::new(state.root())));
        base.known = Some(Arc::new(Known::new()));
        let mut own = base.share_on();
        let errands = Arc::new(Errands::new());
        own.start_scouting(guesses()[0], &errands, &Arc::new(Quest::new(0)));
        run_ahead(&mut own, &some_block(), &rules, &transaction, None);
        assert_eq!(own.end_scouting(), Some(1));
        assert_eq!(slots_of(&errands, 1), [u256::ONE]);
    }

    /// What runs ahead may take a proof to be right that another thread still checks, but it
    /// counts only if that is so. Then all is as if the transaction had waited.
    #[test]
    fn nothing_counts_that_took_a_wrong_proof_to_be_right() {
        let (sender, contract) = ([1; 20], [0x22; 20]);
        // Calls the contract whose number comes first with the rest of the input, and keeps
        // whether that has worked, the output, and how much gas is left.
        let code = bytes("600136038060015f3760205f825f5f355f1a620493e0fa5f555f516001555a60025500");
        let block = some_block();
        let mut rules = Rules::FRONTIER;
        rules.fork = Fork::Prague;
        let (mut trusted, mut wrong) = (0, 0);
        for (number, input, is_right) in some_proofs() {
            for (gas, has_other) in [(1_000_000, false), (1_000_000, true), (110_000, true)] {
                let mut state = State::new();
                state.set_balance(&sender, U256::from_u64(1 << 60));
                state.set_code(&contract, code.clone());
                state.finish_transaction(rules.fork);
                state.commit().unwrap();
                let transaction = Transaction {
                    nonce: 0,
                    gas,
                    to: Some(contract),
                    value: u256::ZERO,
                    data: [&[number][..], &input].concat(),
                    sender,
                    ..some_transaction(&mut Dice(1))
                };
                let mut alone = state.share().unwrap();
                let mut used = Usage::default();
                let receipt =
                    execute_transaction(&mut alone, &block, &rules, &transaction, &mut used);
                let expected = format!("{:?} {used:?}", receipt.unwrap());
                let root = alone.commit().unwrap();

                let known = Arc::new(Known::new());
                let mut own = state.share().unwrap();
                own.known = Some(Arc::clone(&known));
                let is_over = Arc::new(AtomicUsize::new(0));
                let mut run = |trusts: bool| {
                    let most = Duration::from_secs(60);
                    let brake = Brake::ahead(Arc::clone(&is_over), most, trusts);
                    own.brake = Some(Box::new(brake));
                    let done = run_ahead(&mut own, &block, &rules, &transaction, None);
                    (done, own.brake.as_ref().unwrap().was_wrong)
                };
                let done = std::thread::scope(|scope| {
                    if has_other {
                        scope.spawn(|| known.work());
                    }
                    let (done, was_wrong) = run(true);
                    trusted += is_right as usize;
                    wrong += was_wrong as usize;
                    assert_eq!(done.is_none(), was_wrong);
                    assert!(!is_right || !was_wrong);
                    let done = done.or_else(|| run(false).0);
                    known.end();
                    done.unwrap()
                });
                let found = format!("{:?} {:?}", done.receipt, done.used);
                assert_eq!(found, expected, "{number}, {gas}");
                assert!(state.could_take(&done.left));
                state.take_left(done.left);
                assert_eq!(state.commit(), Ok(root));
                // A block that is over doesn't wait for a proof.
                is_over.store(1, Ordering::Relaxed);
                assert!(run(true).0.is_none());
            }
        }
        assert!(trusted == 15 && wrong >= 12, "{trusted} {wrong}");
    }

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
        let block = some_block();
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
    /// A thread that has come through all of them runs those again that began with a wrong guess,
    /// and does something else only once all are right.
    #[test]
    fn runs_again_until_all_are_right() {
        let contract = [200; 20];
        let mut state = State::new();
        for number in 1..=5 {
            state.set_balance(&[number; 20], U256::from_u64(1 << 60));
        }
        // Adds 1 to slot 0.
        state.set_code(&contract, vec![0x60, 1, 0x5f, 0x54, 0x01, 0x5f, 0x55]);
        state.finish_transaction(Fork::Osaka);
        state.commit().unwrap();
        let mut own = state.share().unwrap();
        let mut rules = Rules::FRONTIER;
        rules.fork = Fork::Osaka;
        let block = some_block();
        let turns = Turns::new(5);
        let runs = Cell::new(0);
        let work = |index: usize| {
            runs.set(runs.get() + 1);
            let mut dice = Dice(1);
            let mut transaction = some_transaction(&mut dice);
            transaction.sender = [index as u8 + 1; 20];
            transaction.to = Some(contract);
            transaction.value = u256::ZERO;
            transaction.data = Vec::new();
            let guesses = Some((Arc::clone(&turns.guesses), index));
            run_ahead(&mut own, &block, &rules, &transaction, guesses).ok_or(Miss::Other)
        };
        // Otherwise so few wouldn't be worth it.
        turns.has_drafter.store(false, Ordering::Relaxed);
        // Each of them begins before the one that it needs.
        turns.run_all(&[4, 3, 2, 1, 0], work, || turns.end());
        assert_eq!(runs.get(), 9);
        let mut known = Changes::default();
        turns.guesses.show_changes(&mut known);
        for (index, turn) in turns.turns.iter().enumerate() {
            let turn = std::mem::replace(&mut *turn.lock().unwrap(), Turn::Taken);
            let Turn::Done(mut old, _) = turn else {
                panic!("{index} hasn't run");
            };
            assert!(!old.left.has_become_old(&known), "{index}");
        }
    }

    fn some_block() -> Block {
        Block {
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
        }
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
        let (mut taken, mut refused, mut again, mut settled) = (0, 0, 0, 0);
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
            state.notes_writes = true;
            // Sometimes with values that others have read, and scouts among them.
            if dice.below(2) == 0 {
                state.slots = Some(Arc::new(Slots::new(state.root())));
                own.slots = state.slots.clone();
                let base = own.share_on();
                for (index, transaction) in transactions.iter().enumerate() {
                    if dice.below(3) == 0 {
                        let quest = Arc::new(Quest::new(index));
                        scout_all(&base, &quest, &|own, guess, errands, quest| {
                            let guesses = Some((Arc::clone(&turns.guesses), index));
                            own.start_scouting(guess, errands, quest);
                            let run = run_ahead(own, &block, &rules, transaction, guesses);
                            (own.end_scouting(), run.is_some())
                        });
                    }
                }
            }
            let ahead = |own: &mut State, known: &Changes, index: usize| {
                let guesses = Some((Arc::clone(&turns.guesses), index));
                turns.run(index, known, || {
                    let guesses = guesses.clone();
                    let run = run_ahead(own, &block, &rules, &transactions[index], guesses);
                    run.ok_or(Miss::Other)
                })
            };
            // Two threads, which don't always know the newest changes.
            let mut known = [Changes::default(), Changes::default()];
            for _ in 0..dice.below(3 * transactions.len() as u64 + 1) {
                let known = &mut known[dice.below(2) as usize];
                if dice.below(3) == 0 {
                    turns.guesses.show_changes(known);
                }
                ahead(
                    &mut own,
                    known,
                    dice.below(transactions.len() as u64) as usize,
                );
            }
            // Once a thread finds nothing more to run, all have started from what others leave.
            if dice.below(2) == 0 {
                let known = &mut known[dice.below(2) as usize];
                loop {
                    turns.guesses.show_changes(known);
                    let mut has_run = false;
                    for index in 0..transactions.len() {
                        has_run |= ahead(&mut own, known, index);
                    }
                    if !has_run {
                        break;
                    }
                }
                for (index, turn) in turns.turns.iter().enumerate() {
                    let turn = turn.lock().unwrap();
                    let old = match &*turn {
                        Turn::Done(old, times) if *times < TIMES_AHEAD => old,
                        _ => continue,
                    };
                    let guesses = Some((Arc::clone(&turns.guesses), index));
                    let transaction = &transactions[index];
                    let new = run_ahead(&mut own, &block, &rules, transaction, guesses).unwrap();
                    assert_eq!(format!("{:?}", new.receipt), format!("{:?}", old.receipt));
                    assert!(!new.left.show(Some(&old.left)), "seed {seed}");
                    settled += 1;
                }
            }
            let mut drafting = Drafting::new(own.share_on());
            for (index, transaction) in transactions.iter().enumerate() {
                if dice.below(3) == 0 {
                    drafting.go_on(&turns.guesses, 4, &|| false, &|_| {});
                }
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
                        refused += finished.is_some() as usize;
                        let left = finished.as_ref().map(|finished| &finished.left);
                        turns.correct(index, left, &state);
                        (receipt.unwrap(), used)
                    }
                };
                let found = format!("{receipt:?} {used:?}");
                assert_eq!(found, expected[index], "seed {seed}, transaction {index}");
                if index + 1 < transactions.len() && dice.below(2) == 0 {
                    let rest = (transactions.len() - index - 1) as u64;
                    let known = &mut known[dice.below(2) as usize];
                    if dice.below(3) > 0 {
                        turns.guesses.show_changes(known);
                    }
                    ahead(&mut own, known, index + 1 + dice.below(rest) as usize);
                    again += 1;
                }
            }
            let root = alone.commit().unwrap();
            let draft = Some((drafting.draft().unwrap(), root));
            assert_eq!(state.commit_from(draft), Ok(root), "seed {seed}");
        }
        assert!(taken > 2000 && refused > 2000 && again > 2000 && settled > 2000);
    }
}
