// What can begin as soon as the access list of the next block is known, before anybody has looked
// at the rest of the block: reading what the block needs of the state, and making the state after
// it. Both take longer than all that comes before the transactions.
//
// Nothing of this has to be right. Whoever runs the block compares the list with what the block
// then really does, and the root with the one in its header.

use std::fmt;
use std::sync::{Arc, Mutex};

use evm::{Accesses, Hash, Lead, Making, Plan, State};
use threads::{Begun, Crew, Work, processors};
use trie::TrieError;

use crate::ready::Ready;
use crate::together::Helpers;

/// Threads that read from a disk mostly wait for it, so there can be more of them than processors.
const READERS_PER_PROCESSOR: usize = 4;
const MOST_READERS: usize = 32;
const READS_PER_THREAD: usize = 4;
/// How many changes threads can make to the state while the block runs. For more than that, it is
/// better to wait and to use all threads.
const MOST_EARLY: usize = 512;
/// How many threads make the state after a block early: one for so many processors, up to a
/// number.
const PROCESSORS_PER_MAKER: usize = 4;
const MOST_MAKERS: usize = 8;

/// What a plan says to read. Each thread's state has the plan.
pub(crate) struct Fetching {
    /// What each thread makes its state from, until all are done.
    lead: Mutex<Option<Arc<Lead>>>,
}

impl Work for Fetching {
    type Own = Result<State, String>;
    type Done = Result<(), TrieError>;

    fn start(&self) -> Result<State, String> {
        follow(&self.lead)
    }

    fn piece(&self, own: &mut Result<State, String>, index: usize) -> Result<(), TrieError> {
        match own {
            Ok(own) => own.read_ahead(index),
            Err(_) => Err(TrieError::Disk),
        }
    }
}

/// A state for one thread, unless the block is over.
pub(crate) fn follow(lead: &Mutex<Option<Arc<Lead>>>) -> Result<State, String> {
    let lead = match lead.lock() {
        Ok(lead) => lead.clone(),
        Err(_) => None,
    };
    match lead {
        Some(lead) => Ok(lead.follow()),
        None => Err(String::from("the block is over")),
    }
}

/// Lets go of the state that the threads have shared.
pub(crate) fn let_go(lead: &Mutex<Option<Arc<Lead>>>) {
    if let Ok(mut lead) = lead.lock() {
        *lead = None;
    }
}

/// What the crew has begun for a block with this list. `end` or `finish` has to come before
/// anything else changes the state.
pub(crate) struct Expected {
    pub list: Arc<Accesses>,
    pub plan: Arc<Plan>,
    pub lead: Arc<Lead>,
    /// The state before the block.
    root: Hash,
    fetching: Arc<Fetching>,
    reading: Option<Begun<Fetching>>,
    making: Option<(Arc<Making>, Begun<Making>)>,
}

impl Expected {
    /// Lets the crew begin. `state` is as of the last commit.
    pub fn start(crew: &Crew, state: &mut State, list: &Arc<Accesses>) -> Result<Expected, String> {
        let plan = Arc::new(Plan::new(list, state));
        let lead = Arc::new(state.lead(&plan)?);
        let fetching = Arc::new(Fetching {
            lead: Mutex::new(Some(Arc::clone(&lead))),
        });
        let most = std::cmp::min(READERS_PER_PROCESSOR * processors(), MOST_READERS);
        let readers = std::cmp::min(list.count() as usize / READS_PER_THREAD + 1, most);
        let work = Arc::clone(&fetching);
        let reading = crew.begin(work, plan.pieces(), readers);
        let mut making = None;
        if is_early(list) {
            let work = Arc::new(Making::new(list, &plan, &lead));
            let threads = (processors() / PROCESSORS_PER_MAKER).clamp(1, MOST_MAKERS);
            let pieces = work.pieces();
            let begun = crew.begin(Arc::clone(&work), pieces, threads);
            making = Some((work, begun));
        }
        Ok(Expected {
            list: Arc::clone(list),
            plan,
            lead,
            root: state.root(),
            fetching,
            reading: Some(reading),
            making,
        })
    }

    /// Whether this is for a block with that list, after the state with this root.
    pub fn is_for(&self, list: &Arc<Accesses>, root: Hash) -> bool {
        Arc::ptr_eq(&self.list, list) && self.root == root
    }

    /// Waits until all that the plan says is read, and does some of that.
    pub fn finish_reading(&mut self) -> Result<(), TrieError> {
        let Some(begun) = self.reading.take() else {
            return Ok(());
        };
        let mut result = Ok(());
        let pieces = 0..self.plan.pieces();
        begun.each(pieces, true, |_, read| {
            result = read;
            result.is_ok()
        });
        begun.end();
        let_go(&self.fetching.lead);
        result
    }

    /// Waits until no helper has anything of the old state. If the block was valid so far, this
    /// adds the new one to it, and returns its root unless something was wrong.
    pub fn finish(mut self, state: &mut State) -> Option<Hash> {
        let making = self.making.take();
        self.end();
        let (making, begun) = making?;
        let made = begun.finish();
        making.end();
        state.join(&making, made)
    }

    /// The same if nobody needs any of it anymore.
    pub fn end(mut self) {
        if let Some(begun) = self.reading.take() {
            begun.end();
        }
        let_go(&self.fetching.lead);
        if let Some((making, begun)) = self.making.take() {
            making.stop();
            begun.end();
            making.end();
        }
    }
}

/// Whether the changes are few enough to make them while the block runs.
fn is_early(list: &Accesses) -> bool {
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

/// What the crew does for a head. A copy of the head has nothing of that.
#[derive(Default)]
pub struct Next {
    /// What has begun for the block after it.
    pub(crate) expected: Option<Expected>,
    /// Threads that have helped with a block without a list, and may still have to end.
    pub(crate) helpers: Option<Begun<Helpers>>,
    /// What the block after it itself is going to read.
    pub(crate) ready: Option<Ready>,
    /// How many seconds the head has come after the one before.
    pub(crate) gap: u64,
}

impl Clone for Next {
    fn clone(&self) -> Next {
        Next::default()
    }
}

impl fmt::Debug for Next {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let is_begun = self.expected.is_some();
        write!(f, "{}", if is_begun { "begun" } else { "nothing" })
    }
}
