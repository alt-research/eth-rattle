// Finding out which slots a transaction will read before it reads them one after another.
//
// A transaction that reads a thousand slots waits for the disk a thousand times. No other thread
// can help it, since only the transaction itself says which slot comes next. But most keys don't
// depend on what other slots hold, or only on a few of them. So once a transaction has waited
// for some time, a scout runs it with made-up values for all slots that nobody has read yet,
// which takes no time, and notes their keys. Many threads then read these at once, and the scout
// begins again with the real values, until it finds nothing new.
//
// Nothing that a scout does counts. What stays are the values of slots by the root of their
// storage, which are right whoever has read them. The idea is from ethrex.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use u256::U256;

use crate::state::{Code, Encoded};
use crate::{Address, Hash};

/// How many parts there are, so that threads seldom wait for each other.
const PARTS: usize = 64;
/// How many slots stay for one block.
const MOST_SLOTS: usize = 1 << 18;
/// How many slots a scout notes in one run.
const MOST_MISSING: usize = 1 << 13;
/// What takes more microseconds than this has come from the disk.
const FROM_DISK: u128 = 80;
/// After how many slots from the disk a transaction gets a scout.
const PATIENCE: usize = 8;

/// A slot: its account, the root of the storage that it is in, and its number.
pub type SlotName = (Address, Hash, U256);

/// The slots that some thread has read for a block.
#[derive(Debug)]
pub struct Slots {
    parts: Vec<Mutex<BTreeMap<SlotName, U256>>>,
    count: AtomicUsize,
    /// The accounts and the codes that some thread has read, in the state with this root.
    root: Hash,
    accounts: Vec<Mutex<BTreeMap<Address, Option<Encoded>>>>,
    codes: Mutex<BTreeMap<Hash, Arc<Code>>>,
}

impl Slots {
    pub fn new(root: Hash) -> Slots {
        let mut parts = Vec::with_capacity(PARTS);
        for _ in 0..PARTS {
            parts.push(Mutex::new(BTreeMap::new()));
        }
        let mut accounts = Vec::with_capacity(PARTS);
        for _ in 0..PARTS {
            accounts.push(Mutex::new(BTreeMap::new()));
        }
        Slots {
            parts,
            count: AtomicUsize::new(0),
            root,
            accounts,
            codes: Mutex::new(BTreeMap::new()),
        }
    }

    pub(crate) fn account(&self, root: &Hash, address: &Address) -> Option<Option<Encoded>> {
        if *root != self.root {
            return None;
        }
        let part = &self.accounts[address[19] as usize % PARTS];
        part.lock().ok()?.get(address).cloned()
    }

    pub(crate) fn add_account(&self, root: &Hash, address: &Address, account: &Option<Encoded>) {
        if *root != self.root || self.count.load(Ordering::Relaxed) >= MOST_SLOTS {
            return;
        }
        if let Ok(mut part) = self.accounts[address[19] as usize % PARTS].lock() {
            if part.insert(*address, account.clone()).is_none() {
                self.count.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    pub(crate) fn code(&self, hash: &Hash) -> Option<Arc<Code>> {
        self.codes.lock().ok()?.get(hash).cloned()
    }

    pub(crate) fn add_code(&self, code: &Arc<Code>) {
        if let Ok(mut codes) = self.codes.lock() {
            codes.insert(code.hash, Arc::clone(code));
        }
    }

    fn part(&self, (_, root, key): &SlotName) -> &Mutex<BTreeMap<SlotName, U256>> {
        let last = key.to_be_bytes()[31];
        &self.parts[(root[0] ^ last) as usize % PARTS]
    }

    pub fn get(&self, name: &SlotName) -> Option<U256> {
        self.part(name).lock().ok()?.get(name).copied()
    }

    pub(crate) fn add(&self, name: SlotName, value: U256) {
        if self.count.load(Ordering::Relaxed) >= MOST_SLOTS {
            return;
        }
        if let Ok(mut part) = self.part(&name).lock() {
            if part.insert(name, value).is_none() {
                self.count.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

/// What a scout takes for what nobody has read yet.
#[derive(Clone, Copy, Debug)]
pub struct Guess {
    /// What such a slot holds.
    pub answer: U256,
    /// Whether it rather holds what the last known slot did that the same place in the code read.
    pub goes_by_place: bool,
    /// Whether such an account isn't there. Otherwise it is read at once.
    pub skips_accounts: bool,
}

/// What nobody had read.
#[derive(Clone, Debug, Default)]
pub struct Missing {
    pub slots: BTreeSet<SlotName>,
    pub accounts: BTreeSet<Address>,
}

/// How often the value at one place is the answer. Otherwise a list whose end isn't known would
/// have none.
const MOST_REPEATS: usize = 64;

/// A code and a place in it.
type Place = (usize, usize);

#[derive(Clone, Debug)]
pub(crate) struct Scout {
    guess: Guess,
    place: Place,
    /// The last known value that each place has read, and how often it was the answer.
    seen: BTreeMap<Place, (U256, usize)>,
    is_missing: bool,
    missing: Missing,
}

impl Scout {
    pub fn new(guess: Guess) -> Scout {
        Scout {
            guess,
            place: (0, 0),
            seen: BTreeMap::new(),
            is_missing: false,
            missing: Missing::default(),
        }
    }

    /// Says where the next slot is read.
    pub fn start(&mut self, code: usize, at: usize) {
        self.place = (code, at);
        self.is_missing = false;
    }

    /// Says what has been read there.
    pub fn end(&mut self, value: &U256) {
        if self.guess.goes_by_place && !self.is_missing {
            let seen = self.seen.entry(self.place).or_insert((*value, 0));
            seen.0 = *value;
        }
    }

    pub fn ask(&mut self, name: SlotName) -> U256 {
        self.is_missing = true;
        if self.missing.slots.len() < MOST_MISSING {
            self.missing.slots.insert(name);
        }
        match self.seen.get_mut(&self.place) {
            Some((value, count)) if *count < MOST_REPEATS => {
                *count += 1;
                *value
            }
            _ => self.guess.answer,
        }
    }

    /// Whether an account that nobody has read isn't there.
    pub fn skips(&mut self, address: &Address) -> bool {
        if self.guess.skips_accounts && self.missing.accounts.len() < MOST_MISSING {
            self.missing.accounts.insert(*address);
        }
        self.guess.skips_accounts
    }

    pub fn into_missing(self) -> Missing {
        self.missing
    }
}

/// The transactions that need a scout.
#[derive(Debug, Default)]
pub struct Calls {
    all: Mutex<Waiting>,
    has_more: Condvar,
}

#[derive(Debug, Default)]
struct Waiting {
    /// Those that no scout has taken yet, and all that there were.
    indexes: Vec<usize>,
    before: BTreeSet<usize>,
    is_over: bool,
}

impl Calls {
    pub fn new() -> Calls {
        Calls::default()
    }

    fn call(&self, index: usize) {
        if let Ok(mut all) = self.all.lock() {
            if all.before.insert(index) {
                all.indexes.push(index);
                self.has_more.notify_one();
            }
        }
    }

    /// Waits for the next transaction that needs a scout. The first one in the block comes
    /// first. Gives nothing once there will be no more.
    pub fn next(&self) -> Option<usize> {
        let mut all = self.all.lock().ok()?;
        loop {
            if all.is_over {
                return None;
            }
            if let Some(least) = all.indexes.iter().copied().min() {
                all.indexes.retain(|index| *index != least);
                return Some(least);
            }
            all = self.has_more.wait(all).ok()?;
        }
    }

    pub fn end(&self) {
        if let Ok(mut all) = self.all.lock() {
            all.is_over = true;
        }
        self.has_more.notify_all();
    }
}

/// Calls a scout for a transaction that waits for too many slots.
#[derive(Clone, Debug)]
pub struct Caller {
    calls: Arc<Calls>,
    index: usize,
    waits: usize,
}

impl Caller {
    pub fn new(calls: &Arc<Calls>, index: usize) -> Caller {
        Caller {
            calls: Arc::clone(calls),
            index,
            waits: 0,
        }
    }

    pub(crate) fn has_waited(&mut self, time: Duration) {
        if time.as_micros() >= FROM_DISK {
            self.waits += 1;
            if self.waits == PATIENCE {
                self.calls.call(self.index);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn calls_once_for_each_transaction() {
        let calls = Arc::new(Calls::new());
        let long = Duration::from_micros(100);
        for index in [7, 3, 7] {
            let mut caller = Caller::new(&calls, index);
            for _ in 0..PATIENCE - 1 {
                caller.has_waited(long);
                caller.has_waited(Duration::ZERO);
            }
            assert!(!calls.all.lock().unwrap().indexes.contains(&index) || index == 7);
            caller.has_waited(long);
            caller.has_waited(long);
        }
        assert_eq!(calls.next(), Some(3));
        assert_eq!(calls.next(), Some(7));
        calls.end();
        assert_eq!(calls.next(), None);
    }

    #[test]
    fn tells_storages_apart() {
        let slots = Slots::new([0; 32]);
        let key = U256::from_u64(5);
        slots.add(([3; 20], [1; 32], key), U256::from_u64(10));
        assert_eq!(
            slots.get(&([3; 20], [1; 32], key)),
            Some(U256::from_u64(10))
        );
        assert_eq!(slots.get(&([3; 20], [2; 32], key)), None);
    }
}
