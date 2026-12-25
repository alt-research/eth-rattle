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
}

impl Default for Slots {
    fn default() -> Slots {
        Slots::new()
    }
}

impl Slots {
    pub fn new() -> Slots {
        let mut parts = Vec::with_capacity(PARTS);
        for _ in 0..PARTS {
            parts.push(Mutex::new(BTreeMap::new()));
        }
        Slots {
            parts,
            count: AtomicUsize::new(0),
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

/// What a scout says about slots that nobody has read, and which those were.
#[derive(Clone, Debug)]
pub(crate) struct Scout {
    answer: U256,
    missing: BTreeSet<SlotName>,
}

impl Scout {
    pub fn new(answer: U256) -> Scout {
        Scout {
            answer,
            missing: BTreeSet::new(),
        }
    }

    pub fn ask(&mut self, name: SlotName) -> U256 {
        if self.missing.len() < MOST_MISSING {
            self.missing.insert(name);
        }
        self.answer
    }

    pub fn into_missing(self) -> BTreeSet<SlotName> {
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
        let slots = Slots::new();
        let key = U256::from_u64(5);
        slots.add(([3; 20], [1; 32], key), U256::from_u64(10));
        assert_eq!(
            slots.get(&([3; 20], [1; 32], key)),
            Some(U256::from_u64(10))
        );
        assert_eq!(slots.get(&([3; 20], [2; 32], key)), None);
    }
}
