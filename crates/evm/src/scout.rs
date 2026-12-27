// Finding out which slots a transaction will read before it reads them one after another.
//
// A transaction that reads a thousand slots waits for the disk a thousand times. No other thread
// can help it, since only the transaction itself says which slot comes next. But most keys don't
// depend on what other slots hold, or only on a few of them. So once a transaction has waited
// for some time, a scout runs it with made-up values for all slots that nobody has read yet,
// which takes no time, and says their keys. Many threads read these at once, and the scout begins
// again with the real values, until it finds nothing new.
//
// A made-up value fails many checks that the real one doesn't, and then the rest of the code
// wouldn't run. So a scout whose call fails goes back to the last branch, and takes the other way.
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
/// How many bytes of codes do.
const MOST_CODE: usize = 1 << 26;
/// How much the scouts of one transaction can ask for.
const MOST_ERRANDS: usize = 1 << 15;
/// What takes more microseconds than this has come from the disk.
const FROM_DISK: u128 = 80;
/// After how many slots from the disk a transaction gets a scout.
const PATIENCE: usize = 4;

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
    /// The codes, and how many bytes they have.
    codes: Mutex<(BTreeMap<Hash, Arc<Code>>, usize)>,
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
            codes: Mutex::new((BTreeMap::new(), 0)),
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
        self.codes.lock().ok()?.0.get(hash).cloned()
    }

    pub(crate) fn add_code(&self, code: &Arc<Code>) {
        if let Ok(mut held) = self.codes.lock() {
            let (codes, size) = &mut *held;
            if *size < MOST_CODE && codes.insert(code.hash, Arc::clone(code)).is_none() {
                *size += code.bytes.len();
            }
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

/// Something to read: a slot, or an account with its code.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Errand {
    Slot(SlotName),
    Account(Address),
}

/// What the scouts of a transaction have found so far, for the threads that read it. They begin
/// with each at once instead of when a scout is done, since the transaction may be about to need
/// it.
#[derive(Debug, Default)]
pub struct Errands {
    list: Mutex<List>,
    has_more: Condvar,
    has_ended: Condvar,
}

#[derive(Debug, Default)]
struct List {
    all: Vec<Errand>,
    known: BTreeSet<Errand>,
    /// How many some thread has begun with, and which of them it is still reading.
    begun: usize,
    under_way: Vec<usize>,
    /// Whether there will be no more.
    is_over: bool,
}

impl Errands {
    pub fn new() -> Errands {
        Errands::default()
    }

    /// Asks for something, unless somebody has before.
    pub fn add(&self, errand: Errand) {
        let Ok(mut list) = self.list.lock() else {
            return;
        };
        if list.all.len() < MOST_ERRANDS && list.known.insert(errand) {
            list.all.push(errand);
            self.has_more.notify_one();
        }
    }

    /// Reads what anybody asks for until there will be no more.
    pub fn work(&self, read: &mut dyn FnMut(&Errand)) {
        let Ok(mut list) = self.list.lock() else {
            return;
        };
        while !list.is_over {
            let index = list.begun;
            let next = list.all.get(index).copied();
            let again = match next {
                Some(errand) => {
                    list.begun += 1;
                    list.under_way.push(index);
                    drop(list);
                    read(&errand);
                    let mut again = self.list.lock();
                    if let Ok(list) = &mut again {
                        list.under_way.retain(|other| *other != index);
                    }
                    self.has_ended.notify_all();
                    again
                }
                None => self.has_more.wait(list),
            };
            match again {
                Ok(again) => list = again,
                Err(_) => return,
            }
        }
    }

    /// Waits until everything is known that somebody has asked for until now.
    pub fn wait(&self) {
        let Ok(mut list) = self.list.lock() else {
            return;
        };
        let end = list.all.len();
        while !list.is_over && (list.begun < end || list.under_way.iter().any(|index| *index < end))
        {
            match self.has_ended.wait(list) {
                Ok(again) => list = again,
                Err(_) => return,
            }
        }
    }

    /// Says that nobody wants anything any more.
    pub fn end(&self) {
        if let Ok(mut list) = self.list.lock() {
            list.is_over = true;
        }
        self.has_more.notify_all();
        self.has_ended.notify_all();
    }
}

/// How many zeros come before an address in the input of a call, and how many nobody finds in one.
const ZEROS_BEFORE: usize = 12;
const ZEROS_WITHIN: usize = 4;
/// How many addresses a scout takes from the input of a transaction.
const MOST_NAMED: usize = 1 << 10;

/// The accounts that the input of a transaction seems to name. A batch goes from one contract to
/// the next, each with a code of its own, and no scout can look behind one that it doesn't have.
/// In the input of a call, zeros make an address 32 bytes long. The input of an inner call can
/// begin at any place, so this doesn't ask where they are.
pub fn named_in(input: &[u8]) -> BTreeSet<Address> {
    let mut out = BTreeSet::new();
    let (mut at, mut zeros) = (0, 0);
    while at + 20 <= input.len() && out.len() < MOST_NAMED {
        if input[at] == 0 {
            zeros += 1;
            at += 1;
            continue;
        }
        let mut address = [0; 20];
        address.copy_from_slice(&input[at..at + 20]);
        if zeros >= ZEROS_BEFORE && !address.windows(ZEROS_WITHIN).any(|some| some == [0; 4]) {
            out.insert(address);
            at += 20;
        } else {
            at += 1;
        }
        zeros = 0;
    }
    out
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
    /// Whether it has made something up in this run.
    has_guessed: bool,
    errands: Arc<Errands>,
}

impl Scout {
    pub fn new(guess: Guess, errands: &Arc<Errands>) -> Scout {
        Scout {
            guess,
            place: (0, 0),
            seen: BTreeMap::new(),
            is_missing: false,
            has_guessed: false,
            errands: Arc::clone(errands),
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
        self.has_guessed = true;
        self.errands.add(Errand::Slot(name));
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
        if self.guess.skips_accounts {
            self.has_guessed = true;
            self.errands.add(Errand::Account(*address));
        }
        self.guess.skips_accounts
    }

    pub fn has_guessed(&self) -> bool {
        self.has_guessed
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
    fn finds_the_accounts_that_an_input_names() {
        let word = |value: &[u8]| [&vec![0; 32 - value.len()][..], value].concat();
        let (one, two) = ([0x11; 20], [0xfe; 20]);
        let inner = [&[1, 2, 3, 4][..], &word(&two), &word(&[7])].concat();
        let input = [
            &[0xa9, 0x05, 0x9c, 0xbb][..],
            &word(&one),
            &word(&[0x40]),
            &word(&[1, 0, 0, 0, 0, 0]),
            &word(&[inner.len() as u8]),
            &inner,
            &word(&one),
            // Full words, and too short.
            &[5; 32],
            &word(&[9; 16]),
            &word(&[1]),
        ]
        .concat();
        assert_eq!(named_in(&input), BTreeSet::from([one, two]));
        assert_eq!(named_in(&input[..35]), BTreeSet::new());
        assert_eq!(named_in(&[]), BTreeSet::new());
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
