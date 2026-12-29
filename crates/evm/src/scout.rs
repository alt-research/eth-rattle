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
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use threads::Sleepers;
use u256::U256;

use crate::state::{Code, Encoded};
use crate::{Address, Hash};

/// How many parts there are, so that threads seldom wait for each other.
const PARTS: usize = 64;
/// How many slots stay for one block.
const MOST_SLOTS: usize = 1 << 18;
/// How many bytes of codes do.
const MOST_CODE: usize = 1 << 26;
/// How much the scouts of a block can ask for.
const MOST_ERRANDS: usize = 1 << 16;
/// How many guesses there are for each transaction.
pub const GUESSES: usize = 3;
/// What takes more microseconds than this has come from the disk.
const FROM_DISK: u128 = 80;
/// After how many slots from the disk a transaction gets a scout.
const PATIENCE: usize = 4;
/// After how many reads from the disk one more thread runs transactions.
/// A read also seems slow if the system stops the thread meanwhile, so a few mean nothing.
const READS_PER_SPARE: usize = 64;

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

    /// Whether these are slots of the state with this root.
    pub fn is_of(&self, root: &Hash) -> bool {
        self.root == *root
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
    /// A slot of an account of which only the address is known. The account comes with it.
    SlotOf(Address, U256),
}

/// A transaction that scouts look at.
#[derive(Debug)]
pub struct Quest {
    pub index: usize,
    /// When it called them.
    pub start: Instant,
    /// Not 0 once nobody needs to know more about it.
    pub is_over: Arc<AtomicUsize>,
    /// Whether one of them has asked for the accounts that its input names.
    pub has_named: AtomicBool,
    /// How many microseconds they have run it in all, and how many reads from the disk they have
    /// found.
    pub spent: AtomicU64,
    pub slow: AtomicU64,
}

impl Quest {
    pub fn new(index: usize) -> Quest {
        Quest {
            index,
            start: Instant::now(),
            is_over: Arc::new(AtomicUsize::new(0)),
            has_named: AtomicBool::new(false),
            spent: AtomicU64::new(0),
            slow: AtomicU64::new(0),
        }
    }

    pub fn has_ended(&self) -> bool {
        self.is_over.load(Ordering::Relaxed) > 0
    }

    pub fn end(&self) {
        self.is_over.store(1, Ordering::Relaxed);
    }
}

/// What the scouts of a block have found so far, for the threads that read it. They begin with
/// each at once instead of when a scout is done, since the transaction may be about to need it.
#[derive(Debug, Default)]
pub struct Errands {
    list: Mutex<List>,
    has_more: Condvar,
    has_ended: Condvar,
}

#[derive(Debug, Default)]
struct List {
    all: Vec<(Errand, Arc<Quest>)>,
    /// Where each is, or was last.
    places: BTreeMap<Errand, usize>,
    /// How many some thread has begun with, and which of them it is still reading.
    begun: usize,
    under_way: Vec<usize>,
    /// The ends of what somebody waits for.
    waiting: Vec<usize>,
    /// Whether there will be no more.
    is_over: bool,
    sleepers: Sleepers,
}

impl List {
    /// Whether all before this place have been read.
    fn is_read(&self, end: usize) -> bool {
        self.begun >= end && self.under_way.iter().all(|index| *index >= end)
    }
}

impl Errands {
    pub fn new() -> Errands {
        Errands::default()
    }

    /// Asks for something, unless somebody has before. Says how far one has to `wait` for it.
    pub fn add(&self, errand: Errand, quest: &Arc<Quest>) -> usize {
        let Ok(mut list) = self.list.lock() else {
            return 0;
        };
        if let Some(place) = list.places.get(&errand) {
            return place + 1;
        }
        let place = list.all.len();
        if place >= MOST_ERRANDS {
            return 0;
        }
        list.places.insert(errand, place);
        list.all.push((errand, Arc::clone(quest)));
        let wakes = list.sleepers.needs_waking();
        drop(list);
        if wakes {
            self.has_more.notify_one();
        }
        place + 1
    }

    /// Reads what anybody asks for until there will be no more. `read` returns false if it has
    /// left something out.
    pub fn work(&self, read: &mut dyn FnMut(&Errand, &Quest) -> bool) {
        let Ok(mut list) = self.list.lock() else {
            return;
        };
        while !list.is_over {
            let index = list.begun;
            let next = list.all.get(index).cloned();
            let again = match next {
                Some((errand, quest)) => {
                    list.begun += 1;
                    list.under_way.push(index);
                    let wakes = list.all.len() > index + 1 && list.sleepers.needs_waking();
                    drop(list);
                    if wakes {
                        self.has_more.notify_one();
                    }
                    let has_read = read(&errand, &quest);
                    let mut again = self.list.lock();
                    if let Ok(list) = &mut again {
                        list.under_way.retain(|other| *other != index);
                        if !has_read {
                            list.places.remove(&errand);
                        }
                        // Waking somebody for nothing holds up all others.
                        if list.waiting.iter().any(|end| list.is_read(*end)) {
                            self.has_ended.notify_all();
                        }
                    }
                    again
                }
                None => {
                    list.sleepers.sleeps();
                    let mut again = self.has_more.wait(list);
                    if let Ok(list) = &mut again {
                        list.sleepers.has_come();
                    }
                    again
                }
            };
            match again {
                Ok(again) => list = again,
                Err(_) => return,
            }
        }
    }

    /// Waits until everything before this place has been read.
    pub fn wait(&self, end: usize) {
        let Ok(mut list) = self.list.lock() else {
            return;
        };
        if list.is_over || list.is_read(end) {
            return;
        }
        list.waiting.push(end);
        while !list.is_over && !list.is_read(end) {
            match self.has_ended.wait(list) {
                Ok(again) => list = again,
                Err(_) => return,
            }
        }
        if let Some(at) = list.waiting.iter().position(|other| *other == end) {
            list.waiting.swap_remove(at);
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
    quest: Arc<Quest>,
    /// How far to wait for what it has asked for.
    end: usize,
}

impl Scout {
    pub fn new(guess: Guess, errands: &Arc<Errands>, quest: &Arc<Quest>) -> Scout {
        Scout {
            guess,
            place: (0, 0),
            seen: BTreeMap::new(),
            is_missing: false,
            has_guessed: false,
            errands: Arc::clone(errands),
            quest: Arc::clone(quest),
            end: 0,
        }
    }

    fn call_for(&mut self, errand: Errand) {
        self.has_guessed = true;
        self.end = std::cmp::max(self.end, self.errands.add(errand, &self.quest));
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
        self.call_for(Errand::Slot(name));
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
            self.call_for(Errand::Account(*address));
        }
        self.guess.skips_accounts
    }

    pub fn has_guessed(&self) -> bool {
        self.has_guessed
    }

    pub fn end_of_wait(&self) -> usize {
        self.end
    }
}

/// The transactions that need scouts, and how often others wait for the disk.
#[derive(Debug, Default)]
pub struct Calls {
    all: Mutex<Waiting>,
    has_more: Condvar,
    /// How many reads for transactions have come from the disk.
    slow: AtomicUsize,
    has_spare: Condvar,
}

#[derive(Debug, Default)]
struct Waiting {
    /// Which guesses for which transactions no scout has begun with yet.
    left: BTreeMap<(usize, usize), Arc<Quest>>,
    /// The last quest for each transaction.
    quests: BTreeMap<usize, Arc<Quest>>,
    /// How many threads `wait_for_disk` has let go on.
    spares: usize,
    is_over: bool,
}

impl Calls {
    pub fn new() -> Calls {
        Calls::default()
    }

    /// Calls scouts, unless some look at this transaction already.
    pub fn call(&self, index: usize) {
        if let Ok(mut all) = self.all.lock() {
            let quest = all.quests.get(&index);
            if all.is_over || quest.is_some_and(|quest| !quest.has_ended()) {
                return;
            }
            let quest = Arc::new(Quest::new(index));
            for nth in 0..GUESSES {
                all.left.insert((index, nth), Arc::clone(&quest));
            }
            all.quests.insert(index, quest);
            drop(all);
            self.has_more.notify_all();
        }
    }

    /// Waits for the next work of a scout: a transaction, and which guess to take. The first
    /// transaction in the block comes first. Gives nothing once there will be no more.
    pub fn next(&self) -> Option<(Arc<Quest>, usize)> {
        let mut all = self.all.lock().ok()?;
        loop {
            if all.is_over {
                return None;
            }
            match all.left.pop_first() {
                Some(((_, nth), quest)) if !quest.has_ended() => return Some((quest, nth)),
                Some(_) => {}
                None => all = self.has_more.wait(all).ok()?,
            }
        }
    }

    /// Says that a transaction has run, so that nobody needs to look at it any more.
    pub fn finish(&self, index: usize) {
        if let Ok(all) = self.all.lock() {
            if let Some(quest) = all.quests.get(&index) {
                quest.end();
            }
        }
    }

    /// Waits until transactions have read so much from the disk that the processors have time for
    /// one more thread. Says whether they do before the end.
    pub fn wait_for_disk(&self) -> bool {
        let Ok(mut all) = self.all.lock() else {
            return false;
        };
        while !all.is_over {
            if self.slow.load(Ordering::Relaxed) / READS_PER_SPARE > all.spares {
                all.spares += 1;
                return true;
            }
            all = match self.has_spare.wait(all) {
                Ok(all) => all,
                Err(_) => return false,
            };
        }
        false
    }

    fn note_slow_read(&self) {
        let count = self.slow.fetch_add(1, Ordering::Relaxed) + 1;
        if count % READS_PER_SPARE == 0 {
            // With the lock, no thread is between looking at this and waiting.
            drop(self.all.lock());
            self.has_spare.notify_one();
        }
    }

    pub fn end(&self) {
        if let Ok(mut all) = self.all.lock() {
            all.is_over = true;
            for quest in all.quests.values() {
                quest.end();
            }
        }
        self.has_more.notify_all();
        self.has_spare.notify_all();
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
            self.calls.note_slow_read();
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

    /// One more thread goes on for each few reads that take long, and none waits after the end.
    #[test]
    fn spare_threads_wait_for_the_disk() {
        let calls = Arc::new(Calls::new());
        let mut caller = Caller::new(&calls, 0);
        let mut read = |count: usize| {
            for _ in 0..count {
                caller.has_waited(Duration::from_micros(100));
                caller.has_waited(Duration::from_micros(20));
            }
        };
        let gone = AtomicUsize::new(0);
        let wait_for = |count: usize| {
            for _ in 0..2000 {
                if gone.load(Ordering::Relaxed) >= count {
                    break;
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            std::thread::sleep(Duration::from_millis(20));
            assert_eq!(gone.load(Ordering::Relaxed), count);
        };
        read(READS_PER_SPARE);
        std::thread::scope(|scope| {
            let threads: Vec<_> = (0..5)
                .map(|_| {
                    scope.spawn(|| {
                        let goes_on = calls.wait_for_disk();
                        gone.fetch_add(goes_on as usize, Ordering::Relaxed);
                        goes_on
                    })
                })
                .collect();
            wait_for(1);
            read(READS_PER_SPARE - 1);
            wait_for(1);
            read(1);
            wait_for(2);
            read(2 * READS_PER_SPARE);
            wait_for(4);
            calls.end();
            let gone = threads.into_iter().filter_map(|one| one.join().ok());
            assert_eq!(gone.filter(|goes_on| *goes_on).count(), 4);
        });
        assert!(!calls.wait_for_disk());
    }

    #[test]
    fn calls_once_for_each_transaction() {
        let calls = Arc::new(Calls::new());
        let long = Duration::from_micros(100);
        let call = |index: usize| {
            let mut caller = Caller::new(&calls, index);
            for _ in 0..PATIENCE - 1 {
                caller.has_waited(long);
                caller.has_waited(Duration::ZERO);
            }
            let before = calls.all.lock().unwrap().quests.contains_key(&index);
            caller.has_waited(long);
            caller.has_waited(long);
            assert!(calls.all.lock().unwrap().quests.contains_key(&index));
            before
        };
        assert_eq!(
            [call(7), call(3), call(7), call(5)],
            [false, false, true, false]
        );
        let next = || calls.next().map(|(quest, nth)| (quest.index, nth));
        for nth in 0..GUESSES {
            assert_eq!(next(), Some((3, nth)));
        }
        // Nobody begins with one that has run, but it can call again.
        calls.finish(5);
        let (quest, _) = calls.next().unwrap();
        calls.finish(7);
        assert!(quest.index == 7 && quest.has_ended());
        assert!(call(7));
        assert_eq!(next(), Some((7, 0)));
        calls.end();
        assert_eq!(calls.next().map(|(quest, _)| quest.index), None);
    }

    /// A scout waits for what it has asked for itself, and for nothing after that.
    #[test]
    fn errands_are_read_once() {
        let errands = Errands::new();
        let quests = [0, 1].map(|index| Arc::new(Quest::new(index)));
        let errand = |number: u8| Errand::Account([number; 20]);
        assert_eq!(errands.add(errand(1), &quests[0]), 1);
        assert_eq!(errands.add(errand(2), &quests[1]), 2);
        assert_eq!(errands.add(errand(1), &quests[1]), 1);
        let read = Mutex::new(Vec::new());
        std::thread::scope(|scope| {
            for _ in 0..3 {
                scope.spawn(|| {
                    errands.work(&mut |errand, quest| {
                        read.lock().unwrap().push(*errand);
                        !quest.has_ended()
                    });
                });
            }
            errands.wait(2);
            assert_eq!(read.lock().unwrap().len(), 2);
            // Nobody needs this one, so another transaction can ask for it.
            quests[1].end();
            errands.wait(errands.add(errand(3), &quests[1]));
            assert_eq!(errands.add(errand(3), &quests[0]), 4);
            errands.wait(4);
            errands.end();
        });
        let mut read = read.into_inner().unwrap();
        read.sort();
        assert_eq!(read, [errand(1), errand(2), errand(3), errand(3)]);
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
