// The accounts and slots of recent states, each found by its name with one read. The tries
// have the same values, but there it takes a read for each level. They stay what counts:
// this can say at any time that it doesn't know something, and then they are asked.
//
// - `base-N` has the values of one saved state. `base.rs` says how.
// - `log-N` has what has changed from there to later saved states.
// - `head` names the base and the first log. It is replaced as a whole.
// - What has changed since the base's state is in memory too, with a number for each state,
//   so that whoever asks for an older one doesn't get what came after it.
//
// The states in memory are one chain. If a block builds on another branch, then `lead`
// goes back to where that leaves the chain, and on along the branch.
//
// Geth's path database and ethrex have the same split between tries and values, and ethrex
// also changes to the branch of the block that runs.

mod base;
mod key;
mod log;
mod maker;
mod page;

use std::collections::HashMap;
use std::fs::{File, create_dir_all, read_dir, remove_dir, remove_file, rename};
use std::io::{Error, ErrorKind, Read, Write};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, RwLock};

use base::{Base, Found};
use key::Secret;
use log::Log;
use maker::{Maker, finish_later};
use threads::share_out;

pub use base::Change;
pub use key::Key;

pub type Hash = [u8; 32];

/// How many locks the values in memory share.
const PARTS: usize = 256;
/// How many states that aren't on the chain are remembered at most.
const MOST_ASIDE: usize = 1024;
/// The changes go to the base once there are more keys than this.
const MOST_KEYS: usize = 1 << 20;
/// How many threads change the base. With more, blocks would wait longer for the disk.
const CHANGERS: usize = 4;
/// How often to ask again if the chain has changed meanwhile.
const TRIES: usize = 3;

const VERSION: u64 = 1;
/// The version, the numbers of the base and the first log, how many pages the base has, both
/// halves of the secret, the base's root, and a sum.
const HEAD_SIZE: usize = 88;

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Answer {
    Value(Vec<u8>),
    /// There is no such account, or the slot has zero.
    Absent,
    /// Only the tries can say.
    Unknown,
}

/// What a key has from some state on.
struct Version {
    number: u64,
    value: Option<Vec<u8>>,
}

type Part = HashMap<Key, Vec<Version>>;

/// A state on the chain, with what has changed since the one before it.
struct Step {
    root: Hash,
    number: u64,
    keys: Vec<Key>,
}

/// A state that isn't on it.
struct Aside {
    parent: Hash,
    changes: Vec<Change>,
}

struct Chain {
    /// The first one is the saved state, or the one that this has begun with.
    steps: Vec<Step>,
    /// No number is ever used twice.
    next: u64,
    aside: HashMap<Hash, Aside>,
}

struct Writer {
    log: Log,
    /// The number of the log.
    number: u64,
    /// The first one that the head names.
    first: u64,
    /// Whether there is a record of a state that the tries may not have saved yet.
    is_ahead: bool,
}

/// What `head` says.
struct Head {
    base: u64,
    log: u64,
    pages: u64,
    secret: Secret,
    root: Hash,
}

pub struct Flat {
    folder: String,
    secret: Secret,
    /// Nothing while it is being made.
    base: OnceLock<(Base, u64)>,
    parts: Vec<RwLock<Part>>,
    keys: AtomicUsize,
    chain: RwLock<Chain>,
    /// Goes up before anything changes for those who read a state on the chain.
    turn: AtomicU64,
    writer: Mutex<Writer>,
    /// Whether something was wrong, so that nobody may ask this any more.
    is_off: AtomicBool,
    /// For tests: whether to compare all answers with the tries, and how many were right,
    /// wrong and unknown.
    is_checked: AtomicBool,
    counts: [AtomicUsize; 3],
}

/// Where a state is on the chain, as of some turn.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Place {
    root: Hash,
    turn: u64,
    number: Option<u64>,
}

/// What one thread asks. It remembers where the last state was.
#[derive(Clone)]
pub struct Asker {
    flat: Arc<Flat>,
    place: Option<Place>,
}

impl std::fmt::Debug for Asker {
    fn fmt(&self, out: &mut std::fmt::Formatter) -> std::fmt::Result {
        out.write_str(&self.flat.folder)
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn text(error: Error) -> String {
    format!("the flat state: {error}")
}

fn sync_folder(folder: &str) -> Result<(), Error> {
    File::open(folder)?.sync_all()
}

impl Head {
    fn read(folder: &str) -> Result<Option<Head>, Error> {
        let mut bytes = Vec::new();
        match File::open(format!("{folder}/head")) {
            Ok(mut file) => file.read_to_end(&mut bytes)?,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        if bytes.len() != HEAD_SIZE || key::u64_at(&bytes, 0) != VERSION {
            return Ok(None);
        }
        let secret = Secret {
            first: key::u64_at(&bytes, 32),
            second: key::u64_at(&bytes, 40),
        };
        if page::sum_of(&bytes[..HEAD_SIZE - 8], &secret, 0) != key::u64_at(&bytes, HEAD_SIZE - 8) {
            return Ok(None);
        }
        let mut root = [0; 32];
        root.copy_from_slice(&bytes[48..80]);
        Ok(Some(Head {
            base: key::u64_at(&bytes, 8),
            log: key::u64_at(&bytes, 16),
            pages: key::u64_at(&bytes, 24),
            secret,
            root,
        }))
    }

    fn write(&self, folder: &str) -> Result<(), Error> {
        let mut bytes = Vec::with_capacity(HEAD_SIZE);
        for number in [
            VERSION,
            self.base,
            self.log,
            self.pages,
            self.secret.first,
            self.secret.second,
        ] {
            bytes.extend_from_slice(&number.to_le_bytes());
        }
        bytes.extend_from_slice(&self.root);
        let sum = page::sum_of(&bytes, &self.secret, 0);
        bytes.extend_from_slice(&sum.to_le_bytes());
        let new = format!("{folder}/head.new");
        let mut file = File::create(&new)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        rename(&new, format!("{folder}/head"))?;
        sync_folder(folder)
    }
}

fn base_path(folder: &str, number: u64) -> String {
    format!("{folder}/base-{number}")
}

fn log_path(folder: &str, number: u64) -> String {
    format!("{folder}/log-{number}")
}

/// Removes all files of the folder but those that are named.
fn clean(folder: &str, kept: &[String]) -> Result<(), Error> {
    for entry in read_dir(folder)? {
        let name = entry?.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        let path = format!("{folder}/{name}");
        let is_ours = name == "head"
            || name == "head.new"
            || name.starts_with("values-")
            || name.starts_with("base-")
            || name.starts_with("log-");
        if is_ours && !kept.contains(&path) {
            remove_file(&path)?;
        }
    }
    Ok(())
}

/// A number that no file in the folder has, nor any that somebody may still make who has
/// stopped to use it.
fn free_number(folder: &str) -> Result<u64, Error> {
    let mut last = 0;
    for entry in read_dir(folder)? {
        let name = entry?.file_name();
        let number = name.to_str().and_then(|name| name.split_once('-'));
        if let Some(number) = number.and_then(|(_, number)| number.parse().ok()) {
            last = std::cmp::max(last, number);
        }
    }
    Ok(last + 1)
}

impl Chain {
    fn new(root: Hash) -> Chain {
        Chain {
            steps: vec![Step {
                root,
                number: 1,
                keys: Vec::new(),
            }],
            next: 2,
            aside: HashMap::new(),
        }
    }

    /// Where the newest state with this root is. They all have the same values.
    fn find(&self, root: &Hash) -> Option<usize> {
        self.steps.iter().rposition(|step| step.root == *root)
    }

    /// The roots of the states from this one back to one that is on the chain, whose place
    /// comes with them.
    fn way(&self, root: &Hash) -> Option<(usize, Vec<Hash>)> {
        let mut way = Vec::new();
        let mut at = *root;
        loop {
            if let Some(index) = self.find(&at) {
                return Some((index, way));
            }
            match self.aside.get(&at) {
                Some(aside) if way.len() < MOST_ASIDE => {
                    way.push(at);
                    at = aside.parent;
                }
                _ => return None,
            }
        }
    }

    /// Drops the states that nothing leads to any more.
    fn tidy(&mut self) {
        let lost: Vec<Hash> = self
            .aside
            .keys()
            .filter(|root| self.way(root).is_none())
            .copied()
            .collect();
        for root in lost {
            self.aside.remove(&root);
        }
        if self.aside.len() >= MOST_ASIDE {
            self.aside.clear();
        }
    }
}

impl Flat {
    fn with(folder: &str, secret: Secret, root: Hash, writer: Writer) -> Flat {
        let mut parts = Vec::with_capacity(PARTS);
        for _ in 0..PARTS {
            parts.push(RwLock::new(Part::new()));
        }
        Flat {
            folder: String::from(folder),
            secret,
            base: OnceLock::new(),
            parts,
            keys: AtomicUsize::new(0),
            chain: RwLock::new(Chain::new(root)),
            turn: AtomicU64::new(0),
            writer: Mutex::new(writer),
            is_off: AtomicBool::new(false),
            is_checked: AtomicBool::new(false),
            counts: [
                AtomicUsize::new(0),
                AtomicUsize::new(0),
                AtomicUsize::new(0),
            ],
        }
    }

    /// Removes what was made in the folder, if there is anything. Nobody may use it.
    pub fn remove(folder: &str) -> Result<(), String> {
        match clean(folder, &[]) {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(text(error)),
        }
        // It stays if there is something else in it.
        let _ = remove_dir(folder);
        Ok(())
    }

    /// Opens what is in the folder, if it can go on from the state with this root. That has
    /// to be the one that the tries have saved.
    pub fn open(folder: &str, root: &Hash) -> Result<Option<Flat>, String> {
        Flat::try_open(folder, root).map_err(text)
    }

    fn try_open(folder: &str, root: &Hash) -> Result<Option<Flat>, Error> {
        let Some(head) = Head::read(folder)? else {
            return Ok(None);
        };
        let mut records = Vec::new();
        let mut number = head.log;
        loop {
            match log::read(&log_path(folder, number), &head.secret) {
                Ok(found) => records.extend(found.into_iter().map(|record| (number, record))),
                Err(error) if error.kind() == ErrorKind::NotFound => break,
                Err(error) => return Err(error),
            }
            number += 1;
        }
        // Those that lead from the base's state to the one with this root, the last one first.
        let mut way = Vec::new();
        let mut at = *root;
        let mut last = (head.log, 0);
        while let Some((number, record)) = records.pop() {
            if record.root == at {
                if way.is_empty() {
                    last = (number, record.end);
                }
                at = record.from;
                way.push(record.changes);
            }
        }
        if at != head.root {
            return Ok(None);
        }
        let (number, end) = last;
        let path = base_path(folder, head.base);
        let base = match Base::open(&path, head.pages, head.secret) {
            Ok(base) => base,
            Err(error) if error.kind() == ErrorKind::InvalidData => return Ok(None),
            Err(error) => return Err(error),
        };
        let mut kept = vec![format!("{folder}/head"), path];
        for number in head.log..=number {
            kept.push(log_path(folder, number));
        }
        clean(folder, &kept)?;
        let writer = Writer {
            log: Log::open(&log_path(folder, number), end)?,
            number,
            first: head.log,
            is_ahead: false,
        };
        sync_folder(folder)?;
        let flat = Flat::with(folder, head.secret, *root, writer);
        let _ = flat.base.set((base, head.base));
        for changes in way.into_iter().rev() {
            for change in changes {
                flat.put(change, 1, 1);
            }
        }
        Ok(Some(flat))
    }

    /// Begins to make one for the state with this root. Whoever has the tries has to give all
    /// values of it to the `Filling`, and then call `finish`. Meanwhile this follows the chain, but
    /// knows nothing. The secret has to be random.
    pub fn start(folder: &str, root: &Hash, secret: [u8; 16]) -> Result<(Flat, Filling), String> {
        Flat::try_start(folder, root, secret).map_err(text)
    }

    fn try_start(folder: &str, root: &Hash, secret: [u8; 16]) -> Result<(Flat, Filling), Error> {
        create_dir_all(folder)?;
        // The head goes first, so that it never names what isn't there.
        match remove_file(format!("{folder}/head")) {
            Err(error) if error.kind() != ErrorKind::NotFound => return Err(error),
            _ => {}
        }
        sync_folder(folder)?;
        let number = free_number(folder)?;
        clean(folder, &[])?;
        let writer = Writer {
            log: Log::open(&log_path(folder, number), 0)?,
            number,
            first: number,
            is_ahead: false,
        };
        let secret = Secret {
            first: key::u64_at(&secret, 0),
            second: key::u64_at(&secret, 8),
        };
        let filling = Filling {
            maker: Maker::new(&format!("{folder}/values-{number}"))?,
            number,
            root: *root,
        };
        Ok((Flat::with(folder, secret, *root, writer), filling))
    }

    /// Ends what `start` has begun. From now on this has answers.
    pub fn finish(&self, filling: Filling) -> Result<(), String> {
        let number = filling.number;
        let path = base_path(&self.folder, number);
        let made = filling.maker.finish(&path, self.secret);
        if made.is_err() {
            let _ = remove_file(&path);
        }
        let base = made.map_err(text)?;
        let writer = lock(&self.writer);
        if self.is_off() {
            let _ = remove_file(&path);
            return Err(String::from("the flat state is off"));
        }
        let head = Head {
            base: number,
            log: number,
            pages: base.pages,
            secret: self.secret,
            root: filling.root,
        };
        sync_folder(&self.folder).map_err(text)?;
        head.write(&self.folder).map_err(text)?;
        drop(writer);
        let _ = self.base.set((base, number));
        // Whoever has noted that nothing is known has to ask again.
        self.turn.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    /// Whether it has all values, so that it can answer.
    pub fn is_ready(&self) -> bool {
        self.base.get().is_some() && !self.is_off()
    }

    pub fn is_off(&self) -> bool {
        self.is_off.load(Ordering::SeqCst)
    }

    /// Lets whoever asks compare all answers with the tries. That takes long.
    pub fn check(&self) {
        self.is_checked.store(true, Ordering::Relaxed);
    }

    pub fn is_checked(&self) -> bool {
        self.is_checked.load(Ordering::Relaxed)
    }

    /// Counts an answer that was right or not, or that there was none.
    pub fn count(&self, found: Option<bool>) {
        if self.is_checked() {
            let index = match found {
                Some(true) => 0,
                Some(false) => 1,
                None => 2,
            };
            self.counts[index].fetch_add(1, Ordering::Relaxed);
        }
    }

    /// How many answers were right, wrong and unknown since `check`.
    pub fn counts(&self) -> [usize; 3] {
        [0, 1, 2].map(|index| self.counts[index].load(Ordering::Relaxed))
    }

    /// Stops this for good. The next start doesn't use it either.
    pub fn turn_off(&self) {
        self.is_off.store(true, Ordering::SeqCst);
        // Whoever writes the head has looked at this first.
        let _writer = lock(&self.writer);
        let _ = remove_file(format!("{}/head", self.folder));
        let _ = sync_folder(&self.folder);
    }

    /// How many keys have changed since the base's state.
    pub fn changed(&self) -> usize {
        self.keys.load(Ordering::Relaxed)
    }

    /// The name of an account with this hash of its address.
    pub fn account(&self, address: &Hash) -> Key {
        Key::of(&self.secret, &[address])
    }

    /// The name of a slot, from the hashes of the address and of the slot's number.
    pub fn slot(&self, address: &Hash, slot: &Hash) -> Key {
        Key::of(&self.secret, &[address, slot])
    }

    fn part(&self, key: &Key) -> &RwLock<Part> {
        &self.parts[key.low as usize % PARTS]
    }

    /// Notes what a key has from some state on. Nobody asks for a state before `first`.
    fn put(&self, change: Change, number: u64, first: u64) {
        let mut part = self
            .part(&change.key)
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        let versions = part.entry(change.key).or_default();
        if versions.is_empty() {
            self.keys.fetch_add(1, Ordering::Relaxed);
        }
        // Of those up to the first state, only the newest is of use.
        let old = versions
            .iter()
            .take_while(|version| version.number <= first)
            .count();
        if old > 1 {
            versions.drain(..old - 1);
        }
        if versions
            .last()
            .is_some_and(|version| version.number == number)
        {
            versions.pop();
        }
        versions.push(Version {
            number,
            value: change.value,
        });
    }

    fn turn(&self) -> u64 {
        self.turn.load(Ordering::SeqCst)
    }

    fn place(&self, root: &Hash) -> Place {
        let chain = self.chain.read().unwrap_or_else(PoisonError::into_inner);
        Place {
            root: *root,
            // Nobody can change it while this has the lock.
            turn: self.turn(),
            number: chain.find(root).map(|index| chain.steps[index].number),
        }
    }

    fn get(&self, key: &Key, number: u64) -> Answer {
        let part = self
            .part(key)
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(versions) = part.get(key) {
            for version in versions.iter().rev() {
                if version.number <= number {
                    return match &version.value {
                        Some(value) => Answer::Value(value.clone()),
                        None => Answer::Absent,
                    };
                }
            }
        }
        drop(part);
        match self.base.get() {
            Some((base, _)) => match base.get(key) {
                Found::Value(value) => Answer::Value(value),
                Found::Absent => Answer::Absent,
                Found::Unknown => Answer::Unknown,
            },
            None => Answer::Unknown,
        }
    }

    /// Adds the state after a block, with all that is different from the one before it.
    pub fn add(&self, parent: &Hash, root: &Hash, changes: Vec<Change>) {
        if self.is_off() || parent == root {
            return;
        }
        let mut chain = self.chain.write().unwrap_or_else(PoisonError::into_inner);
        let is_next = chain.steps.last().is_some_and(|step| step.root == *parent);
        if is_next {
            self.push(&mut chain, *root, changes);
        } else if chain.find(root).is_none() {
            if chain.aside.len() >= MOST_ASIDE {
                chain.tidy();
            }
            let parent = *parent;
            chain.aside.insert(*root, Aside { parent, changes });
        }
    }

    fn push(&self, chain: &mut Chain, root: Hash, changes: Vec<Change>) {
        let number = chain.next;
        chain.next += 1;
        let first = chain.steps.first().map_or(number, |step| step.number);
        let mut keys = Vec::with_capacity(changes.len());
        for change in changes {
            keys.push(change.key);
            self.put(change, number, first);
        }
        chain.steps.push(Step { root, number, keys });
    }

    /// Takes the last state off the chain, and puts it aside.
    fn pop(&self, chain: &mut Chain) {
        let Some(step) = chain.steps.pop() else {
            return;
        };
        let Some(parent) = chain.steps.last().map(|step| step.root) else {
            return;
        };
        let mut changes = Vec::with_capacity(step.keys.len());
        for key in step.keys {
            let mut part = self
                .part(&key)
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            let Some(versions) = part.get_mut(&key) else {
                continue;
            };
            if versions
                .last()
                .is_some_and(|version| version.number == step.number)
            {
                if let Some(version) = versions.pop() {
                    changes.push(Change {
                        key,
                        value: version.value,
                    });
                }
            }
            if versions.is_empty() {
                part.remove(&key);
                self.keys.fetch_sub(1, Ordering::Relaxed);
            }
        }
        chain.aside.insert(step.root, Aside { parent, changes });
    }

    /// Makes sure that the state with this root is on the chain, since a block is about to
    /// build on it. Says whether that has worked.
    pub fn lead(&self, root: &Hash) -> bool {
        if self.is_off() {
            return false;
        }
        let mut chain = self.chain.write().unwrap_or_else(PoisonError::into_inner);
        let Some((index, way)) = chain.way(root) else {
            return false;
        };
        if way.is_empty() {
            return true;
        }
        self.turn.fetch_add(1, Ordering::SeqCst);
        while chain.steps.len() > index + 1 {
            self.pop(&mut chain);
        }
        for root in way.into_iter().rev() {
            if let Some(aside) = chain.aside.remove(&root) {
                self.push(&mut chain, root, aside.changes);
            }
        }
        true
    }

    /// Writes down what has changed up to the state with this root. The tries may say that
    /// they have it only after this. If this fails, the flat state is off.
    pub fn save(&self, root: &Hash) -> Result<(), String> {
        if self.is_off() {
            return Ok(());
        }
        let saved = self.try_save(root);
        if saved.is_err() {
            self.turn_off();
        }
        saved
    }

    fn try_save(&self, root: &Hash) -> Result<(), String> {
        let mut writer = lock(&self.writer);
        for _ in 0..TRIES {
            self.lead(root);
            let Some((from, number, keys)) = self.changed_until(root) else {
                continue;
            };
            let mut changes = Vec::with_capacity(keys.len());
            for key in keys {
                let part = self
                    .part(&key)
                    .read()
                    .unwrap_or_else(PoisonError::into_inner);
                let versions = part.get(&key).map_or(&[][..], Vec::as_slice);
                let newest = versions
                    .iter()
                    .rev()
                    .find(|version| version.number <= number);
                if let Some(version) = newest {
                    changes.push(Change {
                        key,
                        value: version.value.clone(),
                    });
                }
            }
            // If the state is still on the chain, then it was there all the time.
            if self.place(root).number == Some(number) {
                writer.is_ahead = true;
                return writer
                    .log
                    .add(&self.secret, &from, root, &changes)
                    .map_err(text);
            }
        }
        Err(String::from("the flat state doesn't have the saved state"))
    }

    /// The root of the first state on the chain, the number of the one with this root, and
    /// all keys that have changed between them.
    fn changed_until(&self, root: &Hash) -> Option<(Hash, u64, Vec<Key>)> {
        let chain = self.chain.read().unwrap_or_else(PoisonError::into_inner);
        let index = chain.find(root)?;
        let mut keys = Vec::new();
        for step in &chain.steps[1..index + 1] {
            keys.extend_from_slice(&step.keys);
        }
        let (from, number) = (chain.steps[0].root, chain.steps[index].number);
        drop(chain);
        keys.sort_unstable();
        keys.dedup();
        Some((from, number, keys))
    }

    /// Notes that the tries have the state with this root on their disk now. Nobody can ask
    /// for older ones after this.
    pub fn has_saved(&self, root: &Hash) {
        let mut writer = lock(&self.writer);
        writer.is_ahead = false;
        let mut chain = self.chain.write().unwrap_or_else(PoisonError::into_inner);
        if let Some(index) = chain.find(root) {
            if index > 0 {
                self.turn.fetch_add(1, Ordering::SeqCst);
                chain.steps.drain(..index);
                chain.tidy();
            }
        }
    }

    /// Whether enough has changed for `apply`.
    pub fn has_much(&self) -> bool {
        self.is_ready() && self.changed() > MOST_KEYS
    }

    /// Puts what has changed up to the saved state into the base. This takes long, and others
    /// can go on meanwhile. Only one thread may do it.
    pub fn apply(&self) -> Result<(), String> {
        if !self.is_ready() {
            return Ok(());
        }
        let applied = self.try_apply();
        if applied.is_err() {
            self.turn_off();
        }
        applied.map_err(text)
    }

    fn try_apply(&self) -> Result<(), Error> {
        let Some((base, base_number)) = self.base.get() else {
            return Ok(());
        };
        // From here on, records go to another log. What is saved is in those before it.
        let mut writer = lock(&self.writer);
        if self.is_off() {
            return Ok(());
        }
        if writer.is_ahead {
            // The last record isn't in what is saved, so its log has to stay. Next time.
            return Ok(());
        }
        let (root, number) = {
            let chain = self.chain.read().unwrap_or_else(PoisonError::into_inner);
            match chain.steps.first() {
                Some(step) => (step.root, step.number),
                None => return Ok(()),
            }
        };
        let next = writer.number + 1;
        writer.log = Log::open(&log_path(&self.folder, next), 0)?;
        writer.number = next;
        sync_folder(&self.folder)?;
        let first = writer.first;
        drop(writer);

        let mut changes = Vec::new();
        let mut applied = Vec::new();
        for part in &self.parts {
            let part = part.read().unwrap_or_else(PoisonError::into_inner);
            for (key, versions) in part.iter() {
                let newest = versions
                    .iter()
                    .rev()
                    .find(|version| version.number <= number);
                if let Some(version) = newest {
                    changes.push(Change {
                        key: *key,
                        value: version.value.clone(),
                    });
                    applied.push((*key, version.number));
                }
            }
        }
        changes.sort_unstable_by_key(|change| change.key);
        self.change(base, &changes)?;
        base.sync()?;
        let mut writer = lock(&self.writer);
        if self.is_off() {
            return Ok(());
        }
        Head {
            base: *base_number,
            log: next,
            pages: base.pages,
            secret: self.secret,
            root,
        }
        .write(&self.folder)?;
        writer.first = next;
        drop(writer);
        for number in first..next {
            remove_file(log_path(&self.folder, number))?;
        }
        for (key, number) in applied {
            let mut part = self
                .part(&key)
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            let Some(versions) = part.get_mut(&key) else {
                continue;
            };
            versions.retain(|version| version.number > number);
            if versions.is_empty() {
                part.remove(&key);
                self.keys.fetch_sub(1, Ordering::Relaxed);
            }
        }
        Ok(())
    }

    /// Makes sorted changes in the base, with several threads that each have some pages.
    fn change(&self, base: &Base, changes: &[Change]) -> Result<(), Error> {
        let mut ranges = Vec::with_capacity(CHANGERS);
        let mut start = 0;
        for i in 0..CHANGERS {
            let mut end = changes.len() * (i + 1) / CHANGERS;
            // All of a page's changes stay together.
            while end > start
                && end < changes.len()
                && base.page_of(changes[end].key.high) == base.page_of(changes[end - 1].key.high)
            {
                end += 1;
            }
            if end > start {
                ranges.push(start..end);
                start = end;
            }
        }
        let results = share_out(
            ranges.len(),
            CHANGERS,
            || (),
            |_, i| {
                let end = match changes.get(ranges[i].end) {
                    Some(next) => base.page_of(next.key.high),
                    None => base.pages + base::SPARE,
                };
                base.change(None, &changes[ranges[i].clone()], end)
            },
        );
        for result in results {
            if let (Some(later), _) = result? {
                finish_later(base, later)?;
            }
        }
        Ok(())
    }
}

/// Where the values go while a flat state is being made.
pub struct Filling {
    maker: Maker,
    /// The number of the base that it makes.
    number: u64,
    root: Hash,
}

impl Filling {
    /// Adds a value of the state. Any number of threads can do that. No key may come twice.
    pub fn add(&self, key: &Key, value: &[u8]) -> Result<(), String> {
        self.maker.add(key, value).map_err(text)
    }
}

impl Asker {
    pub fn new(flat: Arc<Flat>) -> Asker {
        Asker { flat, place: None }
    }

    pub fn flat(&self) -> &Arc<Flat> {
        &self.flat
    }

    /// What a key has in the state with this root.
    pub fn get(&mut self, root: &Hash, key: &Key) -> Answer {
        if !self.flat.is_ready() {
            return Answer::Unknown;
        }
        for _ in 0..TRIES {
            let turn = self.flat.turn();
            let place = match self.place {
                Some(place) if place.root == *root && place.turn == turn => place,
                _ => self.flat.place(root),
            };
            self.place = Some(place);
            let Some(number) = place.number else {
                return Answer::Unknown;
            };
            let answer = self.flat.get(key, number);
            if self.flat.turn() == place.turn {
                return answer;
            }
        }
        Answer::Unknown
    }
}
