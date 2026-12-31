// The accounts and slots of recent states, each found by its name with one read. The tries
// have the same values, but there it takes a read for each level. They stay what counts:
// this can say at any time that it doesn't know something, and then they are asked.
//
// - `base-N` has the values of one saved state. `base.rs` says how. Once it is too full, a
//   larger one takes its place. `base-N.filter` says of most keys without a value that they
//   have none, as `filter.rs` explains.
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

#[rustfmt::skip]
#[cfg(not(cargo_build))]
mod model;
#[rustfmt::skip]
#[cfg(not(cargo_build))]
mod visible;
#[cfg(cargo_build)]
mod visible {
    include!(concat!(env!("OUT_DIR"), "/visible.rs"));
}

mod base;
mod filter;
mod inspect;
pub use inspect::{Inspection, Snapshot, inspect};
mod key;
mod log;
mod maker;
mod page;

use std::collections::HashMap;
use std::fs::{File, create_dir_all, read_dir, remove_dir, remove_file, rename};
use std::io::{Error, ErrorKind, Read, Write};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, RwLock};

use base::{Base, Found, filter_path, room_for};
use key::Secret;
use log::Log;
use maker::{Maker, finish_later, rewrite};
use threads::share_out;

pub use base::Change;
pub use key::Key;
pub use visible::fast;

pub type Hash = [u8; 32];

/// How many locks the values in memory share.
const PARTS: usize = 256;
/// How many states that aren't on the chain are remembered at most.
const MOST_ASIDE: usize = 1024;
/// The changes go to the base once there are more keys than this, or once their logs have more
/// bytes than this. A start reads all of these.
const MOST_KEYS: usize = 1 << 20;
const MOST_LOGGED: u64 = 1 << 28;
/// How many threads change the base. With more, blocks would wait longer for the disk.
const CHANGERS: usize = 4;
/// How often to ask again if the chain has changed meanwhile.
const TRIES: usize = 3;

const VERSION: u64 = 1;
/// The version, the numbers of the base and the first log, how many pages the base has, both
/// halves of the secret, the base's root, and a sum.
const HEAD_SIZE: usize = 88;
/// The version while pages of the base change. One more root comes before the sum then.
const CHANGING: u64 = 2;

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
    /// The root of the state that pages of the base change to, if they do or did when the
    /// client ended. Some may have what this state has, so the base is of no use for older ones.
    toward: Option<Hash>,
}

pub struct Flat {
    folder: String,
    secret: Secret,
    /// The file and its number. Nothing while it is being made.
    base: RwLock<Option<(Base, u64)>>,
    /// How many bytes the logs have that a start would read.
    logged: AtomicU64,
    parts: Vec<RwLock<Part>>,
    keys: AtomicUsize,
    chain: RwLock<Chain>,
    /// Goes up before anything changes for those who read a state on the chain.
    turn: AtomicU64,
    writer: Mutex<Writer>,
    /// Whether something was wrong, so that nobody may ask this any more, and what.
    is_off: AtomicBool,
    reason: OnceLock<String>,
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

/// What one thread asks. It remembers where the last state was, and the file at that time.
#[derive(Clone)]
pub struct Asker {
    flat: Arc<Flat>,
    place: Option<Place>,
    base: Option<Base>,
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
        let size = match bytes.len() {
            0..8 => return Ok(None),
            _ => match key::u64_at(&bytes, 0) {
                VERSION => HEAD_SIZE,
                CHANGING => HEAD_SIZE + 32,
                _ => return Ok(None),
            },
        };
        if bytes.len() != size {
            return Ok(None);
        }
        let secret = Secret {
            first: key::u64_at(&bytes, 32),
            second: key::u64_at(&bytes, 40),
        };
        if page::sum_of(&bytes[..size - 8], &secret, 0) != key::u64_at(&bytes, size - 8) {
            return Ok(None);
        }
        let mut root = [0; 32];
        root.copy_from_slice(&bytes[48..80]);
        let mut toward = None;
        if size > HEAD_SIZE {
            let mut root = [0; 32];
            root.copy_from_slice(&bytes[80..112]);
            toward = Some(root);
        }
        Ok(Some(Head {
            base: key::u64_at(&bytes, 8),
            log: key::u64_at(&bytes, 16),
            pages: key::u64_at(&bytes, 24),
            secret,
            root,
            toward,
        }))
    }

    fn write(&self, folder: &str) -> Result<(), Error> {
        let mut bytes = Vec::with_capacity(HEAD_SIZE + 32);
        for number in [
            match self.toward {
                Some(_) => CHANGING,
                None => VERSION,
            },
            self.base,
            self.log,
            self.pages,
            self.secret.first,
            self.secret.second,
        ] {
            bytes.extend_from_slice(&number.to_le_bytes());
        }
        bytes.extend_from_slice(&self.root);
        if let Some(toward) = &self.toward {
            bytes.extend_from_slice(toward);
        }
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
            match remove_file(&path) {
                // Somebody who has stopped to use it was faster.
                Err(error) if error.kind() == ErrorKind::NotFound => {}
                removed => removed?,
            }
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

struct History {
    newest: HashMap<Key, Option<Vec<u8>>>,
    last: Option<(u64, u64)>,
}

// Inspection and recovery select the same committed history. Only recovery
// may truncate logs, remove old files or open a writer.
fn history(
    folder: &str,
    head: &Head,
    root: &Hash,
    read: impl Fn(&str, &Secret) -> Result<Vec<log::Record>, Error>,
) -> Result<Option<History>, Error> {
    // Some records lead from the base's state to the one with this root. This goes through
    // them from the last one on, so what a key has there first is the newest.
    let mut next = head.log;
    while std::fs::exists(log_path(folder, next))? {
        next = next
            .checked_add(1)
            .ok_or_else(|| Error::from(ErrorKind::InvalidData))?;
    }
    let mut newest: HashMap<Key, Option<Vec<u8>>> = HashMap::new();
    let mut at = *root;
    let is_toward = |root: &Hash| head.toward.as_ref().is_none_or(|toward| toward == root);
    let mut is_new_enough = is_toward(&at);
    let mut last = None;
    for number in (head.log..next).rev() {
        let path = log_path(folder, number);
        let mut records = read(&path, &head.secret)?;
        while let Some(record) = records.pop() {
            if record.root == at {
                last.get_or_insert((number, record.end));
                at = record.from;
                is_new_enough |= is_toward(&at);
                for change in record.changes {
                    newest.entry(change.key).or_insert(change.value);
                }
            }
        }
    }
    if at != head.root || !is_new_enough {
        return Ok(None);
    }
    Ok(Some(History { newest, last }))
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
            base: RwLock::new(None),
            logged: AtomicU64::new(0),
            parts,
            keys: AtomicUsize::new(0),
            chain: RwLock::new(Chain::new(root)),
            turn: AtomicU64::new(0),
            writer: Mutex::new(writer),
            is_off: AtomicBool::new(false),
            reason: OnceLock::new(),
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
        let Some(History { newest, last }) = history(folder, &head, root, log::read)? else {
            return Ok(None);
        };
        let (number, end) = last.unwrap_or((head.log, 0));
        let path = base_path(folder, head.base);
        let base = match Base::open(&path, head.pages, head.secret) {
            Ok(base) => base,
            Err(error) if error.kind() == ErrorKind::InvalidData => return Ok(None),
            Err(error) => return Err(error),
        };
        let mut kept = vec![format!("{folder}/head"), filter_path(&path), path];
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
        let mut logged = end;
        for number in head.log..number {
            logged += std::fs::metadata(log_path(folder, number))?.len();
        }
        let flat = Flat::with(folder, head.secret, *root, writer);
        flat.logged.store(logged, Ordering::Relaxed);
        flat.set_base(Some((base, head.base)));
        for (key, value) in newest {
            flat.put(Change { key, value }, 1, 1);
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
            let _ = base::remove(&path);
        }
        let base = made.map_err(text)?;
        let writer = lock(&self.writer);
        if self.is_off() {
            base.cut();
            let _ = base::remove(&path);
            return Err(String::from("the flat state is off"));
        }
        let head = Head {
            base: number,
            log: number,
            pages: base.pages,
            secret: self.secret,
            root: filling.root,
            toward: None,
        };
        // From here on, `turn_off` removes the file.
        self.set_base(Some((base, number)));
        sync_folder(&self.folder).map_err(text)?;
        head.write(&self.folder).map_err(text)?;
        drop(writer);
        Ok(())
    }

    fn base(&self) -> Option<(Base, u64)> {
        let base = self.base.read().unwrap_or_else(PoisonError::into_inner);
        base.clone()
    }

    /// Uses another file from now on, or none. Returns the old one. Whoever still reads from
    /// that has to ask again.
    fn set_base(&self, base: Option<(Base, u64)>) -> Option<(Base, u64)> {
        let mut now = self.base.write().unwrap_or_else(PoisonError::into_inner);
        let old = std::mem::replace(&mut *now, base);
        drop(now);
        self.turn.fetch_add(1, Ordering::SeqCst);
        old
    }

    /// Whether it has all values, so that it can answer.
    pub fn is_ready(&self) -> bool {
        let base = self.base.read().unwrap_or_else(PoisonError::into_inner);
        base.is_some() && !self.is_off()
    }

    /// Reads what most answers need, so that the system has it in memory. That is about one byte
    /// for each value.
    pub fn warm(&self) {
        if let Some((base, _)) = self.base() {
            base.warm();
        }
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

    /// Stops this for good, and frees what it has on the disk and in memory. The next start
    /// makes a new one.
    pub fn turn_off(&self, reason: &str) {
        let was_off = self.is_off.swap(true, Ordering::SeqCst);
        // Whoever writes the head has looked at this first.
        let writer = lock(&self.writer);
        if was_off {
            // By now there may be another one in the folder.
            return;
        }
        let _ = self.reason.set(String::from(reason));
        let _ = remove_file(format!("{}/head", self.folder));
        let _ = sync_folder(&self.folder);
        // Whoever has read something since then sees that this is off before they use it.
        if let Some((base, number)) = self.set_base(None) {
            base.cut();
            let _ = base::remove(&base_path(&self.folder, number));
        }
        writer.log.cut();
        for number in writer.first..=writer.number {
            let _ = remove_file(log_path(&self.folder, number));
        }
        drop(writer);
        let mut chain = self.chain.write().unwrap_or_else(PoisonError::into_inner);
        *chain = Chain::new([0; 32]);
        drop(chain);
        for part in &self.parts {
            *part.write().unwrap_or_else(PoisonError::into_inner) = Part::new();
        }
        self.keys.store(0, Ordering::Relaxed);
    }

    /// Why this is off, if it is.
    pub fn reason(&self) -> Option<&str> {
        self.reason.get().map(String::as_str)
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
        visible::write(
            versions,
            first,
            Version {
                number,
                value: change.value,
            },
        );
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

    fn get(&self, base: &Base, key: &Key, number: u64) -> Answer {
        let part = self
            .part(key)
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(versions) = part.get(key) {
            if let Some(answer) = visible::changed(versions, number) {
                return answer;
            }
        }
        drop(part);
        visible::from_base(base.get(key))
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
            if let Some(version) = visible::undo(versions, step.number) {
                changes.push(Change {
                    key,
                    value: version.value,
                });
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
        if let Err(problem) = &saved {
            self.turn_off(problem);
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
                let newest = visible::newest(versions, number);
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
                let added = writer.log.add(&self.secret, &from, root, &changes);
                let size = added.map_err(text)?;
                self.logged.fetch_add(size, Ordering::Relaxed);
                return Ok(());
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
        let is_much =
            self.changed() > MOST_KEYS || self.logged.load(Ordering::Relaxed) > MOST_LOGGED;
        is_much && self.is_ready()
    }

    /// Puts what has changed up to the saved state into the base, or into a larger one if
    /// there isn't enough room. This takes long, and others can go on meanwhile. Only one
    /// thread may do it. Says whether anything was done.
    pub fn apply(&self) -> Result<bool, String> {
        if !self.is_ready() {
            return Ok(false);
        }
        let applied = self.try_apply().map_err(text);
        if let Err(problem) = &applied {
            self.turn_off(problem);
        }
        applied
    }

    fn try_apply(&self) -> Result<bool, Error> {
        let Some((base, base_number)) = self.base() else {
            return Ok(false);
        };
        // From here on, records go to another log. What is saved is in those before it.
        let mut writer = lock(&self.writer);
        if self.is_off() {
            return Ok(false);
        }
        if writer.is_ahead {
            // The last record isn't in what is saved, so its log has to stay. Next time.
            return Ok(false);
        }
        let (root, number) = {
            let chain = self.chain.read().unwrap_or_else(PoisonError::into_inner);
            match chain.steps.first() {
                Some(step) => (step.root, step.number),
                None => return Ok(false),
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
                let newest = visible::newest(versions, number);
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
        let values = changes.iter().filter_map(|change| change.value.as_ref());
        let needed = base.needs(values.map(|value| room_for(value)).sum())?;
        let larger = if base.is_too_small(needed) {
            // No log had this number before, so no file has it.
            let path = base_path(&self.folder, next);
            Some(rewrite(&base, &changes, needed, &path, CHANGERS)?)
        } else {
            if !self.start_changing(&root)? {
                return Ok(false);
            }
            self.change(&base, &changes)?;
            base.sync()?;
            None
        };
        let mut writer = lock(&self.writer);
        if self.is_off() {
            if let Some(larger) = larger {
                larger.cut();
                let _ = base::remove(&base_path(&self.folder, next));
            }
            return Ok(false);
        }
        let (used, used_number) = match &larger {
            Some(larger) => (larger, next),
            None => (&base, base_number),
        };
        let head = Head {
            base: used_number,
            log: next,
            pages: used.pages,
            secret: self.secret,
            root,
            toward: None,
        };
        // If this fails, the old head may still be there or not. `turn_off` removes both files.
        if larger.is_some() {
            sync_folder(&self.folder)?;
        }
        let written = head.write(&self.folder);
        let is_replaced = larger.is_some();
        if let Some(larger) = larger {
            // What has changed is still in memory too, so it doesn't matter which one somebody
            // asks.
            self.set_base(Some((larger, next)));
        }
        if written.is_ok() {
            writer.first = next;
            self.logged.store(writer.log.size(), Ordering::Relaxed);
        }
        drop(writer);
        if is_replaced {
            // The system frees what it has of these files in memory now, which takes seconds if
            // they are large. A state that is saved meanwhile shouldn't wait for that.
            base.cut();
            let _ = base::remove(&base_path(&self.folder, base_number));
        }
        written?;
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
        Ok(true)
    }

    /// Notes on the disk which state the pages of the base change to from now on. Says whether
    /// they may.
    fn start_changing(&self, root: &Hash) -> Result<bool, Error> {
        let _writer = lock(&self.writer);
        if self.is_off() {
            return Ok(false);
        }
        let Some(mut head) = Head::read(&self.folder)? else {
            return Err(Error::from(ErrorKind::InvalidData));
        };
        head.toward = Some(*root);
        head.write(&self.folder)?;
        Ok(true)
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
        Asker {
            flat,
            place: None,
            base: None,
        }
    }

    pub fn flat(&self) -> &Arc<Flat> {
        &self.flat
    }

    /// What a key has in the state with this root.
    pub fn get(&mut self, root: &Hash, key: &Key) -> Answer {
        for _ in 0..TRIES {
            let turn = self.flat.turn();
            let place = match self.place {
                Some(place) if visible::reusable(&place.root, root, place.turn, turn) => place,
                _ => {
                    // If the file changes after this, then so does the turn.
                    let place = self.flat.place(root);
                    self.base = self.flat.base().map(|(base, _)| base);
                    place
                }
            };
            self.place = Some(place);
            let (Some(number), Some(base)) = (place.number, &self.base) else {
                return Answer::Unknown;
            };
            let answer = self.flat.get(base, key, number);
            let off = self.flat.is_off();
            if off {
                self.base = None;
            }
            if let Some(ready) = visible::publish(answer, off, place.turn, self.flat.turn()) {
                return ready;
            }
        }
        Answer::Unknown
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn folder(name: &str) -> String {
        let name = format!("eth-rattle-flat-{name}-{}", std::process::id());
        let path = std::env::temp_dir().join(name);
        let _ = std::fs::remove_dir_all(&path);
        create_dir_all(&path).unwrap();
        String::from(path.to_str().unwrap())
    }

    fn copy(from: &str, to: &str, is_wanted: impl Fn(&str) -> bool) {
        for entry in std::fs::read_dir(from).unwrap() {
            let entry = entry.unwrap();
            let name = entry.file_name().into_string().unwrap();
            if is_wanted(&name) {
                std::fs::copy(entry.path(), format!("{to}/{name}")).unwrap();
            }
        }
    }

    #[test]
    fn trim_overwrite_and_undo_preserve_older_answers() {
        // Six blocks, each with no change, a deletion, or a value.
        for choices in 0..729 {
            for first in 0..=6 {
                let mut versions = Vec::new();
                let mut expected = Vec::new();
                let mut answer = None;
                let mut digits = choices;
                for number in 1..=6 {
                    let digit = digits % 3;
                    digits /= 3;
                    if digit != 0 {
                        let value = if digit == 1 {
                            None
                        } else {
                            Some(vec![number as u8])
                        };
                        answer = Some(match &value {
                            None => Answer::Absent,
                            Some(bytes) => Answer::Value(bytes.clone()),
                        });
                        versions.push(Version { number, value });
                    }
                    expected.push(answer.clone());
                }
                visible::trim(&mut versions, first);
                for value in [Some(vec![42]), None] {
                    visible::write(&mut versions, first, Version { number: 7, value });
                }
                assert_eq!(visible::changed(&versions, 7), Some(Answer::Absent));
                assert!(visible::undo(&mut versions, 7).unwrap().value.is_none());
                assert!(visible::undo(&mut versions, 7).is_none());
                for n in first.max(1)..=6 {
                    assert_eq!(visible::changed(&versions, n), expected[n as usize - 1]);
                }
                assert_eq!(visible::changed(&versions, 7), answer);
            }
        }
    }

    #[test]
    fn stale_reads_retry_and_unknown_never_means_deleted() {
        assert!(visible::reusable(&[1; 32], &[1; 32], 9, 9));
        assert!(!visible::reusable(&[1; 32], &[2; 32], 9, 9));
        assert!(!visible::reusable(&[1; 32], &[1; 32], 8, 9));
        for (entry, expected) in [
            (Found::Unknown, Answer::Unknown),
            (Found::Absent, Answer::Absent),
            (Found::Value(vec![1]), Answer::Value(vec![1])),
        ] {
            let got = visible::from_base(entry);
            assert_eq!(visible::publish(got.clone(), false, 1, 2), None);
            assert_eq!(
                visible::publish(got.clone(), true, 2, 2),
                Some(Answer::Unknown)
            );
            assert_eq!(visible::publish(got, false, 2, 2), Some(expected));
        }
    }

    #[test]
    fn latest_visible_write_includes_deletions() {
        let history = [
            Version {
                number: 2,
                value: Some(vec![1]),
            },
            Version {
                number: 2,
                value: Some(vec![2]),
            },
            Version {
                number: 4,
                value: None,
            },
            Version {
                number: 7,
                value: Some(vec![3]),
            },
        ];
        for end in 0..=history.len() {
            let versions = &history[..end];
            for number in [0, 1, 2, 3, 4, 5, 6, 7, u64::MAX] {
                let mut expected = None;
                for v in versions {
                    if v.number <= number {
                        expected = Some(&v.value);
                    }
                }
                assert_eq!(visible::overlay(versions, number), expected);
            }
        }
        let absent: Option<Option<u8>> = Some(None);
        assert_eq!(fast(false, &absent), Some(&None));
        assert_eq!(fast(true, &absent), None);
        assert_eq!(fast(false, &None::<u8>), None);
    }

    #[test]
    fn inspection_selects_one_history_without_truncating_it() {
        let dir = folder("inspect-log");
        let a = [7; 32];
        let b = [8; 32];
        let c = [9; 32];
        let (flat, filling) = Flat::start(&dir, &a, [3; 16]).unwrap();
        let key = flat.account(&a);
        let slot = flat.slot(&a, &b);
        filling.add(&key, &[1]).unwrap();
        filling.add(&slot, &[2]).unwrap();
        flat.finish(filling).unwrap();
        flat.add(
            &a,
            &b,
            vec![
                Change {
                    key,
                    value: Some(vec![3]),
                },
                Change {
                    key: slot,
                    value: None,
                },
            ],
        );
        flat.save(&b).unwrap();
        flat.has_saved(&b);
        flat.add(
            &b,
            &c,
            vec![Change {
                key,
                value: Some(vec![4]),
            }],
        );
        flat.save(&c).unwrap();
        let head = Head::read(&dir).unwrap().unwrap();
        let path = log_path(&dir, head.log);
        let mut log = std::fs::read(&path).unwrap();
        let Inspection::Ready(snapshot) = inspect(&dir, &b).unwrap() else {
            panic!("missing root");
        };
        assert_eq!(snapshot.entries, 1);
        assert_eq!(snapshot.account(&a).unwrap(), Some(vec![3]));
        assert_eq!(snapshot.slot(&a, &b).unwrap(), None);
        assert_eq!(std::fs::read(&path).unwrap(), log);
        assert!(matches!(
            inspect(&dir, &[0; 32]).unwrap(),
            Inspection::Stale { .. }
        ));
        log.push(0);
        std::fs::write(&path, &log).unwrap();
        assert!(inspect(&dir, &b).is_err());
        assert_eq!(std::fs::read(path).unwrap(), log);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// If the client ends while pages of the base change, some are newer than the head's root. Then
    /// the base is of no use for a state before the one that they change to, which can come from a
    /// backup of the tries.
    #[test]
    fn a_changing_base_knows_no_older_state() {
        let (top, crashed, again) = (folder("changing"), folder("crashed"), folder("again"));
        let account = |i: u8| {
            let mut hash = [9; 32];
            hash[0] = i.wrapping_mul(37);
            hash[1] = i;
            hash
        };
        let roots = [[1; 32], [2; 32], [3; 32]];
        let (flat, filling) = Flat::start(&top, &roots[0], [7; 16]).unwrap();
        for i in 0..200 {
            filling.add(&flat.account(&account(i)), &[1]).unwrap();
        }
        flat.finish(filling).unwrap();
        for step in 1..3 {
            let change = Change {
                key: flat.account(&account(step as u8)),
                value: Some(vec![10 + step as u8]),
            };
            flat.add(&roots[step - 1], &roots[step], vec![change]);
            flat.save(&roots[step]).unwrap();
            flat.has_saved(&roots[step]);
        }
        // This has both logs and the head as they are while the pages change, and then all pages.
        copy(&top, &crashed, |name| name.starts_with("log-"));
        assert!(flat.start_changing(&roots[2]).unwrap());
        copy(&top, &crashed, |name| name == "head");
        assert!(flat.apply().unwrap());
        copy(&top, &crashed, |name| name.starts_with("base-"));
        assert!(Head::read(&top).unwrap().unwrap().toward.is_none());
        for (index, root) in roots.iter().enumerate() {
            copy(&crashed, &again, |_| true);
            match inspect(&again, root).unwrap() {
                Inspection::Ready(snapshot) => {
                    assert_eq!(index, 2);
                    assert_eq!(snapshot.entries, 200);
                    assert_eq!(snapshot.account(&account(2)).unwrap(), Some(vec![12]));
                }
                Inspection::Stale { .. } => assert!(index < 2),
                _ => panic!("expected a head"),
            }
            let found = Flat::open(&again, root).unwrap();
            assert_eq!(found.is_some(), index == 2, "state {index}");
            let Some(found) = found else {
                continue;
            };
            let found = Arc::new(found);
            let mut asker = Asker::new(Arc::clone(&found));
            for (i, value) in [(0, 1), (1, 11), (2, 12), (3, 1)] {
                let answer = asker.get(root, &found.account(&account(i)));
                assert_eq!(answer, Answer::Value(vec![value]));
            }
        }

        // No page changes without that note.
        let path = base_path(&top, 1);
        let before = std::fs::read(&path).unwrap();
        let change = Change {
            key: flat.account(&account(5)),
            value: Some(vec![5; 5]),
        };
        flat.add(&roots[2], &[4; 32], vec![change]);
        flat.save(&[4; 32]).unwrap();
        flat.has_saved(&[4; 32]);
        remove_file(format!("{top}/head")).unwrap();
        assert!(flat.try_apply().is_err());
        assert!(before == std::fs::read(&path).unwrap());
        for folder in [top, crashed, again] {
            let _ = std::fs::remove_dir_all(folder);
        }
    }
}
