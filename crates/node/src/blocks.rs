// The blocks that a node knows. Only the newest ones stay in memory with all that their
// headers say. Of the older ones in the chain, this keeps the hash and where the index has
// the rest: some 60 bytes instead of a thousand, or else a node would need gigabytes more
// after each year. Geth keeps few headers in memory too.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use chain::{Config, Header};
use evm::{Fork, Hash};
use u256::U256;

use crate::places::start_of;
use crate::store::{Lines, Place};

/// How many blocks before the newest one stay in memory.
const RECENT: u64 = 1024;
/// How many old blocks are in one piece, so that nobody waits while a long list moves.
const IN_PIECE: usize = 1 << 12;
/// How many old blocks stay for a while after somebody has asked for them, at most twice as
/// many. Each takes about a kilobyte, and a search through a range asks for many of them while
/// nobody else can use the node.
const ASKED: usize = 4096;

#[derive(Clone)]
pub struct Known {
    pub header: Arc<Header>,
    pub fork: Fork,
    /// Nothing for the first block.
    pub place: Option<Place>,
    /// The sum of all difficulties up to this block.
    pub work: U256,
    pub(crate) has_state: bool,
}

impl Known {
    /// Whether this node has run the block at some time.
    pub fn was_run(&self) -> bool {
        self.has_state || self.place.is_none_or(|place| place.has_receipts())
    }
}

/// What stays of a block in memory.
#[derive(Clone, Copy)]
struct Old {
    hash: Hash,
    /// Where its line in the index starts.
    line: u64,
}

/// Old blocks that somebody has asked for lately. When `new` is full, it takes the place of
/// `before`.
#[derive(Default)]
struct Asked {
    new: BTreeMap<Hash, Known>,
    before: BTreeMap<Hash, Known>,
}

impl Asked {
    fn find(&mut self, hash: &Hash) -> Option<Known> {
        if let Some(known) = self.new.get(hash) {
            return Some(known.clone());
        }
        let known = self.before.remove(hash)?;
        self.add(known.clone());
        Some(known)
    }

    fn add(&mut self, known: Known) {
        if self.new.len() >= ASKED {
            self.before = std::mem::take(&mut self.new);
        }
        self.new.insert(known.header.hash, known);
    }
}

pub(crate) struct Blocks {
    /// The newest ones, all that aren't in the chain, and the first one.
    recent: BTreeMap<Hash, Known>,
    /// The blocks up to the head by their numbers, without the old ones.
    chain: BTreeMap<u64, Hash>,
    /// The number of the first old one. The others come right after it.
    from: u64,
    old: Vec<Vec<Old>>,
    /// The start of each old one's hash, and its number.
    starts: BTreeSet<(u64, u64)>,
    /// The work of old ones, with the number of the first one that has it. After the merge it
    /// stays the same.
    works: BTreeMap<u64, U256>,
    lines: Lines,
    asked: Mutex<Asked>,
}

impl Blocks {
    pub fn new(lines: Lines) -> Blocks {
        Blocks {
            recent: BTreeMap::new(),
            chain: BTreeMap::new(),
            from: 0,
            old: Vec::new(),
            starts: BTreeSet::new(),
            works: BTreeMap::new(),
            lines,
            asked: Mutex::new(Asked::default()),
        }
    }

    pub fn add(&mut self, header: Header, fork: Fork, place: Option<Place>, has_state: bool) {
        let mut work = header.difficulty;
        if let Some(parent) = self.work(&header.parent_hash) {
            work = work.wrapping_add(&parent);
        }
        let hash = header.hash;
        let known = Known {
            header: Arc::new(header),
            fork,
            place,
            work,
            has_state,
        };
        self.recent.insert(hash, known);
    }

    fn work(&self, hash: &Hash) -> Option<U256> {
        match self.recent.get(hash) {
            Some(known) => Some(known.work),
            None => Some(self.work_of_old(self.old_number(hash)?)),
        }
    }

    // The old ones.

    fn count(&self) -> u64 {
        match self.old.last() {
            Some(last) => ((self.old.len() - 1) * IN_PIECE + last.len()) as u64,
            None => 0,
        }
    }

    fn old_at(&self, number: u64) -> Option<&Old> {
        let index = number.checked_sub(self.from)? as usize;
        self.old.get(index / IN_PIECE)?.get(index % IN_PIECE)
    }

    fn old_number(&self, hash: &Hash) -> Option<u64> {
        let start = start_of(hash);
        for (_, number) in self.starts.range((start, 0)..=(start, u64::MAX)) {
            if self.old_at(*number).is_some_and(|old| old.hash == *hash) {
                return Some(*number);
            }
        }
        None
    }

    fn work_of_old(&self, number: u64) -> U256 {
        match self.works.range(..=number).next_back() {
            Some((_, work)) => *work,
            None => u256::ZERO,
        }
    }

    /// Reads what the index has about an old block.
    fn read(&self, number: u64, config: &Config) -> Result<Known, String> {
        let old = match self.old_at(number) {
            Some(old) => *old,
            None => return Err(format!("block {number} isn't an old one")),
        };
        let record = self.lines.read(old.line)?;
        match Header::decode(&record.header, config) {
            Ok((header, rules)) if header.hash == old.hash => Ok(Known {
                header: Arc::new(header),
                fork: rules.fork,
                place: Some(record.place),
                work: self.work_of_old(number),
                has_state: false,
            }),
            _ => Err(format!(
                "the header of block {number} is damaged on the disk"
            )),
        }
    }

    /// Lets blocks of the chain leave the memory that come long before this number. Those with
    /// a state stay.
    pub fn drop_old(&mut self, newest: u64) {
        let least = newest.saturating_sub(RECENT);
        loop {
            let count = self.count();
            if count == 0 {
                // The first block isn't in the index, and the next one can be much later.
                let next = self.chain.iter().find(|(_, hash)| {
                    let known = self.recent.get(*hash);
                    known.is_some_and(|known| known.place.is_some())
                });
                match next {
                    Some((number, _)) => self.from = *number,
                    None => return,
                }
            }
            let number = self.from + count;
            if number >= least {
                return;
            }
            let Some(hash) = self.chain.get(&number).copied() else {
                return;
            };
            let (line, work) = match self.recent.get(&hash) {
                Some(Known {
                    place: Some(place),
                    has_state: false,
                    work,
                    ..
                }) => (place.line(), *work),
                _ => return,
            };
            if count == 0 || self.work_of_old(number) != work {
                self.works.insert(number, work);
            }
            match self.old.last_mut() {
                Some(last) if last.len() < IN_PIECE => last.push(Old { hash, line }),
                _ => {
                    let mut piece = Vec::with_capacity(IN_PIECE);
                    piece.push(Old { hash, line });
                    self.old.push(piece);
                }
            }
            self.starts.insert((start_of(&hash), number));
            self.chain.remove(&number);
            self.recent.remove(&hash);
        }
    }

    /// Reads all old blocks from this number on, for a chain that goes on from one of them.
    fn recall(&mut self, least: u64, config: &Config) -> Result<(), String> {
        // Those that come back may get other places.
        if let Ok(mut asked) = self.asked.lock() {
            *asked = Asked::default();
        }
        while self.count() > 0 {
            let number = self.from + self.count() - 1;
            if number < least {
                break;
            }
            let known = self.read(number, config)?;
            let hash = known.header.hash;
            if let Some(last) = self.old.last_mut() {
                last.pop();
                if last.is_empty() {
                    self.old.pop();
                }
            }
            self.starts.remove(&(start_of(&hash), number));
            self.works.remove(&number);
            self.chain.insert(number, hash);
            self.recent.insert(hash, known);
        }
        Ok(())
    }

    // Looking things up.

    pub fn contains(&self, hash: &Hash) -> bool {
        self.recent.contains_key(hash) || self.old_number(hash).is_some()
    }

    pub fn number(&self, hash: &Hash) -> Option<u64> {
        match self.recent.get(hash) {
            Some(known) => Some(known.header.number),
            None => self.old_number(hash),
        }
    }

    /// A block, from the disk if it is an old one.
    pub fn get(&self, hash: &Hash, config: &Config) -> Option<Known> {
        match self.recent.get(hash) {
            Some(known) => Some(known.clone()),
            None => self.get_old(self.old_number(hash)?, hash, config),
        }
    }

    fn get_old(&self, number: u64, hash: &Hash, config: &Config) -> Option<Known> {
        let mut asked = self.asked.lock().ok()?;
        if let Some(known) = asked.find(hash) {
            return Some(known);
        }
        let known = self.read(number, config).ok()?;
        asked.add(known.clone());
        Some(known)
    }

    /// How many are in memory with their headers.
    pub fn count_recent(&self) -> usize {
        self.recent.len()
    }

    /// A block that is in memory. The head and all with a state are.
    pub fn recent(&self, hash: &Hash) -> Option<&Known> {
        self.recent.get(hash)
    }

    pub fn recent_mut(&mut self, hash: &Hash) -> Option<&mut Known> {
        self.recent.get_mut(hash)
    }

    pub fn all_recent(&self) -> impl Iterator<Item = (&Hash, &Known)> {
        self.recent.iter()
    }

    pub fn all_recent_mut(&mut self) -> impl Iterator<Item = &mut Known> {
        self.recent.values_mut()
    }

    // The chain.

    pub fn at(&self, number: u64) -> Option<Hash> {
        match self.chain.get(&number) {
            Some(hash) => Some(*hash),
            None => Some(self.old_at(number)?.hash),
        }
    }

    pub fn is_in_chain(&self, hash: &Hash) -> bool {
        match self.recent.get(hash) {
            Some(known) => self.chain.get(&known.header.number) == Some(hash),
            None => self.old_number(hash).is_some(),
        }
    }

    /// The number of the chain's next block after this one.
    pub fn next_after(&self, number: u64) -> Option<u64> {
        if self.count() > 0 && number < self.from + self.count() - 1 {
            return Some(std::cmp::max(number + 1, self.from));
        }
        Some(*self.chain.range(number + 1..).next()?.0)
    }

    /// Makes a block the last one of the chain. Returns the blocks that come to the chain and
    /// those that leave it, both from the newest on.
    pub fn set_head(
        &mut self,
        head: &Hash,
        config: &Config,
    ) -> Result<(Vec<Hash>, Vec<Hash>), String> {
        let (mut added, mut removed) = (Vec::new(), Vec::new());
        let Some(last) = self.number(head) else {
            return Ok((added, removed));
        };
        // The first block that is new to the chain, or the one that it comes after.
        let (mut at, mut least) = (*head, last);
        while !self.is_in_chain(&at) {
            let Some(known) = self.recent.get(&at) else {
                break;
            };
            least = known.header.number;
            at = known.header.parent_hash;
        }
        if let Some(number) = self.old_number(&at) {
            least = number;
        }
        if self.count() > 0 && least < self.from + self.count() {
            self.recall(least.saturating_sub(RECENT), config)?;
        }
        while let Some((number, hash)) = self.chain.last_key_value() {
            if *number <= last {
                break;
            }
            removed.push(*hash);
            self.chain.pop_last();
        }
        at = *head;
        while let Some(known) = self.recent.get(&at) {
            match self.chain.insert(known.header.number, at) {
                Some(old) if old == at => break,
                Some(old) => removed.push(old),
                None => (),
            }
            added.push(at);
            at = known.header.parent_hash;
        }
        Ok((added, removed))
    }

    /// Forgets all but one block, which becomes the chain.
    pub fn keep_only(&mut self, hash: &Hash) {
        self.recent.retain(|other, _| other == hash);
        self.chain.clear();
        for known in self.recent.values() {
            self.chain.insert(known.header.number, *hash);
        }
        self.old.clear();
        self.starts.clear();
        self.works.clear();
    }
}
