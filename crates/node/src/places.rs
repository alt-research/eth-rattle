// Where transactions are: in which block, and where in there. A node gets millions of
// them every day, so this keeps only a part of each hash, and only the newest ones.

use std::collections::{BTreeSet, VecDeque};
use std::thread;

use evm::Hash;

/// How many go together into one sorted list.
const IN_LIST: usize = 1 << 20;
/// How many lists there are at most. All of them take half a gigabyte.
const MOST_LISTS: usize = 32;
/// How many bits of a place are for the one in the block.
const INDEX_BITS: u32 = 24;
/// How many bytes of each hash are enough to find a few transactions that it can be.
pub(crate) const START_SIZE: usize = 8;

/// The start of a transaction's hash, and the number of its block with its place in there.
type Entry = (u64, u64);

pub struct Places {
    /// Those that came first are in the first list.
    lists: VecDeque<Vec<Entry>>,
    /// The newest ones.
    new: BTreeSet<Entry>,
    in_list: usize,
}

impl Default for Places {
    fn default() -> Places {
        Places {
            lists: VecDeque::new(),
            new: BTreeSet::new(),
            in_list: IN_LIST,
        }
    }
}

/// Those that come at the start, all at once. Sorting them at the end takes much less time than
/// keeping them in order.
#[derive(Default)]
pub struct Unsorted {
    lists: VecDeque<Vec<Entry>>,
}

impl Unsorted {
    /// Notes the transactions of a block, as `Places::add` does.
    pub fn add(&mut self, number: u64, starts: &[u8]) {
        let is_full = |list: &Vec<Entry>| list.len() >= IN_LIST;
        if self.lists.back().is_none_or(is_full) {
            self.lists.push_back(Vec::with_capacity(IN_LIST));
            // The last one isn't full yet, so it doesn't count.
            if self.lists.len() > MOST_LISTS + 1 {
                self.lists.pop_front();
            }
        }
        if let Some(list) = self.lists.back_mut() {
            list.extend(entries(number, starts));
        }
    }

    pub fn sort(mut self) -> Places {
        thread::scope(|scope| {
            for list in &mut self.lists {
                scope.spawn(move || {
                    list.sort_unstable();
                    list.dedup();
                });
            }
        });
        let new = self.lists.pop_back().unwrap_or_default();
        Places {
            lists: self.lists,
            new: new.into_iter().collect(),
            ..Places::default()
        }
    }
}

/// The transactions of a block. The starts of their hashes come one after another.
fn entries(number: u64, starts: &[u8]) -> impl Iterator<Item = Entry> + '_ {
    let starts = starts.as_chunks::<START_SIZE>().0.iter().enumerate();
    starts.map(move |(index, start)| {
        let place = number << INDEX_BITS | index as u64;
        (u64::from_be_bytes(*start), place)
    })
}

pub(crate) fn start_of(hash: &[u8]) -> u64 {
    let mut start = [0; START_SIZE];
    start.copy_from_slice(&hash[..START_SIZE]);
    u64::from_be_bytes(start)
}

impl Places {
    pub fn clear(&mut self) {
        self.lists.clear();
        self.new.clear();
    }

    /// Notes the transactions of a block. The starts of their hashes come one after another.
    pub fn add(&mut self, number: u64, starts: &[u8]) {
        for entry in entries(number, starts) {
            self.new.insert(entry);
        }
        if self.new.len() >= self.in_list {
            let new = std::mem::take(&mut self.new);
            self.lists.push_back(new.into_iter().collect());
            if self.lists.len() > MOST_LISTS {
                self.lists.pop_front();
            }
        }
    }

    /// The numbers of blocks that may have this transaction, each with its place there, and
    /// the newest ones first. Another transaction can have a hash with the same start.
    pub fn find(&self, hash: &Hash) -> Vec<(u64, usize)> {
        let start = start_of(hash);
        let mut found = Vec::new();
        for (_, place) in self.new.range((start, 0)..=(start, u64::MAX)) {
            found.push(*place);
        }
        for list in &self.lists {
            let mut at = list.partition_point(|entry| entry.0 < start);
            while at < list.len() && list[at].0 == start {
                found.push(list[at].1);
                at += 1;
            }
        }
        found.sort();
        found.dedup();
        found.reverse();
        let mut out = Vec::with_capacity(found.len());
        for place in found {
            let index = place & ((1 << INDEX_BITS) - 1);
            out.push((place >> INDEX_BITS, index as usize));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hashes::keccak256;

    fn hash(number: u64) -> Hash {
        keccak256(&number.to_le_bytes())
    }

    /// A block of three transactions for each number.
    fn add(places: &mut Places, number: u64) {
        let start = |index| hash(3 * number + index)[..START_SIZE].to_vec();
        places.add(number, &[start(0), start(1), start(2)].concat());
    }

    #[test]
    fn finds_the_newest_ones() {
        let mut places = Places {
            in_list: 30,
            ..Places::default()
        };
        for number in 0..1000 {
            add(&mut places, number);
        }
        // The last list that went has the blocks up to this one.
        let first = 1000 - 10 * (MOST_LISTS as u64);
        for number in 0..1000 {
            for index in 0..3 {
                let found = places.find(&hash(3 * number + index));
                if number < first {
                    assert!(found.is_empty());
                } else {
                    assert_eq!(found, [(number, index as usize)]);
                }
            }
        }
        assert!(places.find(&hash(3000)).is_empty());

        // Two blocks with the same transaction, and once more the same block.
        places.add(2000, &hash(2999)[..START_SIZE]);
        places.add(2000, &hash(2999)[..START_SIZE]);
        assert_eq!(places.find(&hash(2999)), [(2000, 0), (999, 2)]);
        places.clear();
        assert!(places.find(&hash(2999)).is_empty());
    }

    #[test]
    fn sorts_those_of_the_start() {
        let mut unsorted = Unsorted::default();
        let mut places = Places::default();
        // More than one list, with some transactions in two blocks.
        for number in 0..3000 {
            let mut starts = Vec::new();
            for index in 0..400 {
                starts.extend_from_slice(&hash(number / 2 * 1000 + index)[..START_SIZE]);
            }
            unsorted.add(number, &starts);
            places.add(number, &starts);
        }
        let sorted = unsorted.sort();
        assert_eq!(sorted.lists.len(), 1);
        for number in (0..3000).step_by(7) {
            for index in [0, 77, 399] {
                let hash = hash(number / 2 * 1000 + index);
                let index = index as usize;
                let both = [(number | 1, index), (number / 2 * 2, index)];
                assert_eq!(sorted.find(&hash), both);
                assert_eq!(places.find(&hash), both);
            }
        }
        assert!(Unsorted::default().sort().find(&hash(1)).is_empty());
    }
}
