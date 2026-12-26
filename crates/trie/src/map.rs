// Nodes by their hashes.
//
// Between two saves, a client on mainnet has about a million nodes in memory. A map that is full
// moves all that it has to a larger one, so one of that size kept a block waiting for up to 0.3
// seconds. Therefore these are many small maps, which grow one after another.
//
// The hashes of nodes are random already, but whoever makes contracts can choose some of their
// bits. So a secret number says where a hash goes in a map.

use std::collections::HashMap;
use std::collections::hash_map::{Entry, RandomState};
use std::hash::{BuildHasher, Hasher};
use std::sync::OnceLock;

type Hash = [u8; 32];

/// Nodes in their encoded form, in no order. They can have places after them.
pub type NodeMap = HashMap<Hash, Vec<u8>, Mixing>;

/// How many maps there are. The first byte of a hash says which one it is in.
const PARTS: usize = 256;

/// Makes `Mixer`s that all give the same for the same hash.
#[derive(Clone, Copy, Debug)]
pub struct Mixing(u64, u64);

impl Default for Mixing {
    fn default() -> Mixing {
        static SECRET: OnceLock<Mixing> = OnceLock::new();
        *SECRET.get_or_init(|| {
            let state = RandomState::new();
            Mixing(state.hash_one(1u8), state.hash_one(2u8))
        })
    }
}

impl BuildHasher for Mixing {
    type Hasher = Mixer;

    fn build_hasher(&self) -> Mixer {
        Mixer {
            secret: *self,
            state: 0,
        }
    }
}

/// Makes a number from the hash of a node with one multiplication.
#[derive(Clone, Copy, Debug)]
pub struct Mixer {
    secret: Mixing,
    state: u64,
}

impl Mixer {
    fn mix(&mut self, first: u64, second: u64) {
        let product =
            ((self.state ^ self.secret.0 ^ first) as u128) * ((self.secret.1 ^ second) as u128);
        self.state = (product as u64) ^ ((product >> 64) as u64);
    }
}

impl Hasher for Mixer {
    fn write(&mut self, bytes: &[u8]) {
        for part in bytes.chunks(16) {
            let mut padded = [0; 16];
            padded[..part.len()].copy_from_slice(part);
            let whole = u128::from_le_bytes(padded);
            self.mix(whole as u64, (whole >> 64) as u64);
        }
    }

    /// The length of a hash is always the same.
    fn write_usize(&mut self, _: usize) {}

    fn finish(&self) -> u64 {
        self.state
    }
}

/// A large number of nodes.
#[derive(Clone, Debug, Default)]
pub(crate) struct AllNodes {
    /// None at first.
    parts: Vec<NodeMap>,
    count: usize,
}

impl AllNodes {
    pub fn new() -> AllNodes {
        AllNodes::default()
    }

    pub fn with_capacity(count: usize) -> AllNodes {
        let mut parts = Vec::with_capacity(PARTS);
        for _ in 0..PARTS {
            // Some get a few more than others.
            let room = count / PARTS + count / PARTS / 8;
            parts.push(NodeMap::with_capacity_and_hasher(room, Mixing::default()));
        }
        AllNodes { parts, count: 0 }
    }

    pub fn len(&self) -> usize {
        self.count
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub fn get(&self, hash: &Hash) -> Option<&Vec<u8>> {
        self.parts.get(hash[0] as usize)?.get(hash)
    }

    pub fn contains_key(&self, hash: &Hash) -> bool {
        self.get(hash).is_some()
    }

    /// Adds a node unless it is there. Says whether it has.
    pub fn add(&mut self, hash: Hash, raw: Vec<u8>) -> bool {
        if self.parts.is_empty() {
            self.parts.resize_with(PARTS, NodeMap::default);
        }
        match self.parts[hash[0] as usize].entry(hash) {
            Entry::Occupied(_) => false,
            Entry::Vacant(place) => {
                place.insert(raw);
                self.count += 1;
                true
            }
        }
    }

    pub fn remove(&mut self, hash: &Hash) -> Option<Vec<u8>> {
        let raw = self.parts.get_mut(hash[0] as usize)?.remove(hash)?;
        self.count -= 1;
        Some(raw)
    }

    pub fn extend(&mut self, others: impl IntoIterator<Item = (Hash, Vec<u8>)>) {
        for (hash, raw) in others {
            self.add(hash, raw);
        }
    }

    pub fn iter(&self) -> impl Iterator<Item = (&Hash, &Vec<u8>)> {
        self.parts.iter().flatten()
    }

    pub fn keys(&self) -> impl Iterator<Item = &Hash> {
        self.iter().map(|(hash, _)| hash)
    }

    pub fn values(&self) -> impl Iterator<Item = &Vec<u8>> {
        self.iter().map(|(_, raw)| raw)
    }

    pub fn values_mut(&mut self) -> impl Iterator<Item = &mut Vec<u8>> {
        self.parts.iter_mut().flat_map(|part| part.values_mut())
    }

    pub fn into_all(self) -> impl Iterator<Item = (Hash, Vec<u8>)> {
        self.parts.into_iter().flatten()
    }
}

#[cfg(test)]
mod tests {
    use hashes::keccak256;

    use super::*;

    #[test]
    fn holds_what_was_added() {
        let hash = |number: u32| keccak256(&number.to_be_bytes());
        let mut all = AllNodes::new();
        assert!(all.is_empty() && all.get(&hash(0)).is_none() && all.remove(&hash(0)).is_none());
        for number in 0..5000 {
            assert!(all.add(hash(number), number.to_be_bytes().to_vec()));
        }
        // What is there stays.
        assert!(!all.add(hash(7), Vec::new()));
        for number in (0..5000u32).step_by(3) {
            assert_eq!(
                all.remove(&hash(number)),
                Some(number.to_be_bytes().to_vec())
            );
            assert_eq!(all.remove(&hash(number)), None);
        }
        for number in 0..5000u32 {
            let raw = (number % 3 > 0).then(|| number.to_be_bytes().to_vec());
            assert_eq!(all.get(&hash(number)), raw.as_ref());
        }
        assert_eq!(all.len(), 3333);
        assert_eq!((all.iter().count(), all.keys().count()), (3333, 3333));
        let mut copy = AllNodes::with_capacity(all.len());
        copy.extend(all.clone().into_all());
        assert_eq!((copy.len(), copy.values().count()), (3333, 3333));
        assert!(all.iter().all(|(hash, raw)| copy.get(hash) == Some(raw)));
    }

    /// Hashes that differ in few bits still get numbers that differ in all.
    #[test]
    fn mixes_all_bits() {
        let mixing = Mixing::default();
        let zero = mixing.hash_one([0u8; 32]);
        assert_eq!(zero, mixing.hash_one([0u8; 32]));
        let mut differences = 0;
        for bit in 0..256 {
            let mut hash = [0u8; 32];
            hash[bit / 8] = 1 << (bit % 8);
            differences += (zero ^ mixing.hash_one(hash)).count_ones();
        }
        assert!((24..40).contains(&(differences / 256)), "{differences}");
    }
}
