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
use std::sync::{Arc, OnceLock};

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

/// Nodes in a few maps, of which no two have the same one. Copies share the maps, and what comes
/// after that goes to a new one. So a copy takes no time, whatever there is.
#[derive(Clone, Debug, Default)]
pub(crate) struct Layers(Vec<Arc<AllNodes>>);

impl Layers {
    pub fn len(&self) -> usize {
        self.0.iter().map(|layer| layer.len()).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.0.iter().all(|layer| layer.is_empty())
    }

    pub fn get(&self, hash: &Hash) -> Option<&Vec<u8>> {
        self.0.iter().rev().find_map(|layer| layer.get(hash))
    }

    /// Adds a node unless it is there. Says whether it has.
    pub fn add(&mut self, hash: Hash, raw: Vec<u8>) -> bool {
        if self.get(&hash).is_some() {
            return false;
        }
        if let Some(layer) = self.0.last_mut().and_then(Arc::get_mut) {
            return layer.add(hash, raw);
        }
        let mut layer = AllNodes::new();
        layer.add(hash, raw);
        self.0.push(Arc::new(layer));
        true
    }

    pub fn remove(&mut self, hash: &Hash) -> Option<Vec<u8>> {
        for layer in &mut self.0 {
            if layer.contains_key(hash) {
                return Arc::make_mut(layer).remove(hash);
            }
        }
        None
    }

    pub fn iter(&self) -> impl Iterator<Item = (&Hash, &Vec<u8>)> {
        self.0.iter().flat_map(|layer| layer.iter())
    }

    pub fn values(&self) -> impl Iterator<Item = &Vec<u8>> {
        self.iter().map(|(_, raw)| raw)
    }

    /// All maps, to change them. Those that somebody else has too are copied.
    pub fn all_mut(&mut self) -> impl Iterator<Item = &mut AllNodes> {
        self.0.iter_mut().map(Arc::make_mut)
    }

    pub fn into_all(self) -> impl Iterator<Item = (Hash, Vec<u8>)> {
        self.0.into_iter().flat_map(|layer| {
            let layer = Arc::try_unwrap(layer).unwrap_or_else(|layer| (*layer).clone());
            layer.into_all()
        })
    }

    /// Makes one map of those that nobody else has.
    pub fn merge(&mut self) {
        let mut whole = AllNodes::new();
        for layer in std::mem::take(&mut self.0) {
            match Arc::try_unwrap(layer) {
                Ok(mut layer) => {
                    if layer.len() > whole.len() {
                        std::mem::swap(&mut layer, &mut whole);
                    }
                    whole.extend(layer.into_all());
                }
                Err(layer) => self.0.push(layer),
            }
        }
        if !whole.is_empty() {
            self.0.push(Arc::new(whole));
        }
    }

    /// What has come since these were like `before`, unless they have changed in another way.
    pub fn since(&self, before: &Layers) -> Option<Layers> {
        let new = self.0.get(before.0.len()..)?;
        let mut pairs = self.0.iter().zip(&before.0);
        let is_same = pairs.all(|(now, before)| Arc::ptr_eq(now, before));
        is_same.then(|| Layers(new.to_vec()))
    }

    /// Adds others, of which none may be here.
    pub fn append(&mut self, mut others: Layers) {
        self.0.append(&mut others.0);
    }

    /// Takes away what others have.
    pub fn leave_out(&mut self, others: &Layers) {
        for other in &others.0 {
            let before = self.0.len();
            self.0.retain(|layer| !Arc::ptr_eq(layer, other));
            if self.0.len() == before {
                for hash in other.keys() {
                    self.remove(hash);
                }
            }
        }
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

    #[test]
    fn copies_share_the_layers() {
        let hash = |number: u32| keccak256(&number.to_be_bytes());
        let raw = |number: u32| number.to_be_bytes().to_vec();
        let mut all = Layers::default();
        let mut copies: Vec<(u32, Layers)> = Vec::new();
        for number in 0..3000u32 {
            assert!(all.add(hash(number), raw(number)));
            assert!(!all.add(hash(number / 2), Vec::new()));
            if number % 300 == 299 {
                copies.push((number + 1, all.clone()));
            }
            if number == 2000 {
                // What a copy has stays apart, and the rest comes together.
                copies.truncate(2);
                all.merge();
                assert_eq!(all.0.len(), 3);
            }
        }
        for (count, copy) in &copies {
            assert_eq!(copy.len(), *count as usize);
            for number in 0..3000 {
                let wanted = (number < *count).then(|| raw(number));
                assert_eq!(copy.get(&hash(number)), wanted.as_ref());
            }
        }
        let before = all.clone();
        assert!(all.since(&before).unwrap().is_empty());
        all.add(hash(5000), raw(5000));
        let new = all.since(&before).unwrap();
        assert_eq!((new.len(), all.len()), (1, 3001));
        assert!(before.since(&all).is_none());
        let mut other = before.clone();
        other.append(new);
        assert_eq!(other.get(&hash(5000)), Some(&raw(5000)));

        // A copy keeps what goes here.
        assert_eq!(all.remove(&hash(1)), Some(raw(1)));
        assert_eq!(all.remove(&hash(1)), None);
        assert_eq!((all.len(), before.len()), (3000, 3000));
        assert!(all.since(&before).is_none() && before.get(&hash(1)).is_some());
        all.leave_out(&copies[1].1);
        assert_eq!((all.len(), all.values().count()), (2401, 2401));
        assert_eq!(all.get(&hash(599)), None);
        assert_eq!(all.into_all().count(), 2401);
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
