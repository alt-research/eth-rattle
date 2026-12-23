// What the slots will hold, as far as the transactions of a block that ran ahead can say.
//
// Each of them would otherwise start from the state before the block. These are only
// guesses: the block still compares all that a transaction has read when its turn comes.

use std::collections::BTreeMap;
use std::sync::Mutex;

use u256::U256;

use crate::Address;

/// How many parts there are, so that threads seldom wait for each other.
const PARTS: usize = 64;

/// What a transaction leaves in some slots.
pub(crate) type Writes = Vec<(Address, U256, U256)>;

/// For each slot, what each transaction leaves there, by its place in the block.
type Part = BTreeMap<(Address, U256), BTreeMap<usize, U256>>;

#[derive(Debug)]
pub struct Guesses {
    parts: Vec<Mutex<Part>>,
}

impl Default for Guesses {
    fn default() -> Guesses {
        Guesses::new()
    }
}

impl Guesses {
    pub fn new() -> Guesses {
        let mut parts = Vec::with_capacity(PARTS);
        for _ in 0..PARTS {
            parts.push(Mutex::new(BTreeMap::new()));
        }
        Guesses { parts }
    }

    fn part(&self, address: &Address, key: &U256) -> &Mutex<Part> {
        let last = key.to_be_bytes()[31];
        &self.parts[(address[19] ^ last) as usize % PARTS]
    }

    /// What the last transaction before this one leaves in a slot, if any has written to it.
    pub(crate) fn get(&self, index: usize, address: &Address, key: &U256) -> Option<U256> {
        let part = self.part(address, key).lock().ok()?;
        let slot = part.get(&(*address, *key))?;
        slot.range(..index).next_back().map(|(_, value)| *value)
    }

    /// Puts what a transaction leaves in the place of what it has left when it last ran. Says
    /// whether that is something else.
    pub(crate) fn replace(&self, index: usize, old: &Writes, new: &Writes) -> bool {
        let mut has_changed = false;
        for (address, key, _) in old {
            if new.iter().any(|(a, k, _)| a == address && k == key) {
                continue;
            }
            if let Ok(mut part) = self.part(address, key).lock() {
                if let Some(slot) = part.get_mut(&(*address, *key)) {
                    has_changed |= slot.remove(&index).is_some();
                }
            }
        }
        for (address, key, value) in new {
            if let Ok(mut part) = self.part(address, key).lock() {
                let slot = part.entry((*address, *key)).or_default();
                has_changed |= slot.insert(index, *value) != Some(*value);
            }
        }
        has_changed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn takes_the_last_one_before() {
        let guesses = Guesses::new();
        let (address, key) = ([1; 20], U256::from_u64(7));
        let value = |number: u64| U256::from_u64(number);
        guesses.replace(2, &Vec::new(), &vec![(address, key, value(20))]);
        guesses.replace(5, &Vec::new(), &vec![(address, key, value(50))]);
        assert_eq!(guesses.get(2, &address, &key), None);
        assert_eq!(guesses.get(3, &address, &key), Some(value(20)));
        assert_eq!(guesses.get(5, &address, &key), Some(value(20)));
        assert_eq!(guesses.get(6, &address, &key), Some(value(50)));
        assert_eq!(guesses.get(6, &[2; 20], &key), None);
    }

    #[test]
    fn forgets_what_a_transaction_no_longer_writes() {
        let guesses = Guesses::new();
        let (address, key, other) = ([1; 20], U256::from_u64(7), U256::from_u64(8));
        let old = vec![(address, key, U256::from_u64(1))];
        let new = vec![(address, other, U256::from_u64(2))];
        assert!(guesses.replace(0, &Vec::new(), &old));
        assert!(!guesses.replace(0, &old, &old));
        assert!(guesses.replace(0, &old, &new));
        assert_eq!(guesses.get(1, &address, &key), None);
        assert_eq!(guesses.get(1, &address, &other), Some(U256::from_u64(2)));
    }
}
