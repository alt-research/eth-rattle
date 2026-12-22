// What precompiled contracts have given in a block, for all threads that run its
// transactions. One that ran ahead may have to run again, and this is most of the work of
// many of them. The contracts depend on nothing but their input.

use std::collections::BTreeMap;
use std::sync::Mutex;

use crate::Address;

/// How many bytes of inputs and outputs to keep in all.
const MOST_BYTES: usize = 32 << 20;

/// Uses up some gas, and gives this output.
pub(crate) type Given = (u64, Vec<u8>);

#[derive(Debug, Default)]
struct All {
    given: BTreeMap<Vec<u8>, Given>,
    bytes: usize,
}

#[derive(Debug, Default)]
pub struct Known {
    all: Mutex<All>,
}

/// The last byte of the contract's address, and its input.
fn key(address: &Address, input: &[u8]) -> Vec<u8> {
    let mut key = Vec::with_capacity(input.len() + 1);
    key.push(address[19]);
    key.extend_from_slice(input);
    key
}

/// Whether it takes longer than to look it up. The hashes of a few bytes don't.
fn is_worth_it(address: &Address) -> bool {
    let number = address[19];
    // The last one is at 0x100.
    number == 0 || number == 1 || number >= 5
}

impl Known {
    pub fn new() -> Known {
        Known::default()
    }

    pub(crate) fn get(&self, address: &Address, input: &[u8]) -> Option<Given> {
        if !is_worth_it(address) {
            return None;
        }
        let key = key(address, input);
        self.all.lock().ok()?.given.get(&key).cloned()
    }

    pub(crate) fn add(&self, address: &Address, input: &[u8], gas: u64, output: &[u8]) {
        let size = input.len() + output.len();
        if !is_worth_it(address) || size > MOST_BYTES {
            return;
        }
        let key = key(address, input);
        if let Ok(mut all) = self.all.lock() {
            if all.bytes + size <= MOST_BYTES {
                let old = all.given.insert(key, (gas, output.to_vec()));
                if old.is_none() {
                    all.bytes += size;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tells_contracts_apart() {
        let known = Known::new();
        let (mut first, mut second) = ([0; 20], [0; 20]);
        first[19] = 6;
        second[19] = 7;
        known.add(&first, &[1, 2], 150, &[3]);
        assert_eq!(known.get(&first, &[1, 2]), Some((150, vec![3])));
        assert_eq!(known.get(&second, &[1, 2]), None);
        assert_eq!(known.get(&first, &[1]), None);
    }

    #[test]
    fn keeps_only_so_much() {
        let known = Known::new();
        let address = [5; 20];
        let large = vec![0; MOST_BYTES];
        known.add(&address, &large, 1, &[1]);
        assert_eq!(known.get(&address, &large), None);
        known.add(&address, &large[2..], 1, &[1]);
        assert!(known.get(&address, &large[2..]).is_some());
        known.add(&address, &[9], 1, &[1]);
        assert_eq!(known.get(&address, &[9]), None);
    }
}
