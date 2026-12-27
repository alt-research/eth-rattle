// What precompiled contracts have given in a block, for all threads that run its
// transactions. One that ran ahead may have to run again, and this is most of the work of
// many of them. The contracts depend on nothing but their input.

use std::collections::BTreeMap;
use std::sync::Mutex;

use crate::Address;

/// How many bytes of inputs and outputs to keep in all.
const MOST_BYTES: usize = 32 << 20;

/// How many bytes an input can have that the contract's price doesn't depend on.
const MOST_UNPAID: usize = 4096;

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

/// Whether it takes longer than to look it up. The hashes of a few bytes don't, and neither
/// does a contract that refuses its input. To look it up copies all of the input, so somebody
/// has to pay for each byte.
fn is_worth_it(address: &Address, input: &[u8], gas: u64) -> bool {
    match address[19] {
        // Sums and pairings cost at least 38 for each byte.
        8 | 0x0c | 0x0e | 0x0f => input.len() as u64 <= gas / 32,
        // The last one is at 0x100.
        0 | 1 | 5.. => input.len() <= MOST_UNPAID,
        _ => false,
    }
}

impl Known {
    pub fn new() -> Known {
        Known::default()
    }

    /// What the contract gives, if that is known. `gas` is what it can use up.
    pub(crate) fn get(&self, address: &Address, input: &[u8], gas: u64) -> Option<Given> {
        if !is_worth_it(address, input, gas) {
            return None;
        }
        let key = key(address, input);
        self.all.lock().ok()?.given.get(&key).cloned()
    }

    pub(crate) fn add(&self, address: &Address, input: &[u8], gas: u64, output: &[u8]) {
        let size = input.len() + output.len();
        if !is_worth_it(address, input, gas) || size > MOST_BYTES {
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

    fn contract(number: u8) -> Address {
        let mut address = [0; 20];
        address[19] = number;
        address
    }

    #[test]
    fn tells_contracts_apart() {
        let known = Known::new();
        let (first, second) = (contract(6), contract(7));
        known.add(&first, &[1, 2], 150, &[3]);
        assert_eq!(known.get(&first, &[1, 2], 0), Some((150, vec![3])));
        assert_eq!(known.get(&second, &[1, 2], 0), None);
        assert_eq!(known.get(&first, &[1], 0), None);
    }

    #[test]
    fn keeps_only_so_much() {
        let known = Known::new();
        let (pairing, gas) = (contract(8), 1 << 30);
        let large = vec![0; MOST_BYTES];
        known.add(&pairing, &large, gas, &[1]);
        assert_eq!(known.get(&pairing, &large, gas), None);
        known.add(&pairing, &large[2..], gas, &[1]);
        assert!(known.get(&pairing, &large[2..], gas).is_some());
        known.add(&pairing, &[9], gas, &[1]);
        assert_eq!(known.get(&pairing, &[9], gas), None);
    }

    /// An addition looks at 128 bytes, whatever the size of its input. With the memory of its
    /// caller for that, a block of such calls would copy hundreds of gigabytes.
    #[test]
    fn copies_nothing_that_nobody_has_paid_for() {
        let known = Known::new();
        let input = vec![0; 2 << 20];
        for number in [0, 1, 5, 6, 7, 9, 0x0a, 0x0b, 0x0d, 0x10, 0x11] {
            known.add(&contract(number), &input, 150, &[1]);
            assert_eq!(known.get(&contract(number), &input, 30_000_000), None);
        }
        // Two pairs of points, with enough gas for them and with less.
        known.add(&contract(8), &input[..384], 113_000, &[1]);
        assert!(known.get(&contract(8), &input[..384], 113_000).is_some());
        assert_eq!(known.get(&contract(8), &input[..384], 100), None);
    }
}
