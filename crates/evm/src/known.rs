// What precompiled contracts have given in a block, for all threads that run its
// transactions. One that ran ahead may have to run again, and this is most of the work of
// many of them. The contracts depend on nothing but their input.
//
// Some contracts check a proof, and nearly always it is right. A transaction that runs ahead
// goes on as if it were, while other threads find out. If one isn't, that run doesn't count.

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};

use crate::precompiles::run_precompile;
use crate::{Address, Fork};

/// How many bytes of inputs and outputs to keep in all.
const MOST_BYTES: usize = 32 << 20;
/// How many checks there may be, and how long the inputs of each.
const MOST_CHECKS: usize = 1024;
const MOST_INPUT: usize = 16 << 10;

/// How many bytes an input can have that the contract's price doesn't depend on.
const MOST_UNPAID: u64 = 4096;

/// Uses up some gas, and gives this output.
pub(crate) type Given = (u64, Vec<u8>);

#[derive(Debug, Default)]
struct All {
    given: BTreeMap<Vec<u8>, Given>,
    bytes: usize,
}

/// A call of a contract that checks something, of which somebody has assumed the answer.
#[derive(Debug)]
pub(crate) struct Check {
    fork: Fork,
    address: Address,
    input: Vec<u8>,
    assumed: Given,
    /// Whether some thread has begun with it.
    has_begun: AtomicBool,
    /// What the contract really gives, or nothing if it fails, once that is known.
    real: OnceLock<Option<Given>>,
}

impl Check {
    pub fn is_wrong(&self) -> bool {
        let is_right = |real: &Option<Given>| real.as_ref() == Some(&self.assumed);
        self.real.get().is_some_and(|real| !is_right(real))
    }

    /// Whether this thread is the first that wants to begin.
    fn begin(&self) -> bool {
        !self.has_begun.swap(true, Ordering::Relaxed)
    }
}

#[derive(Debug, Default)]
struct Checks {
    all: BTreeMap<Vec<u8>, Arc<Check>>,
    /// Those that no thread has been given yet.
    waiting: VecDeque<Arc<Check>>,
    is_over: bool,
}

#[derive(Debug, Default)]
pub struct Known {
    all: Mutex<All>,
    checks: Mutex<Checks>,
    has_more: Condvar,
}

/// The last byte of the contract's address, and its input.
fn key(address: &Address, input: &[u8]) -> Vec<u8> {
    let mut key = Vec::with_capacity(input.len() + 1);
    key.push(address[19]);
    key.extend_from_slice(input);
    key
}

/// Whether it takes longer than to look it up. The hashes of a few bytes don't, nor does a sum
/// of two points of BN254, and neither does a contract that refuses its input. To look it up
/// copies all of the input, so somebody has to pay for each byte.
fn is_worth_it(address: &Address, input: &[u8], gas: u64) -> bool {
    let most = match address[19] {
        // Sums and pairings cost at least 38 for each byte.
        8 | 0x0c | 0x0e | 0x0f => gas / 32,
        // These read no more than this, or refuse anything longer. The last one is at 0x100.
        0x10 => 64,
        7 => 96,
        1 | 0x11 => 128,
        0 => 160,
        0x0a => 192,
        0x0b => 256,
        0x0d => 512,
        // The input begins with how many rounds there are, and each of them costs 1. Fewer than
        // 65,536 take less than two milliseconds.
        9 if !input.starts_with(&[0, 0]) => 213,
        5 => MOST_UNPAID,
        _ => return false,
    };
    input.len() as u64 <= most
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

    /// The check of a contract that nearly always says yes, which gives `assumed` then. The call
    /// has to have enough gas for it. Another thread makes the check. Nothing if it is known to
    /// say no.
    pub(crate) fn assume(
        &self,
        fork: Fork,
        address: &Address,
        input: &[u8],
        assumed: &Given,
    ) -> Option<Arc<Check>> {
        if input.len() > MOST_INPUT {
            return None;
        }
        let key = key(address, input);
        let mut checks = self.checks.lock().ok()?;
        if let Some(check) = checks.all.get(&key) {
            return (!check.is_wrong()).then(|| Arc::clone(check));
        }
        if checks.is_over || checks.all.len() >= MOST_CHECKS {
            return None;
        }
        let check = Arc::new(Check {
            fork,
            address: *address,
            input: input.to_vec(),
            assumed: assumed.clone(),
            has_begun: AtomicBool::new(false),
            real: OnceLock::new(),
        });
        checks.all.insert(key, Arc::clone(&check));
        checks.waiting.push_back(Arc::clone(&check));
        drop(checks);
        self.has_more.notify_one();
        Some(check)
    }

    /// What this call really gives, or nothing inside if it fails, if somebody has assumed its
    /// answer. That may have to be found out first, so the call has to have enough gas for it.
    pub(crate) fn real(&self, address: &Address, input: &[u8]) -> Option<Option<Given>> {
        if input.len() > MOST_INPUT {
            return None;
        }
        let checks = self.checks.lock().ok()?;
        let check = checks.all.get(&key(address, input)).cloned()?;
        drop(checks);
        Some(self.find(&check).clone())
    }

    /// Runs the contract. Of those that ask at the same time, one does that, and the others wait.
    fn find<'a>(&self, check: &'a Check) -> &'a Option<Given> {
        check.real.get_or_init(|| {
            // Nobody has assumed that there is enough gas, so it can't be the reason to fail.
            let result = run_precompile(check.fork, &check.address, &check.input, u64::MAX);
            let (left, output) = result.ok()?;
            let gas = u64::MAX - left;
            self.add(&check.address, &check.input, gas, &output);
            Some((gas, output))
        })
    }

    /// Whether all of these are right. This thread makes those that no other has begun. If
    /// `is_over` says that nobody needs to know, they count as wrong.
    pub(crate) fn are_right(&self, checks: &[Arc<Check>], is_over: &dyn Fn() -> bool) -> bool {
        for check in checks {
            if check.begin() {
                self.find(check);
            }
            if is_over() || check.is_wrong() {
                return false;
            }
        }
        for check in checks {
            self.find(check);
            if is_over() || check.is_wrong() {
                return false;
            }
        }
        true
    }

    /// Makes the checks that others wait for, until `end`.
    pub fn work(&self) {
        let Ok(mut checks) = self.checks.lock() else {
            return;
        };
        while !checks.is_over {
            let next = checks.waiting.pop_front();
            checks = match next {
                Some(check) => {
                    drop(checks);
                    if check.begin() {
                        self.find(&check);
                    }
                    match self.checks.lock() {
                        Ok(checks) => checks,
                        Err(_) => return,
                    }
                }
                None => match self.has_more.wait(checks) {
                    Ok(checks) => checks,
                    Err(_) => return,
                },
            };
        }
    }

    /// Ends all threads that make checks.
    pub fn end(&self) {
        if let Ok(mut checks) = self.checks.lock() {
            checks.is_over = true;
            checks.waiting.clear();
        }
        self.has_more.notify_all();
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
        let (first, second) = (contract(1), contract(7));
        known.add(&first, &[1, 2], 3000, &[3]);
        assert_eq!(known.get(&first, &[1, 2], 0), Some((3000, vec![3])));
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
        // A sum of two points is done sooner than it is found among many others, and so are a few
        // rounds of BLAKE2b.
        let mut blake = vec![0; 213];
        blake[3] = 12;
        for (number, input) in [(6, &input[..128]), (9, &blake[..])] {
            known.add(&contract(number), input, 150, &[1]);
            assert_eq!(known.get(&contract(number), input, 30_000_000), None);
        }
        blake[1] = 1;
        known.add(&contract(9), &blake, 65_548, &[1]);
        assert!(known.get(&contract(9), &blake, 65_548).is_some());
        // Two pairs of points, with enough gas for them and with less.
        known.add(&contract(8), &input[..384], 113_000, &[1]);
        assert!(known.get(&contract(8), &input[..384], 113_000).is_some());
        assert_eq!(known.get(&contract(8), &input[..384], 100), None);
    }
}
