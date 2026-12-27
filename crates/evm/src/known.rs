// What precompiled contracts have given in a block, for all threads that run its
// transactions. One that ran ahead may have to run again, and this is most of the work of
// many of them. The contracts depend on nothing but their input.
//
// Some contracts check a proof, and nearly always it is right. A transaction that runs ahead
// goes on as if it were, while other threads find out. If one isn't, that run doesn't count.

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};

use crate::precompiles::{given_if_right, run_precompile};
use crate::{Address, Fork};

/// How many bytes of inputs and outputs to keep in all.
const MOST_BYTES: usize = 32 << 20;
/// How many checks there may be, and how long the inputs of each.
const MOST_CHECKS: usize = 1024;
const MOST_INPUT: usize = 16 << 10;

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

    /// The check of a contract that nearly always says yes, and what it gives then. Another
    /// thread makes it. Nothing if this is no such call, or if it is known to say no.
    pub(crate) fn assume(
        &self,
        fork: Fork,
        address: &Address,
        input: &[u8],
    ) -> Option<(Given, Arc<Check>)> {
        if input.len() > MOST_INPUT {
            return None;
        }
        let assumed = given_if_right(fork, address, input)?;
        let key = key(address, input);
        let mut checks = self.checks.lock().ok()?;
        if let Some(check) = checks.all.get(&key) {
            return (!check.is_wrong()).then(|| (assumed, Arc::clone(check)));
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
        Some((assumed, check))
    }

    /// What this call really gives, or nothing inside if it fails, if somebody has assumed its
    /// answer. That may have to be found out first.
    pub(crate) fn real(&self, address: &Address, input: &[u8]) -> Option<Option<Given>> {
        if input.len() > MOST_INPUT || !is_worth_it(address) {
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
