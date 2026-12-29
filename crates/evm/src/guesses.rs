// What the slots will hold, as far as the transactions of a block that ran ahead can say.
//
// Each of them would otherwise start from the state before the block. These are only
// guesses: the block still compares all that a transaction has read when its turn comes.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, RwLock};

use u256::U256;

use crate::Address;
use crate::state::Encoded;

/// How many parts there are, so that threads seldom wait for each other.
const PARTS: usize = 64;

/// What a transaction leaves in some slots.
pub(crate) type Writes = Vec<(Address, U256, U256)>;

/// For each slot, what each transaction leaves there, by its place in the block.
type Part = BTreeMap<(Address, U256), BTreeMap<usize, U256>>;

/// What a transaction makes of an account.
#[derive(Clone, Debug)]
pub(crate) struct Changed {
    pub address: Address,
    /// The account after it, if it was the only one.
    pub account: Encoded,
    /// What it adds to the balance. Taking something away goes around past zero.
    pub added: U256,
    pub has_nonce: bool,
}

/// What the last transactions leave in slots and accounts.
#[derive(Debug, Default)]
pub(crate) struct Last {
    pub slots: BTreeMap<Address, Vec<(U256, U256)>>,
    /// Without the new roots of their storages.
    pub accounts: BTreeMap<Address, Encoded>,
}

/// A slot for which a transaction has changed the guess, by its place in the block.
pub(crate) type Change = (usize, Address, U256);

/// The changes that one thread knows of. It asks for more only now and then, since all threads
/// would stand in line if each of them asked for each transaction.
#[derive(Debug, Default)]
pub struct Changes(Vec<Change>);

impl Changes {
    /// How many there are.
    pub fn count(&self) -> usize {
        self.0.len()
    }

    pub(crate) fn after(&self, seen: usize) -> &[Change] {
        self.0.get(seen..).unwrap_or(&[])
    }
}

#[derive(Debug)]
pub struct Guesses {
    parts: Vec<Mutex<Part>>,
    /// The same for the accounts that change. No transaction starts from these, since the block
    /// itself changes most of them once more.
    accounts: Mutex<BTreeMap<Address, BTreeMap<usize, Changed>>>,
    /// Each change of a guess for a slot, and how many there are.
    changes: RwLock<Vec<Change>>,
    count: AtomicUsize,
}

/// An account after all of some changes, which each began with the account before the block.
fn after_all(changes: &BTreeMap<usize, Changed>) -> Option<Encoded> {
    let mut account = changes.last_key_value()?.1.account.clone();
    let (_, first) = changes.first_key_value()?;
    account.balance = first.account.balance.wrapping_sub(&first.added);
    for change in changes.values() {
        account.balance = account.balance.wrapping_add(&change.added);
        if change.has_nonce {
            account.nonce = change.account.nonce;
        }
    }
    Some(account)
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
        Guesses {
            parts,
            accounts: Mutex::new(BTreeMap::new()),
            changes: RwLock::new(Vec::new()),
            count: AtomicUsize::new(0),
        }
    }

    /// How often a guess for a slot has changed.
    pub(crate) fn count_changes(&self) -> usize {
        self.count.load(Ordering::Acquire)
    }

    /// Adds the changes that a thread doesn't know yet to those that it does.
    pub fn show_changes(&self, known: &mut Changes) {
        if self.count_changes() == known.count() {
            return;
        }
        if let Ok(changes) = self.changes.read() {
            let new = changes.get(known.count()..).unwrap_or(&[]);
            known.0.extend_from_slice(new);
        }
    }

    /// The changes after the first `seen`, or none if somebody adds some right now. For whoever
    /// would rather ask again later than wait.
    pub(crate) fn changes_now(&self, seen: usize) -> Vec<Change> {
        match self.changes.try_read() {
            Ok(changes) => changes.get(seen..).unwrap_or(&[]).to_vec(),
            Err(_) => Vec::new(),
        }
    }

    /// Notes how a transaction changes accounts, instead of what `old` says.
    pub(crate) fn note_accounts(&self, index: usize, old: Vec<Changed>, new: Vec<Changed>) {
        if let Ok(mut accounts) = self.accounts.lock() {
            for change in old {
                if let Some(changes) = accounts.get_mut(&change.address) {
                    changes.remove(&index);
                }
            }
            for change in new {
                let changes = accounts.entry(change.address).or_default();
                changes.insert(index, change);
            }
        }
    }

    /// What the whole block leaves, as far as these say.
    pub(crate) fn last(&self) -> Last {
        let mut last = Last::default();
        for part in &self.parts {
            if let Ok(part) = part.lock() {
                for ((address, key), slot) in part.iter() {
                    if let Some((_, value)) = slot.last_key_value() {
                        let slots = last.slots.entry(*address).or_default();
                        slots.push((*key, *value));
                    }
                }
            }
        }
        if let Ok(accounts) = self.accounts.lock() {
            for (address, changes) in accounts.iter() {
                if let Some(account) = after_all(changes) {
                    last.accounts.insert(*address, account);
                }
            }
        }
        last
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
        let mut changed = Vec::new();
        // Both can have thousands of slots.
        let mut still = BTreeSet::new();
        if !old.is_empty() {
            still.extend(new.iter().map(|(address, key, _)| (*address, *key)));
        }
        for (address, key, _) in old {
            if still.contains(&(*address, *key)) {
                continue;
            }
            if let Ok(mut part) = self.part(address, key).lock() {
                if let Some(slot) = part.get_mut(&(*address, *key)) {
                    if slot.remove(&index).is_some() {
                        changed.push((index, *address, *key));
                    }
                }
            }
        }
        for (address, key, value) in new {
            if let Ok(mut part) = self.part(address, key).lock() {
                let slot = part.entry((*address, *key)).or_default();
                if slot.insert(index, *value) != Some(*value) {
                    changed.push((index, *address, *key));
                }
            }
        }
        let has_changed = !changed.is_empty();
        if let (true, Ok(mut changes)) = (has_changed, self.changes.write()) {
            changes.append(&mut changed);
            self.count.store(changes.len(), Ordering::Release);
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
    fn knows_what_the_block_leaves() {
        let guesses = Guesses::new();
        let (address, other) = ([1; 20], [2; 20]);
        let number = |number: u64| U256::from_u64(number);
        let writes = |value| vec![(address, number(7), number(value))];
        guesses.replace(5, &Vec::new(), &writes(50));
        guesses.replace(2, &Vec::new(), &writes(20));
        guesses.replace(3, &Vec::new(), &vec![(address, number(8), number(30))]);
        // It had 100 before the block.
        let change = |address, nonce, balance: u64, has_nonce| Changed {
            address,
            account: Encoded {
                nonce,
                balance: number(balance),
                ..Encoded::new()
            },
            added: number(balance).wrapping_sub(&number(100)),
            has_nonce,
        };
        guesses.note_accounts(4, Vec::new(), vec![change(other, 1, 70, false)]);
        let first = vec![change(other, 2, 150, true), change(address, 9, 100, true)];
        guesses.note_accounts(1, Vec::new(), first.clone());
        let last = guesses.last();
        let mut slots = last.slots.get(&address).cloned().unwrap();
        slots.sort();
        assert_eq!(slots, [(number(7), number(50)), (number(8), number(30))]);
        assert_eq!(last.slots.len(), 1);
        let other_after = last.accounts.get(&other).unwrap();
        assert_eq!((other_after.nonce, other_after.balance), (2, number(120)));
        assert_eq!(last.accounts.get(&address).unwrap().nonce, 9);
        // Then the first one no longer touches one of them.
        guesses.note_accounts(1, first, vec![change(other, 2, 110, true)]);
        let last = guesses.last();
        assert_eq!(last.accounts.get(&other).unwrap().balance, number(80));
        assert!(!last.accounts.contains_key(&address));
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
        // Only what is in neither list stays.
        let number = |number: u64| U256::from_u64(number);
        let writes = |from: u64, to: u64| -> Writes {
            (from..to)
                .map(|i| (address, number(i), number(i + 1)))
                .collect()
        };
        assert!(guesses.replace(5, &Vec::new(), &writes(100, 300)));
        assert!(guesses.replace(5, &writes(100, 300), &writes(200, 400)));
        for i in 100..400 {
            let expected = (i >= 200).then(|| number(i + 1));
            assert_eq!(guesses.get(6, &address, &number(i)), expected);
        }
    }
}
