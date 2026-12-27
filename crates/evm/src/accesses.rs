// What a block reads and changes, for the list of EIP-7928.
//
// The parts of a block are numbered: 0 is what comes before its transactions,
// then each transaction has a number, and the last one is for what comes after
// them. The list has each account's values after every part that changed them.

use std::collections::{BTreeMap, BTreeSet};

use rlp::{Reader, RlpError, put_bytes, put_list, put_u64, put_u256};
use u256::U256;

use crate::Address;

/// What a part of the block had to begin with, for what it has changed.
#[derive(Clone, Copy, Debug, Default)]
pub struct Before {
    pub balance: Option<U256>,
    pub nonce: Option<u64>,
    /// The place of the code.
    pub code: Option<usize>,
}

/// The changes to one account, each with the number of the block's part.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Touched {
    /// The slots, with no changes for those that were only read.
    pub slots: BTreeMap<U256, Vec<(u64, U256)>>,
    pub balances: Vec<(u64, U256)>,
    pub nonces: Vec<(u64, u64)>,
    pub codes: Vec<(u64, Vec<u8>)>,
}

impl Touched {
    /// Adds the changes of later parts.
    fn extend(&mut self, later: Touched) {
        for (key, changes) in later.slots {
            self.slots.entry(key).or_default().extend(changes);
        }
        self.balances.extend(later.balances);
        self.nonces.extend(later.nonces);
        self.codes.extend(later.codes);
    }

    /// Whether these are all changes of the parts before `part` in `whole`.
    fn is_start_of(&self, whole: &Touched, part: u64) -> bool {
        for (key, changes) in &whole.slots {
            let same = match self.slots.get(key) {
                Some(found) => is_start(found, changes, part),
                None => is_start(&[], changes, part),
            };
            if !same {
                return false;
            }
        }
        for key in self.slots.keys() {
            if !whole.slots.contains_key(key) {
                return false;
            }
        }
        is_start(&self.balances, &whole.balances, part)
            && is_start(&self.nonces, &whole.nonces, part)
            && is_start(&self.codes, &whole.codes, part)
    }
}

/// Whether `found` has exactly those changes that come before `part`.
fn is_start<T: PartialEq>(found: &[(u64, T)], whole: &[(u64, T)], part: u64) -> bool {
    let count = before(whole, part);
    found.len() == count && *found == whole[..count]
}

/// How many of the changes, which are sorted, come before `part`.
fn before<T>(changes: &[(u64, T)], part: u64) -> usize {
    let (mut low, mut high) = (0, changes.len());
    while low < high {
        let middle = low + (high - low) / 2;
        if changes[middle].0 < part {
            low = middle + 1;
        } else {
            high = middle;
        }
    }
    low
}

/// The last value that a part before `part` has set.
pub(crate) fn last_before<T>(changes: &[(u64, T)], part: u64) -> Option<&T> {
    match before(changes, part) {
        0 => None,
        count => Some(&changes[count - 1].1),
    }
}

#[derive(Clone, Debug, Default)]
pub struct Accesses {
    /// The number of the block's part that is under way.
    pub part: u64,
    pub accounts: BTreeMap<Address, Touched>,
    pub before: BTreeMap<Address, Before>,
    pub slots_before: BTreeMap<(Address, U256), U256>,
    /// What was looked at since the last transaction ended. It goes into
    /// `accounts` then.
    seen: BTreeSet<Address>,
    seen_slots: BTreeSet<(Address, U256)>,
}

impl Accesses {
    pub fn see(&mut self, address: &Address) {
        if !self.seen.contains(address) {
            self.seen.insert(*address);
        }
    }

    pub fn see_slot(&mut self, address: &Address, key: &U256) {
        let slot = (*address, *key);
        if !self.seen_slots.contains(&slot) {
            self.seen_slots.insert(slot);
        }
    }

    /// Adds what was looked at to the list.
    pub fn collect(&mut self) {
        for address in std::mem::take(&mut self.seen) {
            self.accounts.entry(address).or_default();
        }
        for (address, key) in std::mem::take(&mut self.seen_slots) {
            let account = self.accounts.entry(address).or_default();
            account.slots.entry(key).or_default();
        }
    }

    /// Forgets what was looked at since the last transaction ended.
    pub fn forget(&mut self) {
        self.seen.clear();
        self.seen_slots.clear();
    }

    /// Adds what the next part has read and changed.
    pub fn add_part(&mut self, next: Accesses) {
        for (address, touched) in next.accounts {
            self.accounts.entry(address).or_default().extend(touched);
        }
    }

    /// Whether `whole` has the same changes as this up to the part under way, and at least
    /// the same accounts and slots.
    pub fn is_start_of(&self, whole: &Accesses) -> bool {
        let nothing = Touched::default();
        for (address, touched) in &whole.accounts {
            let found = self.accounts.get(address).unwrap_or(&nothing);
            if !found.is_start_of(touched, self.part) {
                return false;
            }
        }
        for address in self.accounts.keys() {
            if !whole.accounts.contains_key(address) {
                return false;
            }
        }
        true
    }

    /// Reads a list. Anything but the one way to write it is an error.
    pub fn decode(bytes: &[u8]) -> Result<Accesses, RlpError> {
        let mut all = Reader::of_list(bytes)?;
        let mut out = Accesses::default();
        let mut last_address = None;
        while !all.is_empty() {
            let mut fields = all.list()?;
            let address = fields.address()?;
            let mut touched = Touched::default();
            // The order in which they come is the only one, so that `encode` gives the same.
            let mut last = None;
            let mut written = fields.list()?;
            while !written.is_empty() {
                let mut slot = written.list()?;
                let key = slot.u256()?;
                let changes = read_numbers(&mut slot)?;
                slot.finish()?;
                if last.is_some_and(|last| last >= key) || changes.is_empty() {
                    return Err(RlpError::NotCanonical);
                }
                last = Some(key);
                touched.slots.insert(key, changes);
            }
            last = None;
            let mut read = fields.list()?;
            while !read.is_empty() {
                let key = read.u256()?;
                let is_new = touched.slots.insert(key, Vec::new()).is_none();
                if last.is_some_and(|last| last >= key) || !is_new {
                    return Err(RlpError::NotCanonical);
                }
                last = Some(key);
            }
            touched.balances = read_numbers(&mut fields)?;
            let mut items = fields.list()?;
            while !items.is_empty() {
                let mut item = items.list()?;
                touched.nonces.push((item.u64()?, item.u64()?));
                item.finish()?;
            }
            let mut items = fields.list()?;
            while !items.is_empty() {
                let mut item = items.list()?;
                touched.codes.push((item.u64()?, item.bytes()?.to_vec()));
                item.finish()?;
            }
            fields.finish()?;
            if last_address.is_some_and(|last| last >= address) {
                return Err(RlpError::NotCanonical);
            }
            last_address = Some(address);
            out.accounts.insert(address, touched);
        }
        if out.is_sorted() {
            Ok(out)
        } else {
            Err(RlpError::NotCanonical)
        }
    }

    fn is_sorted(&self) -> bool {
        for account in self.accounts.values() {
            for changes in account.slots.values() {
                if !is_sorted(changes) {
                    return false;
                }
            }
            if !is_sorted(&account.balances)
                || !is_sorted(&account.nonces)
                || !is_sorted(&account.codes)
            {
                return false;
            }
        }
        true
    }

    /// How many accounts and slots the list has.
    pub fn count(&self) -> u64 {
        let mut count = 0;
        for account in self.accounts.values() {
            count += 1 + account.slots.len() as u64;
        }
        count
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut all = Vec::new();
        for (address, account) in &self.accounts {
            let mut written = Vec::new();
            let mut read = Vec::new();
            for (key, changes) in &account.slots {
                if changes.is_empty() {
                    put_u256(&mut read, key);
                    continue;
                }
                let mut slot = Vec::new();
                put_u256(&mut slot, key);
                put_numbers(&mut slot, changes);
                put_list(&mut written, &slot);
            }
            let mut fields = Vec::new();
            put_bytes(&mut fields, address);
            put_list(&mut fields, &written);
            put_list(&mut fields, &read);
            put_numbers(&mut fields, &account.balances);
            let mut items = Vec::new();
            for (part, nonce) in &account.nonces {
                let mut item = Vec::new();
                put_u64(&mut item, *part);
                put_u64(&mut item, *nonce);
                put_list(&mut items, &item);
            }
            put_list(&mut fields, &items);
            items.clear();
            for (part, code) in &account.codes {
                let mut item = Vec::new();
                put_u64(&mut item, *part);
                put_bytes(&mut item, code);
                put_list(&mut items, &item);
            }
            put_list(&mut fields, &items);
            put_list(&mut all, &fields);
        }
        let mut out = Vec::new();
        put_list(&mut out, &all);
        out
    }
}

/// A list of values, each with the number of the part that set it.
fn put_numbers(out: &mut Vec<u8>, changes: &[(u64, U256)]) {
    let mut items = Vec::new();
    for (part, value) in changes {
        let mut item = Vec::new();
        put_u64(&mut item, *part);
        put_u256(&mut item, value);
        put_list(&mut items, &item);
    }
    put_list(out, &items);
}

fn read_numbers(reader: &mut Reader) -> Result<Vec<(u64, U256)>, RlpError> {
    let mut items = reader.list()?;
    let mut out = Vec::new();
    while !items.is_empty() {
        let mut item = items.list()?;
        out.push((item.u64()?, item.u256()?));
        item.finish()?;
    }
    Ok(out)
}

/// Whether each change is of a later part than the one before it.
fn is_sorted<T>(changes: &[(u64, T)]) -> bool {
    let mut i = 1;
    while i < changes.len() {
        if changes[i - 1].0 >= changes[i].0 {
            return false;
        }
        i += 1;
    }
    true
}
