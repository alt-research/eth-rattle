// What a block reads and changes, for the list of EIP-7928.
//
// The parts of a block are numbered: 0 is what comes before its transactions,
// then each transaction has a number, and the last one is for what comes after
// them. The list has each account's values after every part that changed them.

use std::collections::{BTreeMap, BTreeSet};

use rlp::{put_bytes, put_list, put_u64, put_u256};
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
#[derive(Clone, Debug, Default)]
pub struct Touched {
    /// The slots, with no changes for those that were only read.
    pub slots: BTreeMap<U256, Vec<(u64, U256)>>,
    pub balances: Vec<(u64, U256)>,
    pub nonces: Vec<(u64, u64)>,
    pub codes: Vec<(u64, Vec<u8>)>,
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
