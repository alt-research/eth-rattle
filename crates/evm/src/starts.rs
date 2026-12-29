// What a transaction that ran ahead of its block has started from, and what it leaves.
//
// It ran on the state before the block. If nothing that it has looked at is different once
// its turn comes, then it would do the same again, and the block can take what it leaves.
//
// Most transactions pay the same account for their gas. So a balance that is only added to
// or paid from may be another one, as long as each payment would still have worked.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use u256::U256;

use crate::Address;
use crate::guesses::{Change, Changes, Guesses};
use crate::state::{EMPTY_CODE_HASH, Encoded};

/// A slot as the transaction has found it.
#[derive(Clone, Debug)]
pub(crate) struct Found {
    pub key: U256,
    pub value: U256,
    /// Whether this is what an earlier transaction may leave, and not what is there before
    /// the block.
    pub is_guess: bool,
}

/// An account as the transaction has found it.
#[derive(Clone, Debug)]
pub(crate) struct Start {
    pub account: Option<Encoded>,
    /// Whether it isn't as in the state before the block, since the sender has other transactions
    /// first, or gets something first.
    pub is_later: bool,
    /// Whether this is the transaction's sender. It can't be empty, since its nonce goes up before
    /// anything asks.
    pub is_sender: bool,
    /// Whether anything has seen or changed the nonce.
    pub has_nonce: bool,
    /// Whether anything has seen the balance itself.
    pub is_exact: bool,
    /// The least that a payment has left, or would have.
    pub spare: Option<U256>,
    /// Whether it counts that no slot has a value.
    pub is_bare: bool,
    /// The slots that were read.
    pub slots: Vec<Found>,
}

impl Start {
    fn new(account: Option<Encoded>) -> Start {
        Start {
            account,
            is_later: false,
            is_sender: false,
            has_nonce: false,
            is_exact: false,
            spare: None,
            is_bare: false,
            slots: Vec::new(),
        }
    }

    /// Whether the transaction would do the same with another nonce. If nothing has seen it,
    /// it can only say whether the account is empty.
    pub fn takes_nonce(&self, before: &Encoded, now: u64) -> bool {
        before.nonce == now || (!self.has_nonce && before.nonce != 0 && now != 0)
    }

    /// Whether the transaction would do the same with another balance.
    pub fn takes_balance(&self, before: &Encoded, now: &U256) -> bool {
        if before.balance == *now {
            return true;
        }
        if self.is_exact {
            return false;
        }
        // Without these, the balance says whether the account is empty.
        let has_more = before.nonce != 0 || before.code_hash != EMPTY_CODE_HASH;
        match &self.spare {
            None => has_more || (!before.balance.is_zero() && !now.is_zero()),
            Some(spare) => {
                (has_more || self.is_sender)
                    && match before.balance.checked_sub(now) {
                        Some(missing) => missing <= *spare,
                        None => true,
                    }
            }
        }
    }
}

#[derive(Clone, Debug, Default)]
pub(crate) struct Starts {
    pub accounts: BTreeMap<Address, Start>,
    /// Whether something has happened that this has no place for.
    pub is_lost: bool,
    /// What others that ran ahead leave, and the transaction's place in the block.
    pub guesses: Option<(Arc<Guesses>, usize)>,
    /// How many changes of these it has looked at.
    seen: usize,
}

impl Starts {
    pub fn add(&mut self, address: &Address, account: Option<Encoded>) {
        self.accounts.insert(*address, Start::new(account));
    }

    pub fn see_nonce(&mut self, address: &Address) {
        if let Some(start) = self.accounts.get_mut(address) {
            start.has_nonce = true;
        }
    }

    pub fn see_balance(&mut self, address: &Address) {
        if let Some(start) = self.accounts.get_mut(address) {
            start.is_exact = true;
        }
    }

    /// Notes that a payment leaves so much, or isn't possible.
    pub fn see_payment(&mut self, address: &Address, left: Option<U256>) {
        if let Some(start) = self.accounts.get_mut(address) {
            match (left, &start.spare) {
                (None, _) => start.is_exact = true,
                (Some(left), Some(spare)) if left >= *spare => {}
                (Some(left), _) => start.spare = Some(left),
            }
        }
    }

    pub fn see_all_slots(&mut self, address: &Address) {
        if let Some(start) = self.accounts.get_mut(address) {
            start.is_bare = true;
        }
    }

    pub fn add_slot(&mut self, address: &Address, found: Found) {
        if let Some(start) = self.accounts.get_mut(address) {
            start.slots.push(found);
        }
    }

    /// What a slot may hold when the transaction's turn comes, if others write to it.
    pub fn guess(&self, address: &Address, key: &U256) -> Option<U256> {
        let (guesses, index) = self.guesses.as_ref()?;
        guesses.get(*index, address, key)
    }

    /// For a transaction that goes by the guesses as they are now.
    pub fn new(guesses: Option<(Arc<Guesses>, usize)>) -> Starts {
        let seen = match &guesses {
            Some((guesses, _)) => guesses.count_changes(),
            None => 0,
        };
        Starts {
            guesses,
            seen,
            ..Starts::default()
        }
    }

    fn is_outdated(&self, address: &Address, slot: &Found) -> bool {
        match self.guess(address, &slot.key) {
            Some(now) => now != slot.value,
            // Whoever would have written it doesn't any more.
            None => slot.is_guess,
        }
    }

    /// Whether others have since shown that a slot will hold something else than this has found
    /// there, as far as the thread knows that asks.
    pub fn has_become_old(&mut self, known: &Changes) -> bool {
        self.is_old_after(known.after(self.seen))
    }

    /// The same for a transaction that is under way, which never waits for this. If somebody
    /// shows something at this moment, the next time says it.
    pub fn is_old_now(&mut self) -> bool {
        match &self.guesses {
            Some((guesses, _)) if guesses.count_changes() != self.seen => {
                let new = guesses.changes_now(self.seen);
                self.is_old_after(&new)
            }
            _ => false,
        }
    }

    /// Whether one of these changes makes it old. They come after those that it has seen. It
    /// looks only at them, as all slots together can take longer than the transaction.
    fn is_old_after(&mut self, new: &[Change]) -> bool {
        let Some((_, index)) = &self.guesses else {
            return false;
        };
        // Both the changes and the slots can be thousands.
        let mut changed: BTreeMap<Address, BTreeSet<U256>> = BTreeMap::new();
        for (by, address, key) in new {
            if by < index && self.accounts.contains_key(address) {
                changed.entry(*address).or_default().insert(*key);
            }
        }
        for (address, keys) in &changed {
            let slots = self.accounts.get(address).map(|start| &start.slots[..]);
            let mut slots = slots.unwrap_or(&[]).iter();
            if slots.any(|slot| keys.contains(&slot.key) && self.is_outdated(address, slot)) {
                return true;
            }
        }
        self.seen += new.len();
        false
    }

    /// Lets the transaction find its sender like this, whatever the state has.
    pub fn fund(&mut self, address: &Address, account: Encoded) {
        if let Some(start) = self.accounts.get_mut(address) {
            start.is_later = true;
            start.is_sender = true;
            start.account = Some(account);
        }
    }

    /// Lets the transaction find another nonce than the state has.
    pub fn move_nonce(&mut self, address: &Address, nonce: u64) {
        if let Some(start) = self.accounts.get_mut(address) {
            if let Some(account) = &mut start.account {
                start.is_later = account.nonce != nonce;
                account.nonce = nonce;
            }
        }
    }
}
